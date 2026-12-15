//! The loop of a client whose session is a series of request/response exchanges the handler
//! drives: every action the model (or an injected command) asks for is performed in order,
//! and the replies come back to the handler as events, which may ask for more.
//!
//! The protocol supplies the exchanges ([`Exchanges::perform`]); this owns the rest — the
//! command channel, the event queue, the dispatcher that batches queued events into one model
//! call, the access log of injected actions, and the end of the client. The chain
//! action → event → action passes through a queue and a separate task, so it continues by
//! itself without recursion; it ends when the handler answers an event with nothing, or after
//! [`MAX_FOLLOWUP_DEPTH`] model answers in a row, whichever comes first.
use crate::client::llm_budget::call_llm_for_client_batch;
use crate::llm::actions::client_trait::{Client, ClientActionResult};
use crate::logging::emit::Log;
use crate::protocol::{ConnectContext, Event};
use crate::state::client_handles::{ClientCommand, ClientSendOutcome};
use crate::state::{AccessLogOwner, ClientStatus};
use anyhow::{Context, Result};
use serde_json::Value;
use std::{future::Future, pin::Pin, sync::Arc};
use tokio::sync::mpsc;

/// Events (and model actions) that may wait for the other side at once.
pub const QUEUE: usize = 32;
/// How many model answers one chain may run to: an event raised by an action the model chose
/// is one step deeper than the event that action answered. An injected command starts a new
/// chain. Events past the bound are logged and not offered to the model.
pub const MAX_FOLLOWUP_DEPTH: usize = 8;

/// What one performed action came to.
pub enum Step {
    /// The peer answered; raise these events.
    Events(Vec<Event>),
    /// The action could not be put on the wire; the reason goes back to the caller.
    Refused(String),
    /// The session is over (the action closed it).
    Closed,
}

pub type Pending<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub trait Exchanges: Send + 'static {
    /// Perform one action the protocol's `execute_action` accepted as `Custom { name }`.
    /// `Err` means the session can no longer be used and ends the client.
    fn perform<'a>(&'a mut self, name: &'a str, action: &'a Value) -> Pending<'a, Result<Step>>;
    /// Say goodbye on the wire before the client ends; nothing by default.
    fn close(&mut self) -> Pending<'_, ()> {
        Box::pin(async {})
    }
}

fn answer(injected: &mut Option<ClientCommand>, outcome: Result<ClientSendOutcome>) {
    if let Some(command) = injected.take() {
        crate::client::command_support::reply(command, outcome);
    }
}

/// Mark the client connected, raise `first`, and run the session until it ends.
pub async fn start<S: Exchanges>(
    ctx: ConnectContext,
    protocol: Arc<dyn Client>,
    label: &'static str,
    session: S,
    first: Event,
) -> Result<()> {
    ctx.state
        .update_client_status(ctx.client_id, ClientStatus::Connected)
        .await;
    let _ = ctx.status_tx.send("__UPDATE_UI__".into());
    let external =
        crate::client::command_support::register_command_channel(&ctx.state, ctx.client_id).await;
    let (internal_tx, internal_rx) = mpsc::channel::<(Value, usize)>(QUEUE);
    let (event_tx, mut event_rx) = mpsc::channel::<(Event, usize)>(QUEUE);
    event_tx
        .try_send((first, 0))
        .ok()
        .context("event queue unavailable")?;
    let events_ctx = ctx.clone();
    let dispatch_protocol = protocol.clone();
    let dispatcher = tokio::spawn(async move {
        while let Some((first, first_depth)) = event_rx.recv().await {
            let mut events = vec![first];
            let mut depth = first_depth;
            if events_ctx
                .state
                .client_conversation_settings(events_ctx.client_id)
                .await
                .is_some_and(|(_, batching)| batching)
            {
                while events.len() < crate::protocol::metadata::MAX_BATCH_EVENTS {
                    match event_rx.try_recv() {
                        Ok((event, d)) => {
                            events.push(event);
                            depth = depth.max(d);
                        }
                        Err(_) => break,
                    }
                }
            }
            if depth >= MAX_FOLLOWUP_DEPTH {
                Log::new(Some(&events_ctx.status_tx)).warn(format!(
                    "{label} client: {} event(s) not offered to the handler: the chain reached \
                     {MAX_FOLLOWUP_DEPTH} answers",
                    events.len()
                ));
                continue;
            }
            let instruction = events_ctx
                .state
                .get_instruction_for_client(events_ctx.client_id)
                .await
                .unwrap_or_default();
            let memory = events_ctx
                .state
                .get_memory_for_client(events_ctx.client_id)
                .await
                .unwrap_or_default();
            match call_llm_for_client_batch(
                &events_ctx.llm_client,
                &events_ctx.state,
                events_ctx.client_id.to_string(),
                &instruction,
                &memory,
                &events,
                dispatch_protocol.as_ref(),
                &events_ctx.status_tx,
            )
            .await
            {
                Ok(result) => {
                    if let Some(memory) = result.memory_updates {
                        events_ctx
                            .state
                            .set_memory_for_client(events_ctx.client_id, memory)
                            .await;
                    }
                    for action in result.actions {
                        if internal_tx.send((action, depth + 1)).await.is_err() {
                            return;
                        }
                    }
                }
                Err(e) => Log::new(Some(&events_ctx.status_tx))
                    .warn(format!("{label} client handler failed: {e}")),
            }
        }
    });
    let dispatcher_abort = dispatcher.abort_handle();
    ctx.state
        .register_client_task(ctx.client_id, dispatcher)
        .await;
    let session_ctx = ctx.clone();
    let task = tokio::spawn(async move {
        let result = run(
            &session_ctx,
            protocol,
            label,
            session,
            external,
            internal_rx,
            event_tx,
        )
        .await;
        dispatcher_abort.abort();
        let status = match result {
            Ok(()) => ClientStatus::Disconnected,
            Err(e) => {
                Log::new(Some(&session_ctx.status_tx)).warn(format!("{label} client ended: {e:#}"));
                ClientStatus::Error(e.to_string())
            }
        };
        session_ctx
            .state
            .update_client_status(session_ctx.client_id, status)
            .await;
        session_ctx
            .state
            .remove_client_handle(session_ctx.client_id)
            .await;
        let _ = session_ctx.status_tx.send("__UPDATE_UI__".into());
    });
    ctx.state.register_client_task(ctx.client_id, task).await;
    Ok(())
}

async fn run<S: Exchanges>(
    ctx: &ConnectContext,
    protocol: Arc<dyn Client>,
    label: &'static str,
    mut session: S,
    mut external: mpsc::Receiver<ClientCommand>,
    mut internal: mpsc::Receiver<(Value, usize)>,
    events: mpsc::Sender<(Event, usize)>,
) -> Result<()> {
    loop {
        let (action, depth, mut injected) = tokio::select! {
            command = external.recv() => match command {
                Some(c) => (c.action.clone(), 0, Some(c)),
                None => return Ok(()),
            },
            action = internal.recv() => match action {
                Some((a, depth)) => (a, depth, None),
                // The dispatcher ended: nothing more will ask for anything.
                None => return Ok(()),
            },
        };
        if injected.is_some() {
            ctx.state
                .record_access_log(
                    AccessLogOwner::Client(ctx.client_id.as_u32()),
                    label,
                    None,
                    "injected_action",
                    action.clone(),
                    vec![],
                )
                .await;
        }
        let name = match protocol.execute_action(action.clone()) {
            Ok(ClientActionResult::Disconnect) => {
                session.close().await;
                answer(&mut injected, Ok(ClientSendOutcome::Disconnected));
                return Ok(());
            }
            Ok(ClientActionResult::Custom { name, .. }) => name,
            Ok(_) => {
                answer(
                    &mut injected,
                    Ok(ClientSendOutcome::Executed {
                        detail: "nothing to send".into(),
                    }),
                );
                continue;
            }
            Err(e) => {
                answer(
                    &mut injected,
                    Ok(ClientSendOutcome::Rejected {
                        error: e.to_string(),
                    }),
                );
                continue;
            }
        };
        match session.perform(&name, &action).await {
            Ok(Step::Events(raised)) => {
                answer(
                    &mut injected,
                    Ok(ClientSendOutcome::Executed {
                        detail: format!("{name} answered"),
                    }),
                );
                for event in raised {
                    events
                        .try_send((event, depth))
                        .ok()
                        .with_context(|| format!("{label} event queue full; handler stalled"))?;
                }
            }
            Ok(Step::Refused(error)) => {
                Log::new(Some(&ctx.status_tx))
                    .warn(format!("{label} client: {name} refused: {error}"));
                answer(&mut injected, Ok(ClientSendOutcome::Rejected { error }));
            }
            Ok(Step::Closed) => {
                answer(&mut injected, Ok(ClientSendOutcome::Disconnected));
                return Ok(());
            }
            Err(e) => {
                answer(&mut injected, Err(anyhow::anyhow!(e.to_string())));
                return Err(e);
            }
        }
    }
}

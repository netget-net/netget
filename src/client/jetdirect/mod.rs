//! JetDirect / AppSocket raw print client. Documents go out raw or wrapped in a PJL job, PJL
//! queries go out as their own UEL-framed lines, and every form-feed-terminated message the
//! printer writes back becomes a `jetdirect_pjl_message` event, so the model sees each answer
//! and decides the next step.
pub mod actions;

use crate::client::llm_budget::call_llm_for_client;
use crate::llm::actions::client_trait::{Client, ClientActionResult};
use crate::logging::emit::Log;
use crate::protocol::{ConnectContext, Event};
use crate::server::jetdirect::wire;
use crate::state::client_handles::{ClientCommand, ClientSendOutcome};
use crate::state::ClientStatus;
pub use actions::JetDirectClientProtocol;
use anyhow::{Context, Result};
use serde_json::{json, Value};
use std::{net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::mpsc,
};

/// How long the printer may keep talking after the client closed its sending side.
pub const DRAIN_TIMEOUT: Duration = Duration::from_secs(30);

pub async fn connect(ctx: ConnectContext) -> Result<SocketAddr> {
    let stream = tokio::time::timeout(wire::IO_TIMEOUT, TcpStream::connect(&ctx.remote_addr))
        .await
        .context("JetDirect connect deadline")??;
    let local = stream.local_addr()?;
    ctx.state
        .update_client_status(ctx.client_id, ClientStatus::Connected)
        .await;
    let external =
        crate::client::command_support::register_command_channel(&ctx.state, ctx.client_id).await;
    let (internal_tx, internal_rx) = mpsc::channel::<Value>(16);
    let (event_tx, mut event_rx) = mpsc::channel::<Event>(16);
    event_tx.try_send(Event::new(
        &actions::CONNECTED_EVENT,
        json!({"remote_addr": ctx.remote_addr}),
    ))?;
    let events_ctx = ctx.clone();
    let dispatcher = tokio::spawn(async move {
        let protocol = JetDirectClientProtocol;
        while let Some(event) = event_rx.recv().await {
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
            match call_llm_for_client(
                &events_ctx.llm_client,
                &events_ctx.state,
                events_ctx.client_id.to_string(),
                &instruction,
                &memory,
                Some(&event),
                &protocol,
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
                    // The answer goes back to the session, whose results come back here as
                    // events: the chain continues through the queue, one step per event.
                    for action in result.actions {
                        if internal_tx.send(action).await.is_err() {
                            return;
                        }
                    }
                }
                Err(e) => Log::new(Some(&events_ctx.status_tx))
                    .warn(format!("JetDirect client handler: {e}")),
            }
        }
    });
    let dispatcher_abort = dispatcher.abort_handle();
    ctx.state
        .register_client_task(ctx.client_id, dispatcher)
        .await;
    let session_ctx = ctx.clone();
    let task = tokio::spawn(async move {
        let result = session(stream, external, internal_rx, event_tx).await;
        if result.is_err() {
            dispatcher_abort.abort();
        }
        let status = match result {
            Ok(()) => ClientStatus::Disconnected,
            Err(e) => {
                Log::new(Some(&session_ctx.status_tx)).warn(format!("JetDirect client ended: {e}"));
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
    Ok(local)
}

fn answer(command: Option<ClientCommand>, outcome: Result<ClientSendOutcome>) {
    if let Some(command) = command {
        crate::client::command_support::reply(command, outcome);
    }
}

/// Split every complete printer message off the front of `buf` and raise it as an event.
fn messages(buf: &mut Vec<u8>, events: &mpsc::Sender<Event>) -> Result<()> {
    while let Some(end) = buf.iter().position(|b| *b == wire::FF) {
        // The bound holds for a message whose form feed arrived in the same read as its
        // excess, not only for one still waiting for its form feed.
        anyhow::ensure!(
            end <= wire::MAX_MESSAGE_BYTES,
            "the printer sent a message over {} bytes",
            wire::MAX_MESSAGE_BYTES
        );
        let message: Vec<u8> = buf.drain(..=end).collect();
        let fields = wire::parse_message(&message[..message.len() - 1]);
        if fields["command"] == "" && fields["lines"].as_array().is_some_and(Vec::is_empty) {
            continue;
        }
        events
            .try_send(Event::new(&actions::MESSAGE_EVENT, fields))
            .context("JetDirect event queue full; consumer stalled")?;
    }
    anyhow::ensure!(
        buf.len() <= wire::MAX_MESSAGE_BYTES,
        "the printer sent over {} bytes without a form feed",
        wire::MAX_MESSAGE_BYTES
    );
    Ok(())
}

async fn session(
    stream: TcpStream,
    mut external: mpsc::Receiver<ClientCommand>,
    mut internal: mpsc::Receiver<Value>,
    events: mpsc::Sender<Event>,
) -> Result<()> {
    let (mut reader, mut writer) = tokio::io::split(stream);
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let (action, command) = tokio::select! {
            command = external.recv() => match command {
                Some(c) => (c.action.clone(), Some(c)),
                None => return Ok(()),
            },
            action = internal.recv() => match action {
                Some(a) => (a, None),
                None => return Ok(()),
            },
            read = reader.read(&mut chunk) => {
                let n = read?;
                if n == 0 {
                    return Ok(());
                }
                buf.extend_from_slice(&chunk[..n]);
                messages(&mut buf, &events)?;
                continue;
            }
        };
        let (bytes, sent_event) = match JetDirectClientProtocol.execute_action(action) {
            Ok(ClientActionResult::Disconnect) => {
                let closed = writer.shutdown().await;
                answer(
                    command,
                    closed
                        .map(|_| ClientSendOutcome::Disconnected)
                        .map_err(Into::into),
                );
                // The printer may still answer what it was sent; read until it closes.
                let drain = async {
                    loop {
                        let n = reader.read(&mut chunk).await?;
                        if n == 0 {
                            return Ok::<_, anyhow::Error>(());
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        messages(&mut buf, &events)?;
                    }
                };
                return match tokio::time::timeout(DRAIN_TIMEOUT, drain).await {
                    Ok(result) => result,
                    Err(_) => Ok(()),
                };
            }
            Ok(ClientActionResult::Custom { name, data }) if name == "jetdirect_print" => {
                match actions::print_bytes(&data) {
                    Ok(bytes) => {
                        let wrapped = bytes.starts_with(wire::UEL);
                        let job_name = data["job_name"].as_str().unwrap_or_default().to_string();
                        (bytes, Some((job_name, wrapped)))
                    }
                    Err(e) => {
                        answer(
                            command,
                            Ok(ClientSendOutcome::Rejected {
                                error: e.to_string(),
                            }),
                        );
                        continue;
                    }
                }
            }
            Ok(ClientActionResult::Custom { name, data }) if name == "jetdirect_pjl_query" => {
                match actions::query_bytes(&data) {
                    Ok(bytes) => (bytes, None),
                    Err(e) => {
                        answer(
                            command,
                            Ok(ClientSendOutcome::Rejected {
                                error: e.to_string(),
                            }),
                        );
                        continue;
                    }
                }
            }
            Ok(_) => {
                answer(
                    command,
                    Ok(ClientSendOutcome::Rejected {
                        error: "unsupported JetDirect client action".into(),
                    }),
                );
                continue;
            }
            Err(e) => {
                answer(
                    command,
                    Ok(ClientSendOutcome::Rejected {
                        error: e.to_string(),
                    }),
                );
                continue;
            }
        };
        let written = tokio::time::timeout(wire::IO_TIMEOUT, writer.write_all(&bytes))
            .await
            .context("JetDirect write deadline")
            .and_then(|r| r.map_err(Into::into));
        match &written {
            Ok(()) => answer(
                command,
                Ok(ClientSendOutcome::Sent {
                    bytes_sent: bytes.len(),
                }),
            ),
            Err(e) => answer(command, Err(anyhow::anyhow!(e.to_string()))),
        }
        written?;
        if let Some((job_name, wrapped)) = sent_event {
            events
                .try_send(Event::new(
                    &actions::JOB_SENT_EVENT,
                    json!({"bytes_sent": bytes.len(), "job_name": job_name, "wrapped": wrapped}),
                ))
                .context("JetDirect event queue full; consumer stalled")?;
        }
    }
}

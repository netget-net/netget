//! Music Player Daemon client: reads the greeting, then sends one command per action and
//! reports each response as an `mpd_response` event, whose answer is the next command.
pub mod actions;

use crate::client::llm_budget::call_llm_for_client;
use crate::llm::actions::client_trait::{Client, ClientActionResult};
use crate::logging::emit::Log;
use crate::protocol::{ConnectContext, Event};
use crate::server::mpd::wire::{self, Request};
use crate::state::client_handles::{ClientCommand, ClientSendOutcome};
use crate::state::{AccessLogOwner, ClientStatus};
pub use actions::MpdClientProtocol;
use anyhow::{Context, Result};
use serde_json::{json, Value};
use std::{net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncWrite, AsyncWriteExt, BufReader},
    net::TcpStream,
    sync::mpsc,
};

/// Model answers waiting to be sent, and events waiting for the model.
const QUEUE: usize = 16;
/// How many handler answers may follow one another without waiting on the server. An action
/// asked for at this depth is refused (`decision=followup_depth`), so a handler that answers
/// every response with another command cannot keep the client calling the model. The
/// response to an `idle` starts a new chain: it arrived because the player changed, which is
/// how a client watches a player for as long as it runs.
pub const MAX_FOLLOWUP_DEPTH: u32 = 8;

/// The arguments as they may be shown: a password is never put in an event or a log.
fn public_args(request: &Request) -> Vec<String> {
    if request.command == "password" {
        vec!["<redacted>".into(); request.args.len()]
    } else {
        request.args.clone()
    }
}

pub async fn connect(ctx: ConnectContext) -> Result<SocketAddr> {
    let stream = tokio::time::timeout(wire::IO_TIMEOUT, TcpStream::connect(&ctx.remote_addr))
        .await
        .context("MPD connect deadline")??;
    let local = stream.local_addr()?;
    let (reader, writer) = tokio::io::split(stream);
    let mut reader = BufReader::new(reader);
    let greeting = wire::read_line(&mut reader, wire::MAX_LINE, wire::IO_TIMEOUT)
        .await?
        .context("the server closed the connection before greeting")?;
    let version = wire::parse_greeting(&greeting)?;
    let mut writer = writer;
    let password = ctx
        .startup_params
        .as_ref()
        .map(|p| p.get_optional_string("password"))
        .transpose()?
        .flatten();
    if let Some(password) = &password {
        let line = wire::encode_request(&Request {
            command: "password".into(),
            args: vec![password.clone()],
        })
        .context("the password cannot be sent on one line")?;
        write(&mut writer, line.as_bytes()).await?;
        let (response, _) = wire::read_response(&mut reader, wire::IO_TIMEOUT).await?;
        if let Some(error) = response.error {
            anyhow::bail!(
                "the MPD server refused the password: {}",
                error["message"].as_str().unwrap_or_default()
            );
        }
    }
    ctx.state
        .update_client_status(ctx.client_id, ClientStatus::Connected)
        .await;
    Log::new(Some(&ctx.status_tx)).info(format!(
        "MPD client connected to {} (protocol {version})",
        ctx.remote_addr
    ));
    let external =
        crate::client::command_support::register_command_channel(&ctx.state, ctx.client_id).await;
    let (internal_tx, internal_rx) = mpsc::channel::<(Value, u32)>(QUEUE);
    let (event_tx, mut event_rx) = mpsc::channel::<(Event, u32)>(QUEUE);
    event_tx.try_send((
        Event::new(
            &actions::CONNECTED_EVENT,
            json!({"remote_addr": ctx.remote_addr, "version": version, "authenticated": password.is_some()}),
        ),
        0,
    ))?;
    let events_ctx = ctx.clone();
    // The model's answer to each event is queued for the session, which sends it and raises
    // the next event: the chain continues through the queue, bounded by MAX_FOLLOWUP_DEPTH.
    let dispatcher = tokio::spawn(async move {
        while let Some((event, depth)) = event_rx.recv().await {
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
                &MpdClientProtocol,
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
                        if internal_tx.send((action, depth)).await.is_err() {
                            return;
                        }
                    }
                }
                Err(e) => {
                    Log::new(Some(&events_ctx.status_tx)).warn(format!("MPD client handler: {e}"))
                }
            }
        }
    });
    let dispatcher_abort = dispatcher.abort_handle();
    ctx.state
        .register_client_task(ctx.client_id, dispatcher)
        .await;
    let session_ctx = ctx.clone();
    let task = tokio::spawn(async move {
        let result = session(
            &session_ctx,
            reader,
            writer,
            external,
            internal_rx,
            event_tx,
        )
        .await;
        if result.is_err() {
            dispatcher_abort.abort();
        }
        let status = match result {
            Ok(()) => ClientStatus::Disconnected,
            Err(e) => {
                Log::new(Some(&session_ctx.status_tx)).warn(format!("MPD client ended: {e}"));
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

async fn write<W: AsyncWrite + Unpin>(writer: &mut W, bytes: &[u8]) -> Result<()> {
    tokio::time::timeout(wire::IO_TIMEOUT, writer.write_all(bytes))
        .await
        .context("MPD write deadline")??;
    Ok(())
}

/// One action: a request to send, or the end of the connection.
enum Step {
    Send(Request),
    Disconnect,
}

fn step(action: &Value) -> Result<Step> {
    match MpdClientProtocol.execute_action(action.clone())? {
        ClientActionResult::Custom { name, data } if name == "mpd_command" => {
            Ok(Step::Send(serde_json::from_value(data)?))
        }
        ClientActionResult::Disconnect => Ok(Step::Disconnect),
        _ => anyhow::bail!("unsupported MPD client action"),
    }
}

async fn session<R, W>(
    ctx: &ConnectContext,
    mut reader: BufReader<R>,
    mut writer: W,
    mut external: mpsc::Receiver<ClientCommand>,
    mut internal: mpsc::Receiver<(Value, u32)>,
    events: mpsc::Sender<(Event, u32)>,
) -> Result<()>
where
    R: tokio::io::AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    loop {
        let (action, depth, command) = tokio::select! {
            command = external.recv() => match command {
                Some(c) => (c.action.clone(), 0, Some(c)),
                None => return Ok(()),
            },
            action = internal.recv() => match action {
                Some((a, depth)) => (a, depth, None),
                None => return Ok(()),
            },
            idle = tokio::io::AsyncBufReadExt::fill_buf(&mut reader) => {
                anyhow::ensure!(idle?.is_empty(), "unsolicited data from the MPD server");
                return Ok(());
            }
        };
        let request = match step(&action) {
            Ok(Step::Send(request)) => request,
            Ok(Step::Disconnect) => {
                let _ = write(&mut writer, b"close\n").await;
                let _ = writer.shutdown().await;
                if let Some(command) = command {
                    crate::client::command_support::reply(
                        command,
                        Ok(ClientSendOutcome::Disconnected),
                    );
                }
                return Ok(());
            }
            Err(e) => {
                Log::new(Some(&ctx.status_tx)).warn(format!("MPD client action refused: {e}"));
                if let Some(command) = command {
                    crate::client::command_support::reply(
                        command,
                        Ok(ClientSendOutcome::Rejected {
                            error: e.to_string(),
                        }),
                    );
                }
                continue;
            }
        };
        // A disconnect is honoured at any depth; another command is not.
        if depth >= MAX_FOLLOWUP_DEPTH {
            Log::new(Some(&ctx.status_tx)).warn(format!(
                "MPD client: handler chain stopped after {MAX_FOLLOWUP_DEPTH} follow-ups decision=followup_depth"
            ));
            continue;
        }
        let line = wire::encode_request(&request)?;
        let written = write(&mut writer, line.as_bytes()).await;
        if command.is_some() {
            ctx.state
                .record_access_log(
                    AccessLogOwner::Client(ctx.client_id.as_u32()),
                    "MPD",
                    None,
                    "injected_action",
                    json!({"command": request.command, "args": public_args(&request)}),
                    vec![json!({"sent": written.is_ok()})],
                )
                .await;
        }
        if let Some(command) = command {
            crate::client::command_support::reply(
                command,
                match &written {
                    Ok(()) => Ok(ClientSendOutcome::Sent {
                        bytes_sent: line.len(),
                    }),
                    Err(e) => Err(anyhow::anyhow!(e.to_string())),
                },
            );
        }
        written?;
        let idle = request.command == "idle";
        let first = if idle {
            Duration::MAX
        } else {
            wire::IO_TIMEOUT
        };
        let response = {
            let pending = wire::read_response(&mut reader, first);
            tokio::pin!(pending);
            loop {
                tokio::select! {
                    biased;
                    response = &mut pending => break response?.0,
                    command = external.recv() => {
                        let Some(command) = command else { return Ok(()) };
                        let outcome = match step(&command.action) {
                            Ok(Step::Send(r)) if idle && r.command == "noidle" => {
                                // The idle's own response follows the noidle.
                                write(&mut writer, b"noidle\n").await?;
                                ClientSendOutcome::Sent { bytes_sent: 7 }
                            }
                            Ok(Step::Disconnect) => {
                                let _ = writer.shutdown().await;
                                crate::client::command_support::reply(command, Ok(ClientSendOutcome::Disconnected));
                                return Ok(());
                            }
                            Ok(_) => ClientSendOutcome::Rejected {
                                error: if idle {
                                    "the client is waiting in idle; send noidle first".into()
                                } else {
                                    "an MPD command is already pending; retry after its response".into()
                                },
                            },
                            Err(e) => ClientSendOutcome::Rejected { error: e.to_string() },
                        };
                        crate::client::command_support::reply(command, Ok(outcome));
                    }
                }
            }
        };
        let mut data = json!({"command": request.command, "args": public_args(&request)});
        if let (Value::Object(target), Value::Object(fields)) =
            (&mut data, serde_json::to_value(&response)?)
        {
            target.extend(fields);
        }
        let next = if idle { 0 } else { depth + 1 };
        events
            .try_send((Event::new(&actions::RESPONSE_EVENT, data), next))
            .context("MPD event queue full; the handler stalled")?;
    }
}

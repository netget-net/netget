//! gpsd JSON client: reads gpsd's VERSION banner, then sends one command per action and raises
//! each object gpsd writes back. Answers to commands are `gpsd_response` events; a watched
//! receiver's stream (TPV, SKY, NMEA) is budgeted, so a 1 Hz stream does not become one model
//! call a second.
pub mod actions;

use crate::client::llm_budget::call_llm_for_client;
use crate::llm::actions::client_trait::{Client, ClientActionResult};
use crate::logging::emit::Log;
use crate::protocol::{ConnectContext, Event};
use crate::state::client_handles::{ClientCommand, ClientSendOutcome};
use crate::state::ClientStatus;
pub use actions::GpsdClientProtocol;
use anyhow::{bail, ensure, Context, Result};
use serde_json::{json, Map, Value};
use std::{net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpStream,
    sync::mpsc,
};

/// The longest line gpsd may send: a SKY with many satellites is a few KiB.
pub const MAX_LINE_BYTES: usize = 16 * 1024;
pub const DEFAULT_REPORT_EVENTS: u64 = 2;
pub const MAX_REPORT_EVENTS: u64 = 100;
/// Deadline for connecting, for the banner and for each write.
pub const IO_TIMEOUT: Duration = Duration::from_secs(30);
/// Characters kept of one text field gpsd sent.
const MAX_TEXT: usize = 256;
/// Nesting kept of one object: gpsd's deepest (POLL holding TPV) is three.
const MAX_DEPTH: usize = 8;

/// One line from gpsd, read within [`MAX_LINE_BYTES`]. `None` at end of stream.
async fn read_line<R: tokio::io::AsyncBufRead + Unpin>(reader: &mut R) -> Result<Option<String>> {
    let mut line = Vec::new();
    let n = (&mut *reader)
        .take(MAX_LINE_BYTES as u64 + 1)
        .read_until(b'\n', &mut line)
        .await?;
    if n == 0 {
        return Ok(None);
    }
    ensure!(
        line.len() <= MAX_LINE_BYTES,
        "gpsd sent a line over {MAX_LINE_BYTES} bytes"
    );
    Ok(Some(
        String::from_utf8_lossy(&line)
            .trim_end_matches(['\r', '\n'])
            .to_string(),
    ))
}

/// A value gpsd sent, with text cleaned of control characters and bounded.
pub fn clean(value: &Value, depth: usize) -> Value {
    match value {
        Value::String(s) => json!(crate::utils::sanitize::token(s, MAX_TEXT)),
        Value::Array(items) if depth < MAX_DEPTH => Value::Array(
            items
                .iter()
                .take(256)
                .map(|v| clean(v, depth + 1))
                .collect(),
        ),
        Value::Object(map) if depth < MAX_DEPTH => Value::Object(
            map.iter()
                .take(128)
                .map(|(k, v)| (crate::utils::sanitize::token(k, 64), clean(v, depth + 1)))
                .collect::<Map<String, Value>>(),
        ),
        Value::Array(_) | Value::Object(_) => Value::Null,
        other => other.clone(),
    }
}

/// What one line from gpsd is.
#[derive(Debug, PartialEq)]
pub enum Line {
    /// An answer to a command.
    Response(String, Value),
    /// A report from a watched receiver.
    Report(String, Value),
    /// Nothing to raise (an empty line).
    Nothing,
}

/// Read one line: a JSON object with a class, or an NMEA sentence relayed raw.
pub fn classify(line: &str) -> Result<Line> {
    let line = line.trim();
    if line.is_empty() {
        return Ok(Line::Nothing);
    }
    if line.starts_with('$') || line.starts_with('!') {
        return Ok(Line::Report(
            "NMEA".into(),
            json!({"sentence": crate::utils::sanitize::token(line, MAX_TEXT)}),
        ));
    }
    let value: Value = serde_json::from_str(line).context("gpsd sent a line that is not JSON")?;
    let Some(class) = value["class"].as_str() else {
        bail!("gpsd sent an object without a class");
    };
    let class = crate::utils::sanitize::token(class, 32);
    let object = clean(&value, 0);
    Ok(match class.as_str() {
        "VERSION" | "DEVICES" | "DEVICE" | "WATCH" | "POLL" | "ERROR" => {
            Line::Response(class, object)
        }
        _ => Line::Report(class, object),
    })
}

pub async fn connect(ctx: ConnectContext) -> Result<SocketAddr> {
    let budget = ctx
        .startup_params
        .as_ref()
        .map(|p| p.get_optional_u64("report_events"))
        .transpose()?
        .flatten()
        .unwrap_or(DEFAULT_REPORT_EVENTS);
    ensure!(
        budget <= MAX_REPORT_EVENTS,
        "report_events must be between 0 and {MAX_REPORT_EVENTS}"
    );
    let stream = tokio::time::timeout(IO_TIMEOUT, TcpStream::connect(&ctx.remote_addr))
        .await
        .context("gpsd connect deadline")??;
    let local = stream.local_addr()?;
    let (reader, writer) = tokio::io::split(stream);
    let mut reader = BufReader::new(reader);
    let banner = tokio::time::timeout(IO_TIMEOUT, read_line(&mut reader))
        .await
        .context("gpsd sent no VERSION banner")??
        .context("gpsd closed before its VERSION banner")?;
    let version = match classify(&banner)? {
        Line::Response(class, object) if class == "VERSION" => object,
        _ => bail!("gpsd's first line is not its VERSION banner"),
    };
    ctx.state
        .update_client_status(ctx.client_id, ClientStatus::Connected)
        .await;
    let external =
        crate::client::command_support::register_command_channel(&ctx.state, ctx.client_id).await;
    let (internal_tx, internal_rx) = mpsc::channel::<Value>(16);
    let (event_tx, mut event_rx) = mpsc::channel::<Event>(16);
    event_tx.try_send(Event::new(
        &actions::CONNECTED_EVENT,
        json!({"remote_addr": ctx.remote_addr, "version": version}),
    ))?;
    let events_ctx = ctx.clone();
    let dispatcher = tokio::spawn(async move {
        let protocol = GpsdClientProtocol;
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
                    // The session runs these and raises what gpsd answers, which comes back
                    // here: the chain continues through the queue.
                    for action in result.actions {
                        if internal_tx.send(action).await.is_err() {
                            return;
                        }
                    }
                }
                Err(e) => {
                    Log::new(Some(&events_ctx.status_tx)).warn(format!("gpsd client handler: {e}"))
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
            budget,
        )
        .await;
        if result.is_err() {
            dispatcher_abort.abort();
        }
        let status = match result {
            Ok(()) => ClientStatus::Disconnected,
            Err(e) => {
                Log::new(Some(&session_ctx.status_tx)).warn(format!("gpsd client ended: {e}"));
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

async fn session<R, W>(
    ctx: &ConnectContext,
    mut reader: R,
    mut writer: W,
    mut external: mpsc::Receiver<ClientCommand>,
    mut internal: mpsc::Receiver<Value>,
    events: mpsc::Sender<Event>,
    budget: u64,
) -> Result<()>
where
    R: tokio::io::AsyncBufRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    // Reports raised since the last watch, and those counted without being raised since the
    // last raised one (told to the model with the next report it does see).
    let mut raised = 0u64;
    let mut suppressed = 0u64;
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
            // fill_buf is cancel-safe; the line is read once something has arrived.
            ready = reader.fill_buf() => {
                if ready?.is_empty() {
                    return Ok(());
                }
                let line = tokio::time::timeout(IO_TIMEOUT, read_line(&mut reader))
                    .await
                    .context("gpsd stopped in the middle of a line")??;
                let Some(line) = line else { return Ok(()) };
                let event = match classify(&line)? {
                    Line::Nothing => continue,
                    Line::Response(class, object) => {
                        Event::new(&actions::RESPONSE_EVENT, json!({"class": class, "object": object}))
                    }
                    Line::Report(class, object) => {
                        if raised >= budget {
                            suppressed += 1;
                            continue;
                        }
                        raised += 1;
                        let dropped = std::mem::take(&mut suppressed);
                        Event::new(
                            &actions::REPORT_EVENT,
                            json!({"class": class, "object": object, "suppressed": dropped}),
                        )
                    }
                };
                events
                    .try_send(event)
                    .context("gpsd event queue full; consumer stalled")?;
                continue;
            }
        };
        let line = match GpsdClientProtocol.execute_action(action.clone()) {
            Ok(ClientActionResult::Disconnect) => {
                let closed = writer.shutdown().await;
                answer(
                    command,
                    closed
                        .map(|_| ClientSendOutcome::Disconnected)
                        .map_err(Into::into),
                );
                return Ok(());
            }
            Ok(ClientActionResult::Custom { data, .. }) => {
                data["line"].as_str().unwrap_or_default().to_string()
            }
            Ok(_) => {
                answer(
                    command,
                    Ok(ClientSendOutcome::Rejected {
                        error: "unsupported gpsd client action".into(),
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
        if action["type"] == "gpsd_watch" {
            raised = 0;
        }
        let bytes = format!("{line}\n");
        let written = tokio::time::timeout(IO_TIMEOUT, writer.write_all(bytes.as_bytes()))
            .await
            .context("gpsd write deadline")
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
        Log::new(Some(&ctx.status_tx)).debug(format!("gpsd client -> {line}"));
    }
}

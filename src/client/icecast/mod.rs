//! Icecast client: each action opens its own connection to the server. Sources run as
//! background tasks (at most [`MAX_SOURCES`]), so a handler can set a title or listen while
//! its stream is live; listens, metadata updates and status reads run one at a time.
pub mod actions;

use crate::client::llm_budget::call_llm_for_client;
use crate::llm::actions::client_trait::{Client, ClientActionResult};
use crate::logging::emit::Log;
use crate::protocol::{ConnectContext, Event};
use crate::server::icecast::http::{self, Head};
use crate::state::client_handles::{ClientCommand, ClientSendOutcome};
use crate::state::{AccessLogOwner, ClientStatus};
use crate::utils::task_guard::AbortOnDrop;
pub use actions::IcecastClientProtocol;
use anyhow::{ensure, Context, Result};
use base64::Engine;
use serde_json::{json, Map, Value};
use std::{net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpStream,
    sync::mpsc,
};

/// Sources that may stream at once.
pub const MAX_SOURCES: usize = 4;
/// The largest status page or admin answer read.
pub const MAX_BODY: usize = 1024 * 1024;
const QUEUE: usize = 16;
/// How many handler answers may follow one another from one starting event (the connect or
/// an injected action). An action asked for at this depth is refused, so a handler that keeps
/// answering every event with another action cannot keep the client calling the model.
pub const MAX_FOLLOWUP_DEPTH: u32 = 8;

/// Where an action's results are raised, and how deep in a handler chain that action was.
#[derive(Clone)]
struct Events {
    tx: mpsc::Sender<(Event, u32)>,
    depth: u32,
}

#[derive(Clone)]
struct Target {
    remote: String,
    /// `Authorization` header line for sources and admin requests.
    auth: Option<String>,
}

pub async fn connect(ctx: ConnectContext) -> Result<SocketAddr> {
    let password = ctx
        .startup_params
        .as_ref()
        .map(|p| p.get_optional_string("source_password"))
        .transpose()?
        .flatten();
    let probe = tokio::time::timeout(http::IO_TIMEOUT, TcpStream::connect(&ctx.remote_addr))
        .await
        .context("Icecast connect deadline")??;
    let local = probe.local_addr()?;
    drop(probe);
    let target = Target {
        remote: ctx.remote_addr.clone(),
        auth: password.map(|p| {
            format!(
                "Authorization: Basic {}\r\n",
                base64::engine::general_purpose::STANDARD.encode(format!("source:{p}"))
            )
        }),
    };
    ctx.state
        .update_client_status(ctx.client_id, ClientStatus::Connected)
        .await;
    let external =
        crate::client::command_support::register_command_channel(&ctx.state, ctx.client_id).await;
    let (internal_tx, internal_rx) = mpsc::channel::<(Value, u32)>(QUEUE);
    let (event_tx, mut event_rx) = mpsc::channel::<(Event, u32)>(QUEUE);
    event_tx.try_send((
        Event::new(
            &actions::CONNECTED_EVENT,
            json!({"remote_addr": ctx.remote_addr}),
        ),
        0,
    ))?;
    let events_ctx = ctx.clone();
    // Each event's answer is queued for the session, which runs it and raises the next event.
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
                &IcecastClientProtocol,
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
                Err(e) => Log::new(Some(&events_ctx.status_tx))
                    .warn(format!("Icecast client handler: {e}")),
            }
        }
    });
    ctx.state
        .register_client_task(ctx.client_id, dispatcher)
        .await;
    let session_ctx = ctx.clone();
    let task = tokio::spawn(async move {
        let result = session(&session_ctx, target, external, internal_rx, event_tx).await;
        let status = match result {
            Ok(()) => ClientStatus::Disconnected,
            Err(e) => {
                Log::new(Some(&session_ctx.status_tx)).warn(format!("Icecast client ended: {e}"));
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

fn raise(events: &Events, event: &'static crate::protocol::EventType, data: Value) {
    // A full queue means the handler stalled; the result is dropped rather than blocking I/O.
    let _ = events.tx.try_send((Event::new(event, data), events.depth));
}

async fn session(
    ctx: &ConnectContext,
    target: Target,
    mut external: mpsc::Receiver<ClientCommand>,
    mut internal: mpsc::Receiver<(Value, u32)>,
    events: mpsc::Sender<(Event, u32)>,
) -> Result<()> {
    let mut sources: Vec<AbortOnDrop> = Vec::new();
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
        };
        sources.retain(|s| !s.0.is_finished());
        let checked = IcecastClientProtocol.execute_action(action.clone());
        let name = action["type"].as_str().unwrap_or_default().to_string();
        let outcome = match checked {
            Err(e) => ClientSendOutcome::Rejected {
                error: e.to_string(),
            },
            Ok(ClientActionResult::Disconnect) => {
                if let Some(command) = command {
                    crate::client::command_support::reply(
                        command,
                        Ok(ClientSendOutcome::Disconnected),
                    );
                }
                return Ok(());
            }
            // A disconnect is honoured at any depth; another action is not.
            Ok(_) if depth >= MAX_FOLLOWUP_DEPTH => {
                Log::new(Some(&ctx.status_tx)).warn(format!(
                    "Icecast client: handler chain stopped after {MAX_FOLLOWUP_DEPTH} follow-ups decision=followup_depth"
                ));
                continue;
            }
            Ok(_) if name == "icecast_source" && sources.len() >= MAX_SOURCES => {
                ClientSendOutcome::Rejected {
                    error: format!("{MAX_SOURCES} sources are already streaming"),
                }
            }
            Ok(_) => {
                if command.is_some() {
                    ctx.state
                        .record_access_log(
                            AccessLogOwner::Client(ctx.client_id.as_u32()),
                            "Icecast",
                            None,
                            "injected_action",
                            json!({"type": name, "mount": action["mount"]}),
                            vec![],
                        )
                        .await;
                }
                if let Some(command) = command {
                    crate::client::command_support::reply(
                        command,
                        Ok(ClientSendOutcome::Executed {
                            detail: format!("{name} started"),
                        }),
                    );
                }
                let events = Events {
                    tx: events.clone(),
                    depth: depth + 1,
                };
                run(ctx, &target, &name, &action, &events, &mut sources).await;
                continue;
            }
        };
        if let Some(command) = command {
            crate::client::command_support::reply(command, Ok(outcome));
        } else if let ClientSendOutcome::Rejected { error } = outcome {
            Log::new(Some(&ctx.status_tx)).warn(format!("Icecast client action refused: {error}"));
        }
    }
}

/// Run one checked action; its result is raised as an event.
async fn run(
    ctx: &ConnectContext,
    target: &Target,
    name: &str,
    action: &Value,
    events: &Events,
    sources: &mut Vec<AbortOnDrop>,
) {
    let log = Log::new(Some(&ctx.status_tx));
    match name {
        "icecast_source" => {
            let Ok(request) = actions::source_request(action) else {
                return;
            };
            let target = target.clone();
            let events = events.clone();
            let status_tx = ctx.status_tx.clone();
            sources.push(AbortOnDrop(tokio::spawn(async move {
                let mount = request.mount.clone();
                let (sent, ended) = match source(&target, request, &events).await {
                    Ok(Some(sent)) => (sent, "done".to_string()),
                    Ok(None) => return,
                    Err((sent, e)) => {
                        Log::new(Some(&status_tx))
                            .info(format!("Icecast source {mount} stopped: {e}"));
                        (sent, crate::utils::sanitize::line_field(&e.to_string()))
                    }
                };
                raise(
                    &events,
                    &actions::SOURCE_ENDED_EVENT,
                    json!({"mount": mount, "bytes_sent": sent, "ended": ended}),
                );
            })));
        }
        "icecast_listen" => {
            let Ok((mount, icy, max_bytes, max_secs)) = actions::listen_request(action) else {
                return;
            };
            match listen(target, &mount, icy, max_bytes, max_secs).await {
                Ok(data) => raise(events, &actions::LISTENED_EVENT, data),
                Err(e) => log.warn(format!("Icecast listen to {mount} failed: {e}")),
            }
        }
        "icecast_update_metadata" => {
            let Ok((mount, song)) = actions::metadata_request(action) else {
                return;
            };
            let path = format!(
                "/admin/metadata?mode=updinfo&mount={}&song={}",
                http::encode_component(&mount),
                http::encode_component(&song)
            );
            match fetch(target, &path, true).await {
                Ok((head, body)) => {
                    let text = String::from_utf8_lossy(&body);
                    let message = text
                        .split_once("<message>")
                        .and_then(|(_, rest)| rest.split_once("</message>"))
                        .map(|(m, _)| crate::utils::sanitize::line_field(m));
                    raise(
                        events,
                        &actions::ADMIN_EVENT,
                        json!({"mount": mount, "status": status(&head), "reason": reason(&head), "message": message}),
                    );
                }
                Err(e) => log.warn(format!("Icecast metadata update failed: {e}")),
            }
        }
        "icecast_status" => match fetch(target, "/status-json.xsl", false).await {
            Ok((head, body)) => {
                let stats = serde_json::from_slice::<Value>(&body)
                    .ok()
                    .map(|v| v["icestats"].clone());
                raise(
                    events,
                    &actions::STATUS_EVENT,
                    json!({"status": status(&head), "icestats": stats}),
                );
            }
            Err(e) => log.warn(format!("Icecast status read failed: {e}")),
        },
        _ => {}
    }
}

fn status(head: &Head) -> u16 {
    head.first[1].parse().unwrap_or(0)
}

fn reason(head: &Head) -> String {
    crate::utils::sanitize::line_field(&head.first[2])
}

async fn open(target: &Target, request: &str) -> Result<(BufReader<TcpStream>, Head)> {
    let mut stream = tokio::time::timeout(http::IO_TIMEOUT, TcpStream::connect(&target.remote))
        .await
        .context("Icecast connect deadline")??;
    tokio::time::timeout(http::IO_TIMEOUT, stream.write_all(request.as_bytes()))
        .await
        .context("Icecast write deadline")??;
    let mut reader = BufReader::new(stream);
    let head = http::read_head(&mut reader, http::IO_TIMEOUT)
        .await?
        .context("the server closed the connection without answering")?;
    ensure!(
        head.first[0].starts_with("HTTP/") || head.first[0] == "ICY",
        "not an HTTP answer"
    );
    Ok((reader, head))
}

/// A GET and its body, bounded by [`MAX_BODY`].
async fn fetch(target: &Target, path: &str, auth: bool) -> Result<(Head, Vec<u8>)> {
    let auth = if auth {
        target.auth.clone().unwrap_or_default()
    } else {
        String::new()
    };
    let (mut reader, head) = open(
        target,
        &format!(
            "GET {path} HTTP/1.0\r\nHost: {}\r\nUser-Agent: netget\r\n{auth}\r\n",
            target.remote
        ),
    )
    .await?;
    let mut body = Vec::new();
    let limit = match head.header("content-length") {
        Some(n) => {
            let n: usize = n.trim().parse().context("bad Content-Length")?;
            ensure!(n <= MAX_BODY, "body of {n} bytes exceeds {MAX_BODY}");
            n
        }
        None => MAX_BODY,
    };
    tokio::time::timeout(
        http::IO_TIMEOUT,
        (&mut reader).take(limit as u64 + 1).read_to_end(&mut body),
    )
    .await
    .context("Icecast body deadline")??;
    ensure!(body.len() <= limit, "body exceeds {limit} bytes");
    Ok((head, body))
}

async fn listen(
    target: &Target,
    mount: &str,
    icy: bool,
    max_bytes: u64,
    max_secs: u64,
) -> Result<Value> {
    let (mut reader, head) = open(
        target,
        &format!(
            "GET {mount} HTTP/1.0\r\nHost: {}\r\nUser-Agent: netget\r\n{}\r\n",
            target.remote,
            if icy { "Icy-MetaData: 1\r\n" } else { "" }
        ),
    )
    .await?;
    let mut icy_headers = Map::new();
    for (name, value) in &head.headers {
        let lower = name.to_ascii_lowercase();
        if lower.starts_with("icy-") && icy_headers.len() < 16 {
            icy_headers.insert(
                lower,
                json!(crate::utils::truncate_str(
                    &crate::utils::sanitize::line_field(value),
                    256
                )),
            );
        }
    }
    let metaint = match head.header("icy-metaint") {
        Some(m) if icy => Some(m.trim().parse::<usize>().context("bad icy-metaint")?),
        _ => None,
    };
    let mut icy_reader = http::IcyReader::new(metaint)?;
    let mut audio = 0u64;
    let mut titles: Vec<String> = Vec::new();
    let mut first = Vec::new();
    if status(&head) == 200 {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(max_secs);
        let mut buf = vec![0u8; 16 * 1024];
        while audio < max_bytes {
            let read = match tokio::time::timeout_at(deadline, reader.read(&mut buf)).await {
                Err(_) => break,
                Ok(read) => read?,
            };
            if read == 0 {
                break;
            }
            let new = icy_reader.feed_with(&buf[..read], |bytes| {
                let room = 16usize.saturating_sub(first.len());
                first.extend_from_slice(&bytes[..bytes.len().min(room)]);
                audio += bytes.len() as u64;
            });
            for title in new {
                if titles.len() < 64 && titles.last() != Some(&title) {
                    titles.push(title);
                }
            }
        }
    }
    Ok(json!({
        "mount": mount,
        "status": status(&head),
        "reason": reason(&head),
        "content_type": head.header("content-type").map(crate::utils::sanitize::line_field),
        "icy": icy_headers,
        "titles": titles,
        "audio_bytes": audio,
        "first_bytes_hex": hex::encode(&first),
    }))
}

/// Stream as a source. `Ok(None)` when the server refused (already reported), else the bytes
/// sent; an error carries the bytes sent before it.
async fn source(
    target: &Target,
    request: actions::SourceRequest,
    events: &Events,
) -> std::result::Result<Option<u64>, (u64, anyhow::Error)> {
    let mut head = format!(
        "PUT {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: netget\r\n{}Content-Type: {}\r\nIce-Public: 0\r\nExpect: 100-continue\r\n",
        request.mount,
        target.remote,
        target.auth.clone().unwrap_or_default(),
        request.content_type
    );
    for (header, value) in &request.ice {
        head.push_str(&format!("{header}: {value}\r\n"));
    }
    head.push_str("\r\n");
    let (mut reader, mut answer) = open(target, &head).await.map_err(|e| (0, e))?;
    if status(&answer) == 100 {
        // The final answer may follow at once, or only once data flows (Icecast sends none).
        if let Ok(Ok(Some(next))) = tokio::time::timeout(
            Duration::from_millis(500),
            http::read_head(&mut reader, Duration::from_millis(500)),
        )
        .await
        {
            answer = next;
        } else {
            answer.first[1] = "200".into();
            answer.first[2] = "OK".into();
        }
    }
    raise(
        events,
        &actions::SOURCE_STARTED_EVENT,
        json!({"mount": request.mount, "status": status(&answer), "reason": reason(&answer)}),
    );
    if status(&answer) != 200 {
        return Ok(None);
    }
    let stream = reader.get_mut();
    let slice = (request.bytes_per_sec / 10).max(1) as usize;
    let until = tokio::time::Instant::now() + Duration::from_secs(request.loop_secs);
    let mut sent = 0u64;
    let mut tick = tokio::time::interval(Duration::from_millis(100));
    loop {
        for chunk in request.data.chunks(slice) {
            tick.tick().await;
            tokio::time::timeout(http::IO_TIMEOUT, stream.write_all(chunk))
                .await
                .map_err(|_| (sent, anyhow::anyhow!("write deadline")))?
                .map_err(|e| (sent, e.into()))?;
            sent += chunk.len() as u64;
        }
        if tokio::time::Instant::now() >= until {
            break;
        }
    }
    let _ = stream.shutdown().await;
    Ok(Some(sent))
}

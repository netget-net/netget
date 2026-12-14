//! Chrome DevTools Protocol client: finds the browser's WebSocket through `/json/version`,
//! attaches to a page in flatten mode, and runs one method per action - a navigation waited
//! out to its load, a script, or any method - reporting each result as an event.
pub mod actions;

use crate::client::llm_budget::call_llm_for_client_batch;
use crate::llm::actions::client_trait::{Client, ClientActionResult};
use crate::logging::emit::Log;
use crate::protocol::{ConnectContext, Event, EventType};
use crate::state::client_handles::{ClientCommand, ClientSendOutcome};
use crate::state::{AccessLogOwner, ClientStatus};
pub use actions::ChromeDevtoolsClientProtocol;
use anyhow::{bail, ensure, Context, Result};
use futures::{SinkExt, StreamExt};
use serde_json::{json, Value};
use std::{net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::mpsc,
};
use tokio_tungstenite::{tungstenite::Message, WebSocketStream};

/// Largest WebSocket message accepted from the browser.
pub const MAX_MESSAGE_BYTES: usize = 8 * 1024 * 1024;
/// Largest `/json/version` response.
pub const MAX_DISCOVERY_BYTES: usize = 64 * 1024;
/// Deadline for one method's answer.
pub const METHOD_TIMEOUT: Duration = Duration::from_secs(30);
/// Default deadline for a page to load.
pub const LOAD_TIMEOUT: Duration = Duration::from_secs(30);
pub const MAX_LOAD_TIMEOUT_SECS: u64 = 600;

/// `GET /json/version` over a connection of its own.
async fn discover(remote: &str) -> Result<Value> {
    let mut stream = tokio::time::timeout(METHOD_TIMEOUT, TcpStream::connect(remote))
        .await
        .context("DevTools connect deadline")??;
    let request = format!("GET /json/version HTTP/1.1\r\nHost: {remote}\r\nAccept: application/json\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await?;
    let mut response = Vec::new();
    tokio::time::timeout(METHOD_TIMEOUT, async {
        let mut chunk = [0u8; 8192];
        loop {
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                return Ok::<_, anyhow::Error>(());
            }
            response.extend_from_slice(&chunk[..n]);
            ensure!(
                response.len() <= MAX_DISCOVERY_BYTES,
                "/json/version is larger than {MAX_DISCOVERY_BYTES} bytes"
            );
            // Chrome keeps the connection open; a complete body is enough.
            if let Some(end) = response.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&response[..end]).to_ascii_lowercase();
                let length = head
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length:"))
                    .and_then(|v| v.trim().parse::<usize>().ok());
                if length.is_some_and(|length| response.len() >= end + 4 + length) {
                    return Ok(());
                }
            }
        }
    })
    .await
    .context("/json/version deadline")??;
    let end = response
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .context("/json/version answered without an HTTP head")?;
    let status = String::from_utf8_lossy(&response[..end.min(64)]).to_string();
    ensure!(
        status.starts_with("HTTP/1.1 200") || status.starts_with("HTTP/1.0 200"),
        "/json/version answered {}",
        crate::utils::sanitize::token(status.lines().next().unwrap_or_default(), 64)
    );
    serde_json::from_slice(&response[end + 4..]).context("/json/version is not JSON")
}

/// The connection: requests with ids, and what arrives in between.
struct Link {
    stream: WebSocketStream<TcpStream>,
    next_id: u64,
}

impl Link {
    async fn send(
        &mut self,
        session: Option<&str>,
        method: &str,
        params: Value,
    ) -> Result<(u64, usize)> {
        self.next_id += 1;
        let mut message = json!({"id": self.next_id, "method": method, "params": params});
        if let Some(session) = session {
            message["sessionId"] = json!(session);
        }
        let text = message.to_string();
        let sent = text.len();
        tokio::time::timeout(METHOD_TIMEOUT, self.stream.send(Message::Text(text)))
            .await
            .context("DevTools write deadline")??;
        Ok((self.next_id, sent))
    }

    /// The next message from the browser before `deadline`.
    async fn next(&mut self, deadline: tokio::time::Instant) -> Result<Value> {
        loop {
            let message = tokio::time::timeout_at(deadline, self.stream.next())
                .await
                .context("DevTools reply deadline")?
                .context("the browser closed the DevTools connection")??;
            match message {
                Message::Text(text) => {
                    return serde_json::from_str(&text)
                        .context("the browser sent a message that is not JSON")
                }
                Message::Close(_) => bail!("the browser closed the DevTools connection"),
                _ => continue,
            }
        }
    }

    /// Wait for the answer to request `id`, keeping the events that arrive meanwhile.
    async fn answer(
        &mut self,
        id: u64,
        events: &mut Vec<Value>,
    ) -> Result<std::result::Result<Value, String>> {
        let deadline = tokio::time::Instant::now() + METHOD_TIMEOUT;
        loop {
            let message = self.next(deadline).await?;
            if message.get("id").and_then(Value::as_u64) == Some(id) {
                if let Some(error) = message.get("error") {
                    let text = error["message"].as_str().unwrap_or("error").to_string();
                    return Ok(Err(crate::utils::sanitize::line_field(&text)));
                }
                return Ok(Ok(message
                    .get("result")
                    .cloned()
                    .unwrap_or_else(|| json!({}))));
            }
            if message.get("method").is_some() && events.len() < 1024 {
                events.push(message);
            }
        }
    }

    async fn call(
        &mut self,
        session: Option<&str>,
        method: &str,
        params: Value,
    ) -> Result<std::result::Result<Value, String>> {
        let (id, _) = self.send(session, method, params).await?;
        self.answer(id, &mut Vec::new()).await
    }

    /// A call whose failure ends the connection.
    async fn required(
        &mut self,
        session: Option<&str>,
        method: &str,
        params: Value,
    ) -> Result<Value> {
        self.call(session, method, params)
            .await?
            .map_err(|error| anyhow::anyhow!("{method} failed: {error}"))
    }
}

/// A `Runtime.evaluate` result as the event's value, or the exception's text.
fn evaluated(result: &Value) -> std::result::Result<Option<Value>, String> {
    if let Some(details) = result.get("exceptionDetails") {
        let description = details["exception"]["description"]
            .as_str()
            .or(details["text"].as_str())
            .unwrap_or("exception");
        return Err(crate::utils::sanitize::line_field(
            description.lines().next().unwrap_or(description),
        ));
    }
    let object = &result["result"];
    if object["type"] == "undefined" {
        return Ok(None);
    }
    if let Some(value) = object.get("value") {
        return Ok(Some(value.clone()));
    }
    // Not serialisable by value (a DOM node, a function): its description.
    Ok(object.get("description").cloned())
}

pub async fn connect(ctx: ConnectContext) -> Result<SocketAddr> {
    let load_timeout = ctx
        .startup_params
        .as_ref()
        .map(|p| p.get_optional_u64("load_timeout_secs"))
        .transpose()?
        .flatten()
        .unwrap_or(LOAD_TIMEOUT.as_secs());
    ensure!(
        (1..=MAX_LOAD_TIMEOUT_SECS).contains(&load_timeout),
        "load_timeout_secs must be between 1 and {MAX_LOAD_TIMEOUT_SECS}"
    );
    let version = discover(&ctx.remote_addr).await?;
    let ws_url = version["webSocketDebuggerUrl"]
        .as_str()
        .context("/json/version names no webSocketDebuggerUrl")?;
    // Only the path is taken from the browser: the connection goes where it was told to.
    let path = ws_url
        .strip_prefix("ws://")
        .and_then(|rest| rest.find('/').map(|slash| &rest[slash..]))
        .context("webSocketDebuggerUrl is not a ws:// URL")?;
    ensure!(
        path.len() <= 512 && path.starts_with("/devtools/"),
        "webSocketDebuggerUrl has an unexpected path"
    );
    let stream = tokio::time::timeout(METHOD_TIMEOUT, TcpStream::connect(&ctx.remote_addr))
        .await
        .context("DevTools connect deadline")??;
    let local = stream.local_addr()?;
    let config = tokio_tungstenite::tungstenite::protocol::WebSocketConfig {
        max_message_size: Some(MAX_MESSAGE_BYTES),
        max_frame_size: Some(MAX_MESSAGE_BYTES),
        ..Default::default()
    };
    let (stream, _) = tokio::time::timeout(
        METHOD_TIMEOUT,
        tokio_tungstenite::client_async_with_config(
            format!("ws://{}{path}", ctx.remote_addr),
            stream,
            Some(config),
        ),
    )
    .await
    .context("DevTools WebSocket handshake deadline")??;
    let mut link = Link { stream, next_id: 0 };
    let targets = link.required(None, "Target.getTargets", json!({})).await?;
    let page = targets["targetInfos"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|t| t["type"] == "page")
        .and_then(|t| t["targetId"].as_str())
        .map(str::to_string);
    let target = match page {
        Some(target) => target,
        None => link
            .required(None, "Target.createTarget", json!({"url": "about:blank"}))
            .await?["targetId"]
            .as_str()
            .context("Target.createTarget returned no targetId")?
            .to_string(),
    };
    let attached = link
        .required(
            None,
            "Target.attachToTarget",
            json!({"targetId": target, "flatten": true}),
        )
        .await?;
    let session = attached["sessionId"]
        .as_str()
        .context("Target.attachToTarget returned no sessionId")?
        .to_string();
    link.required(Some(&session), "Page.enable", json!({}))
        .await?;
    link.required(Some(&session), "Runtime.enable", json!({}))
        .await?;
    let url = link
        .required(
            Some(&session),
            "Runtime.evaluate",
            json!({"expression": "location.href", "returnByValue": true}),
        )
        .await
        .ok()
        .and_then(|r| r["result"]["value"].as_str().map(str::to_string))
        .unwrap_or_default();
    let text =
        |name: &str| crate::utils::sanitize::token(version[name].as_str().unwrap_or_default(), 256);
    let connected = json!({
        "product": text("Browser"),
        "protocol_version": text("Protocol-Version"),
        "user_agent": text("User-Agent"),
        "target_id": target,
        "url": url,
    });

    ctx.state
        .update_client_status(ctx.client_id, ClientStatus::Connected)
        .await;
    let external =
        crate::client::command_support::register_command_channel(&ctx.state, ctx.client_id).await;
    let (internal_tx, internal_rx) = mpsc::channel::<Value>(16);
    let (event_tx, mut event_rx) = mpsc::channel::<Event>(16);
    event_tx.try_send(Event::new(&actions::CONNECTED_EVENT, connected))?;
    let events_ctx = ctx.clone();
    let dispatcher = tokio::spawn(async move {
        let protocol = ChromeDevtoolsClientProtocol;
        while let Some(first) = event_rx.recv().await {
            // The session keeps running the model's earlier actions (and injected ones) while
            // this call is out, so their results queue here. With batching on, everything
            // already waiting is answered in one call; with it off, one result per call.
            let mut events = vec![first];
            if events_ctx
                .state
                .client_conversation_settings(events_ctx.client_id)
                .await
                .is_some_and(|(_, batching)| batching)
            {
                while events.len() < crate::protocol::metadata::MAX_BATCH_EVENTS {
                    match event_rx.try_recv() {
                        Ok(event) => events.push(event),
                        Err(_) => break,
                    }
                }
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
                    for action in result.actions {
                        if internal_tx.send(action).await.is_err() {
                            return;
                        }
                    }
                }
                Err(e) => Log::new(Some(&events_ctx.status_tx))
                    .warn(format!("Chrome DevTools client handler: {e}")),
            }
        }
    });
    let dispatcher_abort = dispatcher.abort_handle();
    ctx.state
        .register_client_task(ctx.client_id, dispatcher)
        .await;
    let session_ctx = ctx.clone();
    let load_timeout = Duration::from_secs(load_timeout);
    let task = tokio::spawn(async move {
        let result = run(
            &session_ctx,
            &mut link,
            &session,
            load_timeout,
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
                Log::new(Some(&session_ctx.status_tx))
                    .warn(format!("Chrome DevTools client ended: {e}"));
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

fn answer(injected: &mut Option<ClientCommand>, outcome: Result<ClientSendOutcome>) {
    if let Some(command) = injected.take() {
        crate::client::command_support::reply(command, outcome);
    }
}

/// Run one action. `Err` means the connection is no longer usable.
async fn perform(
    link: &mut Link,
    session: &str,
    load_timeout: Duration,
    name: &str,
    action: &Value,
) -> Result<(&'static EventType, Value)> {
    match name {
        "cdp_navigate" => {
            let url = actions::url(action)?;
            let (id, _) = link
                .send(Some(session), "Page.navigate", json!({"url": url}))
                .await?;
            let mut events = Vec::new();
            let result = link.answer(id, &mut events).await?;
            let error = match &result {
                Err(error) => Some(error.clone()),
                Ok(result) => result["errorText"]
                    .as_str()
                    .map(crate::utils::sanitize::line_field),
            };
            if let Some(error) = error {
                return Ok((
                    &*actions::NAVIGATED_EVENT,
                    json!({"url": url, "ok": false, "error": error}),
                ));
            }
            // A navigation within the document (an anchor) never fires load.
            let same_document = result
                .as_ref()
                .ok()
                .is_some_and(|r| r.get("loaderId").is_none());
            let loaded = |events: &[Value]| {
                events
                    .iter()
                    .any(|e| e["method"] == "Page.loadEventFired" && e["sessionId"] == session)
            };
            if !same_document && !loaded(&events) {
                let deadline = tokio::time::Instant::now() + load_timeout;
                loop {
                    let message = link
                        .next(deadline)
                        .await
                        .context("the page did not finish loading")?;
                    if message["method"] == "Page.loadEventFired" && message["sessionId"] == session
                    {
                        break;
                    }
                }
            }
            let title = link
                .call(
                    Some(session),
                    "Runtime.evaluate",
                    json!({"expression": "document.title", "returnByValue": true}),
                )
                .await?
                .ok()
                .and_then(|r| {
                    r["result"]["value"]
                        .as_str()
                        .map(crate::utils::sanitize::line_field)
                })
                .unwrap_or_default();
            Ok((
                &*actions::NAVIGATED_EVENT,
                json!({"url": url, "ok": true, "title": title}),
            ))
        }
        "cdp_evaluate" => {
            let expression = actions::expression(action)?;
            let result = link
                .call(
                    Some(session),
                    "Runtime.evaluate",
                    json!({"expression": expression, "returnByValue": true, "awaitPromise": true}),
                )
                .await?;
            let mut event = json!({"expression": expression});
            match result.and_then(|r| evaluated(&r)) {
                Ok(Some(value)) => event["value"] = value,
                Ok(None) => {}
                Err(exception) => event["exception"] = json!(exception),
            }
            Ok((&*actions::EVALUATED_EVENT, event))
        }
        "cdp_call" => {
            let (method, params, browser) = actions::call(action)?;
            let result = link
                .call(if browser { None } else { Some(session) }, &method, params)
                .await?;
            let event = match result {
                Ok(result) => json!({"method": method, "result": result}),
                Err(error) => json!({"method": method, "error": error}),
            };
            Ok((&*actions::CALL_RESULT_EVENT, event))
        }
        other => bail!("{other} is not a request"),
    }
}

async fn run(
    ctx: &ConnectContext,
    link: &mut Link,
    session: &str,
    load_timeout: Duration,
    mut external: mpsc::Receiver<ClientCommand>,
    mut internal: mpsc::Receiver<Value>,
    events: mpsc::Sender<Event>,
) -> Result<()> {
    loop {
        let (action, mut injected) = tokio::select! {
            command = external.recv() => match command {
                Some(c) => (c.action.clone(), Some(c)),
                None => return Ok(()),
            },
            action = internal.recv() => match action {
                Some(a) => (a, None),
                None => return Ok(()),
            },
            // Events nobody asked about are read and dropped, so the browser never blocks on
            // an unread socket; a closed connection ends the session.
            message = link.stream.next() => match message {
                Some(Ok(Message::Close(_))) | None => return Ok(()),
                Some(Ok(_)) => continue,
                Some(Err(e)) => return Err(e.into()),
            },
        };
        let name = match ChromeDevtoolsClientProtocol.execute_action(action.clone()) {
            Ok(ClientActionResult::Disconnect) => {
                let _ = link.stream.close(None).await;
                answer(&mut injected, Ok(ClientSendOutcome::Disconnected));
                return Ok(());
            }
            Ok(ClientActionResult::Custom { name, .. }) => name,
            Ok(_) => continue,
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
        if injected.is_some() {
            ctx.state
                .record_access_log(
                    AccessLogOwner::Client(ctx.client_id.as_u32()),
                    "Chrome DevTools",
                    None,
                    "injected_action",
                    action.clone(),
                    vec![],
                )
                .await;
        }
        let result = perform(link, session, load_timeout, &name, &action).await;
        match &result {
            Ok(_) => answer(
                &mut injected,
                Ok(ClientSendOutcome::Executed {
                    detail: format!("{name} answered"),
                }),
            ),
            Err(e) => answer(&mut injected, Err(anyhow::anyhow!(e.to_string()))),
        }
        let (event, data) = result?;
        events
            .try_send(Event::new(event, data))
            .context("Chrome DevTools event queue full; consumer stalled")?;
    }
}

//! The browser behind the WebSocket: targets (pages), flatten-mode sessions, frames,
//! execution contexts, the methods answered here, and the calls to the handler.
use super::actions;
use super::{Config, IO_TIMEOUT, MAX_MESSAGE_BYTES, MAX_SESSIONS, MAX_TARGETS};
use crate::llm::action_helper::call_llm;
use crate::llm::actions::protocol_trait::ActionResult;
use crate::logging::emit::Log;
use crate::protocol::{Event, SpawnContext};
use crate::server::connection::ConnectionId;
use crate::utils::WireFailure;
use anyhow::{Context, Result};
use futures::{SinkExt, StreamExt};
use serde_json::{json, Map, Value};
use std::{collections::HashMap, sync::Arc};
use tokio::net::TcpStream;
use tokio_tungstenite::{tungstenite::Message, WebSocketStream};

pub const PROTOCOL_VERSION: &str = "1.3";
pub const V8_VERSION: &str = "13.1.201.9";
pub const WEBKIT_VERSION: &str = "537.36 (@netget)";

/// Chrome's error codes.
const INVALID_PARAMS: i64 = -32602;
const NOT_FOUND: i64 = -32601;
const SERVER_ERROR: i64 = -32000;
const NO_SESSION: i64 = -32001;

fn hex_id() -> String {
    format!("{:032X}", rand::random::<u128>())
}

pub struct Target {
    pub id: String,
    pub url: String,
    pub title: String,
    loader: u64,
    /// The default world's execution context id; changes with every navigation.
    context: u64,
    /// Isolated worlds clients created or registered, by name, with their context ids.
    worlds: Vec<(String, u64)>,
    next_context: u64,
}

impl Target {
    fn new() -> Self {
        Self {
            id: hex_id(),
            url: "about:blank".into(),
            title: String::new(),
            loader: 1,
            context: 1,
            worlds: Vec::new(),
            next_context: 2,
        }
    }

    fn loader_id(&self) -> String {
        format!("{:X}{:024X}", self.loader, self.id.len() as u64 ^ 0x5a5a)
    }

    fn info(&self, attached: bool) -> Value {
        json!({
            "targetId": self.id,
            "type": "page",
            "title": if self.title.is_empty() { self.url.clone() } else { self.title.clone() },
            "url": self.url,
            "attached": attached,
            "canAccessOpener": false,
            "browserContextId": DEFAULT_CONTEXT,
        })
    }

    fn frame(&self) -> Value {
        let origin = url::Url::parse(&self.url)
            .map(|u| u.origin().ascii_serialization())
            .unwrap_or_else(|_| "://".into());
        let secure = self.url.starts_with("https:") || self.url.starts_with("about:");
        json!({
            "id": self.id,
            "loaderId": self.loader_id(),
            "url": self.url,
            "domainAndRegistry": "",
            "securityOrigin": if origin == "null" { "://".to_string() } else { origin },
            "mimeType": "text/html",
            "adFrameStatus": {"adFrameType": "none"},
            "secureContextType": if secure { "Secure" } else { "InsecureScheme" },
            "crossOriginIsolatedContextType": "NotIsolated",
            "gatedAPIFeatures": [],
        })
    }

    /// `Runtime.executionContextCreated` for every world of the page.
    fn context_events(&self) -> Vec<(String, Value)> {
        let origin = self.frame()["securityOrigin"].clone();
        let mut events = vec![(
            "Runtime.executionContextCreated".to_string(),
            json!({"context": {"id": self.context, "origin": origin, "name": "", "uniqueId": format!("{}.{}", self.id, self.context),
                "auxData": {"isDefault": true, "type": "default", "frameId": self.id}}}),
        )];
        for (name, context) in &self.worlds {
            events.push((
                "Runtime.executionContextCreated".to_string(),
                json!({"context": {"id": context, "origin": origin, "name": name, "uniqueId": format!("{}.{}", self.id, context),
                    "auxData": {"isDefault": false, "type": "isolated", "frameId": self.id}}}),
            ));
        }
        events
    }

    fn world_of(&self, context: u64) -> Option<String> {
        if context == self.context {
            return Some("main".into());
        }
        self.worlds
            .iter()
            .find(|(_, id)| *id == context)
            .map(|(name, _)| name.clone())
    }

    fn add_world(&mut self, name: &str) -> u64 {
        if let Some((_, id)) = self.worlds.iter().find(|(n, _)| n == name) {
            return *id;
        }
        let id = self.next_context;
        self.next_context += 1;
        if self.worlds.len() < 16 {
            self.worlds.push((name.to_string(), id));
        }
        id
    }

    /// A new document: a new loader, and new contexts for every world.
    fn navigated(&mut self, url: &str, title: &str) {
        self.url = url.to_string();
        self.title = title.to_string();
        self.loader += 1;
        self.context = self.next_context;
        self.next_context += 1;
        for world in &mut self.worlds {
            world.1 = self.next_context;
            self.next_context += 1;
        }
    }
}

const DEFAULT_CONTEXT: &str = "8A0B7C3B9E1F4D2C6A5B4C3D2E1F0A9B";

pub struct Browser {
    pub id: String,
    targets: Vec<Target>,
}

#[derive(Clone, PartialEq, Eq)]
pub enum Endpoint {
    Browser,
    Page(String),
}

impl Browser {
    pub fn new() -> Self {
        let raw = format!("{:032x}", rand::random::<u128>());
        Self {
            id: format!(
                "{}-{}-{}-{}-{}",
                &raw[..8],
                &raw[8..12],
                &raw[12..16],
                &raw[16..20],
                &raw[20..]
            ),
            targets: vec![Target::new()],
        }
    }

    pub fn endpoint(&self, path: &str) -> Option<Endpoint> {
        if let Some(id) = path.strip_prefix("/devtools/browser/") {
            return (id == self.id).then_some(Endpoint::Browser);
        }
        let id = path.strip_prefix("/devtools/page/")?;
        self.target(id).map(|t| Endpoint::Page(t.id.clone()))
    }

    pub fn target(&self, id: &str) -> Option<&Target> {
        self.targets.iter().find(|t| t.id == id)
    }

    fn target_mut(&mut self, id: &str) -> Option<&mut Target> {
        self.targets.iter_mut().find(|t| t.id == id)
    }

    pub fn list_entry(&self, id: &str, host: &str) -> Value {
        let Some(t) = self.target(id) else {
            return Value::Null;
        };
        json!({
            "description": "",
            "devtoolsFrontendUrl": format!("/devtools/inspector.html?ws={host}/devtools/page/{}", t.id),
            "id": t.id,
            "title": t.info(false)["title"],
            "type": "page",
            "url": t.url,
            "webSocketDebuggerUrl": format!("ws://{host}/devtools/page/{}", t.id),
        })
    }

    pub fn list(&self, host: &str) -> Value {
        Value::Array(
            self.targets
                .iter()
                .map(|t| self.list_entry(&t.id, host))
                .collect(),
        )
    }

    pub fn close(&mut self, id: &str) -> bool {
        let before = self.targets.len();
        self.targets.retain(|t| t.id != id);
        self.targets.len() < before
    }

    fn create(&mut self) -> Option<String> {
        if self.targets.len() >= MAX_TARGETS {
            return None;
        }
        let target = Target::new();
        let id = target.id.clone();
        self.targets.push(target);
        Some(id)
    }
}

impl Default for Browser {
    fn default() -> Self {
        Self::new()
    }
}

fn outcome(ctx: &SpawnContext, id: ConnectionId, operation: &str, decision: &str) {
    let summary =
        format!("Chrome DevTools connection {id} operation={operation} decision={decision}");
    let log = Log::new(Some(&ctx.status_tx));
    if decision.starts_with("fail_closed_") || decision == "model_silent" {
        log.error(summary);
    } else {
        log.debug(summary);
    }
}

/// What a handler answered: the answer, and the events it asked to raise.
struct Answer {
    name: String,
    data: Value,
    emits: Vec<(String, Value)>,
}

async fn ask(
    ctx: &SpawnContext,
    id: ConnectionId,
    event: Event,
    expected: &[&str],
) -> std::result::Result<Answer, WireFailure> {
    let operation = event.id().to_string();
    let result = match call_llm(
        &ctx.llm_client,
        &ctx.state,
        ctx.server_id,
        Some(id),
        &event,
        &actions::ChromeDevtoolsProtocol,
    )
    .await
    {
        Ok(result) => result,
        Err(error) => {
            outcome(ctx, id, &operation, "fail_closed_llm_error");
            return Err(WireFailure::classify(&error));
        }
    };
    if !result.failures.is_empty() {
        outcome(ctx, id, &operation, "fail_closed_invalid_reply");
        return Err(WireFailure::Unavailable);
    }
    let mut found: Option<(String, Value)> = None;
    let mut emits = Vec::new();
    let mut pending: Vec<ActionResult> = result.protocol_results.into_iter().rev().collect();
    while let Some(result) = pending.pop() {
        match result {
            ActionResult::Custom { name, data } if name == "cdp_emit" => {
                if emits.len() < 64 {
                    let method = data["method"].as_str().unwrap_or_default().to_string();
                    let params = if data["params"].is_object() {
                        data["params"].clone()
                    } else {
                        json!({})
                    };
                    emits.push((method, params));
                }
            }
            ActionResult::Custom { name, data } if expected.contains(&name.as_str()) => {
                if found.is_some() {
                    outcome(ctx, id, &operation, "fail_closed_invalid_reply");
                    return Err(WireFailure::Unavailable);
                }
                found = Some((name, data));
            }
            ActionResult::Multiple(items) => pending.extend(items.into_iter().rev()),
            _ => {}
        }
    }
    match found {
        Some((name, data)) => {
            let refusal = matches!(
                name.as_str(),
                "cdp_error" | "cdp_navigation_failed" | "cdp_exception"
            );
            outcome(
                ctx,
                id,
                &operation,
                if refusal {
                    "model_reject"
                } else {
                    "model_answer"
                },
            );
            Ok(Answer { name, data, emits })
        }
        None => {
            outcome(ctx, id, &operation, "model_silent");
            Err(WireFailure::Unavailable)
        }
    }
}

/// The outcome of a navigation, and what it changed.
struct Navigation {
    ok: bool,
    loader: String,
    url: String,
    status: u64,
    mime: String,
    error: String,
    resources: Vec<Value>,
    emits: Vec<(String, Value)>,
}

/// Ask the handler about a navigation and apply it to the target.
async fn navigate(
    ctx: &SpawnContext,
    id: ConnectionId,
    browser: &Arc<tokio::sync::Mutex<Browser>>,
    target: &str,
    url: &str,
) -> std::result::Result<Navigation, WireFailure> {
    let previous = {
        let browser = browser.lock().await;
        browser
            .target(target)
            .map(|t| t.url.clone())
            .ok_or(WireFailure::Unavailable)?
    };
    let answer = ask(
        ctx,
        id,
        Event::new(
            &actions::NAVIGATE_EVENT,
            json!({"target_id": target, "url": url, "previous_url": previous}),
        ),
        &["cdp_navigation", "cdp_navigation_failed"],
    )
    .await?;
    let mut browser = browser.lock().await;
    let page = browser.target_mut(target).ok_or(WireFailure::Unavailable)?;
    if answer.name == "cdp_navigation_failed" {
        return Ok(Navigation {
            ok: false,
            loader: page.loader_id(),
            url: url.to_string(),
            status: 0,
            mime: String::new(),
            error: answer.data["error"]
                .as_str()
                .unwrap_or("net::ERR_FAILED")
                .to_string(),
            resources: Vec::new(),
            emits: answer.emits,
        });
    }
    let title =
        crate::utils::sanitize::line_field(answer.data["title"].as_str().unwrap_or_default());
    page.navigated(url, &title);
    Ok(Navigation {
        ok: true,
        loader: page.loader_id(),
        url: url.to_string(),
        // execute_action has checked it is present and in range.
        status: answer.data["status"]
            .as_u64()
            .ok_or(WireFailure::Unavailable)?,
        mime: answer.data["mime_type"]
            .as_str()
            .unwrap_or("text/html")
            .to_string(),
        error: String::new(),
        resources: answer.data["resources"]
            .as_array()
            .cloned()
            .unwrap_or_default(),
        emits: answer.emits,
    })
}

/// Create a page, loading `url` into it when it is not about:blank. `None` when the browser
/// is full or the handler would not load it.
pub async fn new_page(
    ctx: &SpawnContext,
    id: ConnectionId,
    browser: &Arc<tokio::sync::Mutex<Browser>>,
    url: &str,
) -> Option<String> {
    let target = browser.lock().await.create()?;
    if url != "about:blank" && !url.is_empty() {
        match navigate(ctx, id, browser, &target, url).await {
            Ok(navigation) if navigation.ok => {}
            _ => {
                browser.lock().await.close(&target);
                return None;
            }
        }
    }
    Some(target)
}

fn now() -> f64 {
    crate::utils::clock::SystemTime::now()
        .duration_since(crate::utils::clock::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or_default()
}

fn status_text(status: u64) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        304 => "Not Modified",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "",
    }
}

/// The three network events of one request.
fn request_events(
    request_id: &str,
    loader: &str,
    frame: &str,
    url: &str,
    kind: &str,
    status: Option<u64>,
    mime: &str,
    error: &str,
) -> Vec<(String, Value)> {
    let t = now();
    let mut events = vec![(
        "Network.requestWillBeSent".to_string(),
        json!({"requestId": request_id, "loaderId": loader, "documentURL": url,
            "request": {"url": url, "method": "GET", "headers": {}, "initialPriority": "VeryHigh", "referrerPolicy": "strict-origin-when-cross-origin"},
            "timestamp": t, "wallTime": t, "initiator": {"type": "other"}, "redirectHasExtraInfo": false,
            "type": kind, "frameId": frame, "hasUserGesture": false}),
    )];
    match status {
        Some(status) => {
            events.push((
                "Network.responseReceived".to_string(),
                json!({"requestId": request_id, "loaderId": loader, "timestamp": t, "type": kind,
                    "response": {"url": url, "status": status, "statusText": status_text(status), "headers": {"content-type": mime},
                        "mimeType": mime, "charset": "utf-8", "connectionReused": false, "connectionId": 0,
                        "remoteIPAddress": "127.0.0.1", "remotePort": 0, "fromDiskCache": false, "fromServiceWorker": false,
                        "fromPrefetchCache": false, "encodedDataLength": 0, "responseTime": t * 1000.0, "protocol": "http/1.1",
                        "alternateProtocolUsage": "unspecifiedReason", "securityState": if url.starts_with("https:") { "secure" } else { "insecure" }},
                    "hasExtraInfo": false, "frameId": frame}),
            ));
            events.push((
                "Network.loadingFinished".to_string(),
                json!({"requestId": request_id, "timestamp": t, "encodedDataLength": 0}),
            ));
        }
        None => events.push((
            "Network.loadingFailed".to_string(),
            json!({"requestId": request_id, "timestamp": t, "type": kind, "errorText": error, "canceled": false}),
        )),
    }
    events
}

/// Script text without the `//# sourceURL=` lines tools append.
fn script_text(source: &str) -> String {
    source
        .lines()
        .filter(|line| !line.trim_start().starts_with("//# sourceURL="))
        .collect::<Vec<_>>()
        .join("\n")
        .trim()
        .to_string()
}

/// A handler's value as a `Runtime.RemoteObject`.
fn remote_object(data: &Value, by_value: bool, next_object: &mut u64) -> Value {
    if data["undefined"] == json!(true) || data.get("value").is_none() {
        return json!({"type": "undefined"});
    }
    let value = &data["value"];
    let mut object_id = || {
        *next_object += 1;
        format!("netget-object-{next_object}")
    };
    match value {
        Value::Null => json!({"type": "object", "subtype": "null", "value": null}),
        Value::Bool(_) => json!({"type": "boolean", "value": value}),
        Value::Number(n) => json!({"type": "number", "value": value, "description": n.to_string()}),
        Value::String(_) => json!({"type": "string", "value": value}),
        Value::Array(_) if by_value => {
            json!({"type": "object", "subtype": "array", "value": value})
        }
        Value::Array(items) => json!({"type": "object", "subtype": "array", "className": "Array",
            "description": format!("Array({})", items.len()), "objectId": object_id()}),
        Value::Object(_) if by_value => json!({"type": "object", "value": value}),
        Value::Object(_) => {
            json!({"type": "object", "className": "Object", "description": "Object", "objectId": object_id()})
        }
    }
}

/// The document a handler described, as the node tree DOM.getDocument returns.
fn document_tree(url: &str, title: &str, text: &str) -> Value {
    let element = |id: u64, name: &str, children: Vec<Value>| {
        json!({"nodeId": id, "backendNodeId": id, "nodeType": 1, "nodeName": name.to_uppercase(), "localName": name,
            "nodeValue": "", "childNodeCount": children.len(), "children": children, "attributes": []})
    };
    let text_node = |id: u64, value: &str| json!({"nodeId": id, "backendNodeId": id, "nodeType": 3, "nodeName": "#text", "localName": "", "nodeValue": value});
    let head = element(
        3,
        "head",
        vec![element(4, "title", vec![text_node(5, title)])],
    );
    let body = element(
        6,
        "body",
        if text.is_empty() {
            vec![]
        } else {
            vec![text_node(7, text)]
        },
    );
    let html = element(2, "html", vec![head, body]);
    json!({"root": {"nodeId": 1, "backendNodeId": 1, "nodeType": 9, "nodeName": "#document", "localName": "", "nodeValue": "",
        "childNodeCount": 1, "children": [html], "documentURL": url, "baseURL": url, "xmlVersion": "", "compatibilityMode": "NoQuirksMode"}})
}

/// Methods that configure and return nothing: acknowledged without the handler.
fn is_acknowledged(method: &str) -> bool {
    let Some((_, name)) = method.split_once('.') else {
        return false;
    };
    name == "enable"
        || name == "disable"
        || (name.starts_with("set") && name.len() > 3)
        || matches!(
            method,
            "Runtime.runIfWaitingForDebugger"
                | "Runtime.releaseObject"
                | "Runtime.releaseObjectGroup"
                | "Runtime.addBinding"
                | "Runtime.removeBinding"
                | "Runtime.discardConsoleEntries"
                | "Page.removeScriptToEvaluateOnNewDocument"
                | "Page.bringToFront"
                | "Page.stopLoading"
                | "Target.activateTarget"
                | "Network.clearBrowserCache"
                | "Network.clearBrowserCookies"
                | "Emulation.clearDeviceMetricsOverride"
        )
}

struct SessionState {
    target: String,
    page: bool,
    network: bool,
    runtime: bool,
    lifecycle: bool,
}

impl SessionState {
    fn new(target: String) -> Self {
        Self {
            target,
            page: false,
            network: false,
            runtime: false,
            lifecycle: false,
        }
    }
}

struct Connection<'a> {
    ctx: &'a SpawnContext,
    id: ConnectionId,
    cfg: &'a Config,
    browser: Arc<tokio::sync::Mutex<Browser>>,
    endpoint: Endpoint,
    /// Sessions by id; a page endpoint's own session is "".
    sessions: HashMap<String, SessionState>,
    discover: bool,
    auto_attach: bool,
    next_object: u64,
    /// Messages to send, in order.
    out: Vec<Value>,
    close: bool,
}

pub async fn run(
    ctx: &SpawnContext,
    id: ConnectionId,
    cfg: &Config,
    browser: Arc<tokio::sync::Mutex<Browser>>,
    endpoint: Endpoint,
    mut stream: WebSocketStream<TcpStream>,
) -> Result<()> {
    let mut sessions = HashMap::new();
    if let Endpoint::Page(target) = &endpoint {
        sessions.insert(String::new(), SessionState::new(target.clone()));
    }
    let mut connection = Connection {
        ctx,
        id,
        cfg,
        browser,
        endpoint,
        sessions,
        discover: false,
        auto_attach: false,
        next_object: 0,
        out: Vec::new(),
        close: false,
    };
    loop {
        let message = match tokio::time::timeout(cfg.idle, stream.next()).await {
            Err(_) => {
                let _ = stream.close(None).await;
                return Ok(());
            }
            Ok(None) => return Ok(()),
            // A frame or message past the bound, invalid UTF-8, a protocol violation:
            // tungstenite has already decided; the connection ends.
            Ok(Some(Err(error))) => return Err(error.into()),
            Ok(Some(Ok(message))) => message,
        };
        let text = match message {
            Message::Text(text) => text,
            Message::Close(_) => return Ok(()),
            Message::Ping(_) | Message::Pong(_) | Message::Frame(_) => continue,
            // DevTools speaks text frames; Chrome closes on anything else.
            Message::Binary(_) => {
                let _ = stream.close(None).await;
                return Ok(());
            }
        };
        ctx.state
            .update_connection_stats(
                ctx.server_id,
                id,
                Some(text.len() as u64),
                None,
                Some(1),
                None,
            )
            .await;
        connection.message(&text).await;
        let outgoing = std::mem::take(&mut connection.out);
        let count = outgoing.len() as u64;
        let mut bytes = 0u64;
        for value in outgoing {
            let text = serde_json::to_string(&value)?;
            if text.len() > MAX_MESSAGE_BYTES {
                // Never send what the bound says a client may refuse; the method gets an error.
                let id = value.get("id").cloned().unwrap_or(Value::Null);
                if id.is_null() {
                    continue;
                }
                let mut error = json!({"id": id, "error": {"code": SERVER_ERROR, "message": "Result too large"}});
                if let Some(session) = value.get("sessionId") {
                    error["sessionId"] = session.clone();
                }
                let text = error.to_string();
                bytes += text.len() as u64;
                tokio::time::timeout(IO_TIMEOUT, stream.send(Message::Text(text)))
                    .await
                    .context("WebSocket write deadline")??;
                continue;
            }
            bytes += text.len() as u64;
            tokio::time::timeout(IO_TIMEOUT, stream.send(Message::Text(text)))
                .await
                .context("WebSocket write deadline")??;
        }
        ctx.state
            .update_connection_stats(ctx.server_id, id, None, Some(bytes), None, Some(count))
            .await;
        if connection.close {
            let _ = stream.close(None).await;
            return Ok(());
        }
    }
}

impl Connection<'_> {
    fn push(&mut self, session: &str, value: Value) {
        let mut value = value;
        if !session.is_empty() {
            value["sessionId"] = json!(session);
        }
        self.out.push(value);
    }

    fn reply(&mut self, session: &str, id: &Value, result: Value) {
        self.push(session, json!({"id": id, "result": result}));
    }

    fn error(&mut self, session: &str, id: &Value, code: i64, message: &str) {
        self.push(
            session,
            json!({"id": id, "error": {"code": code, "message": message}}),
        );
    }

    fn event(&mut self, session: &str, method: &str, params: Value) {
        self.push(session, json!({"method": method, "params": params}));
    }

    fn events(&mut self, session: &str, events: Vec<(String, Value)>) {
        for (method, params) in events {
            self.event(session, &method, params);
        }
    }

    async fn message(&mut self, text: &str) {
        let Ok(message) = serde_json::from_str::<Value>(text) else {
            // Malformed, or nested past serde's 128 levels.
            self.out.push(
                json!({"error": {"code": -32700, "message": "Message must be a valid JSON"}}),
            );
            return;
        };
        let id = message.get("id").cloned().unwrap_or(Value::Null);
        if !(id.is_i64() || id.is_u64()) {
            self.out.push(json!({"error": {"code": -32600, "message": "Message must have integer 'id' property"}}));
            return;
        }
        let session = match message.get("sessionId") {
            None => String::new(),
            Some(Value::String(s)) => s.clone(),
            Some(_) => {
                self.error(
                    "",
                    &id,
                    INVALID_PARAMS,
                    "Message must have string 'sessionId' property",
                );
                return;
            }
        };
        if !self.sessions.contains_key(&session)
            && !(session.is_empty() && self.endpoint == Endpoint::Browser)
        {
            self.error(
                &session,
                &id,
                NO_SESSION,
                "Session with given id not found.",
            );
            return;
        }
        let Some(method) = message
            .get("method")
            .and_then(Value::as_str)
            .map(str::to_string)
        else {
            self.error(
                &session,
                &id,
                -32600,
                "Message must have string 'method' property",
            );
            return;
        };
        let params = match message.get("params") {
            None => json!({}),
            Some(p) if p.is_object() => p.clone(),
            Some(_) => {
                self.error(&session, &id, INVALID_PARAMS, "Invalid parameters");
                return;
            }
        };
        crate::utils::json_budget::drop_iteratively(message);
        let target = self.sessions.get(&session).map(|s| s.target.clone());
        if let Some(target) = &target {
            if self.browser.lock().await.target(target).is_none() {
                self.error(&session, &id, SERVER_ERROR, "No target with given id found");
                return;
            }
        }
        self.dispatch(&session, &id, &method, params, target).await;
    }

    async fn dispatch(
        &mut self,
        session: &str,
        id: &Value,
        method: &str,
        params: Value,
        target: Option<String>,
    ) {
        match method {
            "Browser.getVersion" => {
                let result = json!({"protocolVersion": PROTOCOL_VERSION, "product": self.cfg.product, "revision": "@netget",
                    "userAgent": self.cfg.user_agent, "jsVersion": V8_VERSION});
                self.reply(session, id, result);
            }
            "Browser.close" => {
                self.reply(session, id, json!({}));
                self.close = true;
            }
            "Target.getBrowserContexts" => {
                self.reply(session, id, json!({"browserContextIds": []}))
            }
            "Target.getTargets" => {
                let infos: Vec<Value> = self
                    .browser
                    .lock()
                    .await
                    .targets
                    .iter()
                    .map(|t| t.info(self.attached(&t.id)))
                    .collect();
                self.reply(session, id, json!({"targetInfos": infos}));
            }
            "Target.getTargetInfo" => {
                let wanted = params["targetId"].as_str().map(str::to_string).or(target);
                let info = match wanted {
                    Some(wanted) => self
                        .browser
                        .lock()
                        .await
                        .target(&wanted)
                        .map(|t| t.info(true)),
                    None => Some(
                        json!({"targetId": self.browser.lock().await.id, "type": "browser", "title": "", "url": "", "attached": true, "canAccessOpener": false}),
                    ),
                };
                match info {
                    Some(info) => self.reply(session, id, json!({"targetInfo": info})),
                    None => self.error(session, id, SERVER_ERROR, "No target with given id found"),
                }
            }
            "Target.setDiscoverTargets" => {
                self.discover = params["discover"] == json!(true);
                let infos: Vec<Value> = if self.discover {
                    self.browser
                        .lock()
                        .await
                        .targets
                        .iter()
                        .map(|t| t.info(self.attached(&t.id)))
                        .collect()
                } else {
                    Vec::new()
                };
                self.reply(session, id, json!({}));
                for info in infos {
                    self.event(session, "Target.targetCreated", json!({"targetInfo": info}));
                }
            }
            "Target.setAutoAttach" => {
                if params["autoAttach"] == json!(true) && params["flatten"] != json!(true) {
                    self.error(session, id, SERVER_ERROR, "Only flatten mode is supported");
                    return;
                }
                self.reply(session, id, json!({}));
                // A page has no child targets; the browser's children are its pages.
                if target.is_none() && params["autoAttach"] == json!(true) {
                    self.auto_attach = true;
                    let waiting = params["waitForDebuggerOnStart"] == json!(true);
                    let pages: Vec<String> = self
                        .browser
                        .lock()
                        .await
                        .targets
                        .iter()
                        .map(|t| t.id.clone())
                        .collect();
                    for page in pages {
                        if !self.attached(&page) {
                            self.attach(session, &page, waiting).await;
                        }
                    }
                } else if target.is_none() {
                    self.auto_attach = false;
                }
            }
            "Target.attachToTarget" => {
                if params["flatten"] != json!(true) {
                    self.error(session, id, SERVER_ERROR, "Only flatten mode is supported");
                    return;
                }
                let wanted = params["targetId"].as_str().unwrap_or_default().to_string();
                if self.browser.lock().await.target(&wanted).is_none() {
                    self.error(session, id, SERVER_ERROR, "No target with given id found");
                    return;
                }
                match self.attach(session, &wanted, false).await {
                    Some(new) => self.reply(session, id, json!({"sessionId": new})),
                    None => self.error(session, id, SERVER_ERROR, "Too many sessions"),
                }
            }
            "Target.detachFromTarget" => {
                let gone = params["sessionId"].as_str().unwrap_or_default().to_string();
                match self.sessions.remove(&gone).filter(|_| !gone.is_empty()) {
                    Some(state) => {
                        self.reply(session, id, json!({}));
                        self.event(
                            session,
                            "Target.detachedFromTarget",
                            json!({"sessionId": gone, "targetId": state.target}),
                        );
                    }
                    None => self.error(session, id, SERVER_ERROR, "No session with given id"),
                }
            }
            "Target.createTarget" => {
                let url = params["url"].as_str().unwrap_or("about:blank").to_string();
                match new_page(self.ctx, self.id, &self.browser, &url).await {
                    Some(created) => {
                        self.reply(session, id, json!({"targetId": created}));
                        let info = self
                            .browser
                            .lock()
                            .await
                            .target(&created)
                            .map(|t| t.info(false));
                        if let (true, Some(info)) = (self.discover, info) {
                            self.event(
                                session,
                                "Target.targetCreated",
                                json!({"targetInfo": info}),
                            );
                        }
                        if self.auto_attach {
                            self.attach("", &created, false).await;
                        }
                    }
                    None => self.error(session, id, SERVER_ERROR, "Failed to open a new tab"),
                }
            }
            "Target.closeTarget" => {
                let wanted = params["targetId"].as_str().unwrap_or_default().to_string();
                if !self.browser.lock().await.close(&wanted) {
                    self.error(session, id, SERVER_ERROR, "No target with given id found");
                    return;
                }
                self.reply(session, id, json!({"success": true}));
                let gone: Vec<String> = self
                    .sessions
                    .iter()
                    .filter(|(k, s)| s.target == wanted && !k.is_empty())
                    .map(|(k, _)| k.clone())
                    .collect();
                for key in gone {
                    self.sessions.remove(&key);
                    self.event(
                        "",
                        "Target.detachedFromTarget",
                        json!({"sessionId": key, "targetId": wanted}),
                    );
                }
                if self.discover {
                    self.event("", "Target.targetDestroyed", json!({"targetId": wanted}));
                }
                if self.endpoint == Endpoint::Page(wanted) {
                    self.close = true;
                }
            }
            // Everything below needs a page.
            _ if target.is_none() && !is_acknowledged(method) => {
                self.generic(session, id, method, params, None).await;
            }
            _ if target.is_none() => self.reply(session, id, json!({})),
            _ => {
                let target = target.unwrap_or_default();
                self.page_method(session, id, method, params, &target).await;
            }
        }
    }

    fn attached(&self, target: &str) -> bool {
        self.sessions.values().any(|s| s.target == target)
    }

    /// A new session on a page, announced with `Target.attachedToTarget` on `parent`.
    async fn attach(&mut self, parent: &str, target: &str, waiting: bool) -> Option<String> {
        if self.sessions.len() >= MAX_SESSIONS {
            return None;
        }
        let info = self
            .browser
            .lock()
            .await
            .target(target)
            .map(|t| t.info(true))?;
        let new = hex_id();
        self.sessions
            .insert(new.clone(), SessionState::new(target.to_string()));
        self.event(
            parent,
            "Target.attachedToTarget",
            json!({"sessionId": new, "targetInfo": info, "waitingForDebugger": waiting}),
        );
        Some(new)
    }

    fn state(&mut self, session: &str) -> &mut SessionState {
        self.sessions
            .get_mut(session)
            .expect("the session was checked before dispatch")
    }

    async fn page_method(
        &mut self,
        session: &str,
        id: &Value,
        method: &str,
        params: Value,
        target: &str,
    ) {
        match method {
            "Page.enable" => {
                self.state(session).page = true;
                self.reply(session, id, json!({}));
            }
            "Page.disable" => {
                self.state(session).page = false;
                self.reply(session, id, json!({}));
            }
            "Network.enable" => {
                self.state(session).network = true;
                self.reply(session, id, json!({}));
            }
            "Network.disable" => {
                self.state(session).network = false;
                self.reply(session, id, json!({}));
            }
            "Page.setLifecycleEventsEnabled" => {
                self.state(session).lifecycle = params["enabled"] == json!(true);
                self.reply(session, id, json!({}));
            }
            "Runtime.enable" => {
                self.state(session).runtime = true;
                let events = self
                    .browser
                    .lock()
                    .await
                    .target(target)
                    .map(Target::context_events)
                    .unwrap_or_default();
                self.reply(session, id, json!({}));
                self.events(session, events);
            }
            "Runtime.disable" => {
                self.state(session).runtime = false;
                self.reply(session, id, json!({}));
            }
            "Page.getFrameTree" => {
                let frame = self.browser.lock().await.target(target).map(Target::frame);
                self.reply(
                    session,
                    id,
                    json!({"frameTree": {"frame": frame, "childFrames": []}}),
                );
            }
            "Page.getNavigationHistory" => {
                let (url, title) = self
                    .browser
                    .lock()
                    .await
                    .target(target)
                    .map(|t| (t.url.clone(), t.title.clone()))
                    .unwrap_or_default();
                self.reply(session, id, json!({"currentIndex": 0, "entries": [{"id": 1, "url": url, "userTypedURL": url, "title": title, "transitionType": "typed"}]}));
            }
            "Page.addScriptToEvaluateOnNewDocument" => {
                if let Some(world) = params["worldName"]
                    .as_str()
                    .filter(|w| !w.is_empty() && w.len() <= 256)
                {
                    self.browser
                        .lock()
                        .await
                        .target_mut(target)
                        .map(|t| t.add_world(world));
                }
                self.reply(
                    session,
                    id,
                    json!({"identifier": format!("{}", self.next_object + 1)}),
                );
                self.next_object += 1;
            }
            "Page.createIsolatedWorld" => {
                let world = params["worldName"]
                    .as_str()
                    .unwrap_or_default()
                    .chars()
                    .take(256)
                    .collect::<String>();
                let created = {
                    let mut browser = self.browser.lock().await;
                    browser
                        .target_mut(target)
                        .map(|t| (t.add_world(&world), t.frame()["securityOrigin"].clone()))
                };
                let Some((context, origin)) = created else {
                    self.error(session, id, SERVER_ERROR, "No frame for given id found");
                    return;
                };
                self.reply(session, id, json!({"executionContextId": context}));
                if self.sessions.get(session).is_some_and(|s| s.runtime) {
                    self.event(session, "Runtime.executionContextCreated", json!({"context": {"id": context, "origin": origin, "name": world,
                        "uniqueId": format!("{target}.{context}"), "auxData": {"isDefault": false, "type": "isolated", "frameId": target}}}));
                }
            }
            "Page.navigate" | "Page.reload" => {
                let url = if method == "Page.reload" {
                    self.browser
                        .lock()
                        .await
                        .target(target)
                        .map(|t| t.url.clone())
                        .unwrap_or_default()
                } else {
                    params["url"].as_str().unwrap_or_default().to_string()
                };
                if url.is_empty() || url.len() > 8192 {
                    self.error(session, id, INVALID_PARAMS, "Invalid parameters");
                    return;
                }
                self.navigation(session, id, method, target, &url).await;
            }
            "Runtime.evaluate" | "Runtime.callFunctionOn" => {
                self.evaluate(session, id, method, params, target).await
            }
            "DOM.getDocument" => {
                let (url, title) = self
                    .browser
                    .lock()
                    .await
                    .target(target)
                    .map(|t| (t.url.clone(), t.title.clone()))
                    .unwrap_or_default();
                let event = Event::new(
                    &actions::DOCUMENT_EVENT,
                    json!({"target_id": target, "url": url, "title": title}),
                );
                match ask(self.ctx, self.id, event, &["cdp_document", "cdp_error"]).await {
                    Ok(answer) if answer.name == "cdp_document" => {
                        let title = answer.data["title"].as_str().unwrap_or_default();
                        let text = answer.data["text"].as_str().unwrap_or_default();
                        self.reply(session, id, document_tree(&url, title, text));
                        self.events(session, answer.emits);
                    }
                    Ok(answer) => {
                        let message = answer.data["message"]
                            .as_str()
                            .unwrap_or_default()
                            .to_string();
                        self.error(session, id, SERVER_ERROR, &message);
                    }
                    Err(failure) => self.error(session, id, SERVER_ERROR, failure.text()),
                }
            }
            _ if is_acknowledged(method) => self.reply(session, id, json!({})),
            _ => {
                self.generic(session, id, method, params, Some(target.to_string()))
                    .await
            }
        }
    }

    async fn navigation(
        &mut self,
        session: &str,
        id: &Value,
        method: &str,
        target: &str,
        url: &str,
    ) {
        let navigation = match navigate(self.ctx, self.id, &self.browser, target, url).await {
            Ok(navigation) => navigation,
            Err(failure) => {
                self.error(session, id, SERVER_ERROR, failure.text());
                return;
            }
        };
        let page_state = self
            .browser
            .lock()
            .await
            .target(target)
            .map(|t| (t.frame(), t.context_events()));
        let Some((frame, contexts)) = page_state else {
            return self.error(session, id, SERVER_ERROR, "No target with given id found");
        };
        let flags = self
            .sessions
            .get(session)
            .map(|s| (s.page, s.network, s.runtime, s.lifecycle))
            .unwrap_or_default();
        let (page, network, runtime, lifecycle) = flags;
        let loader = navigation.loader.clone();
        if method == "Page.reload" {
            self.reply(session, id, json!({}));
        } else if navigation.ok {
            self.reply(session, id, json!({"frameId": target, "loaderId": loader}));
        } else {
            self.reply(
                session,
                id,
                json!({"frameId": target, "loaderId": loader, "errorText": navigation.error}),
            );
        }
        let t = now();
        let lifecycle_event = |name: &str| {
            (
                "Page.lifecycleEvent".to_string(),
                json!({"frameId": target, "loaderId": loader, "name": name, "timestamp": t}),
            )
        };
        let mut events = Vec::new();
        if page {
            events.push((
                "Page.frameStartedLoading".to_string(),
                json!({"frameId": target}),
            ));
        }
        if network {
            events.extend(request_events(
                &loader,
                &loader,
                target,
                &navigation.url,
                "Document",
                navigation.ok.then_some(navigation.status),
                &navigation.mime,
                &navigation.error,
            ));
        }
        if !navigation.ok {
            if page {
                events.push((
                    "Page.frameStoppedLoading".to_string(),
                    json!({"frameId": target}),
                ));
            }
            self.events(session, events);
            self.events(session, navigation.emits);
            return;
        }
        if lifecycle {
            events.push(lifecycle_event("init"));
        }
        if runtime {
            events.push(("Runtime.executionContextsCleared".to_string(), json!({})));
        }
        if page {
            events.push((
                "Page.frameNavigated".to_string(),
                json!({"frame": frame, "type": "Navigation"}),
            ));
        }
        if runtime {
            events.extend(contexts);
        }
        if network {
            for (index, resource) in navigation.resources.iter().enumerate() {
                let request_id = format!("{loader}.{index}");
                let url = resource["url"].as_str().unwrap_or_default();
                let kind = resource["type"]
                    .as_str()
                    .filter(|k| k.chars().all(|c| c.is_ascii_alphabetic()) && k.len() <= 32)
                    .unwrap_or("Other");
                let mime = resource["mime_type"]
                    .as_str()
                    .unwrap_or("application/octet-stream");
                let Some(status) = resource["status"].as_u64() else {
                    continue;
                };
                events.extend(request_events(
                    &request_id,
                    &loader,
                    target,
                    url,
                    kind,
                    Some(status),
                    mime,
                    "",
                ));
            }
        }
        if page {
            events.push((
                "Page.domContentEventFired".to_string(),
                json!({"timestamp": t}),
            ));
        }
        if lifecycle {
            events.push(lifecycle_event("DOMContentLoaded"));
        }
        if page {
            events.push(("Page.loadEventFired".to_string(), json!({"timestamp": t})));
        }
        if lifecycle {
            events.push(lifecycle_event("load"));
            events.push(lifecycle_event("networkAlmostIdle"));
            events.push(lifecycle_event("networkIdle"));
        }
        if page {
            events.push((
                "Page.frameStoppedLoading".to_string(),
                json!({"frameId": target}),
            ));
        }
        self.events(session, events);
        self.events(session, navigation.emits);
        if self.discover {
            let info = self
                .browser
                .lock()
                .await
                .target(target)
                .map(|t| t.info(true));
            if let Some(info) = info {
                self.event("", "Target.targetInfoChanged", json!({"targetInfo": info}));
            }
        }
    }

    async fn evaluate(
        &mut self,
        session: &str,
        id: &Value,
        method: &str,
        params: Value,
        target: &str,
    ) {
        let context = params["contextId"]
            .as_u64()
            .or(params["executionContextId"].as_u64());
        let found = self.browser.lock().await.target(target).map(|page| {
            let world = match context {
                Some(context) => page.world_of(context),
                None => Some("main".to_string()),
            };
            (page.url.clone(), page.title.clone(), world)
        });
        let Some((url, title, world)) = found else {
            return self.error(session, id, SERVER_ERROR, "No target with given id found");
        };
        let Some(world) = world else {
            return self.error(
                session,
                id,
                SERVER_ERROR,
                "Cannot find context with specified id",
            );
        };
        let source = if method == "Runtime.evaluate" {
            &params["expression"]
        } else {
            &params["functionDeclaration"]
        };
        let Some(source) = source.as_str() else {
            return self.error(session, id, INVALID_PARAMS, "Invalid parameters");
        };
        let mut data = json!({"target_id": target, "url": url, "expression": script_text(source), "world": world, "title": title});
        if method == "Runtime.callFunctionOn" {
            let arguments: Vec<Value> = params["arguments"]
                .as_array()
                .map(|args| {
                    args.iter()
                        .take(32)
                        .map(|a| a.get("value").cloned().unwrap_or(Value::Null))
                        .collect()
                })
                .unwrap_or_default();
            data["arguments"] = Value::Array(arguments);
        }
        let by_value = params["returnByValue"] == json!(true);
        match ask(
            self.ctx,
            self.id,
            Event::new(&actions::EVALUATE_EVENT, data),
            &["cdp_evaluate_result", "cdp_exception"],
        )
        .await
        {
            Ok(answer) if answer.name == "cdp_evaluate_result" => {
                let result = remote_object(&answer.data, by_value, &mut self.next_object);
                self.reply(session, id, json!({"result": result}));
                self.events(session, answer.emits);
            }
            Ok(answer) => {
                let message = answer.data["message"]
                    .as_str()
                    .unwrap_or("Error")
                    .to_string();
                let error = json!({"type": "object", "subtype": "error", "className": "Error", "description": message});
                self.reply(session, id, json!({"result": error, "exceptionDetails": {"exceptionId": 1, "text": "Uncaught",
                    "lineNumber": 0, "columnNumber": 0, "exception": error}}));
                self.events(session, answer.emits);
            }
            Err(failure) => self.error(session, id, SERVER_ERROR, failure.text()),
        }
    }

    /// A method this browser does not answer itself: the handler's, or an error.
    async fn generic(
        &mut self,
        session: &str,
        id: &Value,
        method: &str,
        params: Value,
        target: Option<String>,
    ) {
        let url = match &target {
            Some(target) => self
                .browser
                .lock()
                .await
                .target(target)
                .map(|t| t.url.clone())
                .unwrap_or_default(),
            None => String::new(),
        };
        let mut shown = Map::new();
        shown.insert("method".into(), json!(method));
        shown.insert("params".into(), params);
        shown.insert("target_id".into(), json!(target.unwrap_or_default()));
        shown.insert("url".into(), json!(url));
        match ask(
            self.ctx,
            self.id,
            Event::new(&actions::METHOD_EVENT, Value::Object(shown)),
            &["cdp_result", "cdp_error"],
        )
        .await
        {
            Ok(answer) if answer.name == "cdp_result" => {
                self.reply(session, id, answer.data["result"].clone());
                self.events(session, answer.emits);
            }
            Ok(answer) => {
                let message = answer.data["message"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string();
                self.error(session, id, NOT_FOUND, &message);
                self.events(session, answer.emits);
            }
            Err(failure) => self.error(session, id, SERVER_ERROR, failure.text()),
        }
    }
}

//! Chrome DevTools Protocol endpoint: what `--remote-debugging-port` exposes. Rust owns the
//! HTTP discovery endpoints, the WebSocket, message ids, sessions, targets, frames, execution
//! contexts and the event sequence of a navigation; handlers decide whether a page loads and
//! what it is, what scripts evaluate to, the document, and any method not handled here.
pub mod actions;
pub mod session;

use crate::logging::emit::Log;
use crate::protocol::SpawnContext;
use crate::server::connection::ConnectionId;
use crate::state::server::{ConnectionState, ConnectionStatus, ProtocolConnectionInfo};
use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

pub const IDLE_TIMEOUT: Duration = Duration::from_secs(600);
pub const MAX_IDLE_TIMEOUT_SECS: u64 = 86400;
pub const DEFAULT_PRODUCT: &str = "HeadlessChrome/131.0.6778.85";
pub const DEFAULT_USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/131.0.0.0 Safari/537.36";
/// Largest WebSocket message accepted (and sent).
pub const MAX_MESSAGE_BYTES: usize = 1024 * 1024;
/// Largest HTTP request head.
pub const MAX_HEAD_BYTES: usize = 16 * 1024;
/// Pages one browser may have.
pub const MAX_TARGETS: usize = 16;
/// Sessions one connection may hold.
pub const MAX_SESSIONS: usize = 32;
/// Network requests one navigation answer may describe.
pub const MAX_RESOURCES: usize = 64;
/// Write and HTTP deadline.
pub const IO_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone)]
pub struct Config {
    pub product: String,
    pub user_agent: String,
    pub idle: Duration,
}

fn config(ctx: &SpawnContext) -> Result<Config> {
    let params = ctx.startup_params.as_ref();
    let text = |name: &str, default: &str| -> Result<String> {
        let value = params
            .map(|p| p.get_optional_string(name))
            .transpose()?
            .flatten()
            .unwrap_or_else(|| default.to_string());
        ensure!(
            !value.is_empty()
                && value.len() <= 512
                && !crate::utils::sanitize::has_controls(&value),
            "{name} must be one line of 1 to 512 bytes"
        );
        Ok(value)
    };
    let idle = params
        .map(|p| p.get_optional_u64("idle_timeout_secs"))
        .transpose()?
        .flatten()
        .unwrap_or(IDLE_TIMEOUT.as_secs());
    ensure!(
        (1..=MAX_IDLE_TIMEOUT_SECS).contains(&idle),
        "idle_timeout_secs must be between 1 and {MAX_IDLE_TIMEOUT_SECS}"
    );
    Ok(Config {
        product: text("product", DEFAULT_PRODUCT)?,
        user_agent: text("user_agent", DEFAULT_USER_AGENT)?,
        idle: Duration::from_secs(idle),
    })
}

pub async fn spawn(ctx: SpawnContext) -> Result<SocketAddr> {
    let cfg = config(&ctx)?;
    let listener = TcpListener::bind(ctx.legacy_listen_addr()).await?;
    let addr = listener.local_addr()?;
    Log::new(Some(&ctx.status_tx)).info(format!("Chrome DevTools endpoint listening on {addr}"));
    let browser = Arc::new(tokio::sync::Mutex::new(session::Browser::new()));
    let state = ctx.state.clone();
    let server_id = ctx.server_id;
    let accept = tokio::spawn(async move {
        let limiter = crate::server::accept_bounded::ConnectionLimiter::new(
            crate::server::accept_bounded::DEFAULT_MAX_CONNECTIONS,
        );
        loop {
            let (socket, peer, permit) = match crate::server::accept_bounded::accept_bounded(
                &listener,
                &limiter,
                b"",
                "Chrome DevTools",
                Some(&ctx.status_tx),
            )
            .await
            {
                Ok(v) => v,
                Err(_) => break,
            };
            let id = ConnectionId::new(ctx.state.get_next_unified_id().await);
            let now = crate::utils::clock::Instant::now();
            ctx.state
                .add_connection_to_server(
                    server_id,
                    ConnectionState {
                        id,
                        remote_addr: peer,
                        local_addr: addr,
                        bytes_sent: 0,
                        bytes_received: 0,
                        packets_sent: 0,
                        packets_received: 0,
                        last_activity: now,
                        status: ConnectionStatus::Active,
                        status_changed_at: now,
                        protocol_info: ProtocolConnectionInfo::empty(),
                    },
                )
                .await;
            let child = ctx.clone();
            let cfg = cfg.clone();
            let browser = browser.clone();
            ctx.state
                .spawn_server_task(server_id, async move {
                    let _permit = permit;
                    if let Err(e) = serve(&child, id, socket, addr, &cfg, browser).await {
                        Log::new(Some(&child.status_tx))
                            .warn(format!("Chrome DevTools connection {id} ended: {e}"));
                    }
                    child
                        .state
                        .update_connection_status(server_id, id, ConnectionStatus::Closed)
                        .await;
                    let _ = child.status_tx.send("__UPDATE_UI__".into());
                })
                .await;
        }
    });
    state.register_server_task(server_id, accept).await;
    Ok(addr)
}

/// One HTTP request head.
struct Request {
    method: String,
    path: String,
    host: Option<String>,
    upgrade: bool,
    websocket_key: Option<String>,
}

/// Read a request head, refusing it before it passes `MAX_HEAD_BYTES`.
async fn read_head(socket: &mut TcpStream, deadline: Duration) -> Result<Option<Request>> {
    let mut head = Vec::new();
    let end = tokio::time::timeout(deadline, async {
        loop {
            let mut chunk = [0u8; 2048];
            let n = socket.read(&mut chunk).await?;
            if n == 0 {
                return Ok::<_, anyhow::Error>(None);
            }
            head.extend_from_slice(&chunk[..n]);
            if let Some(end) = head.windows(4).position(|w| w == b"\r\n\r\n") {
                return Ok(Some(end));
            }
            ensure!(
                head.len() <= MAX_HEAD_BYTES,
                "HTTP request head exceeds {MAX_HEAD_BYTES} bytes"
            );
        }
    })
    .await
    .context("HTTP request deadline")??;
    let Some(end) = end else {
        return Ok(None);
    };
    ensure!(
        end <= MAX_HEAD_BYTES,
        "HTTP request head exceeds {MAX_HEAD_BYTES} bytes"
    );
    let text = String::from_utf8_lossy(&head[..end]).into_owned();
    let mut lines = text.split("\r\n");
    let mut first = lines.next().unwrap_or_default().split(' ');
    let method = first.next().unwrap_or_default().to_string();
    let path = first.next().unwrap_or_default().to_string();
    ensure!(
        first.next().is_some_and(|v| v.starts_with("HTTP/1.")),
        "not an HTTP/1 request"
    );
    let mut request = Request {
        method,
        path,
        host: None,
        upgrade: false,
        websocket_key: None,
    };
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        match name.trim().to_ascii_lowercase().as_str() {
            "host" => request.host = Some(value.to_string()),
            "upgrade" => request.upgrade = value.eq_ignore_ascii_case("websocket"),
            "sec-websocket-key" => request.websocket_key = Some(value.to_string()),
            _ => {}
        }
    }
    Ok(Some(request))
}

async fn respond(
    socket: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
) -> Result<()> {
    let mut out = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    tokio::time::timeout(IO_TIMEOUT, socket.write_all(&out))
        .await
        .context("HTTP write deadline")??;
    let _ = socket.shutdown().await;
    Ok(())
}

async fn respond_json(socket: &mut TcpStream, value: &Value) -> Result<()> {
    respond(
        socket,
        "200 OK",
        "application/json; charset=UTF-8",
        serde_json::to_string_pretty(value)?.as_bytes(),
    )
    .await
}

/// The Host a client used, when it is a plausible `host:port`; the bound address otherwise.
/// The debugger URLs are built from it, as Chrome does, so a client behind a forwarded port
/// gets URLs it can reach.
fn host_for_urls(request: &Request, local: SocketAddr) -> String {
    request
        .host
        .as_deref()
        .filter(|h| {
            !h.is_empty()
                && h.len() <= 255
                && h.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '-' | '[' | ']'))
        })
        .map(str::to_string)
        .unwrap_or_else(|| local.to_string())
}

/// `/json/protocol`: the commands this endpoint answers itself and the events it raises, in
/// the shape of Chrome's descriptor. Clients such as chrome-remote-interface build their API
/// from it; any other method is still accepted on the wire and goes to the handler.
pub fn protocol_descriptor() -> Value {
    let domain = |name: &str, commands: &[&str], events: &[&str]| {
        json!({
            "domain": name,
            "commands": commands.iter().map(|c| json!({"name": c})).collect::<Vec<_>>(),
            "events": events.iter().map(|e| json!({"name": e})).collect::<Vec<_>>(),
        })
    };
    json!({
        "version": {"major": "1", "minor": "3"},
        "domains": [
            domain("Browser", &["getVersion", "close"], &[]),
            domain("Target", &["activateTarget", "attachToTarget", "closeTarget", "createTarget", "detachFromTarget",
                "getBrowserContexts", "getTargetInfo", "getTargets", "setAutoAttach", "setDiscoverTargets"],
                &["attachedToTarget", "detachedFromTarget", "targetCreated", "targetDestroyed", "targetInfoChanged"]),
            domain("Page", &["addScriptToEvaluateOnNewDocument", "bringToFront", "createIsolatedWorld", "disable", "enable",
                "getFrameTree", "getNavigationHistory", "navigate", "reload", "removeScriptToEvaluateOnNewDocument",
                "setLifecycleEventsEnabled", "stopLoading"],
                &["domContentEventFired", "frameNavigated", "frameStartedLoading", "frameStoppedLoading", "lifecycleEvent", "loadEventFired"]),
            domain("Runtime", &["addBinding", "callFunctionOn", "disable", "enable", "evaluate", "releaseObject",
                "releaseObjectGroup", "removeBinding", "runIfWaitingForDebugger"],
                &["executionContextCreated", "executionContextsCleared"]),
            domain("Network", &["disable", "enable"], &["loadingFailed", "loadingFinished", "requestWillBeSent", "responseReceived"]),
            domain("DOM", &["getDocument"], &[]),
        ],
    })
}

/// Decode `%XX` in a query value; anything malformed is kept as written.
fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let digits = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("zz");
            if let Ok(byte) = u8::from_str_radix(digits, 16) {
                out.push(byte);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

async fn serve(
    ctx: &SpawnContext,
    id: ConnectionId,
    mut socket: TcpStream,
    local: SocketAddr,
    cfg: &Config,
    browser: Arc<tokio::sync::Mutex<session::Browser>>,
) -> Result<()> {
    let Some(request) = read_head(&mut socket, IO_TIMEOUT).await? else {
        return Ok(());
    };
    ctx.state
        .update_connection_stats(
            ctx.server_id,
            id,
            Some(request.path.len() as u64),
            None,
            Some(1),
            None,
        )
        .await;
    let host = host_for_urls(&request, local);
    let (path, query) = request
        .path
        .split_once('?')
        .unwrap_or((request.path.as_str(), ""));
    let path = path.trim_end_matches('/');
    if request.upgrade {
        let endpoint = {
            let browser = browser.lock().await;
            browser.endpoint(path)
        };
        let (Some(endpoint), Some(key)) = (endpoint, request.websocket_key.as_deref()) else {
            return respond(
                &mut socket,
                "404 Not Found",
                "text/plain",
                b"No such target id",
            )
            .await;
        };
        let accept = tokio_tungstenite::tungstenite::handshake::derive_accept_key(key.as_bytes());
        let reply = format!(
            "HTTP/1.1 101 WebSocket Protocol Handshake\r\nUpgrade: WebSocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        tokio::time::timeout(IO_TIMEOUT, socket.write_all(reply.as_bytes()))
            .await
            .context("WebSocket handshake deadline")??;
        let config = tokio_tungstenite::tungstenite::protocol::WebSocketConfig {
            max_message_size: Some(MAX_MESSAGE_BYTES),
            max_frame_size: Some(MAX_MESSAGE_BYTES),
            accept_unmasked_frames: false,
            ..Default::default()
        };
        let stream = tokio_tungstenite::WebSocketStream::from_raw_socket(
            socket,
            tokio_tungstenite::tungstenite::protocol::Role::Server,
            Some(config),
        )
        .await;
        return session::run(ctx, id, cfg, browser, endpoint, stream).await;
    }
    match (request.method.as_str(), path) {
        ("GET", "/json/version") => {
            let browser_id = browser.lock().await.id.clone();
            respond_json(
                &mut socket,
                &json!({
                    "Browser": cfg.product,
                    "Protocol-Version": session::PROTOCOL_VERSION,
                    "User-Agent": cfg.user_agent,
                    "V8-Version": session::V8_VERSION,
                    "WebKit-Version": session::WEBKIT_VERSION,
                    "webSocketDebuggerUrl": format!("ws://{host}/devtools/browser/{browser_id}"),
                }),
            )
            .await
        }
        ("GET", "/json/protocol") => respond_json(&mut socket, &protocol_descriptor()).await,
        ("GET", "/json" | "/json/list") => {
            let list = browser.lock().await.list(&host);
            respond_json(&mut socket, &list).await
        }
        // Chrome requires PUT here since version 111; GET is refused the same way.
        ("PUT", "/json/new") => {
            let url = query
                .split('&')
                .next()
                .filter(|q| !q.is_empty())
                .map(percent_decode)
                .unwrap_or_else(|| "about:blank".into());
            let created = session::new_page(ctx, id, &browser, &url).await;
            match created {
                Some(target) => {
                    let entry = browser.lock().await.list_entry(&target, &host);
                    respond_json(&mut socket, &entry).await
                }
                None => {
                    respond(
                        &mut socket,
                        "500 Internal Server Error",
                        "text/plain",
                        b"Could not create a new page",
                    )
                    .await
                }
            }
        }
        (_, "/json/new") => respond(
            &mut socket,
            "405 Method Not Allowed",
            "text/plain",
            b"Using unsafe HTTP verb GET to invoke /json/new. This action supports only PUT verb.",
        )
        .await,
        ("GET", p) if p.starts_with("/json/close/") => {
            let closed = browser.lock().await.close(&p["/json/close/".len()..]);
            if closed {
                respond(&mut socket, "200 OK", "text/plain", b"Target is closing").await
            } else {
                respond(
                    &mut socket,
                    "404 Not Found",
                    "text/plain",
                    b"No such target id",
                )
                .await
            }
        }
        ("GET", p) if p.starts_with("/json/activate/") => {
            let known = browser
                .lock()
                .await
                .target(&p["/json/activate/".len()..])
                .is_some();
            if known {
                respond(&mut socket, "200 OK", "text/plain", b"Target activated").await
            } else {
                respond(
                    &mut socket,
                    "404 Not Found",
                    "text/plain",
                    b"No such target id",
                )
                .await
            }
        }
        _ => {
            respond(
                &mut socket,
                "404 Not Found",
                "text/plain",
                b"Unknown command",
            )
            .await
        }
    }
}

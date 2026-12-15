//! Icecast streaming server: sources push audio with `SOURCE` (ICE/1.0) or `PUT`, listeners
//! `GET` a mount and receive it with ICY metadata interleaved. Rust owns the heads, auth
//! against `source_password`, the relay and every bound; handlers decide which sources may
//! stream and what each listener gets: the live relay, a stream of their own, or a refusal.
//!
//! Nothing is stored. A source's bytes are handed to the listeners connected at that moment
//! through a bounded broadcast; the mount table holds only who is live and their title.
pub mod actions;
pub mod http;

use crate::llm::action_helper::call_llm;
use crate::llm::actions::protocol_trait::ActionResult;
use crate::logging::emit::Log;
use crate::protocol::{Event, SpawnContext};
use crate::server::connection::ConnectionId;
use crate::state::server::{ConnectionState, ConnectionStatus, ProtocolConnectionInfo};
use crate::utils::WireFailure;
use anyhow::{Context, Result};
use http::Head;
use serde_json::{json, Map, Value};
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    net::TcpListener,
    sync::broadcast,
};

/// Listeners one mount may have unless `max_listeners` says otherwise.
pub const MAX_LISTENERS: u64 = 100;
pub const MAX_LISTENERS_LIMIT: u64 = 10000;
/// How long a source may send nothing before it is dropped (Icecast's `source-timeout`).
pub const SOURCE_TIMEOUT: Duration = Duration::from_secs(10);
pub const MAX_SOURCE_TIMEOUT_SECS: u64 = 3600;
/// How long a new connection may take to send its first byte.
pub const FIRST_BYTE_TIMEOUT: Duration = Duration::from_secs(30);
/// The most a source read hands the relay at once.
pub const CHUNK: usize = 16 * 1024;
/// Chunks a listener may fall behind before it is cut off.
pub const RELAY_BACKLOG: usize = 256;
/// Bytes of recent stream sent to a new listener first (Icecast's default `burst-size`).
pub const BURST: usize = 64 * 1024;

#[derive(Clone)]
struct Config {
    password: Option<String>,
    max_listeners: usize,
    source_timeout: Duration,
}

fn config(ctx: &SpawnContext) -> Result<Config> {
    let params = ctx.startup_params.as_ref();
    let password = params
        .map(|p| p.get_optional_string("source_password"))
        .transpose()?
        .flatten();
    let max_listeners = params
        .map(|p| p.get_optional_u64("max_listeners"))
        .transpose()?
        .flatten()
        .unwrap_or(MAX_LISTENERS);
    anyhow::ensure!(
        (1..=MAX_LISTENERS_LIMIT).contains(&max_listeners),
        "max_listeners must be between 1 and {MAX_LISTENERS_LIMIT}"
    );
    let timeout = params
        .map(|p| p.get_optional_u64("source_timeout_secs"))
        .transpose()?
        .flatten()
        .unwrap_or(SOURCE_TIMEOUT.as_secs());
    anyhow::ensure!(
        (1..=MAX_SOURCE_TIMEOUT_SECS).contains(&timeout),
        "source_timeout_secs must be between 1 and {MAX_SOURCE_TIMEOUT_SECS}"
    );
    Ok(Config {
        password,
        max_listeners: max_listeners as usize,
        source_timeout: Duration::from_secs(timeout),
    })
}

/// A mount with a live source.
struct Mount {
    /// Which source connection owns it, so a stale source cannot remove its successor.
    owner: ConnectionId,
    relay: broadcast::Sender<Arc<Vec<u8>>>,
    content_type: String,
    /// The ice-* headers, already one line each.
    ice: Map<String, Value>,
    title: String,
    listeners: usize,
    /// The most recent stream bytes, at most [`BURST`]: what a new listener gets first, as
    /// Icecast's `burst-size` does, so a player can start (and see a title) at once.
    burst: Vec<u8>,
    /// An Ogg stream's header pages, which every listener needs before any audio page.
    ogg_headers: Vec<u8>,
    /// Bytes the source has sent in all.
    total: u64,
}

type Mounts = Arc<Mutex<HashMap<String, Mount>>>;

pub async fn spawn(ctx: SpawnContext) -> Result<SocketAddr> {
    let cfg = config(&ctx)?;
    let listener = TcpListener::bind(ctx.legacy_listen_addr()).await?;
    let addr = listener.local_addr()?;
    Log::new(Some(&ctx.status_tx)).info(format!("Icecast listening on {addr}"));
    let state = ctx.state.clone();
    let server_id = ctx.server_id;
    let mounts: Mounts = Arc::default();
    let accept = tokio::spawn(async move {
        let limiter = crate::server::accept_bounded::ConnectionLimiter::new(
            crate::server::accept_bounded::DEFAULT_MAX_CONNECTIONS,
        );
        loop {
            let (socket, peer, permit) = match crate::server::accept_bounded::accept_bounded(
                &listener,
                &limiter,
                b"HTTP/1.0 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n",
                "Icecast",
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
            let mounts = mounts.clone();
            ctx.state
                .spawn_server_task(server_id, async move {
                    let _permit = permit;
                    let (reader, writer) = tokio::io::split(socket);
                    let mut conn = Conn {
                        ctx: &child,
                        id,
                        cfg: &cfg,
                        mounts: &mounts,
                        reader: BufReader::new(reader),
                        writer,
                    };
                    if let Err(e) = conn.serve().await {
                        Log::new(Some(&child.status_tx))
                            .debug(format!("Icecast connection {id} ended: {e}"));
                    }
                    let _ = conn.writer.shutdown().await;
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

/// What the handler answered.
enum Answer {
    Action(String, Value),
    Failed(WireFailure),
}

/// Removes a listener from its mount's count however its stream ends.
struct ListenerGuard {
    mounts: Mounts,
    mount: String,
    owner: ConnectionId,
}

impl Drop for ListenerGuard {
    fn drop(&mut self) {
        if let Ok(mut mounts) = self.mounts.lock() {
            if let Some(m) = mounts.get_mut(&self.mount) {
                if m.owner == self.owner {
                    m.listeners = m.listeners.saturating_sub(1);
                }
            }
        }
    }
}

struct Conn<'a, R, W> {
    ctx: &'a SpawnContext,
    id: ConnectionId,
    cfg: &'a Config,
    mounts: &'a Mounts,
    reader: BufReader<R>,
    writer: W,
}

impl<R: AsyncRead + Unpin, W: AsyncWrite + Unpin> Conn<'_, R, W> {
    async fn write(&mut self, bytes: &[u8]) -> Result<()> {
        tokio::time::timeout(http::IO_TIMEOUT, self.writer.write_all(bytes))
            .await
            .context("Icecast write deadline")??;
        self.ctx
            .state
            .update_connection_stats(
                self.ctx.server_id,
                self.id,
                None,
                Some(bytes.len() as u64),
                None,
                Some(1),
            )
            .await;
        Ok(())
    }

    /// A complete response with a short text body.
    async fn respond(&mut self, status: u16, reason: &str, extra: &str) -> Result<()> {
        let body = format!("{reason}\n");
        let head = format!(
            "HTTP/1.0 {status} {reason}\r\nServer: {}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n{extra}Connection: close\r\n\r\n{body}",
            http::SERVER_ID,
            body.len()
        );
        self.write(head.as_bytes()).await
    }

    fn outcome(&self, operation: &str, decision: &str) {
        let summary = format!(
            "Icecast connection {} operation={operation} decision={decision}",
            self.id
        );
        let log = Log::new(Some(&self.ctx.status_tx));
        if decision.starts_with("fail_closed_") || decision == "model_silent" {
            log.error(summary);
        } else {
            log.info(summary);
        }
    }

    async fn ask(&self, event: Event, expected: &[&str]) -> Answer {
        let operation = event.id().to_string();
        let result = match call_llm(
            &self.ctx.llm_client,
            &self.ctx.state,
            self.ctx.server_id,
            Some(self.id),
            &event,
            &actions::IcecastProtocol,
        )
        .await
        {
            Ok(result) => result,
            Err(e) => {
                self.outcome(&operation, "fail_closed_llm_error");
                return Answer::Failed(WireFailure::classify(&e));
            }
        };
        if !result.failures.is_empty() {
            self.outcome(&operation, "fail_closed_invalid_reply");
            return Answer::Failed(WireFailure::Unavailable);
        }
        let mut found = None;
        let mut pending = result.protocol_results;
        while let Some(result) = pending.pop() {
            match result {
                ActionResult::Custom { name, data } if expected.contains(&name.as_str()) => {
                    if found.is_some() {
                        self.outcome(&operation, "fail_closed_invalid_reply");
                        return Answer::Failed(WireFailure::Unavailable);
                    }
                    found = Some((name, data));
                }
                ActionResult::Multiple(items) => pending.extend(items),
                _ => {}
            }
        }
        match found {
            Some((name, data)) => {
                self.outcome(
                    &operation,
                    if name.contains("reject") {
                        "model_reject"
                    } else {
                        "model_answer"
                    },
                );
                Answer::Action(name, data)
            }
            None => {
                self.outcome(&operation, "model_silent");
                Answer::Failed(WireFailure::Unavailable)
            }
        }
    }

    /// The category a failed handler call is answered with.
    async fn failed(&mut self, failure: WireFailure) -> Result<()> {
        if failure.is_overloaded() {
            self.respond(503, "Service Unavailable", "Retry-After: 5\r\n")
                .await
        } else {
            self.respond(500, "Internal Server Error", "").await
        }
    }

    async fn serve(&mut self) -> Result<()> {
        let head = match http::read_head(&mut self.reader, FIRST_BYTE_TIMEOUT).await {
            Ok(Some(head)) => head,
            Ok(None) => return Ok(()),
            Err(e) => {
                let _ = self.respond(400, "Bad Request", "").await;
                return Err(e);
            }
        };
        self.ctx
            .state
            .update_connection_stats(self.ctx.server_id, self.id, None, None, Some(1), None)
            .await;
        let method = head.first[0].clone();
        let target = head.first[1].clone();
        let path = target.split('?').next().unwrap_or_default().to_string();
        match (method.as_str(), path.as_str()) {
            ("SOURCE" | "PUT", _) => self.source(&head, &method, &path).await,
            ("GET", "/admin/metadata" | "/admin/metadata.xsl") => {
                self.metadata(&head, &target).await
            }
            ("GET", "/status-json.xsl") => self.status().await,
            ("GET", _) => self.listener(&head, &path).await,
            _ => {
                self.respond(405, "Method Not Allowed", "Allow: GET, SOURCE, PUT\r\n")
                    .await
            }
        }
    }

    fn authorized(&self, head: &Head) -> bool {
        match (&self.cfg.password, head.basic_auth()) {
            (Some(expected), Some((_, given))) => {
                // Compare the whole of both so the time taken does not say how much matched.
                let (a, b) = (expected.as_bytes(), given.as_bytes());
                a.len() == b.len() && a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
            }
            _ => false,
        }
    }

    async fn source(&mut self, head: &Head, method: &str, mount: &str) -> Result<()> {
        if http::check_mount(mount).is_err() {
            return self.respond(400, "Bad Request", "").await;
        }
        if self.cfg.password.is_some() && !self.authorized(head) {
            self.outcome("icecast_source", "auth_refused");
            return self
                .respond(
                    401,
                    "Authentication Required",
                    "WWW-Authenticate: Basic realm=\"Icecast2 Server\"\r\n",
                )
                .await;
        }
        if self
            .mounts
            .lock()
            .map(|m| m.contains_key(mount))
            .unwrap_or(true)
        {
            return self.respond(403, "Mountpoint in use", "").await;
        }
        let mut ice = Map::new();
        for (name, value) in &head.headers {
            let lower = name.to_ascii_lowercase();
            if let Some(key) = lower.strip_prefix("ice-") {
                if ice.len() < 16 {
                    ice.insert(
                        key.to_string(),
                        json!(crate::utils::truncate_str(
                            &crate::utils::sanitize::line_field(value),
                            256
                        )),
                    );
                }
            }
        }
        let content_type =
            crate::utils::sanitize::line_field(head.header("content-type").unwrap_or("audio/mpeg"));
        let content_type = crate::utils::truncate_str(&content_type, 128).to_string();
        let event = Event::new(
            &actions::SOURCE_EVENT,
            json!({
                "mount": mount,
                "method": method,
                "username": head.basic_auth().map(|(u, _)| crate::utils::sanitize::line_field(&u)),
                "content_type": content_type,
                "ice": ice,
                "user_agent": head.header("user-agent").map(crate::utils::sanitize::line_field),
            }),
        );
        let title = match self
            .ask(event, &["icecast_accept_source", "icecast_reject_source"])
            .await
        {
            Answer::Failed(failure) => return self.failed(failure).await,
            Answer::Action(name, data) if name == "icecast_reject_source" => {
                let (status, reason) =
                    actions::rejection(&data).unwrap_or((403, "Forbidden".into()));
                return self.respond(status, &reason, "").await;
            }
            Answer::Action(_, data) => data["title"].as_str().unwrap_or_default().to_string(),
        };
        let (relay, _) = broadcast::channel(RELAY_BACKLOG);
        let claimed = {
            let mut mounts = self
                .mounts
                .lock()
                .map_err(|_| anyhow::anyhow!("mount table poisoned"))?;
            if mounts.contains_key(mount) {
                false
            } else {
                mounts.insert(
                    mount.to_string(),
                    Mount {
                        owner: self.id,
                        relay: relay.clone(),
                        content_type,
                        ice,
                        title,
                        listeners: 0,
                        burst: Vec::new(),
                        ogg_headers: Vec::new(),
                        total: 0,
                    },
                );
                true
            }
        };
        if !claimed {
            return self.respond(403, "Mountpoint in use", "").await;
        }
        let result = self.pump(head, mount).await;
        if let Ok(mut mounts) = self.mounts.lock() {
            if mounts.get(mount).is_some_and(|m| m.owner == self.id) {
                mounts.remove(mount);
            }
        }
        Log::new(Some(&self.ctx.status_tx)).info(format!(
            "Icecast source on {mount} (connection {}) ended",
            self.id
        ));
        result
    }

    /// Acknowledge the source, then hand what it sends to the relay until it stops.
    async fn pump(&mut self, head: &Head, mount: &str) -> Result<()> {
        let ogg = head
            .header("content-type")
            .is_some_and(|t| t.to_ascii_lowercase().contains("ogg"));
        let mut headers = ogg.then(http::OggHeaders::default);
        let expect = head
            .header("expect")
            .is_some_and(|e| e.eq_ignore_ascii_case("100-continue"));
        if expect {
            self.write(b"HTTP/1.1 100 Continue\r\n\r\n").await?;
        }
        let ok = format!("HTTP/1.0 200 OK\r\nServer: {}\r\n\r\n", http::SERVER_ID);
        self.write(ok.as_bytes()).await?;
        let mut buf = vec![0u8; CHUNK];
        loop {
            let read =
                match tokio::time::timeout(self.cfg.source_timeout, self.reader.read(&mut buf))
                    .await
                {
                    Err(_) => {
                        Log::new(Some(&self.ctx.status_tx))
                            .info(format!("Icecast source {} timed out", self.id));
                        return Ok(());
                    }
                    Ok(read) => read?,
                };
            if read == 0 {
                return Ok(());
            }
            self.ctx
                .state
                .update_connection_stats(
                    self.ctx.server_id,
                    self.id,
                    Some(read as u64),
                    None,
                    Some(1),
                    None,
                )
                .await;
            let chunk = Arc::new(buf[..read].to_vec());
            // The lock is held in this block only, never across an await.
            let live = {
                let mut mounts = self
                    .mounts
                    .lock()
                    .map_err(|_| anyhow::anyhow!("mount table poisoned"))?;
                match mounts.get_mut(mount).filter(|m| m.owner == self.id) {
                    None => false,
                    Some(m) => {
                        // Under the lock, so a listener joining sees the burst and then
                        // exactly the chunks after it.
                        m.total += read as u64;
                        m.burst.extend_from_slice(&chunk);
                        if m.burst.len() > BURST {
                            let excess = m.burst.len() - BURST;
                            m.burst.drain(..excess);
                        }
                        if let Some(collector) = headers.as_mut() {
                            if let Some(pages) = collector.feed(&chunk) {
                                m.ogg_headers = pages;
                                headers = None;
                            }
                        }
                        // No listener is not an error: the bytes simply go nowhere.
                        let _ = m.relay.send(chunk);
                        true
                    }
                }
            };
            if !live {
                return Ok(());
            }
        }
    }

    async fn metadata(&mut self, head: &Head, target: &str) -> Result<()> {
        if !self.authorized(head) {
            return self
                .respond(
                    401,
                    "Authentication Required",
                    "WWW-Authenticate: Basic realm=\"Icecast2 Server\"\r\n",
                )
                .await;
        }
        let Ok(query) = http::query(target) else {
            return self.respond(400, "Bad Request", "").await;
        };
        let get = |name: &str| {
            query
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, v)| v.as_str())
        };
        let (Some("updinfo"), Some(mount), Some(song)) = (get("mode"), get("mount"), get("song"))
        else {
            return self.respond(400, "Bad Request", "").await;
        };
        let title =
            crate::utils::truncate_str(&crate::utils::sanitize::line_field(song), 256).to_string();
        let updated = self
            .mounts
            .lock()
            .ok()
            .and_then(|mut m| m.get_mut(mount).map(|m| m.title = title.clone()))
            .is_some();
        if !updated {
            return self.respond(400, "Source does not exist", "").await;
        }
        self.ctx
            .state
            .record_access_log(
                crate::state::AccessLogOwner::Server(self.ctx.server_id.as_u32()),
                "Icecast",
                Some(self.id.as_u32()),
                "icecast_metadata_update",
                json!({"mount": mount, "title": title}),
                vec![],
            )
            .await;
        let body = "<?xml version=\"1.0\"?>\n<iceresponse><message>Metadata update successful</message><return>1</return></iceresponse>\n";
        let response = format!(
            "HTTP/1.0 200 OK\r\nServer: {}\r\nContent-Type: text/xml\r\nContent-Length: {}\r\n\r\n{body}",
            http::SERVER_ID,
            body.len()
        );
        self.write(response.as_bytes()).await
    }

    async fn status(&mut self) -> Result<()> {
        let local = self
            .ctx
            .state
            .get_server(self.ctx.server_id)
            .await
            .and_then(|s| s.local_addr);
        let host = local.map(|a| a.to_string()).unwrap_or_default();
        let sources: Vec<Value> = self
            .mounts
            .lock()
            .map(|mounts| {
                let mut list: Vec<_> = mounts
                    .iter()
                    .map(|(mount, m)| {
                        json!({
                            "listenurl": format!("http://{host}{mount}"),
                            "server_type": m.content_type,
                            "server_name": m.ice.get("name"),
                            "server_description": m.ice.get("description"),
                            "genre": m.ice.get("genre"),
                            "title": m.title,
                            "listeners": m.listeners,
                        })
                    })
                    .collect();
                list.sort_by(|a, b| a["listenurl"].as_str().cmp(&b["listenurl"].as_str()));
                list
            })
            .unwrap_or_default();
        let mut stats = json!({"admin":"icemaster@localhost","host":"localhost","location":"NetGet","server_id":http::SERVER_ID});
        match sources.len() {
            0 => {}
            1 => stats["source"] = sources[0].clone(),
            _ => stats["source"] = Value::Array(sources),
        }
        let body = json!({"icestats": stats}).to_string();
        let response = format!(
            "HTTP/1.0 200 OK\r\nServer: {}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\n\r\n{body}",
            http::SERVER_ID,
            body.len()
        );
        self.write(response.as_bytes()).await
    }

    async fn listener(&mut self, head: &Head, mount: &str) -> Result<()> {
        if http::check_mount(mount).is_err() {
            return self.respond(404, "Not Found", "").await;
        }
        let icy = head.header("icy-metadata").is_some_and(|v| v.trim() == "1");
        let live = self.mounts.lock().ok().and_then(|m| {
            m.get(mount)
                .map(|m| (m.content_type.clone(), m.title.clone(), m.listeners))
        });
        let listeners = live.as_ref().map_or(0, |l| l.2);
        if listeners >= self.cfg.max_listeners {
            return self.respond(403, "Too many listeners", "").await;
        }
        let event = Event::new(
            &actions::LISTENER_EVENT,
            json!({
                "mount": mount,
                "live": live.is_some(),
                "content_type": live.as_ref().map(|l| l.0.clone()),
                "title": live.as_ref().map(|l| l.1.clone()),
                "icy_metadata": icy,
                "user_agent": head.header("user-agent").map(crate::utils::sanitize::line_field),
                "listeners": listeners,
            }),
        );
        match self
            .ask(
                event,
                &["icecast_relay", "icecast_stream", "icecast_reject"],
            )
            .await
        {
            Answer::Failed(failure) => self.failed(failure).await,
            Answer::Action(name, data) if name == "icecast_reject" => {
                let (status, reason) =
                    actions::rejection(&data).unwrap_or((403, "Forbidden".into()));
                self.respond(status, &reason, "").await
            }
            Answer::Action(name, data) if name == "icecast_stream" => {
                self.supplied(&data, icy).await
            }
            Answer::Action(_, _) => self.relay(mount, icy).await,
        }
    }

    fn listener_head(content_type: &str, ice: &Map<String, Value>, icy: bool) -> String {
        let mut head = format!(
            "HTTP/1.0 200 OK\r\nServer: {}\r\nContent-Type: {content_type}\r\nCache-Control: no-cache, no-store\r\n",
            http::SERVER_ID
        );
        for (key, header) in [
            ("name", "icy-name"),
            ("description", "icy-description"),
            ("genre", "icy-genre"),
            ("url", "icy-url"),
            ("bitrate", "icy-br"),
        ] {
            if let Some(value) = ice.get(key).and_then(Value::as_str) {
                head.push_str(&format!("{header}: {value}\r\n"));
            }
        }
        head.push_str("icy-pub: 0\r\n");
        if icy {
            head.push_str(&format!("icy-metaint: {}\r\n", http::METAINT));
        }
        head.push_str("\r\n");
        head
    }

    async fn supplied(&mut self, data: &Value, icy: bool) -> Result<()> {
        let Ok(bytes) = actions::stream_bytes(data) else {
            self.outcome("icecast_listener", "fail_closed_invalid_reply");
            return self.respond(500, "Internal Server Error", "").await;
        };
        let content_type = data["content_type"].as_str().unwrap_or("audio/mpeg");
        let mut ice = Map::new();
        if let Some(name) = data["name"].as_str() {
            ice.insert("name".into(), json!(name));
        }
        let head = Self::listener_head(content_type, &ice, icy);
        self.write(head.as_bytes()).await?;
        let body = if icy {
            http::IcyWriter::new().frame(&bytes, data["title"].as_str().unwrap_or_default())
        } else {
            bytes
        };
        self.write(&body).await
    }

    async fn relay(&mut self, mount: &str, icy: bool) -> Result<()> {
        let joined = self.mounts.lock().ok().and_then(|mut mounts| {
            let m = mounts.get_mut(mount)?;
            if m.listeners >= self.cfg.max_listeners {
                return None;
            }
            m.listeners += 1;
            // The burst covers the stream's start while the source has sent no more than it;
            // after that an Ogg listener needs the header pages before it.
            let mut first = Vec::new();
            if m.total > m.burst.len() as u64 {
                first.extend_from_slice(&m.ogg_headers);
            }
            first.extend_from_slice(&m.burst);
            Some((
                m.relay.subscribe(),
                m.owner,
                m.content_type.clone(),
                m.ice.clone(),
                first,
            ))
        });
        let Some((mut chunks, owner, content_type, ice, first)) = joined else {
            // The handler asked to relay a mount that is not live (or just filled up).
            self.outcome("icecast_listener", "fail_closed_invalid_reply");
            return self.respond(404, "Not Found", "").await;
        };
        let _guard = ListenerGuard {
            mounts: self.mounts.clone(),
            mount: mount.to_string(),
            owner,
        };
        let head = Self::listener_head(&content_type, &ice, icy);
        self.write(head.as_bytes()).await?;
        let mut framer = http::IcyWriter::new();
        if !first.is_empty() {
            if icy {
                let title = self
                    .mounts
                    .lock()
                    .ok()
                    .and_then(|m| m.get(mount).map(|m| m.title.clone()))
                    .unwrap_or_default();
                let framed = framer.frame(&first, &title);
                self.write(&framed).await?;
            } else {
                self.write(&first).await?;
            }
        }
        loop {
            // A listener sends nothing after its request, so a read that returns is its
            // close (or a protocol violation): either way the listener is gone, and its slot
            // is freed now rather than at the next chunk the source sends.
            let mut probe = [0u8; 1];
            let received = tokio::select! {
                chunk = chunks.recv() => chunk,
                _ = self.reader.read(&mut probe) => return Ok(()),
            };
            let chunk = match received {
                Ok(chunk) => chunk,
                Err(broadcast::error::RecvError::Closed) => return Ok(()),
                Err(broadcast::error::RecvError::Lagged(n)) => {
                    Log::new(Some(&self.ctx.status_tx)).info(format!(
                        "Icecast listener {} fell {n} chunks behind; cut off",
                        self.id
                    ));
                    return Ok(());
                }
            };
            if icy {
                let title = self
                    .mounts
                    .lock()
                    .ok()
                    .and_then(|m| m.get(mount).map(|m| m.title.clone()))
                    .unwrap_or_default();
                let framed = framer.frame(&chunk, &title);
                self.write(&framed).await?;
            } else {
                self.write(&chunk).await?;
            }
        }
    }
}

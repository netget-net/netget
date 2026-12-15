//! A Mumble server's control channel: what Mumble clients, pymumble and bots talk to over TLS on
//! TCP 64738. Rust owns TLS, the framing, the login sequence (Version, the channel tree, the
//! user's own state, ServerSync, ServerConfig), pings, channel moves and every bound; the
//! handler decides whether each login is let in and answers users' text messages. Voice is out
//! of scope: tunnelled voice frames are counted and dropped, and no UDP is offered.
pub mod actions;
pub mod proto;

use crate::llm::action_helper::call_llm;
use crate::llm::actions::protocol_trait::{ActionResult, Server};
use crate::logging::emit::Log;
use crate::protocol::{Event, SpawnContext};
use crate::server::connection::ConnectionId;
use crate::state::client_handles::{ClientCommand, ClientSendOutcome};
use crate::state::server::{ConnectionState, ConnectionStatus, ProtocolConnectionInfo};
use crate::utils::sanitize::has_controls;
use crate::utils::WireFailure;
use anyhow::{ensure, Context, Result};
use prost::Message;
use serde_json::{json, Value};
use std::{net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::mpsc,
};
use tokio_rustls::TlsAcceptor;

pub const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
pub const MAX_IDLE_TIMEOUT_SECS: u64 = 86400;
/// How long a client has to complete the TLS handshake.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// How long one write may wait for a client that stopped reading.
pub const IO_TIMEOUT: Duration = Duration::from_secs(30);
/// The largest message payload a client may declare. Murmur's own limit is far larger, for
/// images in text messages; a control channel without voice or images needs no more.
pub const MAX_MESSAGE_BYTES: usize = 128 * 1024;
/// The longest text message and welcome text, in characters: Murmur's default `textmessagelength`.
pub const MAX_TEXT_CHARS: usize = 5000;
pub const MAX_USERNAME_CHARS: usize = 128;
pub const MAX_CHANNELS: usize = 64;
pub const MAX_CHANNEL_NAME_CHARS: usize = 64;
/// How many times one connection may ask the handler, logins and text messages together.
pub const MAX_HANDLER_CALLS: u32 = 256;
/// How many text messages one answer may send.
pub const MAX_REPLIES: usize = 8;
pub const DEFAULT_WELCOME: &str = "";
pub const DEFAULT_ROOT_CHANNEL: &str = "Root";
/// Mumble 1.4.0 in the `version_v1` encoding (major << 16 | minor << 8 | patch).
pub const SERVER_VERSION: u32 = (1 << 16) | (4 << 8);
/// The voice bandwidth ServerSync and ServerConfig announce, Murmur's default.
pub const MAX_BANDWIDTH: u32 = 72000;
/// Traverse, Enter, Speak, Whisper and TextMessage in the root channel.
pub const PERMISSIONS: u64 = 0x2 | 0x4 | 0x8 | 0x100 | 0x200;
/// Every connection is its own server with one user in it, always this session.
pub const SESSION: u32 = 1;
/// Frames read ahead of the session while it waits for the handler.
const FRAME_QUEUE: usize = 8;

#[derive(Clone)]
struct Config {
    welcome: String,
    /// Channel names by id: 0 is the root, every other channel is its child.
    channels: Vec<String>,
    idle: Duration,
}

fn channel_name(name: &str, key: &str) -> Result<String> {
    ensure!(
        !name.trim().is_empty()
            && name.chars().count() <= MAX_CHANNEL_NAME_CHARS
            && !has_controls(name),
        "{key}: a channel name is 1 to {MAX_CHANNEL_NAME_CHARS} characters without control characters"
    );
    Ok(name.to_string())
}

fn config(ctx: &SpawnContext) -> Result<Config> {
    let params = ctx.startup_params.as_ref();
    let welcome = params
        .map(|p| p.get_optional_string("welcome_text"))
        .transpose()?
        .flatten()
        .unwrap_or_else(|| DEFAULT_WELCOME.to_string());
    ensure!(
        welcome.chars().count() <= MAX_TEXT_CHARS && !has_controls(&welcome.replace('\n', "")),
        "welcome_text must be at most {MAX_TEXT_CHARS} characters without control characters"
    );
    let root = params
        .map(|p| p.get_optional_string("root_channel"))
        .transpose()?
        .flatten()
        .unwrap_or_else(|| DEFAULT_ROOT_CHANNEL.to_string());
    let mut channels = vec![channel_name(&root, "root_channel")?];
    if let Some(list) = params
        .map(|p| p.get_optional_array("channels"))
        .transpose()?
        .flatten()
    {
        ensure!(
            list.len() <= MAX_CHANNELS,
            "channels holds at most {MAX_CHANNELS} names"
        );
        for item in list {
            let name = item
                .as_str()
                .context("channels must be an array of strings")?;
            let name = channel_name(name, "channels")?;
            ensure!(!channels.contains(&name), "channel {name} is named twice");
            channels.push(name);
        }
    }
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
        welcome,
        channels,
        idle: Duration::from_secs(idle),
    })
}

pub async fn spawn(ctx: SpawnContext) -> Result<SocketAddr> {
    let cfg = config(&ctx)?;
    let tls = crate::server::tls_cert_manager::generate_default_tls_config()
        .context("Mumble TLS certificate")?;
    let acceptor = TlsAcceptor::from(tls);
    let listener = TcpListener::bind(ctx.legacy_listen_addr()).await?;
    let addr = listener.local_addr()?;
    Log::new(Some(&ctx.status_tx)).info(format!(
        "Mumble listening on {addr} (TLS) with {} channel(s)",
        cfg.channels.len()
    ));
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
                "mumble",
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
            let acceptor = acceptor.clone();
            ctx.state
                .spawn_server_task(server_id, async move {
                    let _permit = permit;
                    if let Err(e) = serve(&child, id, socket, acceptor, &cfg).await {
                        Log::new(Some(&child.status_tx))
                            .warn(format!("Mumble connection {id} ended: {e}"));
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

async fn serve(
    ctx: &SpawnContext,
    id: ConnectionId,
    socket: TcpStream,
    acceptor: TlsAcceptor,
    cfg: &Config,
) -> Result<()> {
    let log = Log::new(Some(&ctx.status_tx));
    let tls = match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(socket)).await {
        Err(_) => {
            log.info(format!(
                "Mumble connection {id} did not complete the TLS handshake within {}s, closing",
                HANDSHAKE_TIMEOUT.as_secs()
            ));
            return Ok(());
        }
        Ok(Err(e)) => {
            log.info(format!("Mumble connection {id} failed the TLS handshake"));
            log.debug(format!("Mumble connection {id} TLS handshake error: {e}"));
            return Ok(());
        }
        Ok(Ok(tls)) => tls,
    };
    let (mut reader, writer) = tokio::io::split(tls);
    // Frames are read by their own task so the session can wait on them and on injected
    // actions at once: a frame half-read when the other branch wins would be lost otherwise.
    let (frames_tx, frames) = mpsc::channel(FRAME_QUEUE);
    let idle = cfg.idle;
    let _reader = crate::utils::task_guard::AbortOnDrop(tokio::spawn(async move {
        loop {
            let read = proto::read_frame(&mut reader, MAX_MESSAGE_BYTES, idle).await;
            let last = !matches!(read, Ok(proto::Read::Frame(_)));
            if frames_tx.send(read).await.is_err() || last {
                break;
            }
        }
    }));
    // The dashboard's "message this peer" reaches this connection: an injected
    // mumble_send_text is sent to the logged-in user at once.
    let peers =
        crate::server::peer_support::register_peer_channel(&ctx.state, ctx.server_id, id.as_u32())
            .await;
    let result = Session {
        ctx,
        id,
        cfg,
        writer,
        user: None,
        channel: 0,
        release: String::new(),
        os: String::new(),
        calls: 0,
        capped: false,
        voice: 0,
    }
    .run(frames, peers)
    .await;
    ctx.state
        .remove_peer_handle(ctx.server_id, id.as_u32())
        .await;
    result
}

struct Session<'a, W> {
    ctx: &'a SpawnContext,
    id: ConnectionId,
    cfg: &'a Config,
    writer: W,
    /// The username once the handler let the client in.
    user: Option<String>,
    channel: u32,
    release: String,
    os: String,
    calls: u32,
    /// Whether the handler-call cap has been logged.
    capped: bool,
    /// Tunnelled voice frames received and dropped.
    voice: u64,
}

impl<W: AsyncWrite + Unpin> Session<'_, W> {
    async fn send<M: Message>(&mut self, kind: u16, message: &M) -> Result<()> {
        let bytes = proto::frame(kind, message);
        tokio::time::timeout(IO_TIMEOUT, self.writer.write_all(&bytes))
            .await
            .context("Mumble write deadline")??;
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

    async fn close(&mut self) {
        let _ = tokio::time::timeout(IO_TIMEOUT, self.writer.shutdown()).await;
    }

    fn outcome(&self, operation: &str, decision: &str) {
        let summary = format!(
            "Mumble connection {} operation={operation} decision={decision}",
            self.id
        );
        let log = Log::new(Some(&self.ctx.status_tx));
        if decision.starts_with("fail_closed_") || decision == "model_silent" {
            log.error(summary);
        } else {
            log.debug(summary);
        }
    }

    /// A message that does not decode: Murmur drops such a client, and so does this server.
    fn malformed(&self, what: &str) -> bool {
        Log::new(Some(&self.ctx.status_tx)).warn(format!(
            "Mumble connection {} sent a malformed {what} message, closing",
            self.id
        ));
        false
    }

    /// Ask the handler. `Ok` holds the answer's actions named in `allowed`, in order; `Err` is
    /// the category the client is told.
    async fn ask(
        &mut self,
        event: Event,
        allowed: &[&str],
    ) -> std::result::Result<Vec<(String, Value)>, WireFailure> {
        self.calls += 1;
        let operation = event.id().to_string();
        let result = match call_llm(
            &self.ctx.llm_client,
            &self.ctx.state,
            self.ctx.server_id,
            Some(self.id),
            &event,
            &actions::MumbleProtocol,
        )
        .await
        {
            Ok(result) => result,
            Err(e) => {
                self.outcome(&operation, "fail_closed_llm_error");
                Log::new(Some(&self.ctx.status_tx)).debug(format!(
                    "Mumble connection {} handler error: {e:#}",
                    self.id
                ));
                return Err(WireFailure::classify(&e));
            }
        };
        if !result.failures.is_empty() {
            self.outcome(&operation, "fail_closed_invalid_reply");
            return Err(WireFailure::Unavailable);
        }
        let mut found = Vec::new();
        let mut pending = result.protocol_results;
        pending.reverse();
        while let Some(item) = pending.pop() {
            match item {
                ActionResult::Custom { name, data } if allowed.contains(&name.as_str()) => {
                    found.push((name, data))
                }
                ActionResult::Multiple(mut items) => {
                    items.reverse();
                    pending.extend(items);
                }
                _ => {}
            }
        }
        Ok(found)
    }

    async fn reject(&mut self, kind: i32, reason: &str) -> Result<bool> {
        let reject = proto::Reject {
            kind: Some(kind),
            reason: Some(reason.to_string()),
        };
        self.send(proto::REJECT, &reject).await?;
        Ok(false)
    }

    async fn deny(&mut self, kind: i32, reason: Option<&str>) -> Result<()> {
        let denied = proto::PermissionDenied {
            kind: Some(kind),
            reason: reason.map(str::to_string),
            session: Some(SESSION),
            ..Default::default()
        };
        self.send(proto::PERMISSION_DENIED, &denied).await
    }

    async fn say(&mut self, text: &str, private: bool) -> Result<()> {
        let message = proto::TextMessage {
            actor: None,
            session: if private { vec![SESSION] } else { vec![] },
            channel_id: if private { vec![] } else { vec![self.channel] },
            tree_id: vec![],
            message: text.to_string(),
        };
        self.send(proto::TEXT_MESSAGE, &message).await
    }

    fn version(&mut self, payload: &[u8]) -> bool {
        let Ok(version) = proto::Version::decode(payload) else {
            return self.malformed("Version");
        };
        let release = crate::utils::sanitize::token(&version.release.unwrap_or_default(), 64);
        let os = crate::utils::sanitize::token(&version.os.unwrap_or_default(), 32);
        let os_version = crate::utils::sanitize::token(&version.os_version.unwrap_or_default(), 64);
        self.release = release;
        self.os = if os_version.is_empty() {
            os
        } else {
            format!("{os} {os_version}")
        };
        true
    }

    async fn ping(&mut self, payload: &[u8]) -> Result<bool> {
        let Ok(ping) = proto::Ping::decode(payload) else {
            return Ok(self.malformed("Ping"));
        };
        self.send(
            proto::PING,
            &proto::Ping {
                timestamp: ping.timestamp,
            },
        )
        .await?;
        Ok(true)
    }

    /// The login. `Ok(false)` when the client was refused and the connection is to close.
    async fn authenticate(&mut self, payload: &[u8]) -> Result<bool> {
        let Ok(auth) = proto::Authenticate::decode(payload) else {
            return Ok(self.malformed("Authenticate"));
        };
        let username = auth.username.unwrap_or_default();
        if username.trim().is_empty()
            || username.chars().count() > MAX_USERNAME_CHARS
            || has_controls(&username)
        {
            // Not a name the handler could answer for, and not one to put in its prompt.
            self.outcome("mumble_authenticate", "refused_invalid_username");
            return self
                .reject(proto::reject::INVALID_USERNAME, "Invalid username")
                .await;
        }
        let event = Event::new(
            &actions::AUTHENTICATE_EVENT,
            json!({
                "username": username,
                "has_password": auth.password.as_deref().is_some_and(|p| !p.is_empty()),
                "access_tokens": auth.tokens.len(),
                "client_release": self.release,
                "client_os": self.os,
            }),
        );
        let (name, data) = match self.ask(event, &["mumble_accept", "mumble_reject"]).await {
            Err(failure) => {
                return self
                    .reject(proto::reject::AUTHENTICATOR_FAIL, failure.text())
                    .await
            }
            Ok(found) if found.is_empty() => {
                self.outcome("mumble_authenticate", "model_silent");
                return self
                    .reject(
                        proto::reject::AUTHENTICATOR_FAIL,
                        WireFailure::Unavailable.text(),
                    )
                    .await;
            }
            Ok(found) if found.len() > 1 => {
                self.outcome("mumble_authenticate", "fail_closed_invalid_reply");
                return self
                    .reject(
                        proto::reject::AUTHENTICATOR_FAIL,
                        WireFailure::Unavailable.text(),
                    )
                    .await;
            }
            Ok(mut found) => found.remove(0),
        };
        if name == "mumble_reject" {
            let Ok((kind, reason)) = actions::rejection(&data) else {
                self.outcome("mumble_authenticate", "fail_closed_invalid_reply");
                return self
                    .reject(
                        proto::reject::AUTHENTICATOR_FAIL,
                        WireFailure::Unavailable.text(),
                    )
                    .await;
            };
            self.outcome("mumble_authenticate", "model_reject");
            Log::new(Some(&self.ctx.status_tx)).info(format!(
                "Mumble connection {} refused {username}: {reason}",
                self.id
            ));
            return self.reject(kind, &reason).await;
        }
        let welcome = match actions::welcome(&data) {
            Ok(welcome) => welcome.unwrap_or_else(|| self.cfg.welcome.clone()),
            Err(_) => {
                self.outcome("mumble_authenticate", "fail_closed_invalid_reply");
                return self
                    .reject(
                        proto::reject::AUTHENTICATOR_FAIL,
                        WireFailure::Unavailable.text(),
                    )
                    .await;
            }
        };
        self.outcome("mumble_authenticate", "model_accept");
        Log::new(Some(&self.ctx.status_tx)).info(format!(
            "Mumble connection {} logged in as {username}",
            self.id
        ));
        self.join(&username, &welcome).await?;
        self.user = Some(username);
        Ok(true)
    }

    /// What Murmur sends a client it let in, in its order: the channel tree, the user's own
    /// state, ServerSync (which a client takes as "logged in"), then ServerConfig.
    async fn join(&mut self, username: &str, welcome: &str) -> Result<()> {
        let cfg = self.cfg;
        for (index, name) in cfg.channels.iter().enumerate() {
            let channel = proto::ChannelState {
                channel_id: Some(index as u32),
                parent: (index > 0).then_some(0),
                name: Some(name.clone()),
                position: Some(index as i32),
                temporary: Some(false),
                ..Default::default()
            };
            self.send(proto::CHANNEL_STATE, &channel).await?;
        }
        let user = proto::UserState {
            session: Some(SESSION),
            name: Some(username.to_string()),
            channel_id: Some(0),
            ..Default::default()
        };
        self.send(proto::USER_STATE, &user).await?;
        let welcome = (!welcome.is_empty()).then(|| welcome.to_string());
        let sync = proto::ServerSync {
            session: Some(SESSION),
            max_bandwidth: Some(MAX_BANDWIDTH),
            welcome_text: welcome.clone(),
            permissions: Some(PERMISSIONS),
        };
        self.send(proto::SERVER_SYNC, &sync).await?;
        let config = proto::ServerConfig {
            max_bandwidth: Some(MAX_BANDWIDTH),
            welcome_text: welcome,
            allow_html: Some(false),
            message_length: Some(MAX_TEXT_CHARS as u32),
            image_message_length: Some(MAX_MESSAGE_BYTES as u32),
            max_users: None,
        };
        self.send(proto::SERVER_CONFIG, &config).await
    }

    async fn text_message(&mut self, payload: &[u8]) -> Result<bool> {
        let Some(user) = self.user.clone() else {
            // Murmur ignores everything but Version, Authenticate and Ping before a login.
            return Ok(true);
        };
        let Ok(message) = proto::TextMessage::decode(payload) else {
            return Ok(self.malformed("TextMessage"));
        };
        if message.message.chars().count() > MAX_TEXT_CHARS {
            self.deny(proto::DENY_TEXT_TOO_LONG, None).await?;
            return Ok(true);
        }
        if self.calls >= MAX_HANDLER_CALLS {
            if !self.capped {
                self.capped = true;
                Log::new(Some(&self.ctx.status_tx)).warn(format!(
                    "Mumble connection {} reached {MAX_HANDLER_CALLS} handler calls; its further messages are refused",
                    self.id
                ));
            }
            self.deny(
                proto::DENY_TEXT,
                Some("Too many messages on this connection"),
            )
            .await?;
            return Ok(true);
        }
        let private = message.channel_id.is_empty() && message.tree_id.is_empty();
        let channel = if private {
            String::new()
        } else {
            message
                .channel_id
                .first()
                .or(message.tree_id.first())
                .and_then(|id| self.cfg.channels.get(*id as usize))
                .cloned()
                .unwrap_or_default()
        };
        let event = Event::new(
            &actions::TEXT_MESSAGE_EVENT,
            json!({
                "from": user,
                "text": crate::utils::sanitize::multiline(&message.message),
                "channel": channel,
                "private": private,
            }),
        );
        let found = match self.ask(event, &["mumble_send_text"]).await {
            Ok(found) => found,
            Err(failure) => {
                self.deny(proto::DENY_TEXT, Some(failure.text())).await?;
                return Ok(true);
            }
        };
        if found.is_empty() {
            // Staying silent is a real answer to a chat message.
            self.outcome("mumble_text_message", "model_no_reply");
            return Ok(true);
        }
        let replies = if found.len() > MAX_REPLIES {
            None
        } else {
            found
                .iter()
                .map(|(_, data)| actions::send_text(data))
                .collect::<Result<Vec<_>>>()
                .ok()
        };
        let Some(replies) = replies else {
            self.outcome("mumble_text_message", "fail_closed_invalid_reply");
            self.deny(proto::DENY_TEXT, Some(WireFailure::Unavailable.text()))
                .await?;
            return Ok(true);
        };
        self.outcome("mumble_text_message", "model_answer");
        for (text, private) in replies {
            self.say(&text, private).await?;
        }
        Ok(true)
    }

    /// A move between channels or a change of the user's own mute and deafen, echoed back as
    /// Murmur confirms them.
    async fn user_state(&mut self, payload: &[u8]) -> Result<bool> {
        if self.user.is_none() {
            return Ok(true);
        }
        let Ok(state) = proto::UserState::decode(payload) else {
            return Ok(self.malformed("UserState"));
        };
        if state.session.is_some_and(|session| session != SESSION) {
            self.deny(proto::DENY_TEXT, Some("There is no such user"))
                .await?;
            return Ok(true);
        }
        let mut echo = proto::UserState {
            session: Some(SESSION),
            actor: Some(SESSION),
            ..Default::default()
        };
        if let Some(target) = state.channel_id {
            if (target as usize) < self.cfg.channels.len() {
                self.channel = target;
                echo.channel_id = Some(target);
            } else {
                self.deny(proto::DENY_TEXT, Some("There is no such channel"))
                    .await?;
            }
        }
        echo.self_mute = state.self_mute;
        echo.self_deaf = state.self_deaf;
        if echo.channel_id.is_some() || echo.self_mute.is_some() || echo.self_deaf.is_some() {
            self.send(proto::USER_STATE, &echo).await?;
        }
        Ok(true)
    }

    /// An action injected for this connection: a text message to the logged-in user.
    async fn injected(&mut self, command: ClientCommand) -> Result<()> {
        let checked = match actions::MumbleProtocol.execute_action(command.action.clone()) {
            Ok(ActionResult::Custom { name, data }) if name == "mumble_send_text" => {
                actions::send_text(&data)
            }
            Ok(_) => Err(anyhow::anyhow!(
                "only mumble_send_text can be sent to a Mumble peer"
            )),
            Err(e) => Err(e),
        };
        let checked = match checked {
            Ok(_) if self.user.is_none() => Err(anyhow::anyhow!(
                "the client has not logged in, so it cannot be sent text"
            )),
            other => other,
        };
        let (text, private) = match checked {
            Ok(reply) => reply,
            Err(e) => {
                crate::client::command_support::reply(
                    command,
                    Ok(ClientSendOutcome::Rejected {
                        error: e.to_string(),
                    }),
                );
                return Ok(());
            }
        };
        self.outcome("injected_text", "operator_answer");
        let sent = self.say(&text, private).await;
        let outcome = match &sent {
            Ok(()) => Ok(ClientSendOutcome::Executed {
                detail: if private {
                    "the user was sent the message".into()
                } else {
                    "the user's channel was sent the message".into()
                },
            }),
            Err(e) => Err(anyhow::anyhow!(e.to_string())),
        };
        crate::client::command_support::reply(command, outcome);
        sent
    }

    async fn run(
        mut self,
        mut frames: mpsc::Receiver<Result<proto::Read>>,
        mut peers: mpsc::Receiver<ClientCommand>,
    ) -> Result<()> {
        // Murmur speaks first: its Version, before the client authenticates.
        let version = proto::Version {
            version_v1: Some(SERVER_VERSION),
            release: Some("NetGet".into()),
            os: Some("NetGet".into()),
            os_version: None,
        };
        self.send(proto::VERSION, &version).await?;
        loop {
            let read = tokio::select! {
                read = frames.recv() => read,
                Some(command) = peers.recv() => {
                    self.injected(command).await?;
                    continue;
                }
            };
            let frame = match read {
                None | Some(Ok(proto::Read::End)) => return Ok(()),
                Some(Err(e)) => return Err(e),
                Some(Ok(proto::Read::Idle)) => {
                    Log::new(Some(&self.ctx.status_tx)).debug(format!(
                        "Mumble connection {} idle for {}s, closing",
                        self.id,
                        self.cfg.idle.as_secs()
                    ));
                    self.close().await;
                    return Ok(());
                }
                Some(Ok(proto::Read::TooLong(len))) => {
                    Log::new(Some(&self.ctx.status_tx)).warn(format!(
                        "Mumble connection {} declared a {len}-byte message, over {MAX_MESSAGE_BYTES}; closing decision=fail_closed_message_too_large",
                        self.id
                    ));
                    self.close().await;
                    return Ok(());
                }
                Some(Ok(proto::Read::Frame(frame))) => frame,
            };
            self.ctx
                .state
                .update_connection_stats(
                    self.ctx.server_id,
                    self.id,
                    Some(6 + frame.payload.len() as u64),
                    None,
                    Some(1),
                    None,
                )
                .await;
            let keep = match frame.kind {
                proto::VERSION => self.version(&frame.payload),
                proto::AUTHENTICATE if self.user.is_none() => {
                    self.authenticate(&frame.payload).await?
                }
                proto::PING => self.ping(&frame.payload).await?,
                proto::TEXT_MESSAGE => self.text_message(&frame.payload).await?,
                proto::USER_STATE => self.user_state(&frame.payload).await?,
                proto::UDP_TUNNEL => {
                    // Voice is out of scope; counted, never logged per frame.
                    self.voice += 1;
                    true
                }
                // Everything else, a second Authenticate (new access tokens) included.
                _ => true,
            };
            if !keep {
                self.close().await;
                return Ok(());
            }
        }
    }
}

impl<W> Drop for Session<'_, W> {
    fn drop(&mut self) {
        if self.voice > 0 {
            Log::new(Some(&self.ctx.status_tx)).debug(format!(
                "Mumble connection {} dropped {} tunnelled voice frame(s)",
                self.id, self.voice
            ));
        }
    }
}

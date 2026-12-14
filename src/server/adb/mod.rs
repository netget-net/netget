//! Android Debug Bridge device side: what `adb connect <host>:<port>` reaches, an adbd over
//! TCP. Rust owns the message framing, the connection and authentication handshake, stream
//! ids and flow control, the shell and sync sub-protocols and every bound; handlers decide
//! who gets in and as which device, what shell commands print, what the file system holds
//! and whether a pushed file is accepted.
pub mod actions;
pub mod keys;
pub mod wire;

use crate::llm::action_helper::call_llm;
use crate::llm::actions::protocol_trait::ActionResult;
use crate::logging::emit::Log;
use crate::protocol::{Event, SpawnContext};
use crate::server::connection::ConnectionId;
use crate::state::server::{ConnectionState, ConnectionStatus, ProtocolConnectionInfo};
use crate::utils::WireFailure;
use anyhow::{bail, ensure, Context, Result};
use keys::PublicKey;
use serde_json::{json, Value};
use std::{
    collections::{HashMap, VecDeque},
    net::SocketAddr,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use wire::{Message, SyncRequest};

/// adb keeps its connection to a device open between commands, so the default is long.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(3600);
pub const MAX_IDLE_TIMEOUT_SECS: u64 = 86400;
pub const DEFAULT_AUTH: &str = "handler";
/// Streams one host may have open at once.
pub const MAX_STREAMS: usize = 16;
/// Tokens sent before an unauthenticated host is dropped.
pub const MAX_AUTH_ROUNDS: usize = 4;
/// Keys the `authorized_keys` parameter may list.
pub const MAX_AUTHORIZED_KEYS: usize = 64;
/// Largest pushed file by default, and the ceiling of `max_push_bytes`.
pub const MAX_PUSH_BYTES: usize = 1024 * 1024;
pub const MAX_PUSH_BYTES_CEILING: usize = 16 * 1024 * 1024;
/// Largest pushed file that is not text: it reaches the handler as hex.
pub const MAX_HEX_PUSH_BYTES: usize = 64 * 1024;
/// Largest file a handler may supply for a pull.
pub const MAX_PULL_BYTES: usize = 1024 * 1024;
/// Largest stdout or stderr of one shell command.
pub const MAX_OUTPUT_BYTES: usize = 1024 * 1024;
/// Entries one directory listing may carry.
pub const MAX_LIST_ENTRIES: usize = 1024;
/// Bytes a sync stream may hold unparsed: one data chunk and its header, and what one
/// message can add to it.
const MAX_SYNC_BUFFER: usize = wire::SYNC_DATA_MAX + 8 + wire::MAX_PAYLOAD;
/// What this device says it supports. Only what is implemented: the v2 shell protocol.
const FEATURES: &[&str] = &["shell_v2"];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Auth {
    None,
    Keys,
    Handler,
}

#[derive(Clone)]
struct Config {
    auth: Auth,
    keys: Vec<PublicKey>,
    max_push: usize,
    idle: Duration,
}

fn config(ctx: &SpawnContext) -> Result<Config> {
    let params = ctx.startup_params.as_ref();
    let mut keys = Vec::new();
    if let Some(list) = params
        .map(|p| p.get_optional_array("authorized_keys"))
        .transpose()?
        .flatten()
    {
        ensure!(
            list.len() <= MAX_AUTHORIZED_KEYS,
            "authorized_keys lists at most {MAX_AUTHORIZED_KEYS} keys"
        );
        for (index, key) in list.iter().enumerate() {
            let text = key
                .as_str()
                .with_context(|| format!("authorized_keys[{index}] must be a string"))?;
            keys.push(
                PublicKey::parse(text.as_bytes())
                    .with_context(|| format!("authorized_keys[{index}]"))?,
            );
        }
    }
    let auth = match params
        .map(|p| p.get_optional_string("auth"))
        .transpose()?
        .flatten()
        .as_deref()
        .unwrap_or(DEFAULT_AUTH)
    {
        "none" => Auth::None,
        "keys" => {
            ensure!(!keys.is_empty(), "auth keys needs authorized_keys");
            Auth::Keys
        }
        "handler" => Auth::Handler,
        other => bail!("auth must be handler, keys or none, not {other}"),
    };
    let max_push = params
        .map(|p| p.get_optional_u64("max_push_bytes"))
        .transpose()?
        .flatten()
        .unwrap_or(MAX_PUSH_BYTES as u64) as usize;
    ensure!(
        (1..=MAX_PUSH_BYTES_CEILING).contains(&max_push),
        "max_push_bytes must be between 1 and {MAX_PUSH_BYTES_CEILING}"
    );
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
        auth,
        keys,
        max_push,
        idle: Duration::from_secs(idle),
    })
}

pub async fn spawn(ctx: SpawnContext) -> Result<SocketAddr> {
    let cfg = config(&ctx)?;
    let listener = TcpListener::bind(ctx.legacy_listen_addr()).await?;
    let addr = listener.local_addr()?;
    Log::new(Some(&ctx.status_tx)).info(format!("ADB device listening on {addr}"));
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
                "ADB",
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
            ctx.state
                .spawn_server_task(server_id, async move {
                    let _permit = permit;
                    if let Err(e) = serve(&child, id, socket, &cfg).await {
                        Log::new(Some(&child.status_tx))
                            .warn(format!("ADB connection {id} ended: {e}"));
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
    cfg: &Config,
) -> Result<()> {
    let (reader, writer) = tokio::io::split(socket);
    let mut session = Session {
        ctx,
        id,
        cfg,
        reader,
        writer,
        checksums: true,
        max_out: wire::MAX_PAYLOAD_LEGACY,
        streams: HashMap::new(),
        next_id: 1,
    };
    let result = match session.handshake().await {
        Ok(true) => session.run().await,
        Ok(false) => Ok(()),
        Err(e) => Err(e),
    };
    let _ = session.writer.shutdown().await;
    result
}

/// A pushed file being received.
struct Push {
    path: String,
    permissions: u32,
    data: Vec<u8>,
}

enum Kind {
    /// A shell or exec stream: only output is left to deliver.
    Output,
    Sync {
        buf: Vec<u8>,
        push: Option<Push>,
    },
}

struct Stream {
    /// The host's id for this stream.
    host: u32,
    kind: Kind,
    /// Payloads waiting to be written, each within the host's maximum.
    outbox: VecDeque<Vec<u8>>,
    /// A WRTE is out and the host has not yet said OKAY.
    awaiting: bool,
    /// Close the stream once the outbox is delivered.
    closing: bool,
}

struct Session<'a, R, W> {
    ctx: &'a SpawnContext,
    id: ConnectionId,
    cfg: &'a Config,
    reader: R,
    writer: W,
    /// Payload checksums are sent and verified (a host older than version 0x01000001).
    checksums: bool,
    /// The largest payload the host accepts.
    max_out: usize,
    streams: HashMap<u32, Stream>,
    next_id: u32,
}

impl<R: AsyncRead + Unpin, W: AsyncWrite + Unpin> Session<'_, R, W> {
    async fn send(&mut self, command: u32, arg0: u32, arg1: u32, data: &[u8]) -> Result<()> {
        let bytes = Message::new(command, arg0, arg1, data).encode(self.checksums);
        tokio::time::timeout(wire::IO_TIMEOUT, self.writer.write_all(&bytes))
            .await
            .context("ADB write deadline")??;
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

    async fn receive(&mut self, deadline: Duration, max: usize) -> Result<Option<Message>> {
        let message = wire::read_message(&mut self.reader, deadline, max, self.checksums).await?;
        if let Some(message) = &message {
            self.ctx
                .state
                .update_connection_stats(
                    self.ctx.server_id,
                    self.id,
                    Some(message.data.len() as u64 + 24),
                    None,
                    Some(1),
                    None,
                )
                .await;
        }
        Ok(message)
    }

    fn outcome(&self, operation: &str, decision: &str) {
        let summary = format!(
            "ADB connection {} operation={operation} decision={decision}",
            self.id
        );
        let log = Log::new(Some(&self.ctx.status_tx));
        if decision.starts_with("fail_closed_") || decision == "model_silent" {
            log.error(summary);
        } else {
            log.info(summary);
        }
    }

    /// Ask the handler about one request. `Err` carries how a failure is described to the
    /// host where the protocol has room for words; the log has the reason.
    async fn ask(
        &mut self,
        event: Event,
        expected: &[&str],
    ) -> std::result::Result<(String, Value), WireFailure> {
        let operation = event.id().to_string();
        let result = match call_llm(
            &self.ctx.llm_client,
            &self.ctx.state,
            self.ctx.server_id,
            Some(self.id),
            &event,
            &actions::AdbProtocol,
        )
        .await
        {
            Ok(result) => result,
            Err(error) => {
                self.outcome(&operation, "fail_closed_llm_error");
                return Err(WireFailure::classify(&error));
            }
        };
        if !result.failures.is_empty() {
            self.outcome(&operation, "fail_closed_invalid_reply");
            return Err(WireFailure::Unavailable);
        }
        let mut found = None;
        let mut pending = result.protocol_results;
        while let Some(result) = pending.pop() {
            match result {
                ActionResult::Custom { name, data } if expected.contains(&name.as_str()) => {
                    if found.is_some() {
                        self.outcome(&operation, "fail_closed_invalid_reply");
                        return Err(WireFailure::Unavailable);
                    }
                    found = Some((name, data));
                }
                ActionResult::Multiple(items) => pending.extend(items),
                _ => {}
            }
        }
        match found {
            Some((name, data)) => {
                let refusal = matches!(name.as_str(), "adb_refuse" | "adb_fail");
                self.outcome(
                    &operation,
                    if refusal {
                        "model_reject"
                    } else {
                        "model_answer"
                    },
                );
                Ok((name, data))
            }
            None => {
                self.outcome(&operation, "model_silent");
                Err(WireFailure::Unavailable)
            }
        }
    }

    /// CNXN, authentication and the handler's decision. `false` means the host was not
    /// admitted and the connection is to close.
    async fn handshake(&mut self) -> Result<bool> {
        let hello = self
            .receive(wire::IO_TIMEOUT, wire::MAX_PAYLOAD_LEGACY)
            .await?
            .context("the host closed before CNXN")?;
        ensure!(
            hello.command == wire::A_CNXN,
            "expected CNXN, got {}",
            hello.name()
        );
        let version = hello.arg0.clamp(wire::VERSION_MIN, wire::VERSION);
        self.checksums = version < wire::VERSION;
        self.max_out = (hello.arg1 as usize).clamp(wire::MAX_PAYLOAD_LEGACY, wire::MAX_PAYLOAD);
        let host_banner = crate::utils::sanitize::line_field(
            String::from_utf8_lossy(&hello.data).trim_end_matches('\0'),
        );
        let mut event = json!({"host_banner": host_banner, "auth": "none"});
        if self.cfg.auth != Auth::None {
            let Some(key) = self.authenticate().await? else {
                return Ok(false);
            };
            event["auth"] = json!(if key.1 {
                "authorized_key"
            } else {
                "public_key"
            });
            event["key_fingerprint"] = json!(key.0.fingerprint);
            event["key_comment"] = json!(key.0.comment);
        }
        match self
            .ask(
                Event::new(&actions::CONNECT_EVENT, event),
                &["adb_accept", "adb_refuse"],
            )
            .await
        {
            Ok((name, data)) if name == "adb_accept" => {
                let field = |name: &str| data[name].as_str().unwrap_or_default().replace(' ', "_");
                let banner = wire::device_banner(
                    &field("product"),
                    &field("model"),
                    &field("device"),
                    FEATURES,
                );
                self.send(
                    wire::A_CNXN,
                    version,
                    wire::MAX_PAYLOAD as u32,
                    banner.as_bytes(),
                )
                .await?;
                Ok(true)
            }
            // Refused, or nobody decided: the host is not told it is connected.
            _ => Ok(false),
        }
    }

    /// Challenge the host until it proves an authorized key or presents a key for the
    /// handler to judge. Returns the key and whether its signature was verified.
    async fn authenticate(&mut self) -> Result<Option<(PublicKey, bool)>> {
        for _ in 0..MAX_AUTH_ROUNDS {
            let token: [u8; wire::TOKEN_SIZE] = rand::random();
            self.send(wire::A_AUTH, wire::AUTH_TOKEN, 0, &token).await?;
            let Some(reply) = self
                .receive(wire::IO_TIMEOUT, wire::MAX_PAYLOAD_LEGACY)
                .await?
            else {
                return Ok(None);
            };
            ensure!(
                reply.command == wire::A_AUTH,
                "expected AUTH, got {}",
                reply.name()
            );
            match reply.arg0 {
                wire::AUTH_SIGNATURE => {
                    let known = self
                        .cfg
                        .keys
                        .iter()
                        .find(|key| key.verifies(&token, &reply.data));
                    if let Some(key) = known {
                        return Ok(Some((key.clone(), true)));
                    }
                    // Not a key this device knows: ask again, as adbd does. The host then
                    // tries its next key or offers its public key.
                }
                wire::AUTH_RSAPUBLICKEY => {
                    if self.cfg.auth != Auth::Handler {
                        self.outcome("adb_connect", "fail_closed_unauthorized_key");
                        return Ok(None);
                    }
                    return match PublicKey::parse(&reply.data) {
                        Ok(key) => Ok(Some((key, false))),
                        Err(_) => {
                            self.outcome("adb_connect", "fail_closed_malformed_key");
                            Ok(None)
                        }
                    };
                }
                other => bail!("unknown AUTH type {other}"),
            }
        }
        self.outcome("adb_connect", "fail_closed_unauthorized_key");
        Ok(None)
    }

    async fn run(&mut self) -> Result<()> {
        loop {
            let Some(message) = self.receive(self.cfg.idle, wire::MAX_PAYLOAD).await? else {
                return Ok(());
            };
            match message.command {
                wire::A_OPEN => self.open(message.arg0, &message.data).await?,
                wire::A_OKAY => {
                    if let Some(stream) = self.streams.get_mut(&message.arg1) {
                        stream.awaiting = false;
                    }
                    self.pump(message.arg1).await?;
                }
                wire::A_WRTE => {
                    let (host, ours) = (message.arg0, message.arg1);
                    if !self.streams.contains_key(&ours) {
                        // Nothing is listening on that id any more.
                        self.send(wire::A_CLSE, ours, host, &[]).await?;
                        continue;
                    }
                    self.send(wire::A_OKAY, ours, host, &[]).await?;
                    self.sync_input(ours, &message.data).await?;
                    self.pump(ours).await?;
                }
                wire::A_CLSE => {
                    // adbd answers a host's close of an open stream with its own, and hosts
                    // wait for it; a close of a stream already gone gets nothing.
                    if self.streams.remove(&message.arg1).is_some() {
                        self.send(wire::A_CLSE, message.arg1, message.arg0, &[])
                            .await?;
                    }
                }
                _ => bail!("{} after the connection was established", message.name()),
            }
        }
    }

    /// Write the next waiting payload of a stream, or close it once everything is delivered.
    async fn pump(&mut self, ours: u32) -> Result<()> {
        let Some(stream) = self.streams.get_mut(&ours) else {
            return Ok(());
        };
        if stream.awaiting {
            return Ok(());
        }
        let host = stream.host;
        match stream.outbox.pop_front() {
            Some(payload) => {
                stream.awaiting = true;
                self.send(wire::A_WRTE, ours, host, &payload).await
            }
            None if stream.closing => {
                self.streams.remove(&ours);
                self.send(wire::A_CLSE, ours, host, &[]).await
            }
            None => Ok(()),
        }
    }

    /// Queue bytes for a stream in payloads the host accepts.
    fn queue(&mut self, ours: u32, bytes: &[u8]) {
        let max = self.max_out;
        if let Some(stream) = self.streams.get_mut(&ours) {
            stream.outbox.extend(bytes.chunks(max).map(<[u8]>::to_vec));
        }
    }

    async fn open(&mut self, host: u32, service: &[u8]) -> Result<()> {
        ensure!(host != 0, "OPEN with a zero stream id");
        let service = String::from_utf8_lossy(service);
        let service = service.trim_end_matches('\0');
        if self.streams.len() >= MAX_STREAMS {
            self.outcome("adb_open", "fail_closed_stream_cap");
            return self.send(wire::A_CLSE, 0, host, &[]).await;
        }
        let (head, command) = service.split_once(':').unwrap_or((service, ""));
        let mut flags = head.split(',');
        let (kind, output) = match flags.next() {
            Some("sync") if command.is_empty() => (
                Kind::Sync {
                    buf: Vec::new(),
                    push: None,
                },
                Vec::new(),
            ),
            Some(name @ ("shell" | "exec")) if !command.is_empty() => {
                let v2 = name == "shell" && flags.any(|flag| flag == "v2");
                match self.shell(name, command, v2).await {
                    Some(output) => (Kind::Output, output),
                    None => return self.send(wire::A_CLSE, 0, host, &[]).await,
                }
            }
            // Interactive shells and every other service: not offered.
            _ => {
                Log::new(Some(&self.ctx.status_tx)).info(format!(
                    "ADB connection {} asked for service {:?}, which this device does not offer",
                    self.id,
                    crate::utils::sanitize::token(head, 64)
                ));
                return self.send(wire::A_CLSE, 0, host, &[]).await;
            }
        };
        let ours = self.next_id;
        self.next_id = self.next_id.checked_add(1).unwrap_or(1).max(1);
        let closing = matches!(kind, Kind::Output);
        self.streams.insert(
            ours,
            Stream {
                host,
                kind,
                outbox: VecDeque::new(),
                awaiting: false,
                closing,
            },
        );
        self.send(wire::A_OKAY, ours, host, &[]).await?;
        self.queue(ours, &output);
        self.pump(ours).await
    }

    /// The bytes a shell or exec stream delivers, or `None` when the command is not run.
    async fn shell(&mut self, service: &str, command: &str, v2: bool) -> Option<Vec<u8>> {
        let event = Event::new(
            &actions::SHELL_EVENT,
            json!({"command": crate::utils::sanitize::multiline(command), "service": service}),
        );
        let (name, data) = self
            .ask(event, &["adb_shell_output", "adb_refuse"])
            .await
            .ok()?;
        if name != "adb_shell_output" {
            return None;
        }
        let stdout = actions::content(&data, "stdout", MAX_OUTPUT_BYTES).ok()?;
        let stderr = actions::content(&data, "stderr", MAX_OUTPUT_BYTES).ok()?;
        if !v2 {
            // No channel for stderr or the exit status: the text is all there is.
            return Some([stdout, stderr].concat());
        }
        let mut out = Vec::new();
        // One shell packet may not outgrow the payload it travels in.
        let step = self.max_out - 5;
        for chunk in stdout.chunks(step) {
            out.extend(wire::shell_packet(wire::SHELL_STDOUT, chunk));
        }
        for chunk in stderr.chunks(step) {
            out.extend(wire::shell_packet(wire::SHELL_STDERR, chunk));
        }
        let code = data["exit_code"].as_u64().unwrap_or(0) as u8;
        out.extend(wire::shell_packet(wire::SHELL_EXIT, &[code]));
        Some(out)
    }

    /// What the host wrote to a stream: sync requests, or input a finished command ignores.
    async fn sync_input(&mut self, ours: u32, data: &[u8]) -> Result<()> {
        let Some(mut stream) = self.streams.remove(&ours) else {
            return Ok(());
        };
        let mut reply = Vec::new();
        if let Kind::Sync { buf, push } = &mut stream.kind {
            buf.extend_from_slice(data);
            let keep = if buf.len() > MAX_SYNC_BUFFER {
                false
            } else {
                self.sync_requests(buf, push, &mut reply, &mut stream.closing)
                    .await
            };
            if !keep {
                // The stream cannot go on: drop what it held and close it after any reply.
                stream.kind = Kind::Output;
                stream.closing = true;
            }
        }
        let max = self.max_out;
        stream.outbox.extend(reply.chunks(max).map(<[u8]>::to_vec));
        self.streams.insert(ours, stream);
        Ok(())
    }

    /// Answer every whole request in `buf`. `false` means the stream is to be closed.
    async fn sync_requests(
        &mut self,
        buf: &mut Vec<u8>,
        push: &mut Option<Push>,
        reply: &mut Vec<u8>,
        closing: &mut bool,
    ) -> bool {
        loop {
            let request = match wire::take_sync_request(buf) {
                Ok(Some(request)) => request,
                Ok(None) => return true,
                Err(_) => {
                    self.outcome("adb_sync", "fail_closed_malformed_request");
                    return false;
                }
            };
            match request {
                SyncRequest::Quit => {
                    *closing = true;
                    return true;
                }
                SyncRequest::Stat(path) => {
                    let event = Event::new(&actions::STAT_EVENT, json!({"path": path}));
                    match self.ask(event, &["adb_stat_result"]).await {
                        Ok((_, data)) => match actions::file_stat(&data) {
                            Ok(stat) => reply.extend(wire::sync_stat(stat)),
                            Err(_) => return false,
                        },
                        // "Does not exist" would be an answer; nobody gave one.
                        Err(_) => return false,
                    }
                }
                SyncRequest::List(path) => {
                    let event = Event::new(&actions::LIST_EVENT, json!({"path": path}));
                    let Ok((_, data)) = self.ask(event, &["adb_directory_listing"]).await else {
                        return false;
                    };
                    for entry in data["entries"].as_array().into_iter().flatten() {
                        match (actions::entry_name(entry), actions::file_stat(entry)) {
                            (Ok(name), Ok(stat)) => reply.extend(wire::sync_dent(stat, &name)),
                            _ => return false,
                        }
                    }
                    reply.extend(wire::sync_list_done());
                }
                SyncRequest::Recv(path) => {
                    let event = Event::new(&actions::PULL_EVENT, json!({"path": path}));
                    match self.ask(event, &["adb_file_content", "adb_fail"]).await {
                        Ok((name, data)) if name == "adb_file_content" => {
                            match actions::content(&data, "data", MAX_PULL_BYTES) {
                                Ok(content) => reply.extend(wire::sync_file(&content)),
                                Err(_) => reply.extend(fail(WireFailure::Unavailable.text())),
                            }
                        }
                        Ok((_, data)) => {
                            reply.extend(fail(data["message"].as_str().unwrap_or_default()))
                        }
                        Err(failure) => reply.extend(fail(failure.text())),
                    }
                }
                SyncRequest::Send(spec) => {
                    if push.is_some() {
                        self.outcome("adb_push", "fail_closed_malformed_request");
                        return false;
                    }
                    let (path, mode) = spec.rsplit_once(',').unwrap_or((spec.as_str(), "420"));
                    *push = Some(Push {
                        path: path.to_string(),
                        permissions: mode.parse::<u32>().unwrap_or(0o644) & 0o7777,
                        data: Vec::new(),
                    });
                }
                SyncRequest::Data(chunk) => {
                    let Some(file) = push.as_mut() else {
                        self.outcome("adb_push", "fail_closed_malformed_request");
                        return false;
                    };
                    if file.data.len() + chunk.len() > self.cfg.max_push {
                        self.outcome("adb_push", "fail_closed_file_too_large");
                        reply.extend(fail("file too large"));
                        return false;
                    }
                    file.data.extend_from_slice(&chunk);
                }
                SyncRequest::Done(mtime) => {
                    let Some(file) = push.take() else {
                        self.outcome("adb_push", "fail_closed_malformed_request");
                        return false;
                    };
                    let size = file.data.len();
                    let (data, encoding) = match String::from_utf8(file.data) {
                        Ok(text) => (text, "utf8"),
                        Err(binary) if size <= MAX_HEX_PUSH_BYTES => {
                            (hex::encode(binary.as_bytes()), "hex")
                        }
                        Err(_) => {
                            self.outcome("adb_push", "fail_closed_file_too_large");
                            reply.extend(fail("binary file too large"));
                            continue;
                        }
                    };
                    let event = Event::new(
                        &actions::PUSH_EVENT,
                        json!({
                            "path": file.path,
                            "permissions": format!("{:o}", file.permissions),
                            "mtime": mtime,
                            "size": size,
                            "data": data,
                            "encoding": encoding,
                        }),
                    );
                    match self.ask(event, &["adb_ok", "adb_fail"]).await {
                        Ok((name, _)) if name == "adb_ok" => {
                            reply.extend(wire::sync_value(b"OKAY", 0))
                        }
                        Ok((_, data)) => {
                            reply.extend(fail(data["message"].as_str().unwrap_or_default()))
                        }
                        Err(failure) => reply.extend(fail(failure.text())),
                    }
                }
            }
        }
    }
}

/// A sync `FAIL` with a one-line message.
fn fail(message: &str) -> Vec<u8> {
    let message = crate::utils::sanitize::token(message, 256);
    wire::sync_body(b"FAIL", message.as_bytes())
}

//! A gpsd daemon's JSON protocol: what gpspipe, cgps and the gpsd client libraries talk to on
//! TCP 2947. Rust owns the command parser, the VERSION banner, DEVICES and WATCH, the reports
//! and every bound; the handler supplies the receiver's output as NMEA 0183 sentences, which
//! are read into TPV and SKY reports the way gpsd reads a serial receiver.
pub mod actions;
pub mod nmea;

use crate::llm::action_helper::call_llm;
use crate::llm::actions::protocol_trait::{ActionResult, Server};
use crate::logging::emit::Log;
use crate::protocol::{Event, SpawnContext};
use crate::server::connection::ConnectionId;
use crate::state::client_handles::{ClientCommand, ClientSendOutcome};
use crate::state::server::{ConnectionState, ConnectionStatus, ProtocolConnectionInfo};
use crate::utils::WireFailure;
use anyhow::{ensure, Context, Result};
use nmea::Fix;
use serde_json::{json, Map, Value};
use std::{net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::mpsc,
    time::MissedTickBehavior,
};

pub const IDLE_TIMEOUT: Duration = Duration::from_secs(300);
pub const MAX_IDLE_TIMEOUT_SECS: u64 = 86400;
pub const REPORT_INTERVAL: Duration = Duration::from_secs(1);
pub const MAX_REPORT_INTERVAL_SECS: u64 = 3600;
pub const DEFAULT_DEVICE: &str = "/dev/ttyUSB0";
pub const MAX_DEVICE_PATH: usize = 128;
/// The longest command a client may send, from its `?` through its terminator.
pub const MAX_COMMAND_BYTES: usize = 1024;
/// How long one write may wait for a client that stopped reading.
pub const IO_TIMEOUT: Duration = Duration::from_secs(30);
/// The gpsd release and protocol revision whose objects this server sends.
pub const RELEASE: &str = "3.25";
pub const PROTO_MAJOR: u64 = 3;
pub const PROTO_MINOR: u64 = 15;
/// The serial speed DEVICES reports: NMEA 0183's own.
pub const BPS: u64 = 4800;
/// What a command too long to read is answered with, before the connection closes.
pub const TOO_LONG: &str = "Request too long";

#[derive(Clone)]
struct Config {
    device: String,
    /// Zero: a watcher is sent each answer once.
    interval: Duration,
    idle: Duration,
}

fn config(ctx: &SpawnContext) -> Result<Config> {
    let params = ctx.startup_params.as_ref();
    let device = params
        .map(|p| p.get_optional_string("device_path"))
        .transpose()?
        .flatten()
        .unwrap_or_else(|| DEFAULT_DEVICE.to_string());
    ensure!(
        !device.is_empty()
            && device.len() <= MAX_DEVICE_PATH
            && !crate::utils::sanitize::has_controls(&device),
        "device_path must be 1 to {MAX_DEVICE_PATH} bytes without control characters"
    );
    let interval = params
        .map(|p| p.get_optional_u64("report_interval_secs"))
        .transpose()?
        .flatten()
        .unwrap_or(REPORT_INTERVAL.as_secs());
    ensure!(
        interval <= MAX_REPORT_INTERVAL_SECS,
        "report_interval_secs must be between 0 and {MAX_REPORT_INTERVAL_SECS}"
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
        device,
        interval: Duration::from_secs(interval),
        idle: Duration::from_secs(idle),
    })
}

pub async fn spawn(ctx: SpawnContext) -> Result<SocketAddr> {
    let cfg = config(&ctx)?;
    let listener = TcpListener::bind(ctx.legacy_listen_addr()).await?;
    let addr = listener.local_addr()?;
    Log::new(Some(&ctx.status_tx)).info(format!(
        "gpsd listening on {addr} for device {}",
        cfg.device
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
                "gpsd",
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
                            .warn(format!("gpsd connection {id} ended: {e}"));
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
    // The dashboard's "message this peer" reaches this connection: an injected gpsd_fix or
    // gpsd_no_fix replaces the answer a watcher is sent, and is sent to it at once.
    let peers =
        crate::server::peer_support::register_peer_channel(&ctx.state, ctx.server_id, id.as_u32())
            .await;
    let result = Session {
        ctx,
        id,
        cfg,
        writer,
        watcher: false,
        json: false,
        nmea: false,
        fix: None,
        activated: now(),
    }
    .run(reader, peers)
    .await;
    ctx.state
        .remove_peer_handle(ctx.server_id, id.as_u32())
        .await;
    result
}

/// The current time as gpsd writes it.
fn now() -> String {
    chrono::Utc::now()
        .format("%Y-%m-%dT%H:%M:%S%.3fZ")
        .to_string()
}

/// One gpsd object: `class` first, as gpsd writes it and as some clients check for.
pub fn object(class: &str, fields: &Map<String, Value>) -> String {
    let mut out = format!("{{\"class\":\"{class}\"");
    for (key, value) in fields {
        if key == "class" {
            continue;
        }
        out.push(',');
        out.push_str(&Value::String(key.clone()).to_string());
        out.push(':');
        out.push_str(&value.to_string());
    }
    out.push('}');
    out
}

fn fields(value: Value) -> Map<String, Value> {
    match value {
        Value::Object(map) => map,
        _ => Map::new(),
    }
}

pub fn version_object() -> String {
    object(
        "VERSION",
        &fields(
            json!({"release": RELEASE, "rev": "netget", "proto_major": PROTO_MAJOR, "proto_minor": PROTO_MINOR}),
        ),
    )
}

/// A command read from the client.
#[derive(Debug, PartialEq)]
pub enum Parsed {
    /// Not a whole command yet.
    Incomplete,
    /// A command, its JSON argument, and how many bytes it took.
    Command {
        name: String,
        argument: Option<Value>,
        consumed: usize,
    },
    /// Not a command gpsd understands: the ERROR message and the bytes to drop.
    Invalid { message: String, consumed: usize },
}

fn is_terminator(b: &u8) -> bool {
    matches!(b, b';' | b'\n' | b'\r')
}

/// Bytes between commands: whitespace and stray `;`.
pub fn separator_len(buf: &[u8]) -> usize {
    buf.iter()
        .take_while(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b';'))
        .count()
}

fn unrecognized(name: &str) -> String {
    let name: String = name.chars().take(32).collect();
    format!("Unrecognized request '{name}'")
}

/// Read one command from the front of `buf`, which starts at a non-separator byte. A
/// command is `?NAME` ended by `;` or a line end, or `?NAME=` and a JSON object, optionally
/// followed by `;` (gpsd's own clients send the `;`, most libraries a newline instead).
pub fn parse(buf: &[u8]) -> Parsed {
    if buf.first() != Some(&b'?') {
        return match buf.iter().position(is_terminator) {
            Some(end) => Parsed::Invalid {
                message: unrecognized(""),
                consumed: end + 1,
            },
            None => Parsed::Incomplete,
        };
    }
    let name_len = buf[1..]
        .iter()
        .take_while(|b| b.is_ascii_alphanumeric())
        .count();
    let name = String::from_utf8_lossy(&buf[1..1 + name_len]).into_owned();
    let at = 1 + name_len;
    match buf.get(at) {
        None => Parsed::Incomplete,
        Some(b) if is_terminator(b) => Parsed::Command {
            name,
            argument: None,
            consumed: at + 1,
        },
        Some(b'=') => {
            let start = at + 1;
            let mut values =
                serde_json::Deserializer::from_slice(&buf[start..]).into_iter::<Value>();
            match values.next() {
                None => Parsed::Incomplete,
                Some(Err(e)) if e.is_eof() => Parsed::Incomplete,
                Some(Err(_)) => match buf[start..].iter().position(is_terminator) {
                    Some(end) => Parsed::Invalid {
                        message: format!("Invalid {name}"),
                        consumed: start + end + 1,
                    },
                    None => Parsed::Incomplete,
                },
                Some(Ok(argument)) => {
                    let end = start + values.byte_offset();
                    let consumed = if buf.get(end) == Some(&b';') {
                        end + 1
                    } else {
                        end
                    };
                    Parsed::Command {
                        name,
                        argument: Some(argument),
                        consumed,
                    }
                }
            }
        }
        Some(_) => match buf[at..].iter().position(is_terminator) {
            Some(end) => Parsed::Invalid {
                message: unrecognized(&name),
                consumed: at + end + 1,
            },
            None => Parsed::Incomplete,
        },
    }
}

struct Session<'a, W> {
    ctx: &'a SpawnContext,
    id: ConnectionId,
    cfg: &'a Config,
    writer: W,
    watcher: bool,
    json: bool,
    nmea: bool,
    /// The handler's last answer: what a watcher is sent, again each interval.
    fix: Option<Fix>,
    activated: String,
}

impl<W: AsyncWrite + Unpin> Session<'_, W> {
    /// Whether a watcher is owed reports on the interval.
    fn streaming(&self) -> bool {
        self.watcher && (self.json || self.nmea) && self.fix.is_some()
    }

    async fn send(&mut self, line: &str) -> Result<()> {
        let mut bytes = Vec::with_capacity(line.len() + 2);
        bytes.extend_from_slice(line.as_bytes());
        bytes.extend_from_slice(b"\r\n");
        tokio::time::timeout(IO_TIMEOUT, self.writer.write_all(&bytes))
            .await
            .context("gpsd write deadline")??;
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

    async fn error(&mut self, message: &str) -> Result<()> {
        self.send(&object("ERROR", &fields(json!({"message": message}))))
            .await
    }

    fn device_fields(&self) -> Value {
        json!({
            "class": "DEVICE",
            "path": self.cfg.device,
            "driver": "NMEA0183",
            "activated": self.activated,
            "flags": 1,
            "native": 0,
            "bps": BPS,
            "parity": "N",
            "stopbits": 1,
            "cycle": 1.0,
        })
    }

    fn devices_object(&self) -> String {
        object(
            "DEVICES",
            &fields(json!({"devices": [self.device_fields()]})),
        )
    }

    fn watch_object(&self) -> String {
        object(
            "WATCH",
            &fields(json!({
                "enable": self.watcher,
                "json": self.json,
                "nmea": self.nmea,
                "raw": 0,
                "scaled": false,
                "timing": false,
                "split24": false,
                "pps": false,
            })),
        )
    }

    fn outcome(&self, operation: &str, decision: &str) {
        let summary = format!(
            "gpsd connection {} operation={operation} decision={decision}",
            self.id
        );
        let log = Log::new(Some(&self.ctx.status_tx));
        if decision.starts_with("fail_closed_") || decision == "model_silent" {
            log.error(summary);
        } else {
            log.debug(summary);
        }
    }

    /// Ask the handler for the receiver's output. `Err` is the category the client is told.
    async fn ask(&mut self, event: Event) -> std::result::Result<Fix, WireFailure> {
        let operation = event.id().to_string();
        let result = match call_llm(
            &self.ctx.llm_client,
            &self.ctx.state,
            self.ctx.server_id,
            Some(self.id),
            &event,
            &actions::GpsdProtocol,
        )
        .await
        {
            Ok(result) => result,
            Err(e) => {
                self.outcome(&operation, "fail_closed_llm_error");
                return Err(WireFailure::classify(&e));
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
                ActionResult::Custom { name, data }
                    if name == "gpsd_fix" || name == "gpsd_no_fix" =>
                {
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
            Some((name, _)) if name == "gpsd_no_fix" => {
                self.outcome(&operation, "model_answer_no_fix");
                Ok(Fix::none())
            }
            Some((_, data)) => match actions::fix_from_action(&data) {
                Ok(fix) => {
                    self.outcome(&operation, "model_answer");
                    Ok(fix)
                }
                Err(_) => {
                    self.outcome(&operation, "fail_closed_invalid_reply");
                    Err(WireFailure::Unavailable)
                }
            },
            None => {
                self.outcome(&operation, "model_silent");
                Err(WireFailure::Unavailable)
            }
        }
    }

    /// The reports a watcher is owed for the current answer.
    async fn report(&mut self) -> Result<()> {
        let Some(fix) = self.fix.clone() else {
            return Ok(());
        };
        if self.nmea {
            for sentence in &fix.sentences {
                self.send(sentence).await?;
            }
        }
        if self.json {
            self.send(&object("TPV", &fix.tpv(&self.cfg.device)))
                .await?;
            if fix.has_sky {
                self.send(&object("SKY", &fix.sky(&self.cfg.device)))
                    .await?;
            }
        }
        Ok(())
    }

    async fn watch(&mut self, argument: Option<Value>) -> Result<()> {
        if let Some(argument) = argument {
            let Some(policy) = argument.as_object() else {
                return self
                    .error("Invalid WATCH: the argument is not an object")
                    .await;
            };
            let mut flags = [self.watcher, self.json, self.nmea];
            for (slot, key) in flags.iter_mut().zip(["enable", "json", "nmea"]) {
                match policy.get(key) {
                    None => {}
                    Some(Value::Bool(value)) => *slot = *value,
                    Some(_) => {
                        return self
                            .error(&format!("Invalid WATCH: {key} is not a boolean"))
                            .await
                    }
                }
            }
            if policy.get("raw").is_some_and(|raw| raw != &json!(0)) {
                return self.error("Invalid WATCH: raw mode is not supported").await;
            }
            [self.watcher, self.json, self.nmea] = flags;
            let devices = self.devices_object();
            self.send(&devices).await?;
            let watch = self.watch_object();
            self.send(&watch).await?;
            if self.watcher && (self.json || self.nmea) {
                let event = Event::new(
                    &actions::WATCH_EVENT,
                    json!({"device": self.cfg.device, "json": self.json, "nmea": self.nmea}),
                );
                match self.ask(event).await {
                    Ok(fix) => {
                        self.fix = Some(fix);
                        self.report().await?;
                    }
                    Err(failure) => {
                        // Never a fabricated fix: the watcher hears nothing more until it asks.
                        self.fix = None;
                        self.error(failure.text()).await?;
                    }
                }
            }
            return Ok(());
        }
        // `?WATCH;` reports the policy without changing it.
        let devices = self.devices_object();
        self.send(&devices).await?;
        let watch = self.watch_object();
        self.send(&watch).await
    }

    async fn poll(&mut self) -> Result<()> {
        let event = Event::new(&actions::POLL_EVENT, json!({"device": self.cfg.device}));
        match self.ask(event).await {
            Ok(fix) => {
                let mut tpv = fix.tpv(&self.cfg.device);
                tpv.insert("class".into(), json!("TPV"));
                let mut sky = fix.sky(&self.cfg.device);
                sky.insert("class".into(), json!("SKY"));
                let poll = object(
                    "POLL",
                    &fields(json!({"time": now(), "active": 1, "tpv": [tpv], "sky": [sky]})),
                );
                self.fix = Some(fix);
                self.send(&poll).await
            }
            Err(failure) => self.error(failure.text()).await,
        }
    }

    async fn command(&mut self, name: &str, argument: Option<Value>) -> Result<()> {
        match (name, argument) {
            ("VERSION", None) => self.send(&version_object()).await,
            ("DEVICES", None) => {
                let devices = self.devices_object();
                self.send(&devices).await
            }
            ("DEVICE", None) => {
                let device = object("DEVICE", &fields(self.device_fields()));
                self.send(&device).await
            }
            ("DEVICE", Some(_)) => self.error("DEVICE configuration is not supported").await,
            ("WATCH", argument) => self.watch(argument).await,
            ("POLL", None) => self.poll().await,
            (name, _) => self.error(&unrecognized(name)).await,
        }
    }

    /// An action injected for this connection: a new answer for its watcher, or a refusal.
    async fn injected(&mut self, command: ClientCommand) -> Result<()> {
        let fix = match actions::GpsdProtocol.execute_action(command.action.clone()) {
            Ok(ActionResult::Custom { name, .. }) if name == "gpsd_no_fix" => Ok(Fix::none()),
            Ok(ActionResult::Custom { name, data }) if name == "gpsd_fix" => {
                actions::fix_from_action(&data)
            }
            Ok(_) => Err(anyhow::anyhow!(
                "only gpsd_fix and gpsd_no_fix can be sent to a peer"
            )),
            Err(e) => Err(e),
        };
        let fix = match fix {
            Ok(fix) => fix,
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
        self.outcome("injected_fix", "operator_answer");
        self.fix = Some(fix);
        let watching = self.watcher && (self.json || self.nmea);
        let sent = if watching {
            self.report().await
        } else {
            Ok(())
        };
        let outcome = match &sent {
            Ok(()) if watching => Ok(ClientSendOutcome::Executed {
                detail: "the watcher was sent the new fix".into(),
            }),
            Ok(()) => Ok(ClientSendOutcome::Executed {
                detail: "the fix is kept for this client's watch".into(),
            }),
            Err(e) => Err(anyhow::anyhow!(e.to_string())),
        };
        crate::client::command_support::reply(command, outcome);
        sent
    }

    async fn run<R: AsyncRead + Unpin>(
        mut self,
        mut reader: R,
        mut peers: mpsc::Receiver<ClientCommand>,
    ) -> Result<()> {
        self.send(&version_object()).await?;
        let mut buf: Vec<u8> = Vec::new();
        let mut chunk = [0u8; 4096];
        let mut ticker = tokio::time::interval(self.cfg.interval.max(Duration::from_secs(1)));
        ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            // A client is owed repeating reports, or must speak within the idle deadline.
            let repeat = self.streaming() && !self.cfg.interval.is_zero();
            let read = tokio::select! {
                read = reader.read(&mut chunk) => read?,
                _ = tokio::time::sleep(self.cfg.idle), if !repeat => {
                    Log::new(Some(&self.ctx.status_tx)).debug(format!(
                        "gpsd connection {} idle for {}s, closing",
                        self.id,
                        self.cfg.idle.as_secs()
                    ));
                    let _ = self.writer.shutdown().await;
                    return Ok(());
                }
                _ = ticker.tick(), if repeat => {
                    self.report().await?;
                    continue;
                }
                Some(command) = peers.recv() => {
                    self.injected(command).await?;
                    ticker.reset();
                    continue;
                }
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
            buf.extend_from_slice(&chunk[..read]);
            loop {
                let skip = separator_len(&buf);
                buf.drain(..skip);
                if buf.is_empty() {
                    break;
                }
                let (name, argument) = match parse(&buf) {
                    Parsed::Incomplete if buf.len() > MAX_COMMAND_BYTES => {
                        return self.too_long().await;
                    }
                    Parsed::Incomplete => break,
                    Parsed::Invalid { consumed, .. } if consumed > MAX_COMMAND_BYTES => {
                        return self.too_long().await;
                    }
                    Parsed::Invalid { message, consumed } => {
                        buf.drain(..consumed);
                        self.error(&message).await?;
                        continue;
                    }
                    Parsed::Command { consumed, .. } if consumed > MAX_COMMAND_BYTES => {
                        return self.too_long().await;
                    }
                    Parsed::Command {
                        name,
                        argument,
                        consumed,
                    } => {
                        buf.drain(..consumed);
                        (name, argument)
                    }
                };
                self.command(&name, argument).await?;
                if self.streaming() {
                    // The next repeat is one interval after these reports.
                    ticker.reset();
                }
            }
        }
    }

    async fn too_long(&mut self) -> Result<()> {
        Log::new(Some(&self.ctx.status_tx)).warn(format!(
            "gpsd connection {} sent a command over {MAX_COMMAND_BYTES} bytes, closing",
            self.id
        ));
        self.error(TOO_LONG).await?;
        let _ = self.writer.shutdown().await;
        Ok(())
    }
}

//! GDB Remote Serial Protocol stub: what gdb's `target remote` and lldb's `gdb-remote` talk
//! to. Rust owns framing, checksums, acknowledgements, feature negotiation, the target
//! description and every bound; handlers supply the stop reason, threads, register values,
//! memory and the outcome of writes, breakpoints and resumes.
pub mod actions;
pub mod target;
pub mod wire;

use crate::llm::action_helper::call_llm;
use crate::llm::actions::protocol_trait::ActionResult;
use crate::logging::emit::Log;
use crate::protocol::{Event, SpawnContext};
use crate::server::connection::ConnectionId;
use crate::state::server::{ConnectionState, ConnectionStatus, ProtocolConnectionInfo};
use anyhow::{bail, ensure, Context, Result};
use serde_json::{json, Map, Value};
use std::{collections::HashMap, net::SocketAddr, time::Duration};
use target::{Arch, Values};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use wire::{Frame, Framer};

pub const IDLE_TIMEOUT: Duration = Duration::from_secs(300);
pub const MAX_IDLE_TIMEOUT_SECS: u64 = 86400;
/// Threads one stop reply may list: the `qfThreadInfo` reply stays far inside one packet.
pub const MAX_THREADS: usize = 64;
/// Entries a `gdb_registers` answer may carry: more than either layout has.
pub const MAX_REGISTERS: usize = 64;
/// Console text one monitor command may print.
pub const MAX_MONITOR_OUTPUT: usize = 64 * 1024;
/// Retransmissions of one reply the debugger may ask for with `-`.
pub const MAX_RETRANSMITS: u32 = 3;
/// The reply to a request no handler answered. The peer gets this; the log has the reason.
const FAILED: &[u8] = b"E01";

#[derive(Clone)]
struct Config {
    arch: Arch,
    idle: Duration,
}

fn config(ctx: &SpawnContext) -> Result<Config> {
    let params = ctx.startup_params.as_ref();
    let architecture = params
        .map(|p| p.get_optional_string("architecture"))
        .transpose()?
        .flatten()
        .unwrap_or_else(|| target::DEFAULT_ARCHITECTURE.to_string());
    let arch = Arch::parse(&architecture)
        .with_context(|| format!("architecture must be x86_64 or aarch64, not {architecture}"))?;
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
        arch,
        idle: Duration::from_secs(idle),
    })
}

pub async fn spawn(ctx: SpawnContext) -> Result<SocketAddr> {
    let cfg = config(&ctx)?;
    let listener = TcpListener::bind(ctx.legacy_listen_addr()).await?;
    let addr = listener.local_addr()?;
    Log::new(Some(&ctx.status_tx)).info(format!(
        "GDB remote stub ({}) listening on {addr}",
        cfg.arch.name()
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
                "GDB",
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
                            .warn(format!("GDB connection {id} ended: {e}"));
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
    Session {
        ctx,
        id,
        cfg,
        framer: Framer::new(reader, false, wire::PACKET_SIZE),
        writer,
        no_ack: false,
        swbreak: false,
        hwbreak: false,
        stop: None,
        selected: None,
        registers: HashMap::new(),
        last: Vec::new(),
        retransmits: 0,
    }
    .run()
    .await
}

/// An address from a handler: a `0x` hex string or a non-negative number.
pub fn address(value: &Value) -> Result<u64> {
    match value {
        Value::Number(n) => n.as_u64().context("an address is not negative"),
        Value::String(s) => {
            let digits = s
                .strip_prefix("0x")
                .or_else(|| s.strip_prefix("0X"))
                .context("an address string starts with 0x")?;
            wire::hex_u64(digits)
        }
        _ => bail!("an address is a 0x hex string"),
    }
}

/// Why the program is stopped, as the handler last said.
struct Stop {
    /// The validated `gdb_stop_reply` action.
    reply: Value,
    thread: u64,
    threads: Vec<u64>,
    /// Exited or killed: there are no registers or memory to ask about.
    gone: bool,
}

impl Stop {
    fn new(reply: Value) -> Result<Self> {
        let thread = match &reply["thread"] {
            Value::Null => 1,
            value => actions::thread_id(value)?,
        };
        let mut threads = match reply["threads"].as_array() {
            Some(list) => list
                .iter()
                .map(actions::thread_id)
                .collect::<Result<Vec<_>>>()?,
            None => vec![thread],
        };
        if !threads.contains(&thread) {
            threads.insert(0, thread);
        }
        let gone = matches!(reply["reason"].as_str(), Some("exited" | "terminated"));
        Ok(Self {
            reply,
            thread,
            threads,
            gone,
        })
    }

    fn packet(&self, swbreak: bool, hwbreak: bool) -> String {
        let signal = self.reply["signal"].as_u64().unwrap_or(5);
        let thread = format!("thread:{:x};", self.thread);
        match self.reply["reason"].as_str().unwrap_or("signal") {
            "exited" => format!("W{:02x}", self.reply["exit_code"].as_u64().unwrap_or(0)),
            "terminated" => format!("X{signal:02x}"),
            "breakpoint" if swbreak => format!("T05swbreak:;{thread}"),
            "hardware_breakpoint" if hwbreak => format!("T05hwbreak:;{thread}"),
            "breakpoint" | "hardware_breakpoint" => format!("T05{thread}"),
            "watchpoint" => format!(
                "T05watch:{:x};{thread}",
                address(&self.reply["watch_address"]).unwrap_or(0)
            ),
            _ => format!("T{signal:02x}{thread}"),
        }
    }
}

struct Session<'a, R, W> {
    ctx: &'a SpawnContext,
    id: ConnectionId,
    cfg: &'a Config,
    framer: Framer<R>,
    writer: W,
    no_ack: bool,
    swbreak: bool,
    hwbreak: bool,
    stop: Option<Stop>,
    /// The thread `Hg` selected for register and memory packets.
    selected: Option<u64>,
    /// Register answers by thread, valid until the program resumes or a register is written.
    registers: HashMap<u64, Values>,
    last: Vec<u8>,
    retransmits: u32,
}

impl<R: AsyncRead + Unpin, W: AsyncWrite + Unpin> Session<'_, R, W> {
    async fn write(&mut self, bytes: &[u8], packets: u64) -> Result<()> {
        tokio::time::timeout(wire::IO_TIMEOUT, self.writer.write_all(bytes))
            .await
            .context("GDB remote write deadline")??;
        self.ctx
            .state
            .update_connection_stats(
                self.ctx.server_id,
                self.id,
                None,
                Some(bytes.len() as u64),
                None,
                Some(packets),
            )
            .await;
        Ok(())
    }

    async fn send(&mut self, payload: impl AsRef<[u8]>) -> Result<()> {
        let bytes = wire::encode(payload.as_ref());
        self.write(&bytes, 1).await?;
        self.last = bytes;
        self.retransmits = 0;
        Ok(())
    }

    fn outcome(&self, operation: &str, decision: &str) {
        let summary = format!(
            "GDB connection {} operation={operation} decision={decision}",
            self.id
        );
        let log = Log::new(Some(&self.ctx.status_tx));
        if decision.starts_with("fail_closed_") || decision == "model_silent" {
            log.error(summary);
        } else {
            log.debug(summary);
        }
    }

    /// Ask the handler about one request. `None` when it gave no usable answer; the caller
    /// then answers `E01`.
    async fn ask(&mut self, event: Event, expected: &[&str]) -> Option<(String, Value)> {
        let operation = event.id().to_string();
        let result = match call_llm(
            &self.ctx.llm_client,
            &self.ctx.state,
            self.ctx.server_id,
            Some(self.id),
            &event,
            &actions::GdbProtocol,
        )
        .await
        {
            Ok(result) => result,
            Err(_) => {
                self.outcome(&operation, "fail_closed_llm_error");
                return None;
            }
        };
        if !result.failures.is_empty() {
            self.outcome(&operation, "fail_closed_invalid_reply");
            return None;
        }
        let mut found = None;
        let mut pending = result.protocol_results;
        while let Some(result) = pending.pop() {
            match result {
                ActionResult::Custom { name, data } if expected.contains(&name.as_str()) => {
                    if found.is_some() {
                        self.outcome(&operation, "fail_closed_invalid_reply");
                        return None;
                    }
                    found = Some((name, data));
                }
                ActionResult::Multiple(items) => pending.extend(items),
                _ => {}
            }
        }
        match &found {
            Some((name, _)) if name == "gdb_error" => self.outcome(&operation, "model_reject"),
            Some(_) => self.outcome(&operation, "model_answer"),
            None => self.outcome(&operation, "model_silent"),
        }
        found
    }

    /// Reply to a request whose only answers are success, an error number or "unsupported".
    async fn acknowledge(&mut self, event: Event, expected: &[&str]) -> Result<()> {
        match self.ask(event, expected).await {
            Some((name, _)) if name == "gdb_ok" => self.send("OK").await,
            Some((name, _)) if name == "gdb_unsupported" => self.send("").await,
            Some((_, data)) => self.send(error_packet(&data)).await,
            None => self.send(FAILED).await,
        }
    }

    /// Make sure the stop state is known, asking the handler once per stop.
    async fn ensure_stop(&mut self) -> bool {
        if self.stop.is_some() {
            return true;
        }
        let event = Event::new(
            &actions::STOP_QUERY_EVENT,
            json!({"architecture": self.cfg.arch.name()}),
        );
        self.take_stop(event).await
    }

    /// Ask for a stop reply and make it the current state.
    async fn take_stop(&mut self, event: Event) -> bool {
        let operation = event.id().to_string();
        self.stop = None;
        self.registers.clear();
        let Some((_, reply)) = self.ask(event, &["gdb_stop_reply"]).await else {
            return false;
        };
        match Stop::new(reply) {
            Ok(stop) => {
                self.stop = Some(stop);
                true
            }
            Err(_) => {
                self.outcome(&operation, "fail_closed_invalid_reply");
                false
            }
        }
    }

    async fn send_stop(&mut self) -> Result<()> {
        let packet = match &self.stop {
            Some(stop) => stop.packet(self.swbreak, self.hwbreak),
            None => return self.send(FAILED).await,
        };
        self.send(packet).await
    }

    /// The thread register and memory packets are about, when the program is still there.
    fn current_thread(&self) -> Option<u64> {
        let stop = self.stop.as_ref().filter(|s| !s.gone)?;
        Some(
            self.selected
                .filter(|t| stop.threads.contains(t))
                .unwrap_or(stop.thread),
        )
    }

    /// The current thread's registers, from this stop's answer or a new one. `Err` carries
    /// the packet to answer instead.
    async fn thread_registers(&mut self) -> std::result::Result<Values, Vec<u8>> {
        if !self.ensure_stop().await {
            return Err(FAILED.to_vec());
        }
        let Some(thread) = self.current_thread() else {
            return Err(FAILED.to_vec());
        };
        if let Some(values) = self.registers.get(&thread) {
            return Ok(values.clone());
        }
        let arch = self.cfg.arch;
        let event = Event::new(
            &actions::READ_REGISTERS_EVENT,
            json!({"thread": thread, "architecture": arch.name(), "register_names": arch.register_names()}),
        );
        match self.ask(event, &["gdb_registers", "gdb_error"]).await {
            Some((name, data)) if name == "gdb_registers" => {
                let empty = Map::new();
                match arch.values_from_json(data["registers"].as_object().unwrap_or(&empty)) {
                    Ok(values) => {
                        self.registers.insert(thread, values.clone());
                        Ok(values)
                    }
                    Err(_) => {
                        self.outcome("gdb_read_registers", "fail_closed_invalid_reply");
                        Err(FAILED.to_vec())
                    }
                }
            }
            Some((_, data)) => Err(error_packet(&data).into_bytes()),
            None => Err(FAILED.to_vec()),
        }
    }

    async fn write_registers(&mut self, registers: Map<String, Value>) -> Result<()> {
        if !self.ensure_stop().await {
            return self.send(FAILED).await;
        }
        let Some(thread) = self.current_thread() else {
            return self.send(FAILED).await;
        };
        // Whatever the handler decides, the next read asks again.
        self.registers.remove(&thread);
        let event = Event::new(
            &actions::WRITE_REGISTERS_EVENT,
            json!({"thread": thread, "registers": registers}),
        );
        self.acknowledge(event, &["gdb_ok", "gdb_error"]).await
    }

    async fn resume(
        &mut self,
        action: &str,
        thread: Option<u64>,
        signal: Option<u64>,
        at: Option<u64>,
    ) -> Result<()> {
        if self.stop.as_ref().is_some_and(|s| s.gone) {
            // Nothing is left to resume: say again how it ended.
            return self.send_stop().await;
        }
        let mut data = json!({"action": action});
        if let Some(thread) = thread {
            data["thread"] = json!(thread);
        }
        if let Some(signal) = signal {
            data["signal"] = json!(signal);
        }
        if let Some(at) = at {
            data["address"] = json!(format!("0x{at:x}"));
        }
        self.take_stop(Event::new(&actions::RESUME_EVENT, data))
            .await;
        self.send_stop().await
    }

    async fn run(mut self) -> Result<()> {
        loop {
            let Some(frame) = self.framer.next(self.cfg.idle).await? else {
                return Ok(());
            };
            match frame {
                Frame::Ack | Frame::Notification(_) => {}
                // The program is never running between packets, so there is nothing to stop.
                Frame::Interrupt => {}
                Frame::Nak => {
                    self.retransmits += 1;
                    ensure!(
                        self.retransmits <= MAX_RETRANSMITS && !self.last.is_empty(),
                        "debugger refused a reply {MAX_RETRANSMITS} times"
                    );
                    let again = self.last.clone();
                    self.write(&again, 1).await?;
                }
                Frame::Corrupt => {
                    ensure!(!self.no_ack, "bad checksum in no-ack mode");
                    self.write(b"-", 0).await?;
                }
                Frame::Packet(payload) => {
                    self.ctx
                        .state
                        .update_connection_stats(
                            self.ctx.server_id,
                            self.id,
                            Some(payload.len() as u64 + 4),
                            None,
                            Some(1),
                            None,
                        )
                        .await;
                    if !self.no_ack {
                        self.write(b"+", 0).await?;
                    }
                    if !self.packet(&payload).await? {
                        let _ = self.writer.shutdown().await;
                        return Ok(());
                    }
                }
            }
        }
    }

    /// Answer one packet. `false` ends the connection.
    async fn packet(&mut self, payload: &[u8]) -> Result<bool> {
        let text = String::from_utf8_lossy(payload).into_owned();
        if let Some(features) = text.strip_prefix("qSupported") {
            self.swbreak = features.contains("swbreak+");
            self.hwbreak = features.contains("hwbreak+");
            self.send(format!(
                "PacketSize={:x};QStartNoAckMode+;qXfer:features:read+;swbreak+;hwbreak+;vContSupported+",
                wire::PACKET_SIZE
            ))
            .await?;
        } else if text == "QStartNoAckMode" {
            self.send("OK").await?;
            self.no_ack = true;
        } else if let Some(request) = text.strip_prefix("qXfer:features:read:") {
            self.features(request).await?;
        } else if text == "qC" {
            if self.ensure_stop().await {
                let thread = self.stop.as_ref().map_or(1, |s| s.thread);
                self.send(format!("QC{thread:x}")).await?;
            } else {
                self.send(FAILED).await?;
            }
        } else if text == "qfThreadInfo" {
            if self.ensure_stop().await {
                let threads: Vec<String> = self
                    .stop
                    .iter()
                    .flat_map(|s| &s.threads)
                    .map(|t| format!("{t:x}"))
                    .collect();
                self.send(format!("m{}", threads.join(","))).await?;
            } else {
                self.send(FAILED).await?;
            }
        } else if text == "qsThreadInfo" {
            self.send("l").await?;
        } else if text.starts_with("qAttached") {
            // Attached to an existing process: a debugger that quits detaches, not kills.
            self.send("1").await?;
        } else if text.starts_with("qSymbol:") {
            self.send("OK").await?;
        } else if let Some(command) = text.strip_prefix("qRcmd,") {
            self.monitor(command).await?;
        } else if text == "vCont?" {
            self.send("vCont;c;C;s;S").await?;
        } else if let Some(actions) = text.strip_prefix("vCont;") {
            match parse_vcont(actions) {
                Ok((action, thread, signal)) => self.resume(action, thread, signal, None).await?,
                Err(_) => self.send(FAILED).await?,
            }
        } else if text.starts_with("vKill") {
            self.send("OK").await?;
            return Ok(false);
        } else if text == "?" {
            if self.ensure_stop().await {
                self.send_stop().await?;
            } else {
                self.send(FAILED).await?;
            }
        } else {
            return self.letter(payload, &text).await;
        }
        Ok(true)
    }

    /// The single-letter packets.
    async fn letter(&mut self, payload: &[u8], text: &str) -> Result<bool> {
        let Some(letter) = text.chars().next() else {
            self.send("").await?;
            return Ok(true);
        };
        let rest = &text[letter.len_utf8()..];
        match letter {
            'H' => self.select_thread(rest).await?,
            'T' => {
                let alive = self.ensure_stop().await
                    && wire::hex_u64(rest).is_ok_and(|t| {
                        self.stop
                            .as_ref()
                            .is_some_and(|s| !s.gone && s.threads.contains(&t))
                    });
                self.send(if alive { "OK" } else { "E01" }).await?;
            }
            'g' => match self.thread_registers().await {
                Ok(values) => self.send(self.cfg.arch.encode_all(&values)).await?,
                Err(packet) => self.send(packet).await?,
            },
            'p' => {
                let number = rest.split(';').next().unwrap_or_default();
                match wire::hex_u64(number) {
                    Ok(n) if (n as usize) < self.cfg.arch.registers().len() => {
                        match self.thread_registers().await {
                            Ok(values) => {
                                self.send(self.cfg.arch.encode_one(&values, n as usize))
                                    .await?
                            }
                            Err(packet) => self.send(packet).await?,
                        }
                    }
                    _ => self.send(FAILED).await?,
                }
            }
            'G' => match self.cfg.arch.decode_all(rest.as_bytes()) {
                Ok(registers) => self.write_registers(registers).await?,
                Err(_) => self.send(FAILED).await?,
            },
            'P' => {
                let decoded = rest.split_once('=').and_then(|(number, value)| {
                    let index = wire::hex_u64(number).ok()? as usize;
                    self.cfg.arch.decode_one(index, value.as_bytes()).ok()
                });
                match decoded {
                    Some((name, value)) => {
                        let mut registers = Map::new();
                        registers.insert(name.into(), value);
                        self.write_registers(registers).await?
                    }
                    None => self.send(FAILED).await?,
                }
            }
            'm' => self.read_memory(rest).await?,
            'M' | 'X' => self.write_memory(letter == 'X', &payload[1..]).await?,
            'c' | 's' => {
                let at = if rest.is_empty() {
                    None
                } else {
                    wire::hex_u64(rest).ok()
                };
                let action = if letter == 'c' { "continue" } else { "step" };
                self.resume(action, None, None, at).await?
            }
            'C' | 'S' => {
                let (signal, at) = match rest.split_once(';') {
                    Some((signal, at)) => (signal, wire::hex_u64(at).ok()),
                    None => (rest, None),
                };
                let action = if letter == 'C' { "continue" } else { "step" };
                self.resume(action, None, wire::hex_u64(signal).ok(), at)
                    .await?
            }
            'Z' | 'z' => self.breakpoint(letter == 'Z', rest).await?,
            'D' => {
                self.send("OK").await?;
                return Ok(false);
            }
            'k' => return Ok(false),
            // The specification's answer to anything a stub does not implement.
            _ => self.send("").await?,
        }
        Ok(true)
    }

    async fn features(&mut self, request: &str) -> Result<()> {
        let parsed = request.split_once(':').and_then(|(annex, range)| {
            let (offset, length) = range.split_once(',')?;
            Some((
                annex,
                wire::hex_u64(offset).ok()? as usize,
                wire::hex_u64(length).ok()? as usize,
            ))
        });
        let Some(("target.xml", offset, length)) = parsed else {
            return self.send("E00").await;
        };
        let xml = self.cfg.arch.target_xml().into_bytes();
        // Leave room for the marker and for escaping within one packet.
        let length = length.min(wire::PACKET_SIZE / 2 - 1);
        let start = offset.min(xml.len());
        let end = (start + length).min(xml.len());
        let mut reply = vec![if end < xml.len() { b'm' } else { b'l' }];
        reply.extend_from_slice(&xml[start..end]);
        self.send(reply).await
    }

    async fn select_thread(&mut self, rest: &str) -> Result<()> {
        let (operation, thread) = rest.split_at(rest.chars().next().map_or(0, char::len_utf8));
        // 0 and -1 mean "any" and "all": nothing to check and nothing to select.
        if matches!(thread, "0" | "-1") {
            if operation == "g" {
                self.selected = None;
            }
            return self.send("OK").await;
        }
        let known = match wire::hex_u64(thread) {
            Ok(t) if self.ensure_stop().await => self
                .stop
                .as_ref()
                .is_some_and(|s| s.threads.contains(&t))
                .then_some(t),
            _ => None,
        };
        match known {
            Some(t) => {
                if operation == "g" {
                    self.selected = Some(t);
                }
                self.send("OK").await
            }
            None => self.send(FAILED).await,
        }
    }

    async fn read_memory(&mut self, rest: &str) -> Result<()> {
        let range = rest
            .split_once(',')
            .and_then(|(a, l)| Some((wire::hex_u64(a).ok()?, wire::hex_u64(l).ok()?)));
        let Some((at, length)) = range else {
            return self.send(FAILED).await;
        };
        if !self.ensure_stop().await || self.current_thread().is_none() {
            return self.send(FAILED).await;
        }
        let length = (length as usize).min(wire::MAX_MEMORY_READ);
        if length == 0 {
            return self.send("").await;
        }
        let event = Event::new(
            &actions::READ_MEMORY_EVENT,
            json!({"address": format!("0x{at:x}"), "length": length}),
        );
        match self.ask(event, &["gdb_memory", "gdb_error"]).await {
            Some((name, data)) if name == "gdb_memory" => match actions::memory_bytes(&data) {
                // No bytes at all would read as "packet not supported".
                Ok(bytes) if !bytes.is_empty() => {
                    self.send(hex::encode(&bytes[..bytes.len().min(length)]))
                        .await
                }
                _ => self.send(FAILED).await,
            },
            Some((_, data)) => self.send(error_packet(&data)).await,
            None => self.send(FAILED).await,
        }
    }

    /// `M addr,len:hex` or `X addr,len:binary`.
    async fn write_memory(&mut self, binary: bool, rest: &[u8]) -> Result<()> {
        let parsed = rest.iter().position(|b| *b == b':').and_then(|colon| {
            let head = std::str::from_utf8(&rest[..colon]).ok()?;
            let (at, length) = head.split_once(',')?;
            let data = if binary {
                rest[colon + 1..].to_vec()
            } else {
                wire::unhex(&rest[colon + 1..]).ok()?
            };
            let length = wire::hex_u64(length).ok()?;
            (data.len() as u64 == length).then_some((wire::hex_u64(at).ok()?, data))
        });
        let Some((at, data)) = parsed else {
            return self.send(FAILED).await;
        };
        // A zero-length X is how gdb asks whether binary writes are understood.
        if data.is_empty() {
            return self.send("OK").await;
        }
        if !self.ensure_stop().await || self.current_thread().is_none() {
            return self.send(FAILED).await;
        }
        let event = Event::new(
            &actions::WRITE_MEMORY_EVENT,
            json!({"address": format!("0x{at:x}"), "length": data.len(), "data": hex::encode(&data)}),
        );
        self.acknowledge(event, &["gdb_ok", "gdb_error"]).await
    }

    async fn breakpoint(&mut self, insert: bool, rest: &str) -> Result<()> {
        let mut fields = rest.split([',', ';']);
        let kind = match fields.next() {
            Some("0") => "software",
            Some("1") => "hardware",
            Some("2") => "write_watchpoint",
            Some("3") => "read_watchpoint",
            Some("4") => "access_watchpoint",
            // An unknown type is an unknown packet.
            _ => return self.send("").await,
        };
        let (Some(Ok(at)), Some(Ok(size))) = (
            fields.next().map(wire::hex_u64),
            fields.next().map(wire::hex_u64),
        ) else {
            return self.send(FAILED).await;
        };
        if !self.ensure_stop().await || self.current_thread().is_none() {
            return self.send(FAILED).await;
        }
        let event = Event::new(
            &actions::BREAKPOINT_EVENT,
            json!({
                "operation": if insert { "insert" } else { "remove" },
                "kind": kind,
                "address": format!("0x{at:x}"),
                "size": size,
            }),
        );
        self.acknowledge(event, &["gdb_ok", "gdb_error", "gdb_unsupported"])
            .await
    }

    async fn monitor(&mut self, command: &str) -> Result<()> {
        let Ok(command) = wire::unhex(command.as_bytes()) else {
            return self.send(FAILED).await;
        };
        let command = crate::utils::sanitize::line_field(&String::from_utf8_lossy(&command));
        let event = Event::new(&actions::MONITOR_EVENT, json!({"command": command}));
        match self.ask(event, &["gdb_monitor_output", "gdb_error"]).await {
            Some((name, data)) if name == "gdb_monitor_output" => {
                let output = data["output"].as_str().unwrap_or_default().as_bytes();
                // Console output goes in O packets, each within one packet, before the OK.
                for chunk in output.chunks(wire::PACKET_SIZE / 2 - 1) {
                    self.send(format!("O{}", hex::encode(chunk))).await?;
                }
                self.send("OK").await
            }
            Some((_, data)) => self.send(error_packet(&data)).await,
            None => self.send(FAILED).await,
        }
    }
}

fn error_packet(data: &Value) -> String {
    format!("E{:02x}", data["code"].as_u64().unwrap_or(1).min(255))
}

/// The action a `vCont` packet asks for: the first one naming a thread, else the first.
fn parse_vcont(actions: &str) -> Result<(&'static str, Option<u64>, Option<u64>)> {
    let mut chosen = None;
    for part in actions.split(';') {
        let (action, thread) = match part.split_once(':') {
            Some((action, thread)) => (action, Some(thread)),
            None => (part, None),
        };
        let thread = match thread {
            // -1 is every thread; a multiprocess id is not something this stub announced.
            Some("-1") | None => None,
            Some(t) => Some(wire::hex_u64(t)?),
        };
        let mut letters = action.chars();
        let (name, signal) = match letters.next() {
            Some('c') => ("continue", None),
            Some('s') => ("step", None),
            Some('C') => ("continue", Some(wire::hex_u64(letters.as_str())?)),
            Some('S') => ("step", Some(wire::hex_u64(letters.as_str())?)),
            _ => bail!("unknown vCont action"),
        };
        if chosen.is_none() || (thread.is_some() && matches!(chosen, Some((_, None, _)))) {
            chosen = Some((name, thread, signal));
        }
    }
    chosen.context("vCont without an action")
}

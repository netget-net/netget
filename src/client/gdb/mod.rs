//! GDB Remote Serial Protocol client: connects to a stub (gdbserver, debugserver, QEMU),
//! negotiates features, learns the register names from its target description, and then runs
//! one request per action, reporting each result as an event.
pub mod actions;
pub mod description;

use crate::client::llm_budget::call_llm_for_client_batch;
use crate::llm::actions::client_trait::{Client, ClientActionResult};
use crate::logging::emit::Log;
use crate::protocol::{ConnectContext, Event, EventType};
use crate::server::gdb::target::{value_bytes, value_text};
use crate::server::gdb::wire::{self, Frame, Framer};
use crate::state::client_handles::{ClientCommand, ClientSendOutcome};
use crate::state::{AccessLogOwner, ClientStatus};
pub use actions::GdbClientProtocol;
use anyhow::{bail, ensure, Context, Result};
use description::Registers;
use serde_json::{json, Map, Value};
use std::{
    collections::{HashMap, VecDeque},
    net::SocketAddr,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    sync::mpsc,
};

/// Console output kept from one run of the program or one monitor command.
pub const MAX_OUTPUT: usize = 64 * 1024;
/// The largest target description, all files together.
pub const MAX_DESCRIPTION: usize = 1024 * 1024;
/// Files a target description may include.
pub const MAX_INCLUDES: usize = 16;
/// Retransmissions of one request the stub may ask for with `-`.
pub const MAX_RETRANSMITS: u32 = 3;
/// Actions that may wait for a running program to stop.
pub const MAX_DEFERRED: usize = 64;
/// A running program has no reply deadline: it stops when it stops.
const RUNNING: Duration = Duration::from_secs(365 * 86400);
/// The packet size assumed for a stub that names none.
const DEFAULT_PACKET_SIZE: usize = 400;

/// The connection: framing, acknowledgements and one request at a time.
struct Link<R, W> {
    framer: Framer<R>,
    writer: W,
    no_ack: bool,
    /// The stub's `PacketSize`: the longest request it accepts.
    packet_size: usize,
    last: Vec<u8>,
}

impl<R: AsyncRead + Unpin, W: AsyncWrite + Unpin> Link<R, W> {
    async fn raw(&mut self, bytes: &[u8]) -> Result<()> {
        tokio::time::timeout(wire::IO_TIMEOUT, self.writer.write_all(bytes))
            .await
            .context("GDB remote write deadline")??;
        Ok(())
    }

    async fn put(&mut self, payload: &[u8]) -> Result<usize> {
        ensure!(
            payload.len() <= self.packet_size,
            "request of {} bytes exceeds the stub's packet size {}",
            payload.len(),
            self.packet_size
        );
        let bytes = wire::encode(payload);
        self.raw(&bytes).await?;
        let sent = bytes.len();
        self.last = bytes;
        Ok(sent)
    }

    /// The next packet from the stub, acknowledging as the mode requires.
    async fn get(&mut self, deadline: Duration) -> Result<Vec<u8>> {
        let mut retransmits = 0;
        loop {
            let frame = self
                .framer
                .next(deadline)
                .await?
                .context("the stub closed the connection")?;
            match frame {
                Frame::Packet(payload) => {
                    if !self.no_ack {
                        self.raw(b"+").await?;
                    }
                    return Ok(payload);
                }
                Frame::Corrupt => {
                    ensure!(!self.no_ack, "bad checksum in no-ack mode");
                    self.raw(b"-").await?;
                }
                Frame::Nak => {
                    retransmits += 1;
                    ensure!(
                        retransmits <= MAX_RETRANSMITS,
                        "the stub refused a request {MAX_RETRANSMITS} times"
                    );
                    let again = self.last.clone();
                    self.raw(&again).await?;
                }
                Frame::Ack | Frame::Notification(_) | Frame::Interrupt => {}
            }
        }
    }

    async fn exchange(&mut self, payload: &[u8]) -> Result<Vec<u8>> {
        self.put(payload).await?;
        self.get(wire::IO_TIMEOUT).await
    }

    /// One qXfer object, read to its end and bounded by `limit`.
    async fn read_object(&mut self, object: &str, annex: &str, limit: usize) -> Result<Vec<u8>> {
        let mut data = Vec::new();
        // Leave room for the marker, and for escapes doubling a chunk.
        let chunk = (self.packet_size / 2).clamp(64, 0x1000) - 1;
        loop {
            let request = format!("qXfer:{object}:read:{annex}:{:x},{chunk:x}", data.len());
            let reply = self.exchange(request.as_bytes()).await?;
            let (marker, body) = reply.split_first().context("empty qXfer reply")?;
            data.extend_from_slice(body);
            ensure!(data.len() <= limit, "{object} object exceeds {limit} bytes");
            match marker {
                b'l' => return Ok(data),
                b'm' if !body.is_empty() => {}
                _ => bail!("the stub refused to send {annex}"),
            }
        }
    }
}

/// The stub's target description and the files it includes, as a register table.
async fn fetch_description<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    link: &mut Link<R, W>,
) -> Result<Registers> {
    let main = link
        .read_object("features", "target.xml", MAX_DESCRIPTION)
        .await?;
    let main = String::from_utf8_lossy(&main).into_owned();
    let mut total = main.len();
    let mut files = HashMap::new();
    for href in description::includes(&main)?.into_iter().take(MAX_INCLUDES) {
        ensure!(
            href.len() <= 128 && href.bytes().all(|b| b.is_ascii_graphic() && b != b':'),
            "target description includes an unusable file name"
        );
        let file = link
            .read_object("features", &href, MAX_DESCRIPTION - total)
            .await?;
        total += file.len();
        files.insert(href, String::from_utf8_lossy(&file).into_owned());
    }
    description::parse(&main, &files)
}

/// `E` and two hex digits (gdbserver) or `E.text` are the error replies.
fn is_error(reply: &[u8]) -> bool {
    reply.first() == Some(&b'E')
        && (reply.get(1) == Some(&b'.')
            || (reply.len() == 3 && reply[1..].iter().all(u8::is_ascii_hexdigit)))
}

fn text(reply: &[u8]) -> String {
    crate::utils::sanitize::line_field(&String::from_utf8_lossy(reply))
}

/// A stop reply (`S`, `T`, `W`, `X`) as the fields of a `gdb_stopped` event.
pub fn parse_stop(reply: &[u8], registers: &Registers) -> Result<Value> {
    let reply = std::str::from_utf8(reply).context("stop reply is not text")?;
    let (kind, rest) = reply.split_at(reply.chars().next().map_or(0, char::len_utf8));
    let code = |digits: &str| wire::hex_u64(digits.get(..2).unwrap_or(digits));
    match kind {
        "W" => Ok(json!({"reason": "exited", "exit_code": code(rest)?})),
        "X" => Ok(json!({"reason": "terminated", "signal": code(rest)?})),
        "S" => Ok(json!({"reason": "signal", "signal": code(rest)?})),
        "T" => {
            let mut stop = json!({"reason": "signal", "signal": code(rest)?});
            let mut values = Map::new();
            for pair in rest.get(2..).unwrap_or_default().split(';') {
                let Some((key, value)) = pair.split_once(':') else {
                    continue;
                };
                match key {
                    "thread" => {
                        // A multiprocess id is p<pid>.<tid>; the thread is the last part.
                        let tid = value.rsplit('.').next().unwrap_or(value);
                        if let Ok(tid) = wire::hex_u64(tid) {
                            stop["thread"] = json!(tid);
                        }
                    }
                    "swbreak" => stop["reason"] = json!("breakpoint"),
                    "hwbreak" => stop["reason"] = json!("hardware_breakpoint"),
                    "watch" | "rwatch" | "awatch" => {
                        stop["reason"] = json!("watchpoint");
                        if let Ok(at) = wire::hex_u64(value) {
                            stop["watch_address"] = json!(format!("0x{at:x}"));
                        }
                    }
                    // A short hex key is a register number sent along with the stop.
                    key if key.len() <= 4 && values.len() < actions::MAX_REGISTER_NAMES => {
                        let name = wire::hex_u64(key)
                            .ok()
                            .and_then(|number| registers.name(number as usize));
                        if let (Some(name), Ok(value)) = (name, value_text(value.as_bytes())) {
                            values.insert(name, json!(value));
                        }
                    }
                    _ => {}
                }
            }
            if !values.is_empty() {
                stop["registers"] = Value::Object(values);
            }
            Ok(stop)
        }
        _ => bail!("not a stop reply: {}", text(reply.as_bytes())),
    }
}

pub async fn connect(ctx: ConnectContext) -> Result<SocketAddr> {
    let stream = tokio::time::timeout(wire::IO_TIMEOUT, TcpStream::connect(&ctx.remote_addr))
        .await
        .context("GDB remote connect deadline")??;
    let local = stream.local_addr()?;
    let (reader, writer) = tokio::io::split(stream);
    let mut link = Link {
        framer: Framer::new(reader, true, wire::MAX_EXPANDED),
        writer,
        no_ack: false,
        packet_size: DEFAULT_PACKET_SIZE,
        last: Vec::new(),
    };
    let supported = link
        .exchange(b"qSupported:swbreak+;hwbreak+;vContSupported+;xmlRegisters=i386")
        .await?;
    let features: Vec<String> = text(&supported)
        .split(';')
        .filter(|f| !f.is_empty())
        .take(64)
        .map(str::to_string)
        .collect();
    if let Some(size) = features.iter().find_map(|f| f.strip_prefix("PacketSize=")) {
        link.packet_size =
            (wire::hex_u64(size).context("PacketSize")? as usize).clamp(64, wire::PACKET_SIZE);
    }
    let has = |name: &str| features.iter().any(|f| f == name);
    if has("QStartNoAckMode+") {
        let reply = link.exchange(b"QStartNoAckMode").await?;
        ensure!(reply == b"OK", "the stub refused no-ack mode");
        link.no_ack = true;
        // debugserver stops computing checksums here (it writes `#00`); the transport is
        // reliable, which is what no-ack mode asserts.
        link.framer.set_verify(false);
    }
    let registers = if has("qXfer:features:read+") {
        match fetch_description(&mut link).await {
            Ok(registers) => registers,
            Err(e) => {
                Log::new(Some(&ctx.status_tx)).warn(format!(
                    "GDB client: target description unusable, registers go by number: {e:#}"
                ));
                Registers::default()
            }
        }
    } else {
        Registers::default()
    };
    let stop = link.exchange(b"?").await?;
    let stop = parse_stop(&stop, &registers)?;
    ctx.state
        .update_client_status(ctx.client_id, ClientStatus::Connected)
        .await;
    let external =
        crate::client::command_support::register_command_channel(&ctx.state, ctx.client_id).await;
    let (internal_tx, internal_rx) = mpsc::channel::<Value>(16);
    let (event_tx, mut event_rx) = mpsc::channel::<Event>(16);
    let mut connected = json!({
        "remote_addr": ctx.remote_addr,
        "features": features,
        "register_names": registers.names(actions::MAX_REGISTER_NAMES),
        "stop": stop,
    });
    if let Some(architecture) = &registers.architecture {
        connected["architecture"] = json!(architecture);
    }
    event_tx.try_send(Event::new(&actions::CONNECTED_EVENT, connected))?;
    let events_ctx = ctx.clone();
    let dispatcher = tokio::spawn(async move {
        let protocol = GdbClientProtocol;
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
                Err(e) => {
                    Log::new(Some(&events_ctx.status_tx)).warn(format!("GDB client handler: {e}"))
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
            &mut link,
            &registers,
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
                Log::new(Some(&session_ctx.status_tx)).warn(format!("GDB client ended: {e}"));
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

/// The outcome of a request whose reply is `OK`, an error or nothing.
fn result_event(request: &str, reply: &[u8]) -> Value {
    if reply == b"OK" {
        json!({"request": request, "ok": true})
    } else if reply.is_empty() {
        json!({"request": request, "ok": false, "unsupported": true})
    } else {
        json!({"request": request, "ok": false, "error": text(reply)})
    }
}

/// The registers an action names, as (name, number); with no names, every register the
/// description lists.
fn resolve(registers: &Registers, names: Option<Vec<String>>) -> Result<Vec<(String, usize)>> {
    match names {
        Some(names) => names
            .into_iter()
            .map(|name| {
                let number = registers
                    .number(&name)
                    .with_context(|| format!("the stub describes no register named {name}"))?;
                Ok((name, number))
            })
            .collect(),
        None => {
            ensure!(
                !registers.is_empty(),
                "the stub gave no target description; name registers as r0, r1, ..."
            );
            Ok(registers.all(actions::MAX_REGISTER_NAMES))
        }
    }
}

/// The register number and wire value of a `gdb_write_register` action.
fn register_write(registers: &Registers, action: &Value) -> Result<(usize, Vec<u8>)> {
    let register = action["name"].as_str().unwrap_or_default();
    let number = registers
        .number(register)
        .with_context(|| format!("the stub describes no register named {register}"))?;
    let bits = registers
        .bits(number)
        .context("the stub's description gives this register no size")?;
    Ok((number, value_bytes(&action["value"], bits / 8)?))
}

/// Read registers with `p`, falling back to slicing a `g` reply for a stub that has no `p`.
async fn read_registers<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    link: &mut Link<R, W>,
    registers: &Registers,
    wanted: Vec<(String, usize)>,
) -> Result<Value> {
    let mut values = Map::new();
    let mut block: Option<Vec<u8>> = None;
    for (name, number) in wanted {
        if block.is_none() {
            let reply = link.exchange(format!("p{number:x}").as_bytes()).await?;
            if reply.is_empty() {
                // No `p` in this stub: read the whole block once and slice it.
                let all = link.exchange(b"g").await?;
                ensure!(
                    !all.is_empty() && !is_error(&all),
                    "the stub reads registers with neither p nor g"
                );
                block = Some(all);
            } else {
                // An error reply or 'x' digits mark a register the stub cannot give.
                if let (false, Ok(value)) = (is_error(&reply), value_text(&reply)) {
                    values.insert(name, json!(value));
                }
                continue;
            }
        }
        let field = block
            .as_deref()
            .and_then(|all| registers.slice(number, all));
        if let Some(Ok(value)) = field.map(value_text) {
            values.insert(name, json!(value));
        }
    }
    Ok(json!({"registers": values}))
}

/// What one request came to.
enum Outcome {
    /// The stub answered: raise this event.
    Event(&'static EventType, Value),
    /// The action could not be put on the wire (an unknown register, say).
    Refused(String),
}

fn raise(event: &'static EventType, data: Value) -> Result<Outcome> {
    Ok(Outcome::Event(event, data))
}

/// Run one request that is answered at once. `Err` means the connection is no longer usable.
async fn perform<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    link: &mut Link<R, W>,
    registers: &Registers,
    name: &str,
    action: &Value,
) -> Result<Outcome> {
    match name {
        "gdb_read_registers" => {
            let wanted = match actions::register_names(action).and_then(|n| resolve(registers, n)) {
                Ok(wanted) => wanted,
                Err(e) => return Ok(Outcome::Refused(format!("{e:#}"))),
            };
            let values = read_registers(link, registers, wanted).await?;
            raise(&actions::REGISTERS_EVENT, values)
        }
        "gdb_write_register" => {
            let (number, bytes) = match register_write(registers, action) {
                Ok(write) => write,
                Err(e) => return Ok(Outcome::Refused(format!("{e:#}"))),
            };
            let reply = link
                .exchange(format!("P{number:x}={}", hex::encode(bytes)).as_bytes())
                .await?;
            raise(&actions::RESULT_EVENT, result_event(name, &reply))
        }
        "gdb_read_memory" => {
            let at = actions::address(action, "address")?;
            let length = actions::read_length(action)?;
            // The hex reply must fit the stub's packet size too.
            let mut data = Vec::new();
            while data.len() < length {
                let step = (length - data.len()).min(link.packet_size / 2);
                let request = format!("m{:x},{step:x}", at.wrapping_add(data.len() as u64));
                let reply = link.exchange(request.as_bytes()).await?;
                if is_error(&reply) || reply.is_empty() {
                    if data.is_empty() {
                        return raise(&actions::RESULT_EVENT, result_event(name, &reply));
                    }
                    break;
                }
                let bytes = wire::unhex(&reply).context("memory reply")?;
                ensure!(
                    !bytes.is_empty() && bytes.len() <= step,
                    "memory reply length"
                );
                let short = bytes.len() < step;
                data.extend_from_slice(&bytes);
                if short {
                    break;
                }
            }
            raise(
                &actions::MEMORY_EVENT,
                json!({"address": format!("0x{at:x}"), "length": data.len(), "data": hex::encode(&data)}),
            )
        }
        "gdb_write_memory" => {
            let at = actions::address(action, "address")?;
            let bytes = actions::write_bytes(action)?;
            let mut done = 0;
            let mut reply = b"OK".to_vec();
            while done < bytes.len() && reply == b"OK" {
                // Header and hex digits within the stub's packet size.
                let step = (bytes.len() - done).min((link.packet_size - 40) / 2);
                let request = format!(
                    "M{:x},{step:x}:{}",
                    at.wrapping_add(done as u64),
                    hex::encode(&bytes[done..done + step])
                );
                reply = link.exchange(request.as_bytes()).await?;
                done += step;
            }
            raise(&actions::RESULT_EVENT, result_event(name, &reply))
        }
        "gdb_insert_breakpoint" | "gdb_remove_breakpoint" => {
            let (kind, at, size) = actions::breakpoint(action)?;
            let letter = if name == "gdb_insert_breakpoint" {
                'Z'
            } else {
                'z'
            };
            let reply = link
                .exchange(format!("{letter}{kind},{at:x},{size:x}").as_bytes())
                .await?;
            raise(&actions::RESULT_EVENT, result_event(name, &reply))
        }
        "gdb_monitor" => {
            let command = actions::monitor_command(action)?;
            link.put(format!("qRcmd,{}", hex::encode(command)).as_bytes())
                .await?;
            let mut output = Vec::new();
            let reply = loop {
                let reply = link.get(wire::IO_TIMEOUT).await?;
                // Console output arrives in O packets before the final reply ("OK" is not one).
                match reply.strip_prefix(b"O") {
                    Some(hex) if reply != b"OK" => {
                        output.extend(wire::unhex(hex).context("monitor output")?);
                        ensure!(
                            output.len() <= MAX_OUTPUT,
                            "monitor output exceeds {MAX_OUTPUT} bytes"
                        );
                    }
                    _ => break reply,
                }
            };
            let mut result = result_event(name, &reply);
            result["output"] = json!(String::from_utf8_lossy(&output));
            raise(&actions::RESULT_EVENT, result)
        }
        other => bail!("{other} is not a request"),
    }
}

async fn session<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    ctx: &ConnectContext,
    link: &mut Link<R, W>,
    registers: &Registers,
    mut external: mpsc::Receiver<ClientCommand>,
    mut internal: mpsc::Receiver<Value>,
    events: mpsc::Sender<Event>,
) -> Result<()> {
    // Actions that arrived while the program was running wait here for it to stop.
    let mut deferred: VecDeque<(Value, Option<ClientCommand>)> = VecDeque::new();
    loop {
        let (action, mut injected) = match deferred.pop_front() {
            Some(next) => next,
            None => tokio::select! {
                command = external.recv() => match command {
                    Some(c) => (c.action.clone(), Some(c)),
                    None => return Ok(()),
                },
                action = internal.recv() => match action {
                    Some(a) => (a, None),
                    None => return Ok(()),
                },
            },
        };
        let name = match GdbClientProtocol.execute_action(action.clone()) {
            Ok(ClientActionResult::Disconnect) => {
                let _ = link.writer.shutdown().await;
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
                    "GDB",
                    None,
                    "injected_action",
                    action.clone(),
                    vec![],
                )
                .await;
        }
        match name.as_str() {
            "gdb_interrupt" => {
                answer(
                    &mut injected,
                    Ok(ClientSendOutcome::Rejected {
                        error: "the program is not running".into(),
                    }),
                );
            }
            "gdb_detach" | "gdb_kill" => {
                let detach = name == "gdb_detach";
                let sent = link.put(if detach { b"D" } else { b"k" }).await?;
                if detach {
                    // The stub answers a detach; a kill just ends the connection.
                    let _ = link.get(wire::IO_TIMEOUT).await;
                }
                let _ = link.writer.shutdown().await;
                answer(
                    &mut injected,
                    Ok(ClientSendOutcome::Sent { bytes_sent: sent }),
                );
                return Ok(());
            }
            "gdb_continue" | "gdb_step" => {
                let sent = link
                    .put(if name == "gdb_continue" { b"c" } else { b"s" })
                    .await?;
                answer(
                    &mut injected,
                    Ok(ClientSendOutcome::Sent { bytes_sent: sent }),
                );
                let mut output = Vec::new();
                let reply = loop {
                    tokio::select! {
                        reply = link.get(RUNNING) => {
                            let reply = reply?;
                            match reply.strip_prefix(b"O") {
                                Some(hex) if reply != b"OK" => {
                                    let room = MAX_OUTPUT - output.len();
                                    let bytes = wire::unhex(hex).context("console output")?;
                                    output.extend_from_slice(&bytes[..bytes.len().min(room)]);
                                }
                                _ => break reply,
                            }
                        }
                        command = external.recv() => {
                            let Some(command) = command else { return Ok(()) };
                            let action = command.action.clone();
                            if !while_running(link, action, Some(command), &mut deferred).await? {
                                return Ok(());
                            }
                        }
                        action = internal.recv() => {
                            let Some(action) = action else { return Ok(()) };
                            if !while_running(link, action, None, &mut deferred).await? {
                                return Ok(());
                            }
                        }
                    }
                };
                let event = if is_error(&reply) || reply.is_empty() {
                    let mut result = result_event(&name, &reply);
                    result["output"] = json!(String::from_utf8_lossy(&output));
                    Event::new(&actions::RESULT_EVENT, result)
                } else {
                    let mut stop = parse_stop(&reply, registers)?;
                    stop["output"] = json!(String::from_utf8_lossy(&output));
                    Event::new(&actions::STOPPED_EVENT, stop)
                };
                events
                    .try_send(event)
                    .context("GDB event queue full; consumer stalled")?;
            }
            _ => {
                let (event, data) = match perform(link, registers, &name, &action).await {
                    Ok(Outcome::Event(event, data)) => {
                        answer(
                            &mut injected,
                            Ok(ClientSendOutcome::Executed {
                                detail: format!("{name} answered"),
                            }),
                        );
                        (event, data)
                    }
                    Ok(Outcome::Refused(error)) => {
                        answer(
                            &mut injected,
                            Ok(ClientSendOutcome::Rejected {
                                error: error.clone(),
                            }),
                        );
                        (
                            &*actions::RESULT_EVENT,
                            json!({"request": name, "ok": false, "error": error}),
                        )
                    }
                    Err(e) => {
                        answer(&mut injected, Err(anyhow::anyhow!(e.to_string())));
                        return Err(e);
                    }
                };
                events
                    .try_send(Event::new(event, data))
                    .context("GDB event queue full; consumer stalled")?;
            }
        }
    }
}

/// An action that arrived while the program runs: an interrupt or a disconnect acts now,
/// anything else waits for the stop. `false` ends the session.
async fn while_running<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    link: &mut Link<R, W>,
    action: Value,
    mut injected: Option<ClientCommand>,
    deferred: &mut VecDeque<(Value, Option<ClientCommand>)>,
) -> Result<bool> {
    match action["type"].as_str() {
        Some("gdb_interrupt") => {
            link.raw(&[0x03]).await?;
            answer(&mut injected, Ok(ClientSendOutcome::Sent { bytes_sent: 1 }));
        }
        Some("disconnect") => {
            let _ = link.writer.shutdown().await;
            answer(&mut injected, Ok(ClientSendOutcome::Disconnected));
            return Ok(false);
        }
        _ if deferred.len() < MAX_DEFERRED => deferred.push_back((action, injected)),
        _ => answer(
            &mut injected,
            Ok(ClientSendOutcome::Rejected {
                error: "the program is running and too many actions are already waiting".into(),
            }),
        ),
    }
    Ok(true)
}

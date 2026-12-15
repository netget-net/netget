//! JetDirect / AppSocket raw print port (TCP 9100) with PJL. Rust owns the stream: the
//! Universal Exit Language, PJL command lines, job boundaries, ECHO, USTATUS JOB messages and
//! every bound; the document between PJL commands is counted, hashed and previewed, never
//! kept. Handlers answer status, INFO and INQUIRE queries and are told about each job.
pub mod actions;
pub mod wire;

use crate::llm::action_helper::call_llm;
use crate::llm::actions::protocol_trait::ActionResult;
use crate::logging::emit::Log;
use crate::protocol::{Event, SpawnContext};
use crate::server::connection::ConnectionId;
use crate::state::server::{ConnectionState, ConnectionStatus, ProtocolConnectionInfo};
use crate::utils::WireFailure;
use anyhow::{Context, Result};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::{net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, WriteHalf},
    net::{TcpListener, TcpStream},
};

/// Deadline for each read: a sender silent this long is disconnected.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(300);
pub const MAX_IDLE_TIMEOUT_SECS: u64 = 86400;
/// Bytes read from the socket at a time.
const READ_CHUNK: usize = 16 * 1024;

#[derive(Clone)]
struct Config {
    max_job: u64,
    idle: Duration,
}

fn config(ctx: &SpawnContext) -> Result<Config> {
    let params = ctx.startup_params.as_ref();
    let max_job = params
        .map(|p| p.get_optional_u64("max_job_bytes"))
        .transpose()?
        .flatten()
        .unwrap_or(wire::DEFAULT_MAX_JOB_BYTES);
    anyhow::ensure!(
        (1..=wire::MAX_JOB_BYTES_LIMIT).contains(&max_job),
        "max_job_bytes must be between 1 and {}",
        wire::MAX_JOB_BYTES_LIMIT
    );
    let idle = params
        .map(|p| p.get_optional_u64("idle_timeout_secs"))
        .transpose()?
        .flatten()
        .unwrap_or(IDLE_TIMEOUT.as_secs());
    anyhow::ensure!(
        (1..=MAX_IDLE_TIMEOUT_SECS).contains(&idle),
        "idle_timeout_secs must be between 1 and {MAX_IDLE_TIMEOUT_SECS}"
    );
    Ok(Config {
        max_job,
        idle: Duration::from_secs(idle),
    })
}

pub async fn spawn(ctx: SpawnContext) -> Result<SocketAddr> {
    let cfg = config(&ctx)?;
    let listener = TcpListener::bind(ctx.legacy_listen_addr()).await?;
    let addr = listener.local_addr()?;
    Log::new(Some(&ctx.status_tx)).info(format!("JetDirect raw print port listening on {addr}"));
    let state = ctx.state.clone();
    let server_id = ctx.server_id;
    let accept = tokio::spawn(async move {
        let limiter = crate::server::accept_bounded::ConnectionLimiter::new(
            crate::server::accept_bounded::DEFAULT_MAX_CONNECTIONS,
        );
        loop {
            // A raw print port has no greeting and no refusal message: a refused sender is closed.
            let (socket, peer, permit) = match crate::server::accept_bounded::accept_bounded(
                &listener,
                &limiter,
                b"",
                "JetDirect",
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
                    if let Err(e) = session(&child, id, socket, &cfg).await {
                        Log::new(Some(&child.status_tx))
                            .warn(format!("JetDirect connection {id} ended: {e}"));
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

/// Where the reader is in the stream.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// Nothing decided yet: PJL if the stream opens with a UEL or `@PJL`, else a document.
    Start,
    /// Reading `@PJL` command lines.
    Pjl,
    /// Reading a document, up to the next UEL.
    Data,
}

/// What the session does after handling a line.
enum Flow {
    Continue,
    /// The line switched the stream to document data (`ENTER LANGUAGE`).
    Data,
    Close,
}

/// The job being received: everything the handler is told, none of the document kept beyond
/// the preview.
#[derive(Default)]
struct Job {
    /// Open `@PJL JOB` commands not yet closed by `EOJ`.
    open: u32,
    name: String,
    language: Option<String>,
    size: u64,
    hasher: Sha256,
    preview: Vec<u8>,
    form_feeds: u64,
    settings: Map<String, Value>,
    commands: Vec<String>,
}

impl Job {
    fn data(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        self.size += bytes.len() as u64;
        self.hasher.update(bytes);
        self.form_feeds += bytes.iter().filter(|b| **b == wire::FF).count() as u64;
        let room = wire::MAX_PREVIEW.saturating_sub(self.preview.len());
        self.preview
            .extend_from_slice(&bytes[..bytes.len().min(room)]);
    }

    fn has_content(&self) -> bool {
        self.open > 0 || self.size > 0
    }

    fn command(&mut self, text: String) {
        if self.commands.len() < wire::MAX_RECORDED_COMMANDS {
            self.commands
                .push(crate::utils::sanitize::token(&text, wire::MAX_REPLY_LINE));
        }
    }
}

/// Whether `buf` could still grow into `pattern` (it is a strict prefix of it).
fn could_become(buf: &[u8], pattern: &[u8]) -> bool {
    buf.len() < pattern.len() && pattern.starts_with(buf)
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// How many trailing bytes of `buf` might be the start of a UEL split across reads.
fn uel_tail(buf: &[u8]) -> usize {
    (1..wire::UEL.len())
        .rev()
        .find(|&n| n <= buf.len() && wire::UEL.starts_with(&buf[buf.len() - n..]))
        .unwrap_or(0)
}

struct Session<'a> {
    ctx: &'a SpawnContext,
    id: ConnectionId,
    writer: WriteHalf<TcpStream>,
    /// The sender asked for USTATUS JOB messages.
    ustatus_job: bool,
    /// Handler calls made on this connection.
    events: usize,
    job: Job,
}

async fn session(
    ctx: &SpawnContext,
    id: ConnectionId,
    socket: TcpStream,
    cfg: &Config,
) -> Result<()> {
    let (mut reader, writer) = tokio::io::split(socket);
    let mut session = Session {
        ctx,
        id,
        writer,
        ustatus_job: false,
        events: 0,
        job: Job::default(),
    };
    let mut buf: Vec<u8> = Vec::new();
    let mut mode = Mode::Start;
    let mut chunk = vec![0u8; READ_CHUNK];
    let mut received: u64 = 0;
    let mut eof = false;
    loop {
        if let Flow::Close = session.process(&mut buf, &mut mode, eof).await? {
            let _ = session.writer.shutdown().await;
            return Ok(());
        }
        if eof {
            break;
        }
        let n = match tokio::time::timeout(cfg.idle, reader.read(&mut chunk)).await {
            Ok(read) => read?,
            Err(_) => {
                session.outcome("read", "idle_timeout");
                let _ = session.writer.shutdown().await;
                return Ok(());
            }
        };
        if n == 0 {
            eof = true;
            continue;
        }
        received += n as u64;
        if received > cfg.max_job {
            // Refused whole: the job is not reported and nothing more is read.
            session.outcome("job", "fail_closed_job_too_large");
            let _ = session.writer.shutdown().await;
            return Ok(());
        }
        ctx.state
            .update_connection_stats(ctx.server_id, id, Some(n as u64), None, Some(1), None)
            .await;
        buf.extend_from_slice(&chunk[..n]);
    }
    if session.job.has_content() {
        if let Flow::Close = session.finish_job("end_of_connection").await? {
            let _ = session.writer.shutdown().await;
            return Ok(());
        }
    }
    let _ = session.writer.shutdown().await;
    Ok(())
}

impl Session<'_> {
    async fn write(&mut self, bytes: &[u8]) -> Result<()> {
        tokio::time::timeout(wire::IO_TIMEOUT, self.writer.write_all(bytes))
            .await
            .context("JetDirect write deadline")??;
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

    fn outcome(&self, operation: &str, decision: &str) {
        let summary = format!(
            "JetDirect connection {} operation={operation} decision={decision}",
            self.id
        );
        let log = Log::new(Some(&self.ctx.status_tx));
        if decision.starts_with("fail_closed_") || decision == "model_silent" {
            log.error(summary);
        } else {
            log.info(summary);
        }
    }

    /// Count one handler call against the connection's budget. `false` means the budget is
    /// spent and the connection ends.
    fn spend(&mut self, operation: &str) -> bool {
        if self.events >= wire::MAX_EVENTS_PER_CONNECTION {
            self.outcome(operation, "fail_closed_event_budget");
            return false;
        }
        self.events += 1;
        true
    }

    /// Ask the handler about one event. `Err` carries the category the peer is told.
    async fn ask(
        &mut self,
        event: Event,
        expected: &str,
    ) -> std::result::Result<Value, WireFailure> {
        let operation = event.id().to_string();
        let result = match call_llm(
            &self.ctx.llm_client,
            &self.ctx.state,
            self.ctx.server_id,
            Some(self.id),
            &event,
            &actions::JetDirectProtocol,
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
                ActionResult::Custom { name, data } if name == expected => {
                    if found.is_some() {
                        self.outcome(&operation, "fail_closed_invalid_reply");
                        return Err(WireFailure::Unavailable);
                    }
                    found = Some(data);
                }
                ActionResult::Multiple(items) => pending.extend(items),
                _ => {}
            }
        }
        match found {
            Some(data) => {
                let rejected = data["supported"] == json!(false) || data["online"] == json!(false);
                self.outcome(
                    &operation,
                    if rejected {
                        "model_reject"
                    } else {
                        "model_answer"
                    },
                );
                Ok(data)
            }
            None => {
                self.outcome(&operation, "model_silent");
                Err(WireFailure::Unavailable)
            }
        }
    }

    /// Consume as much of `buf` as can be understood now.
    async fn process(&mut self, buf: &mut Vec<u8>, mode: &mut Mode, eof: bool) -> Result<Flow> {
        loop {
            match *mode {
                Mode::Start => {
                    if buf.is_empty()
                        || (!eof && (could_become(buf, wire::UEL) || could_become(buf, b"@PJL")))
                    {
                        return Ok(Flow::Continue);
                    }
                    *mode = if buf.starts_with(wire::UEL) || buf.starts_with(b"@PJL") {
                        Mode::Pjl
                    } else {
                        Mode::Data
                    };
                }
                Mode::Pjl => {
                    // Exit sequences and the blank space between commands carry nothing.
                    let skip = if buf.starts_with(wire::UEL) {
                        wire::UEL.len()
                    } else {
                        buf.iter()
                            .take_while(|b| matches!(b, b'\r' | b'\n' | b' ' | b'\t' | 0 | 0x04))
                            .count()
                    };
                    if skip > 0 {
                        buf.drain(..skip);
                        continue;
                    }
                    if buf.is_empty()
                        || (!eof && (could_become(buf, wire::UEL) || could_become(buf, b"@PJL")))
                    {
                        return Ok(Flow::Continue);
                    }
                    if !buf.starts_with(b"@PJL") {
                        // Anything else after PJL is a document in the language the printer
                        // recognises, as on a real printer.
                        *mode = Mode::Data;
                        continue;
                    }
                    let window = buf.len().min(wire::MAX_PJL_LINE + 2);
                    let (end, consumed) = match buf[..window].iter().position(|b| *b == b'\n') {
                        Some(i) => (i, i + 1),
                        // Decided the moment the bound is crossed: with no line end in sight,
                        // byte MAX_PJL_LINE + 1 is either the CR of a CRLF that still ends a
                        // line at the bound, or the line is already one byte too long.
                        None if buf.len() > wire::MAX_PJL_LINE + 1
                            || (buf.len() == wire::MAX_PJL_LINE + 1
                                && buf[wire::MAX_PJL_LINE] != b'\r') =>
                        {
                            self.outcome("pjl_line", "fail_closed_line_too_long");
                            return Ok(Flow::Close);
                        }
                        None if eof => (buf.len(), buf.len()),
                        None => return Ok(Flow::Continue),
                    };
                    let mut line = buf[..end].to_vec();
                    if line.last() == Some(&b'\r') {
                        line.pop();
                    }
                    buf.drain(..consumed);
                    if line.len() > wire::MAX_PJL_LINE {
                        self.outcome("pjl_line", "fail_closed_line_too_long");
                        return Ok(Flow::Close);
                    }
                    match self.line(&line).await? {
                        Flow::Continue => {}
                        Flow::Data => *mode = Mode::Data,
                        Flow::Close => return Ok(Flow::Close),
                    }
                }
                Mode::Data => {
                    if let Some(i) = find(buf, wire::UEL) {
                        self.job.data(&buf[..i]);
                        buf.drain(..i + wire::UEL.len());
                        *mode = Mode::Pjl;
                        continue;
                    }
                    let keep = if eof { 0 } else { uel_tail(buf) };
                    let take = buf.len() - keep;
                    self.job.data(&buf[..take]);
                    buf.drain(..take);
                    return Ok(Flow::Continue);
                }
            }
        }
    }

    /// Handle one `@PJL` command line.
    async fn line(&mut self, line: &[u8]) -> Result<Flow> {
        let Some(command) = wire::parse_line(line) else {
            return Ok(Flow::Continue);
        };
        let rest = command.rest.as_str();
        match command.name.as_str() {
            "" | "COMMENT" => {}
            "ECHO" => {
                let text = wire::peer_text(rest);
                let header = if text.is_empty() {
                    "ECHO".to_string()
                } else {
                    format!("ECHO {text}")
                };
                self.write(&wire::reply(&header, &[])).await?;
            }
            "INFO" => {
                let category = wire::peer_text(rest.split_whitespace().next().unwrap_or(""))
                    .to_ascii_uppercase();
                if category.is_empty() {
                    return Ok(Flow::Continue);
                }
                return if category == "STATUS" {
                    self.status().await
                } else {
                    self.info(&category).await
                };
            }
            "INQUIRE" | "DINQUIRE" => {
                return self.variable(rest, command.name == "DINQUIRE").await;
            }
            "USTATUS" => {
                for (key, value) in wire::options(rest) {
                    if key == "JOB" {
                        self.ustatus_job =
                            matches!(value.to_ascii_uppercase().as_str(), "ON" | "VERBOSE");
                    }
                }
            }
            "USTATUSOFF" => self.ustatus_job = false,
            "JOB" => {
                if self.job.open == 0 && self.job.size > 0 {
                    // A document sent before this job without one of its own.
                    if let Flow::Close = self.finish_job("next_job").await? {
                        return Ok(Flow::Close);
                    }
                }
                self.job.open = self.job.open.saturating_add(1);
                if self.job.open == 1 {
                    self.job.name = job_name(rest);
                    if self.ustatus_job {
                        let lines =
                            vec!["START".to_string(), format!("NAME=\"{}\"", self.job.name)];
                        self.write(&wire::reply("USTATUS JOB", &lines)).await?;
                    }
                }
            }
            "EOJ" => {
                if self.job.open > 0 {
                    self.job.open -= 1;
                    if self.job.open == 0 {
                        return self.finish_job("eoj").await;
                    }
                }
            }
            "ENTER" => {
                let language = wire::option(rest, "LANGUAGE").unwrap_or_default();
                self.job.language = Some(wire::peer_text(&language).to_ascii_uppercase());
                return Ok(Flow::Data);
            }
            "SET" | "DEFAULT" => {
                for (key, value) in wire::options(rest) {
                    if self.job.settings.len() >= wire::MAX_RECORDED_COMMANDS {
                        break;
                    }
                    self.job
                        .settings
                        .insert(wire::peer_text(&key), json!(wire::peer_text(&value)));
                }
            }
            other => {
                let text = format!("{other} {rest}");
                self.job.command(text);
            }
        }
        Ok(Flow::Continue)
    }

    async fn status(&mut self) -> Result<Flow> {
        if !self.spend("jetdirect_status_query") {
            return Ok(Flow::Close);
        }
        let event = Event::new(&actions::STATUS_EVENT, json!({}));
        let (code, display, online) = match self.ask(event, "jetdirect_status").await {
            Ok(data) => (
                data["code"].as_u64().unwrap_or(10002),
                data["display"].as_str().unwrap_or_default().to_string(),
                data["online"] == json!(true),
            ),
            // Never Ready: offline, or warming up when the backend asks for a retry.
            Err(failure) => (
                if failure.is_overloaded() {
                    10003
                } else {
                    10002
                },
                failure.text().to_string(),
                false,
            ),
        };
        let lines = vec![
            format!("CODE={code}"),
            format!("DISPLAY=\"{display}\""),
            format!("ONLINE={}", if online { "TRUE" } else { "FALSE" }),
        ];
        self.write(&wire::reply("INFO STATUS", &lines)).await?;
        Ok(Flow::Continue)
    }

    async fn info(&mut self, category: &str) -> Result<Flow> {
        if !self.spend("jetdirect_info_query") {
            return Ok(Flow::Close);
        }
        let event = Event::new(&actions::INFO_EVENT, json!({"category": category}));
        let lines = match self.ask(event, "jetdirect_info").await {
            Ok(data) => actions::info_lines(&data).unwrap_or_else(|_| vec!["?".to_string()]),
            Err(_) => vec!["?".to_string()],
        };
        self.write(&wire::reply(&format!("INFO {category}"), &lines))
            .await?;
        Ok(Flow::Continue)
    }

    async fn variable(&mut self, rest: &str, default: bool) -> Result<Flow> {
        let variable = wire::peer_text(rest);
        if variable.is_empty() {
            return Ok(Flow::Continue);
        }
        if !self.spend("jetdirect_variable_query") {
            return Ok(Flow::Close);
        }
        let event = Event::new(
            &actions::VARIABLE_EVENT,
            json!({"variable": variable, "default": default}),
        );
        let value = match self.ask(event, "jetdirect_variable").await {
            Ok(data) if data["supported"] != json!(false) => {
                data["value"].as_str().unwrap_or("?").to_string()
            }
            // "?" is PJL's answer for a variable the printer cannot report.
            _ => "?".to_string(),
        };
        let header = format!(
            "{} {variable}",
            if default { "DINQUIRE" } else { "INQUIRE" }
        );
        self.write(&wire::reply(&header, &[value])).await?;
        Ok(Flow::Continue)
    }

    /// Report the job received so far to the handler and start a new one.
    async fn finish_job(&mut self, ended_by: &str) -> Result<Flow> {
        let job = std::mem::take(&mut self.job);
        if !self.spend("jetdirect_job_received") {
            return Ok(Flow::Close);
        }
        let status_requested = self.ustatus_job && ended_by == "eoj";
        let language = job
            .language
            .clone()
            .unwrap_or_else(|| wire::sniff_language(&job.preview).to_string());
        let (text, _binary) = crate::server::lpd::wire::preview(&job.preview);
        let event = Event::new(
            &actions::JOB_EVENT,
            json!({
                "name": job.name,
                "language": language,
                "size": job.size,
                "sha256": hex::encode(job.hasher.finalize()),
                "form_feeds": job.form_feeds,
                "text": text,
                "settings": job.settings,
                "commands": job.commands,
                "ended_by": ended_by,
                "job_status_requested": status_requested,
            }),
        );
        // A failed answer sends no END: every END tells the sender its job printed.
        if let Ok(data) = self.ask(event, "jetdirect_job_done").await {
            if status_requested {
                let lines = vec![
                    "END".to_string(),
                    format!("NAME=\"{}\"", job.name),
                    format!("PAGES={}", data["pages"].as_u64().unwrap_or(1)),
                ];
                self.write(&wire::reply("USTATUS JOB", &lines)).await?;
            }
        }
        Ok(Flow::Continue)
    }
}

/// The NAME option of a JOB command, safe to repeat inside quotes.
fn job_name(rest: &str) -> String {
    wire::option(rest, "NAME")
        .map(|name| wire::peer_text(&name).replace('"', ""))
        .unwrap_or_default()
}

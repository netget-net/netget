//! Music Player Daemon protocol server: what mpc, ncmpcpp and python-mpd2 talk to. Rust owns
//! the greeting, the tokenizer, command lists, `ping`, `close`, `idle`/`noidle` and every
//! bound; handlers answer every other command with its response fields or an `ACK`.
pub mod actions;
pub mod wire;

use crate::llm::action_helper::call_llm;
use crate::llm::actions::protocol_trait::{ActionResult, Server};
use crate::logging::emit::Log;
use crate::protocol::{Event, SpawnContext};
use crate::server::connection::ConnectionId;
use crate::state::client_handles::{ClientCommand, ClientSendOutcome};
use crate::state::server::{ConnectionState, ConnectionStatus, ProtocolConnectionInfo};
use crate::utils::task_guard::AbortOnDrop;
use crate::utils::WireFailure;
use anyhow::{Context, Result};
use serde_json::{json, Value};
use std::{net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::mpsc,
};
use wire::Request;

pub const IDLE_TIMEOUT: Duration = Duration::from_secs(300);
pub const MAX_IDLE_TIMEOUT_SECS: u64 = 86400;
/// Lines read ahead of the session; the reader waits when they are not taken.
const READ_AHEAD: usize = 4;

#[derive(Clone)]
struct Config {
    version: String,
    idle: Duration,
}

fn config(ctx: &SpawnContext) -> Result<Config> {
    let params = ctx.startup_params.as_ref();
    let version = params
        .map(|p| p.get_optional_string("version"))
        .transpose()?
        .flatten()
        .unwrap_or_else(|| wire::DEFAULT_VERSION.to_string());
    wire::parse_greeting(format!("OK MPD {version}").as_bytes())
        .context("version must be digits and dots, such as 0.24.0")?;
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
        version,
        idle: Duration::from_secs(idle),
    })
}

pub async fn spawn(ctx: SpawnContext) -> Result<SocketAddr> {
    let cfg = config(&ctx)?;
    let listener = TcpListener::bind(ctx.legacy_listen_addr()).await?;
    let addr = listener.local_addr()?;
    Log::new(Some(&ctx.status_tx)).info(format!("MPD listening on {addr}"));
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
                b"ACK [52@0] {} too many connections\n",
                "MPD",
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
                    if let Err(e) = connection(&child, id, socket, &cfg).await {
                        Log::new(Some(&child.status_tx))
                            .warn(format!("MPD connection {id} ended: {e}"));
                    }
                    child.state.remove_peer_handle(server_id, id.as_u32()).await;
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

type Line = Result<Vec<u8>, String>;

/// Read lines ahead of the session so it can wait on the socket and on injected actions at
/// once without losing half a line.
async fn read_ahead<R: AsyncRead + Unpin>(reader: R, lines: mpsc::Sender<Line>) {
    let mut reader = BufReader::new(reader);
    loop {
        let line = match wire::read_line(&mut reader, wire::MAX_LINE, Duration::MAX).await {
            Ok(Some(line)) => Ok(line),
            Ok(None) => return,
            Err(e) => Err(e.to_string()),
        };
        let stop = line.is_err();
        if lines.send(line).await.is_err() || stop {
            return;
        }
    }
}

async fn connection(
    ctx: &SpawnContext,
    id: ConnectionId,
    socket: TcpStream,
    cfg: &Config,
) -> Result<()> {
    let (reader, writer) = tokio::io::split(socket);
    let (lines_tx, lines) = mpsc::channel(READ_AHEAD);
    let _reader = AbortOnDrop(tokio::spawn(read_ahead(reader, lines_tx)));
    let peers =
        crate::server::peer_support::register_peer_channel(&ctx.state, ctx.server_id, id.as_u32())
            .await;
    let mut session = Session {
        ctx,
        id,
        cfg,
        writer,
        lines,
        peers,
    };
    let result = session.run().await;
    let _ = session.writer.shutdown().await;
    result
}

/// What one command's handling leaves the connection to do next.
enum Flow {
    Continue,
    /// The command was refused: a command list stops here.
    Refused,
    Close,
}

/// What an injected action leaves the connection to do.
enum Peer {
    Keep,
    /// It answered the pending idle.
    Answered,
    Close,
}

/// What arrived while the session waited.
enum Input {
    Line(Vec<u8>),
    Command(ClientCommand),
    Closed,
}

struct Session<'a, W> {
    ctx: &'a SpawnContext,
    id: ConnectionId,
    cfg: &'a Config,
    writer: W,
    lines: mpsc::Receiver<Line>,
    peers: mpsc::Receiver<ClientCommand>,
}

impl<W: AsyncWrite + Unpin> Session<'_, W> {
    async fn write(&mut self, bytes: &[u8]) -> Result<()> {
        tokio::time::timeout(wire::IO_TIMEOUT, self.writer.write_all(bytes))
            .await
            .context("MPD write deadline")??;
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
            "MPD connection {} operation={operation} decision={decision}",
            self.id
        );
        let log = Log::new(Some(&self.ctx.status_tx));
        if decision.starts_with("fail_closed_") || decision == "model_silent" {
            log.error(summary);
        } else {
            log.debug(summary);
        }
    }

    /// The next line or injected action. `deadline` is `None` while idling, which MPD
    /// exempts from its timeout.
    async fn next(&mut self, deadline: Option<Duration>) -> Result<Input> {
        let wait = deadline.unwrap_or(Duration::MAX);
        let input = tokio::time::timeout(wait, async {
            tokio::select! {
                line = self.lines.recv() => match line {
                    Some(Ok(line)) => Ok(Input::Line(line)),
                    Some(Err(e)) => Err(e),
                    None => Ok(Input::Closed),
                },
                Some(command) = self.peers.recv() => Ok(Input::Command(command)),
            }
        })
        .await;
        match input {
            Err(_) => {
                Log::new(Some(&self.ctx.status_tx))
                    .debug(format!("MPD connection {} idle timeout", self.id));
                Ok(Input::Closed)
            }
            Ok(Ok(input)) => Ok(input),
            Ok(Err(e)) => {
                // MPD answers an unreadable line with an ACK and closes.
                let _ = self.write(b"ACK [2@0] {} line too long\n").await;
                anyhow::bail!("{e}")
            }
        }
    }

    async fn run(&mut self) -> Result<()> {
        let greeting = format!("OK MPD {}\n", self.cfg.version);
        self.write(greeting.as_bytes()).await?;
        // Some(ok_mode) between command_list_begin and command_list_end.
        let mut list: Option<(bool, Vec<std::result::Result<Request, String>>)> = None;
        loop {
            let line = match self.next(Some(self.cfg.idle)).await? {
                Input::Closed => return Ok(()),
                Input::Command(command) => {
                    if let Peer::Close = self.command(command, None).await? {
                        return Ok(());
                    }
                    continue;
                }
                Input::Line(line) => line,
            };
            self.ctx
                .state
                .update_connection_stats(
                    self.ctx.server_id,
                    self.id,
                    Some(line.len() as u64 + 1),
                    None,
                    Some(1),
                    None,
                )
                .await;
            let text = String::from_utf8_lossy(&line).into_owned();
            let parsed = wire::parse_request(&text).map_err(|e| e.to_string());
            let word = parsed.as_ref().map(|r| r.command.as_str()).unwrap_or("");
            match (word, &mut list) {
                ("command_list_begin" | "command_list_ok_begin", None) => {
                    list = Some((word == "command_list_ok_begin", Vec::new()));
                }
                ("command_list_begin" | "command_list_ok_begin", Some(_)) => {
                    list = None;
                    self.write(format!("ACK [1@0] {{{word}}} nested command list\n").as_bytes())
                        .await?;
                }
                ("command_list_end", None) => {
                    self.write(b"ACK [1@0] {command_list_end} not in command list\n")
                        .await?;
                }
                ("command_list_end", Some(_)) => {
                    let Some((ok_mode, requests)) = list.take() else {
                        continue;
                    };
                    if !self.run_list(ok_mode, requests).await? {
                        return Ok(());
                    }
                }
                (_, Some((_, requests))) => {
                    if requests.len() >= wire::MAX_COMMAND_LIST {
                        // MPD's answer to an oversized list: refuse it and close.
                        self.write(
                            format!(
                                "ACK [2@{}] {{}} command list exceeds {} commands\n",
                                requests.len(),
                                wire::MAX_COMMAND_LIST
                            )
                            .as_bytes(),
                        )
                        .await?;
                        return Ok(());
                    }
                    requests.push(parsed);
                }
                (_, None) => {
                    let flow = match parsed {
                        Ok(request) => self.execute(&request, 0).await?,
                        Err(e) => {
                            self.refuse_parse(0, &e).await?;
                            Flow::Refused
                        }
                    };
                    match flow {
                        Flow::Close => return Ok(()),
                        Flow::Continue => self.write(b"OK\n").await?,
                        Flow::Refused => {}
                    }
                }
            }
        }
    }

    async fn refuse_parse(&mut self, index: usize, error: &str) -> Result<()> {
        let error = crate::utils::sanitize::line_field(error);
        self.write(format!("ACK [5@{index}] {{}} {error}\n").as_bytes())
            .await
    }

    /// Run a command list. `false` closes the connection.
    async fn run_list(
        &mut self,
        ok_mode: bool,
        requests: Vec<std::result::Result<Request, String>>,
    ) -> Result<bool> {
        for (index, request) in requests.iter().enumerate() {
            let flow = match request {
                Ok(request) if matches!(request.command.as_str(), "idle" | "noidle") => {
                    self.write(
                        format!(
                            "ACK [2@{index}] {{{}}} not allowed in a command list\n",
                            request.command
                        )
                        .as_bytes(),
                    )
                    .await?;
                    Flow::Refused
                }
                Ok(request) => self.execute(request, index).await?,
                Err(e) => {
                    self.refuse_parse(index, e).await?;
                    Flow::Refused
                }
            };
            match flow {
                Flow::Close => return Ok(false),
                Flow::Refused => return Ok(true),
                Flow::Continue if ok_mode => self.write(b"list_OK\n").await?,
                Flow::Continue => {}
            }
        }
        self.write(b"OK\n").await?;
        Ok(true)
    }

    /// Answer one command, writing its response lines (but not the closing `OK`).
    async fn execute(&mut self, request: &Request, index: usize) -> Result<Flow> {
        match request.command.as_str() {
            "ping" => Ok(Flow::Continue),
            "close" => Ok(Flow::Close),
            // Outside idle, noidle is ignored and answered with nothing at all.
            "noidle" => Ok(Flow::Refused),
            "idle" => self.idle(&request.args).await,
            _ => self.ask(request, index).await,
        }
    }

    /// Wait until `noidle` or an injected change, as MPD's idle does.
    async fn idle(&mut self, wanted: &[String]) -> Result<Flow> {
        for name in wanted {
            if !actions::SUBSYSTEMS.contains(&name.as_str()) {
                let name = crate::utils::sanitize::line_field(name);
                self.write(
                    format!("ACK [2@0] {{idle}} Unrecognized idle event: {name}\n").as_bytes(),
                )
                .await?;
                return Ok(Flow::Refused);
            }
        }
        loop {
            match self.next(None).await? {
                Input::Closed => return Ok(Flow::Close),
                Input::Line(line) => {
                    if wire::parse_request(&String::from_utf8_lossy(&line))
                        .is_ok_and(|r| r.command == "noidle")
                    {
                        return Ok(Flow::Continue);
                    }
                    // MPD's own answer to anything but noidle during idle: close.
                    self.outcome("idle", "peer_protocol_violation");
                    return Ok(Flow::Close);
                }
                Input::Command(command) => match self.command(command, Some(wanted)).await? {
                    Peer::Close => return Ok(Flow::Close),
                    // The change lines and their OK are written: idle is over.
                    Peer::Answered => return Ok(Flow::Refused),
                    Peer::Keep => {}
                },
            }
        }
    }

    /// Ask the handler about one command and write what it answers.
    async fn ask(&mut self, request: &Request, index: usize) -> Result<Flow> {
        let operation = request.command.clone();
        let event = Event::new(
            &actions::COMMAND_EVENT,
            json!({"command": request.command, "args": request.args, "list_index": index}),
        );
        let failed = |code: WireFailure| {
            format!("ACK [52@{index}] {{{}}} {}\n", request.command, code.text())
        };
        let result = match call_llm(
            &self.ctx.llm_client,
            &self.ctx.state,
            self.ctx.server_id,
            Some(self.id),
            &event,
            &actions::MpdProtocol,
        )
        .await
        {
            Ok(result) => result,
            Err(e) => {
                self.outcome(&operation, "fail_closed_llm_error");
                self.write(failed(WireFailure::classify(&e)).as_bytes())
                    .await?;
                return Ok(Flow::Refused);
            }
        };
        let mut found = None;
        let mut close = false;
        let mut duplicate = !result.failures.is_empty();
        let mut pending = result.protocol_results;
        while let Some(result) = pending.pop() {
            match result {
                ActionResult::Custom { name, data }
                    if name == "mpd_response" || name == "mpd_error" =>
                {
                    duplicate |= found.is_some();
                    found = Some((name, data));
                }
                ActionResult::CloseConnection => close = true,
                ActionResult::Multiple(items) => pending.extend(items),
                _ => {}
            }
        }
        if duplicate {
            self.outcome(&operation, "fail_closed_invalid_reply");
            self.write(failed(WireFailure::Unavailable).as_bytes())
                .await?;
            return Ok(Flow::Refused);
        }
        let Some((name, data)) = found else {
            if close {
                self.outcome(&operation, "model_close");
                return Ok(Flow::Close);
            }
            self.outcome(&operation, "model_silent");
            self.write(failed(WireFailure::Unavailable).as_bytes())
                .await?;
            return Ok(Flow::Refused);
        };
        let rendered = if name == "mpd_error" {
            render_error(&data, &request.command, index).map(|line| (line, Flow::Refused))
        } else {
            render_response(&data).map(|bytes| (bytes, Flow::Continue))
        };
        match rendered {
            Ok((bytes, flow)) => {
                self.outcome(
                    &operation,
                    if name == "mpd_error" {
                        "model_reject"
                    } else {
                        "model_answer"
                    },
                );
                self.write(&bytes).await?;
                Ok(if close { Flow::Close } else { flow })
            }
            Err(_) => {
                self.outcome(&operation, "fail_closed_invalid_reply");
                self.write(failed(WireFailure::Unavailable).as_bytes())
                    .await?;
                Ok(Flow::Refused)
            }
        }
    }

    /// An action sent to this connection from outside it (`send_to_peer`). `wanted` is the
    /// idle filter while the connection idles. `false` closes the connection.
    async fn command(&mut self, command: ClientCommand, wanted: Option<&[String]>) -> Result<Peer> {
        let action = command.action.clone();
        let mut next = Peer::Keep;
        let result = match actions::MpdProtocol.execute_action(action.clone()) {
            Err(e) => ClientSendOutcome::Rejected {
                error: e.to_string(),
            },
            Ok(ActionResult::CloseConnection) => {
                next = Peer::Close;
                ClientSendOutcome::Disconnected
            }
            Ok(ActionResult::Custom { name, data }) if name == "mpd_idle_changed" => match wanted {
                None => ClientSendOutcome::Rejected {
                    error: "the connection is not waiting in idle".into(),
                },
                Some(wanted) => {
                    let changed: Vec<String> = actions::subsystems(&data)
                        .unwrap_or_default()
                        .into_iter()
                        .filter(|s| wanted.is_empty() || wanted.contains(s))
                        .collect();
                    if changed.is_empty() {
                        ClientSendOutcome::Rejected {
                            error: format!("the connection idles only for {}", wanted.join(", ")),
                        }
                    } else {
                        let mut text: String =
                            changed.iter().map(|s| format!("changed: {s}\n")).collect();
                        text.push_str("OK\n");
                        self.write(text.as_bytes()).await?;
                        next = Peer::Answered;
                        ClientSendOutcome::Sent {
                            bytes_sent: text.len(),
                        }
                    }
                }
            },
            Ok(_) => ClientSendOutcome::Rejected {
                error: "an MPD connection accepts mpd_idle_changed or close_connection".into(),
            },
        };
        self.ctx
            .state
            .record_access_log(
                crate::state::AccessLogOwner::Server(self.ctx.server_id.as_u32()),
                "MPD",
                Some(self.id.as_u32()),
                "injected_action",
                action,
                vec![serde_json::to_value(&result).unwrap_or(Value::Null)],
            )
            .await;
        let _ = command.reply_tx.send(Ok(result));
        Ok(next)
    }
}

/// The lines of an `mpd_response`, without the closing `OK`.
pub fn render_response(data: &Value) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    for (key, value) in actions::response_fields(data)? {
        out.extend_from_slice(format!("{key}: {value}\n").as_bytes());
    }
    if let Some(binary) = actions::response_binary(data)? {
        out.extend_from_slice(format!("binary: {}\n", binary.len()).as_bytes());
        out.extend_from_slice(&binary);
        out.push(b'\n');
    }
    anyhow::ensure!(
        out.len() <= wire::MAX_RESPONSE_BYTES,
        "response exceeds {} bytes",
        wire::MAX_RESPONSE_BYTES
    );
    Ok(out)
}

/// The `ACK` line of an `mpd_error`.
pub fn render_error(data: &Value, command: &str, index: usize) -> Result<Vec<u8>> {
    let code = wire::ack_code(&data["code"])?;
    let message = actions::error_message(data)?;
    Ok(format!("ACK [{code}@{index}] {{{command}}} {message}\n").into_bytes())
}

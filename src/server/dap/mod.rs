//! Debug Adapter Protocol server (a debug adapter) over TCP.
//!
//! Rust owns the base protocol, sequence numbers, the correlation of every response with its
//! request, `initialize` and `disconnect`; the handler is the debuggee, answering everything
//! a debugger asks about a program that does not exist. See `AGENTS.md` beside this file.
pub mod actions;
pub mod convert;
pub mod wire;

use crate::llm::action_helper::call_llm;
use crate::llm::actions::protocol_trait::ActionResult;
use crate::logging::emit::Log;
use crate::protocol::{Event, EventType, SpawnContext};
use crate::server::connection::ConnectionId;
use crate::state::client_handles::{ClientCommand, ClientSendOutcome};
use crate::state::server::{ConnectionState, ConnectionStatus, ProtocolConnectionInfo};
use crate::utils::content_length::{FrameReader, WRITE_TIMEOUT};
use crate::utils::truncate_str;
use anyhow::{bail, Context, Result};
use convert::Breakpoint;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncWriteExt, WriteHalf};
use tokio::net::{TcpListener, TcpStream};
use wire::{error_id, Message, Sequence};

/// How long a connection may stay silent between messages. A debug session sits at a
/// breakpoint for as long as its user thinks, so this is an hour, not minutes.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(3600);
pub const MAX_IDLE_TIMEOUT_SECS: u64 = 7 * 24 * 3600;
/// Debuggers connected at once.
pub const MAX_CONNECTIONS: usize = 32;
pub const DEFAULT_INITIALIZED_EVENT: &str = "after_initialize";
/// Source files one session may hold breakpoints for, and breakpoints per file.
pub const MAX_SOURCES: usize = 64;
pub const MAX_BREAKPOINTS_PER_SOURCE: usize = 256;
/// The most of one text from the debugger (an expression, a path) an event carries.
pub const EVENT_TEXT_BYTES: usize = 4096;
/// Entries of a list from the debugger (program arguments, all breakpoints) an event carries.
pub const EVENT_ITEMS: usize = 200;
/// The capabilities that are not named `supports…`.
const OTHER_CAPABILITIES: [&str; 5] = [
    "exceptionBreakpointFilters",
    "completionTriggerCharacters",
    "additionalModuleColumns",
    "supportedChecksumAlgorithms",
    "breakpointModes",
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum InitializedEvent {
    AfterInitialize,
    AfterLaunch,
    Manual,
}

struct Config {
    idle: Duration,
    initialized: InitializedEvent,
    capabilities: Map<String, Value>,
}

fn config(ctx: &SpawnContext) -> Result<Config> {
    let params = ctx.startup_params.as_ref();
    let idle = params
        .map(|p| p.get_optional_u64("idle_timeout_secs"))
        .transpose()?
        .flatten()
        .unwrap_or(IDLE_TIMEOUT.as_secs());
    anyhow::ensure!(
        (1..=MAX_IDLE_TIMEOUT_SECS).contains(&idle),
        "idle_timeout_secs must be between 1 and {MAX_IDLE_TIMEOUT_SECS}"
    );
    let initialized = params
        .map(|p| p.get_optional_string("initialized_event"))
        .transpose()?
        .flatten();
    let initialized = match initialized.as_deref().unwrap_or(DEFAULT_INITIALIZED_EVENT) {
        "after_initialize" => InitializedEvent::AfterInitialize,
        "after_launch" => InitializedEvent::AfterLaunch,
        "manual" => InitializedEvent::Manual,
        _ => bail!("initialized_event must be after_initialize, after_launch or manual"),
    };
    let mut capabilities = Map::new();
    capabilities.insert("supportsConfigurationDoneRequest".into(), json!(true));
    if let Some(extra) = params
        .map(|p| p.get_optional_object("capabilities"))
        .transpose()?
        .flatten()
    {
        anyhow::ensure!(extra.len() <= 64, "capabilities has more than 64 entries");
        for (key, value) in extra {
            anyhow::ensure!(
                key.starts_with("supports") || OTHER_CAPABILITIES.contains(&key.as_str()),
                "capabilities.{} is not a DAP capability",
                crate::utils::sanitize::token(key, 64)
            );
            capabilities.insert(key.clone(), value.clone());
        }
        // Without it a debugger never sends configurationDone, which is when the program runs.
        capabilities.insert("supportsConfigurationDoneRequest".into(), json!(true));
    }
    Ok(Config {
        idle: Duration::from_secs(idle),
        initialized,
        capabilities,
    })
}

pub async fn spawn(ctx: SpawnContext) -> Result<SocketAddr> {
    let config = Arc::new(config(&ctx)?);
    let listener = TcpListener::bind(ctx.legacy_listen_addr()).await?;
    let addr = listener.local_addr()?;
    Log::new(Some(&ctx.status_tx)).info(format!("DAP listening on {addr}"));
    let state = ctx.state.clone();
    let server_id = ctx.server_id;
    let accept = tokio::spawn(async move {
        let limiter = crate::server::accept_bounded::ConnectionLimiter::new(MAX_CONNECTIONS);
        loop {
            let (socket, peer, permit) = match crate::server::accept_bounded::accept_bounded(
                &listener,
                &limiter,
                b"",
                "DAP",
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
            let config = config.clone();
            ctx.state
                .spawn_server_task(server_id, async move {
                    let _permit = permit;
                    if let Err(e) = connection(&child, config, id, socket).await {
                        Log::new(Some(&child.status_tx))
                            .warn(format!("DAP connection {id} ended: {e}"));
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

/// One line per decision: what was asked and which way it went.
fn outcome(ctx: &SpawnContext, id: ConnectionId, operation: &str, decision: &str) {
    let summary = format!("DAP connection {id} operation={operation} decision={decision}");
    let log = Log::new(Some(&ctx.status_tx));
    if decision.starts_with("fail_closed_") {
        log.error(summary);
    } else {
        log.info(summary);
    }
}

#[derive(PartialEq, Eq)]
enum Flow {
    Continue,
    Close,
}

/// Why the handler's answer to an event cannot be used.
enum Failure {
    /// The backend failed; the error is for the log only.
    Llm(anyhow::Error),
    /// The handler ran and its actions do not answer the event.
    Invalid,
}

/// What the handler decided for one event.
#[derive(Default)]
struct Decision {
    /// The action answering the request, when there is one.
    answer: Option<(String, Value)>,
    /// Event actions, in order.
    events: Vec<(String, Value)>,
}

/// How a request's successful response is built from the handler's answer.
enum Expect<'a> {
    /// `dap_ok`, or no answer action beside at least one event: the events say what
    /// happened, which is the success. The response carries this body.
    Ok(Value),
    /// The named result action, turned into the response body.
    Result(&'static str, &'a (dyn Fn(&Value) -> Result<Value> + Sync)),
    /// `dap_breakpoints_result`, or `dap_ok` to bind every requested breakpoint, in the
    /// source at this path.
    Breakpoints(&'a [Breakpoint], &'a str),
}

struct Session<'a> {
    ctx: &'a SpawnContext,
    config: Arc<Config>,
    id: ConnectionId,
    writer: WriteHalf<TcpStream>,
    sequence: Sequence,
    /// `initialize` has been answered.
    initialized: bool,
    /// The `initialized` event has been sent.
    announced: bool,
    /// The debugger's first column: 1 unless it said `columnsStartAt1: false`.
    first_column: i64,
    client_id: String,
    adapter_id: String,
    /// The breakpoints the debugger has set, by source path, with the ids they were given.
    breakpoints: BTreeMap<String, Vec<Breakpoint>>,
    next_breakpoint_id: i64,
    /// The thread and reason of the last `stopped` event sent; 0 and empty while the
    /// debuggee runs.
    stopped_thread: i64,
    stop_reason: String,
    /// The program the debugger launched or attached to.
    program: String,
}

async fn connection(
    ctx: &SpawnContext,
    config: Arc<Config>,
    id: ConnectionId,
    socket: TcpStream,
) -> Result<()> {
    let (reader, writer) = tokio::io::split(socket);
    let commands =
        crate::server::peer_support::register_peer_channel(&ctx.state, ctx.server_id, id.as_u32())
            .await;
    let mut session = Session {
        ctx,
        config,
        id,
        writer,
        sequence: Sequence::default(),
        initialized: false,
        announced: false,
        first_column: 1,
        client_id: String::new(),
        adapter_id: String::new(),
        breakpoints: BTreeMap::new(),
        next_breakpoint_id: 0,
        stopped_thread: 0,
        stop_reason: String::new(),
        program: String::new(),
    };
    let result = session
        .run(FrameReader::new(reader, wire::MAX_MESSAGE_BYTES), commands)
        .await;
    let _ = session.writer.shutdown().await;
    result
}

fn clip(v: &Value) -> &str {
    truncate_str(v.as_str().unwrap_or(""), EVENT_TEXT_BYTES)
}

impl Session<'_> {
    async fn send(&mut self, bytes: Vec<u8>) -> Result<usize> {
        tokio::time::timeout(WRITE_TIMEOUT, self.writer.write_all(&bytes))
            .await
            .context("DAP write deadline")??;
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
        Ok(bytes.len())
    }

    async fn run(
        &mut self,
        mut frames: FrameReader<tokio::io::ReadHalf<TcpStream>>,
        mut commands: tokio::sync::mpsc::Receiver<ClientCommand>,
    ) -> Result<()> {
        let mut commands_open = true;
        loop {
            // The reader keeps what it has read, so losing this race loses no bytes.
            let body = tokio::select! {
                frame = frames.next(Some(self.config.idle)) => match frame? {
                    Some(body) => body,
                    None => return Ok(()),
                },
                command = commands.recv(), if commands_open => {
                    match command {
                        Some(command) => {
                            if self.command(command).await? == Flow::Close {
                                return Ok(());
                            }
                        }
                        None => commands_open = false,
                    }
                    continue;
                }
            };
            self.ctx
                .state
                .update_connection_stats(
                    self.ctx.server_id,
                    self.id,
                    Some(body.len() as u64),
                    None,
                    Some(1),
                    None,
                )
                .await;
            match wire::parse(&body) {
                Ok(Message::Request {
                    seq,
                    command,
                    arguments,
                }) => {
                    if self.request(seq, &command, arguments).await? == Flow::Close {
                        return Ok(());
                    }
                }
                // This adapter sends no requests, and a debugger sends no events.
                Ok(_) => {}
                // There is no request to answer, so there is nothing to say but goodbye.
                Err(_) => {
                    outcome(self.ctx, self.id, "message", "protocol_refusal");
                    bail!("a message that is not a DAP request, response or event");
                }
            }
        }
    }

    fn fail(&mut self, seq: i64, command: &str, id: i64, text: &str) -> Vec<u8> {
        self.sequence.failure(seq, command, id, text, text)
    }

    async fn request(&mut self, seq: i64, command: &str, arguments: Value) -> Result<Flow> {
        let whole = |key: &str| convert::int(&arguments[key]);
        let reply = match command {
            "initialize" if !self.initialized => {
                self.initialized = true;
                self.client_id = clip(&arguments["clientID"]).to_string();
                self.adapter_id = clip(&arguments["adapterID"]).to_string();
                if arguments["columnsStartAt1"].as_bool() == Some(false) {
                    self.first_column = 0;
                }
                let id_for_state = self.id;
                let info = json!({"client": self.client_id, "adapter": self.adapter_id});
                self.ctx
                    .state
                    .with_server_mut(self.ctx.server_id, |server| {
                        if let Some(connection) = server.connections.get_mut(&id_for_state) {
                            connection.protocol_info = ProtocolConnectionInfo::new(info);
                        }
                    })
                    .await;
                let body = Value::Object(self.config.capabilities.clone());
                let mut reply = self.sequence.response(seq, command, body);
                if self.config.initialized == InitializedEvent::AfterInitialize {
                    self.announced = true;
                    reply.extend(self.sequence.event("initialized", Value::Null));
                }
                reply
            }
            "initialize" => self.fail(seq, command, error_id::SEQUENCE, "already initialized"),
            _ if !self.initialized => {
                self.fail(seq, command, error_id::SEQUENCE, "initialize first")
            }
            "disconnect" => {
                let reply = self.sequence.response(seq, command, Value::Null);
                self.send(reply).await?;
                return Ok(Flow::Close);
            }
            "launch" | "attach" => {
                let strings = |v: &Value| -> Vec<Value> {
                    v.as_array()
                        .into_iter()
                        .flatten()
                        .take(EVENT_ITEMS)
                        .filter_map(|a| {
                            a.as_str().map(|a| json!(truncate_str(a, EVENT_TEXT_BYTES)))
                        })
                        .collect()
                };
                self.program = clip(&arguments["program"]).to_string();
                let event = json!({
                    "request": command,
                    "program": self.program,
                    "args": strings(&arguments["args"]),
                    "cwd": clip(&arguments["cwd"]),
                    "stop_on_entry": arguments["stopOnEntry"].as_bool().unwrap_or(false),
                    "no_debug": arguments["noDebug"].as_bool().unwrap_or(false),
                    "client_id": self.client_id,
                    "adapter_id": self.adapter_id,
                });
                self.ask(
                    seq,
                    command,
                    &actions::LAUNCH_EVENT,
                    event,
                    Expect::Ok(Value::Null),
                )
                .await?;
                return Ok(Flow::Continue);
            }
            "setBreakpoints" => return self.set_breakpoints(seq, command, &arguments).await,
            // No exception filters are advertised, so there is nothing to set; a debugger
            // that sends the request anyway is told it worked.
            "setExceptionBreakpoints" => self.sequence.response(seq, command, Value::Null),
            "configurationDone" => {
                let event = json!({"breakpoints": self.all_breakpoints()});
                self.ask(
                    seq,
                    command,
                    &actions::CONFIGURATION_DONE_EVENT,
                    event,
                    Expect::Ok(Value::Null),
                )
                .await?;
                return Ok(Flow::Continue);
            }
            "threads" => {
                let event = json!({"stopped_thread_id": self.stopped_thread});
                self.ask(
                    seq,
                    command,
                    &actions::THREADS_EVENT,
                    event,
                    Expect::Result("dap_threads_result", &convert::threads),
                )
                .await?;
                return Ok(Flow::Continue);
            }
            "stackTrace" => match whole("threadId") {
                Some(thread) => {
                    let event = json!({
                        "thread_id": thread,
                        "start_frame": whole("startFrame").unwrap_or(0),
                        "levels": whole("levels").unwrap_or(0),
                        "stop_reason": self.stop_reason,
                        "program": self.program,
                        "breakpoints": self.all_breakpoints(),
                    });
                    let first_column = self.first_column;
                    let build = move |action: &Value| convert::stack_trace(action, first_column);
                    self.ask(
                        seq,
                        command,
                        &actions::STACK_TRACE_EVENT,
                        event,
                        Expect::Result("dap_stack_trace_result", &build),
                    )
                    .await?;
                    return Ok(Flow::Continue);
                }
                None => self.fail(seq, command, error_id::ARGUMENTS, "threadId is required"),
            },
            "scopes" => match whole("frameId") {
                Some(frame) => {
                    let event = json!({"frame_id": frame});
                    self.ask(
                        seq,
                        command,
                        &actions::SCOPES_EVENT,
                        event,
                        Expect::Result("dap_scopes_result", &convert::scopes),
                    )
                    .await?;
                    return Ok(Flow::Continue);
                }
                None => self.fail(seq, command, error_id::ARGUMENTS, "frameId is required"),
            },
            "variables" => match whole("variablesReference") {
                Some(reference) => {
                    let event = json!({
                        "variables_reference": reference,
                        "filter": clip(&arguments["filter"]),
                        "start": whole("start").unwrap_or(0),
                        "count": whole("count").unwrap_or(0),
                    });
                    self.ask(
                        seq,
                        command,
                        &actions::VARIABLES_EVENT,
                        event,
                        Expect::Result("dap_variables_result", &convert::variables),
                    )
                    .await?;
                    return Ok(Flow::Continue);
                }
                None => self.fail(
                    seq,
                    command,
                    error_id::ARGUMENTS,
                    "variablesReference is required",
                ),
            },
            "evaluate" => match arguments["expression"].as_str() {
                Some(expression) => {
                    let event = json!({
                        "expression": truncate_str(expression, EVENT_TEXT_BYTES),
                        "frame_id": whole("frameId").unwrap_or(0),
                        "context": clip(&arguments["context"]),
                    });
                    self.ask(
                        seq,
                        command,
                        &actions::EVALUATE_EVENT,
                        event,
                        Expect::Result("dap_evaluate_result", &convert::evaluate),
                    )
                    .await?;
                    return Ok(Flow::Continue);
                }
                None => self.fail(seq, command, error_id::ARGUMENTS, "expression is required"),
            },
            command if actions::EXECUTION_COMMANDS.contains(&command) => {
                let event = json!({
                    "command": command,
                    "thread_id": whole("threadId").unwrap_or(0),
                });
                let body = if command == "continue" {
                    json!({"allThreadsContinued": true})
                } else {
                    Value::Null
                };
                self.ask(
                    seq,
                    command,
                    &actions::EXECUTION_EVENT,
                    event,
                    Expect::Ok(body),
                )
                .await?;
                return Ok(Flow::Continue);
            }
            _ => {
                Log::new(Some(&self.ctx.status_tx)).debug(format!(
                    "DAP connection {} unsupported command {}",
                    self.id,
                    crate::utils::sanitize::token(command, 64)
                ));
                self.fail(seq, command, error_id::UNSUPPORTED, "unsupported command")
            }
        };
        self.send(reply).await?;
        Ok(Flow::Continue)
    }

    async fn set_breakpoints(
        &mut self,
        seq: i64,
        command: &str,
        arguments: &Value,
    ) -> Result<Flow> {
        let path = arguments["source"]["path"].as_str().unwrap_or("");
        // Newer debuggers send `breakpoints`; `lines` is the form it replaced.
        let wanted: Vec<&Value> = match arguments["breakpoints"].as_array() {
            Some(list) => list.iter().collect(),
            None => arguments["lines"]
                .as_array()
                .into_iter()
                .flatten()
                .collect(),
        };
        let lines: Option<Vec<i64>> = wanted
            .iter()
            .map(|b| convert::int(if b.is_object() { &b["line"] } else { b }))
            .collect();
        let refusal = match &lines {
            _ if path.is_empty() || path.len() > convert::MAX_NAME_BYTES => {
                Some("source.path is required")
            }
            None => Some("every breakpoint needs a line"),
            Some(lines) if lines.len() > MAX_BREAKPOINTS_PER_SOURCE => {
                Some("too many breakpoints for one source")
            }
            Some(_)
                if !self.breakpoints.contains_key(path)
                    && self.breakpoints.len() >= MAX_SOURCES =>
            {
                Some("breakpoints are set in too many sources")
            }
            Some(_) => None,
        };
        if let Some(text) = refusal {
            let reply = self.fail(seq, command, error_id::ARGUMENTS, text);
            self.send(reply).await?;
            return Ok(Flow::Continue);
        }
        let requested: Vec<Breakpoint> = lines
            .unwrap_or_default()
            .into_iter()
            .map(|line| {
                self.next_breakpoint_id += 1;
                Breakpoint {
                    id: self.next_breakpoint_id,
                    line,
                }
            })
            .collect();
        let shown: Vec<Value> = requested
            .iter()
            .zip(&wanted)
            .map(|(b, asked)| {
                json!({
                    "id": b.id,
                    "line": b.line,
                    "condition": clip(&asked["condition"]),
                    "hit_condition": clip(&asked["hitCondition"]),
                    "log_message": clip(&asked["logMessage"]),
                })
            })
            .collect();
        let event = json!({
            "source_path": path,
            "source_name": clip(&arguments["source"]["name"]),
            "lines": requested.iter().map(|b| b.line).collect::<Vec<_>>(),
            "breakpoints": shown,
        });
        let bound = self
            .ask(
                seq,
                command,
                &actions::SET_BREAKPOINTS_EVENT,
                event,
                Expect::Breakpoints(&requested, path),
            )
            .await?;
        // What the debugger was told is what the session remembers.
        if bound {
            if requested.is_empty() {
                self.breakpoints.remove(path);
            } else {
                self.breakpoints.insert(path.to_string(), requested);
            }
        }
        Ok(Flow::Continue)
    }

    /// Ask the handler and sort what it answered into the one answer and the events.
    async fn decide(&self, event: Event) -> Result<Decision, Failure> {
        let result = match call_llm(
            &self.ctx.llm_client,
            &self.ctx.state,
            self.ctx.server_id,
            Some(self.id),
            &event,
            &actions::DapProtocol,
        )
        .await
        {
            Ok(result) => result,
            Err(e) => {
                Log::new(Some(&self.ctx.status_tx)).debug(format!(
                    "DAP connection {} handler error on {}: {e:#}",
                    self.id,
                    event.id()
                ));
                return Err(Failure::Llm(e));
            }
        };
        if !result.failures.is_empty() {
            return Err(Failure::Invalid);
        }
        let mut decision = Decision::default();
        let mut pending: VecDeque<ActionResult> = result.protocol_results.into();
        while let Some(item) = pending.pop_front() {
            match item {
                ActionResult::Custom { name, data }
                    if convert::EVENT_ACTIONS.contains(&name.as_str()) =>
                {
                    decision.events.push((name, data))
                }
                ActionResult::Custom { name, data } if name.starts_with("dap_") => {
                    if decision.answer.replace((name, data)).is_some() {
                        return Err(Failure::Invalid);
                    }
                }
                ActionResult::Multiple(items) => {
                    for item in items.into_iter().rev() {
                        pending.push_front(item);
                    }
                }
                _ => {}
            }
        }
        Ok(decision)
    }

    /// One request the handler answers: raise its event, send the response, then the events
    /// the handler raised. True when the response was a success.
    async fn ask(
        &mut self,
        seq: i64,
        command: &str,
        event_type: &'static EventType,
        data: Value,
        expect: Expect<'_>,
    ) -> Result<bool> {
        use crate::utils::WireFailure;
        let decision = match self.decide(Event::new(event_type, data)).await {
            Ok(decision) => decision,
            Err(Failure::Llm(e)) => {
                outcome(self.ctx, self.id, command, "fail_closed_llm_error");
                let category = WireFailure::classify(&e);
                let id = if category.is_overloaded() {
                    error_id::OVERLOADED
                } else {
                    error_id::UNAVAILABLE
                };
                let reply = self.fail(seq, command, id, category.text());
                self.send(reply).await?;
                return Ok(false);
            }
            Err(Failure::Invalid) => {
                outcome(self.ctx, self.id, command, "fail_closed_invalid_reply");
                let text = WireFailure::Unavailable.text();
                let reply = self.fail(seq, command, error_id::UNAVAILABLE, text);
                self.send(reply).await?;
                return Ok(false);
            }
        };
        // Check every event before anything is written: a response followed by half of
        // what the handler said happened would leave the debugger with a wrong picture.
        let events: Option<Vec<(&'static str, Value)>> = decision
            .events
            .iter()
            .map(|(name, action)| convert::event(name, action).ok())
            .collect();
        let body: Result<Option<Value>, String> = match (&decision.answer, &expect) {
            (Some((name, action)), _) if name == "dap_error" => match convert::error(action) {
                Ok(message) => Err(message),
                Err(_) => Ok(None),
            },
            (Some((name, _)), Expect::Ok(body)) if name == "dap_ok" => Ok(Some(body.clone())),
            (None, Expect::Ok(body)) if !decision.events.is_empty() => Ok(Some(body.clone())),
            (Some((name, action)), Expect::Result(wanted, build)) if name.as_str() == *wanted => {
                Ok(build(action).ok())
            }
            (Some((name, _)), Expect::Breakpoints(requested, path)) if name == "dap_ok" => {
                Ok(convert::breakpoints(None, requested, path).ok())
            }
            (Some((name, action)), Expect::Breakpoints(requested, path))
                if name == "dap_breakpoints_result" =>
            {
                Ok(convert::breakpoints(Some(action), requested, path).ok())
            }
            (None, _) => {
                outcome(self.ctx, self.id, command, "model_silent");
                let text = WireFailure::Unavailable.text();
                let reply = self.fail(seq, command, error_id::UNAVAILABLE, text);
                self.send(reply).await?;
                return Ok(false);
            }
            _ => Ok(None),
        };
        let (Some(events), Ok(Some(_)) | Err(_)) = (events, &body) else {
            outcome(self.ctx, self.id, command, "fail_closed_invalid_reply");
            let text = WireFailure::Unavailable.text();
            let reply = self.fail(seq, command, error_id::UNAVAILABLE, text);
            self.send(reply).await?;
            return Ok(false);
        };
        let succeeded = body.is_ok();
        let mut reply = match body {
            Ok(body) => {
                outcome(self.ctx, self.id, command, "model_answer");
                self.sequence
                    .response(seq, command, body.unwrap_or(Value::Null))
            }
            Err(message) => {
                outcome(self.ctx, self.id, command, "model_reject");
                self.fail(seq, command, error_id::REFUSED, &message)
            }
        };
        if succeeded {
            if matches!(command, "launch" | "attach")
                && self.config.initialized == InitializedEvent::AfterLaunch
                && !self.announced
            {
                self.announced = true;
                reply.extend(self.sequence.event("initialized", Value::Null));
            }
            if matches!(command, "continue" | "next" | "stepIn" | "stepOut") {
                self.stopped_thread = 0;
                self.stop_reason.clear();
            }
        }
        for (name, body) in events {
            reply.extend(self.raise(name, body));
        }
        self.send(reply).await?;
        Ok(succeeded)
    }

    /// Every breakpoint now set, for an event.
    fn all_breakpoints(&self) -> Vec<Value> {
        self.breakpoints
            .iter()
            .flat_map(|(path, list)| {
                list.iter()
                    .map(move |b| json!({"id": b.id, "source_path": path, "line": b.line}))
            })
            .take(EVENT_ITEMS)
            .collect()
    }

    /// Frame one event and note what it says about the debuggee.
    fn raise(&mut self, name: &'static str, body: Value) -> Vec<u8> {
        match name {
            "stopped" => {
                self.stopped_thread = body["threadId"].as_i64().unwrap_or(0);
                self.stop_reason = body["reason"].as_str().unwrap_or_default().to_string();
            }
            "continued" | "terminated" | "exited" => {
                self.stopped_thread = 0;
                self.stop_reason.clear();
            }
            "initialized" => self.announced = true,
            _ => {}
        }
        self.sequence.event(name, body)
    }

    /// An action sent to this connection from outside it: an event raised by the operator
    /// (the dashboard's `[ message ]`, MCP `send_to_peer`), or `close_connection`.
    async fn command(&mut self, command: ClientCommand) -> Result<Flow> {
        let action = command.action.clone();
        let name = action["type"].as_str().unwrap_or_default().to_string();
        let mut flow = Flow::Continue;
        let result = if name == "close_connection" {
            flow = Flow::Close;
            ClientSendOutcome::Disconnected
        } else if !convert::EVENT_ACTIONS.contains(&name.as_str()) {
            ClientSendOutcome::Rejected {
                error: format!(
                    "a DAP connection accepts {} or close_connection",
                    convert::EVENT_ACTIONS.join(", ")
                ),
            }
        } else if !self.initialized {
            ClientSendOutcome::Rejected {
                error: "the debugger has not initialized".into(),
            }
        } else {
            match convert::event(&name, &action) {
                Ok((event, body)) => {
                    let bytes = self.raise(event, body);
                    ClientSendOutcome::Sent {
                        bytes_sent: self.send(bytes).await?,
                    }
                }
                Err(e) => ClientSendOutcome::Rejected {
                    error: e.to_string(),
                },
            }
        };
        self.ctx
            .state
            .record_access_log(
                crate::state::AccessLogOwner::Server(self.ctx.server_id.as_u32()),
                "DAP",
                Some(self.id.as_u32()),
                "injected_action",
                action,
                vec![serde_json::to_value(&result).unwrap_or(Value::Null)],
            )
            .await;
        let _ = command.reply_tx.send(Ok(result));
        Ok(flow)
    }
}

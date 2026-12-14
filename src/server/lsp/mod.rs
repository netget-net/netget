//! Language Server Protocol 3.17 server over TCP.
//!
//! Rust owns the base protocol, JSON-RPC ids, the lifecycle (`initialize`, `initialized`,
//! `shutdown`, `exit`) and document sync; the handler answers each language feature and
//! supplies the diagnostics. See `AGENTS.md` beside this file.
pub mod actions;
pub mod convert;
pub mod documents;
pub mod wire;

use crate::llm::action_helper::call_llm;
use crate::llm::actions::protocol_trait::ActionResult;
use crate::logging::emit::Log;
use crate::protocol::{Event, SpawnContext};
use crate::server::connection::ConnectionId;
use crate::state::client_handles::{ClientCommand, ClientSendOutcome};
use crate::state::server::{ConnectionState, ConnectionStatus, ProtocolConnectionInfo};
use crate::utils::content_length::{FrameError, FrameReader, WRITE_TIMEOUT};
use crate::utils::task_guard::AbortOnDrop;
use crate::utils::truncate_str;
use actions::Kind;
use anyhow::{bail, Context, Result};
use convert::Target;
use documents::{utf16_to_byte, word_at, Document, Documents};
use serde_json::{json, Map, Value};
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, OwnedSemaphorePermit, Semaphore};
use wire::{code, Malformed, Message};

/// How long a connection may stay silent while the server owes it nothing. Editors keep a
/// language server open for as long as a project is, so this is an hour, not minutes.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(3600);
pub const MAX_IDLE_TIMEOUT_SECS: u64 = 7 * 24 * 3600;
/// Editors connected at once. Each may hold a document cache, so this is far below the
/// generic cap.
pub const MAX_CONNECTIONS: usize = 16;
pub const DEFAULT_MAX_DOCUMENT_BYTES: usize = 1024 * 1024;
pub const DEFAULT_MAX_OPEN_DOCUMENTS: usize = 64;
pub const MAX_OPEN_DOCUMENTS_LIMIT: usize = 1024;
pub const DEFAULT_ASK_ON_INITIALIZE: bool = false;
pub const DEFAULT_SERVER_NAME: &str = "netget-lsp";
/// Messages read ahead of the one being answered, by count and by the bytes they arrived as.
pub const QUEUE_MESSAGES: usize = 64;
pub const QUEUE_BYTES: usize = 2 * wire::MAX_MESSAGE_BYTES;
/// Lines shown either side of the cursor in an event's `context`.
pub const CONTEXT_LINES: u32 = 3;
/// The most of one line an event carries.
pub const EVENT_LINE_BYTES: usize = 512;
/// The most of a document's text an event carries.
pub const EVENT_TEXT_BYTES: usize = 16 * 1024;

struct Config {
    idle: Duration,
    features: Vec<String>,
    triggers: Vec<String>,
    ask_on_initialize: bool,
    server_name: String,
    max_document_bytes: usize,
    max_open_documents: usize,
}

fn config(ctx: &SpawnContext) -> Result<Config> {
    let params = ctx.startup_params.as_ref();
    let bounded = |key: &str, default: u64, max: u64| -> Result<u64> {
        let value = params
            .map(|p| p.get_optional_u64(key))
            .transpose()?
            .flatten()
            .unwrap_or(default);
        anyhow::ensure!(
            (1..=max).contains(&value),
            "{key} must be between 1 and {max}"
        );
        Ok(value)
    };
    let features = match params
        .map(|p| p.get_optional_array("features"))
        .transpose()?
        .flatten()
    {
        Some(values) => convert::feature_list(values)?,
        None => actions::FEATURES.iter().map(|f| f.to_string()).collect(),
    };
    let triggers = match params
        .map(|p| p.get_optional_array("completion_trigger_characters"))
        .transpose()?
        .flatten()
    {
        Some(values) => convert::trigger_list(values)?,
        None => Vec::new(),
    };
    let server_name = params
        .map(|p| p.get_optional_string("server_name"))
        .transpose()?
        .flatten()
        .unwrap_or_else(|| DEFAULT_SERVER_NAME.to_string());
    anyhow::ensure!(
        !server_name.is_empty()
            && server_name.len() <= 128
            && !crate::utils::sanitize::has_controls(&server_name),
        "server_name must be 1 to 128 bytes with no control characters"
    );
    Ok(Config {
        idle: Duration::from_secs(bounded(
            "idle_timeout_secs",
            IDLE_TIMEOUT.as_secs(),
            MAX_IDLE_TIMEOUT_SECS,
        )?),
        features,
        triggers,
        ask_on_initialize: params
            .map(|p| p.get_optional_bool("ask_on_initialize"))
            .transpose()?
            .flatten()
            .unwrap_or(DEFAULT_ASK_ON_INITIALIZE),
        server_name,
        max_document_bytes: bounded(
            "max_document_bytes",
            DEFAULT_MAX_DOCUMENT_BYTES as u64,
            DEFAULT_MAX_DOCUMENT_BYTES as u64,
        )? as usize,
        max_open_documents: bounded(
            "max_open_documents",
            DEFAULT_MAX_OPEN_DOCUMENTS as u64,
            MAX_OPEN_DOCUMENTS_LIMIT as u64,
        )? as usize,
    })
}

pub async fn spawn(ctx: SpawnContext) -> Result<SocketAddr> {
    let config = Arc::new(config(&ctx)?);
    let listener = TcpListener::bind(ctx.legacy_listen_addr()).await?;
    let addr = listener.local_addr()?;
    Log::new(Some(&ctx.status_tx)).info(format!("LSP listening on {addr}"));
    let state = ctx.state.clone();
    let server_id = ctx.server_id;
    let accept = tokio::spawn(async move {
        let limiter = crate::server::accept_bounded::ConnectionLimiter::new(MAX_CONNECTIONS);
        loop {
            let (socket, peer, permit) = match crate::server::accept_bounded::accept_bounded(
                &listener,
                &limiter,
                b"",
                "LSP",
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
                            .warn(format!("LSP connection {id} ended: {e}"));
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
    let summary = format!("LSP connection {id} operation={operation} decision={decision}");
    let log = Log::new(Some(&ctx.status_tx));
    if decision.starts_with("fail_closed_") {
        log.error(summary);
    } else {
        log.info(summary);
    }
}

/// What the reader hands the session.
enum Incoming {
    /// One message, holding its share of the read-ahead budget until it is answered.
    Message(Result<Message, Malformed>, usize, OwnedSemaphorePermit),
    /// The stream ended: cleanly, or with the error that ended it.
    End(Option<FrameError>),
}

/// Read messages ahead of the session, within [`QUEUE_MESSAGES`] and [`QUEUE_BYTES`], so a
/// cancellation or a newer change can be seen while an earlier message is still being
/// answered. Past either bound it stops reading and TCP holds the editor back.
async fn read_ahead(reader: ReadHalf<TcpStream>, queue: mpsc::Sender<Incoming>) {
    let budget = Arc::new(Semaphore::new(QUEUE_BYTES));
    let mut frames = FrameReader::new(reader, wire::MAX_MESSAGE_BYTES);
    loop {
        let item = match frames.next(None).await {
            Ok(Some(body)) => {
                let weight = body.len().clamp(1, QUEUE_BYTES) as u32;
                let Ok(permit) = budget.clone().acquire_many_owned(weight).await else {
                    return;
                };
                Incoming::Message(wire::parse(&body), body.len(), permit)
            }
            Ok(None) => Incoming::End(None),
            Err(e) => Incoming::End(Some(e)),
        };
        let last = matches!(item, Incoming::End(_));
        if queue.send(item).await.is_err() || last {
            return;
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    /// Nothing but `initialize` is accepted.
    Fresh,
    Ready,
    /// `shutdown` was answered; only `exit` is expected.
    ShutDown,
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
    /// The action answering a request, when there is one.
    answer: Option<(String, Value)>,
    /// `lsp_publish_diagnostics` and `lsp_show_message` actions, in order.
    pushes: Vec<(String, Value)>,
}

struct Session<'a> {
    ctx: &'a SpawnContext,
    config: Arc<Config>,
    id: ConnectionId,
    writer: WriteHalf<TcpStream>,
    documents: Documents,
    stage: Stage,
    features: Vec<String>,
    triggers: Vec<String>,
    server_name: String,
    server_version: String,
}

async fn connection(
    ctx: &SpawnContext,
    config: Arc<Config>,
    id: ConnectionId,
    socket: TcpStream,
) -> Result<()> {
    let (reader, writer) = tokio::io::split(socket);
    let (queue_tx, queue_rx) = mpsc::channel(QUEUE_MESSAGES);
    // Held here so the reader, and with it the read half, ends when this task does.
    let _reader = AbortOnDrop(tokio::spawn(read_ahead(reader, queue_tx)));
    let commands =
        crate::server::peer_support::register_peer_channel(&ctx.state, ctx.server_id, id.as_u32())
            .await;
    let mut session = Session {
        ctx,
        documents: Documents::new(config.max_document_bytes, config.max_open_documents),
        features: config.features.clone(),
        triggers: config.triggers.clone(),
        server_name: config.server_name.clone(),
        server_version: env!("CARGO_PKG_VERSION").to_string(),
        config,
        id,
        writer,
        stage: Stage::Fresh,
    };
    let result = session.run(queue_rx, commands).await;
    let _ = session.writer.shutdown().await;
    result
}

/// Whether a `$/cancelRequest` for `id` is waiting behind the request itself.
fn cancelled(ahead: &VecDeque<Incoming>, id: &Value) -> bool {
    ahead.iter().any(|item| {
        matches!(item, Incoming::Message(Ok(Message::Notification { method, params }), _, _)
            if method == "$/cancelRequest" && params.get("id") == Some(id))
    })
}

/// Whether a later change to (or the closing of) `uri` is already waiting, which makes
/// diagnostics for the text as it is now out of date before they could be published.
fn superseded(ahead: &VecDeque<Incoming>, uri: &str) -> bool {
    ahead.iter().any(|item| {
        matches!(item, Incoming::Message(Ok(Message::Notification { method, params }), _, _)
            if matches!(method.as_str(), "textDocument/didChange" | "textDocument/didClose" | "textDocument/didOpen")
                && params["textDocument"]["uri"].as_str() == Some(uri))
    })
}

fn clip(text: &str, max: usize) -> &str {
    truncate_str(text, max)
}

/// The fields every event about a document carries.
fn document_fields(uri: &str, document: Option<&Document>) -> Map<String, Value> {
    let mut fields = Map::new();
    fields.insert("uri".into(), json!(uri));
    fields.insert(
        "language_id".into(),
        json!(document.map_or("", |d| d.language_id.as_str())),
    );
    fields.insert("document_known".into(), json!(document.is_some()));
    fields
}

/// The fields of an event about a position: the line, the word and the lines around it.
fn position_fields(
    uri: &str,
    document: Option<&Document>,
    line: u32,
    character: u32,
) -> Map<String, Value> {
    let mut fields = document_fields(uri, document);
    let text = document.and_then(|d| d.line(line)).unwrap_or("");
    let context: Vec<Value> = document
        .map(|d| {
            d.lines(
                line.saturating_sub(CONTEXT_LINES),
                line.saturating_add(CONTEXT_LINES),
            )
        })
        .unwrap_or_default()
        .into_iter()
        .map(|(n, text)| json!({"line": n, "text": clip(text, EVENT_LINE_BYTES)}))
        .collect();
    fields.insert("line".into(), json!(line));
    fields.insert("character".into(), json!(character));
    fields.insert("line_text".into(), json!(clip(text, EVENT_LINE_BYTES)));
    fields.insert(
        "word".into(),
        json!(clip(word_at(text, character), EVENT_LINE_BYTES)),
    );
    fields.insert("context".into(), Value::Array(context));
    fields
}

/// The fields of an event about a whole document.
fn text_fields(uri: &str, document: Option<&Document>) -> Map<String, Value> {
    let mut fields = document_fields(uri, document);
    let text = document.map_or("", |d| d.text.as_str());
    let shown = clip(text, EVENT_TEXT_BYTES);
    fields.insert("version".into(), json!(document.map_or(0, |d| d.version)));
    fields.insert(
        "line_count".into(),
        json!(document.map_or(0, Document::line_count)),
    );
    fields.insert("text".into(), json!(shown));
    fields.insert("truncated".into(), json!(shown.len() < text.len()));
    fields
}

/// One diagnostic from a code action request, flattened for the event.
fn diagnostic_field(diagnostic: &Value) -> Option<Value> {
    let (line, character, end_line, end_character) = wire::range_corners(diagnostic.get("range")?)?;
    let severity = match diagnostic["severity"].as_u64() {
        Some(2) => "warning",
        Some(3) => "information",
        Some(4) => "hint",
        _ => "error",
    };
    let code = match &diagnostic["code"] {
        Value::String(s) => clip(s, 128).to_string(),
        Value::Number(n) => n.to_string(),
        _ => String::new(),
    };
    Some(json!({
        "line": line,
        "character": character,
        "end_line": end_line,
        "end_character": end_character,
        "severity": severity,
        "message": clip(diagnostic["message"].as_str().unwrap_or(""), EVENT_LINE_BYTES),
        "code": code,
        "source": clip(diagnostic["source"].as_str().unwrap_or(""), 128),
    }))
}

impl Session<'_> {
    fn has(&self, feature: &str) -> bool {
        self.features.iter().any(|f| f == feature)
    }

    async fn send(&mut self, bytes: Vec<u8>) -> Result<usize> {
        tokio::time::timeout(WRITE_TIMEOUT, self.writer.write_all(&bytes))
            .await
            .context("LSP write deadline")??;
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
        mut queue: mpsc::Receiver<Incoming>,
        mut commands: mpsc::Receiver<ClientCommand>,
    ) -> Result<()> {
        let mut ahead: VecDeque<Incoming> = VecDeque::new();
        let mut commands_open = true;
        loop {
            // An operator's send does not wait behind the editor's backlog.
            while let Ok(command) = commands.try_recv() {
                if self.command(command).await? == Flow::Close {
                    return Ok(());
                }
            }
            while ahead.len() < QUEUE_MESSAGES {
                match queue.try_recv() {
                    Ok(item) => ahead.push_back(item),
                    Err(_) => break,
                }
            }
            let next = match ahead.pop_front() {
                Some(item) => item,
                // Nothing is waiting and nothing is owed: this is the only place the
                // connection can be idle.
                None => tokio::select! {
                    item = queue.recv() => match item {
                        Some(item) => item,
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
                    _ = tokio::time::sleep(self.config.idle) => {
                        bail!("idle for {}s", self.config.idle.as_secs());
                    }
                },
            };
            let (message, bytes, _permit) = match next {
                Incoming::End(None) => return Ok(()),
                Incoming::End(Some(error)) => return self.refuse_stream(error).await,
                Incoming::Message(message, bytes, permit) => (message, bytes, permit),
            };
            self.ctx
                .state
                .update_connection_stats(
                    self.ctx.server_id,
                    self.id,
                    Some(bytes as u64),
                    None,
                    Some(1),
                    None,
                )
                .await;
            let flow = match message {
                Ok(message) => self.message(message, &ahead).await?,
                Err(Malformed::Parse) => {
                    outcome(self.ctx, self.id, "message", "protocol_refusal");
                    self.send(wire::error(
                        &Value::Null,
                        code::PARSE_ERROR,
                        "Parse error",
                        None,
                    ))
                    .await?;
                    Flow::Continue
                }
                Err(Malformed::Invalid(id)) => {
                    outcome(self.ctx, self.id, "message", "protocol_refusal");
                    self.send(wire::error(
                        &id,
                        code::INVALID_REQUEST,
                        "Invalid Request",
                        None,
                    ))
                    .await?;
                    Flow::Continue
                }
            };
            if flow == Flow::Close {
                return Ok(());
            }
        }
    }

    /// The stream cannot be read further. A message refused for its size or its header is
    /// told so before the connection closes; a stream that simply broke is not.
    async fn refuse_stream(&mut self, error: FrameError) -> Result<()> {
        let text = match &error {
            FrameError::BodyTooLarge { .. } => Some("message too large"),
            FrameError::HeaderTooLarge | FrameError::BadHeader(_) => Some("malformed header"),
            _ => None,
        };
        if let Some(text) = text {
            outcome(self.ctx, self.id, "frame", "protocol_refusal");
            self.send(wire::error(&Value::Null, code::INVALID_REQUEST, text, None))
                .await?;
        }
        Err(error.into())
    }

    async fn message(&mut self, message: Message, ahead: &VecDeque<Incoming>) -> Result<Flow> {
        match message {
            Message::Request { id, method, params } => {
                self.request(id, &method, params, ahead).await?;
                Ok(Flow::Continue)
            }
            Message::Notification { method, params } => {
                self.notification(&method, params, ahead).await
            }
            // This server sends no requests, so no response is owed to it.
            Message::Response { .. } => Ok(Flow::Continue),
        }
    }

    async fn request(
        &mut self,
        id: Value,
        method: &str,
        params: Value,
        ahead: &VecDeque<Incoming>,
    ) -> Result<()> {
        let refuse = |code: i64, text: &'static str| wire::error(&id, code, text, None);
        let reply = match (self.stage, method) {
            (Stage::Fresh, "initialize") => return self.initialize(id, params).await,
            (Stage::Fresh, _) => refuse(code::SERVER_NOT_INITIALIZED, "Server not initialized"),
            (Stage::ShutDown, _) => refuse(code::INVALID_REQUEST, "Server is shut down"),
            (Stage::Ready, "initialize") => refuse(code::INVALID_REQUEST, "Already initialized"),
            (Stage::Ready, "shutdown") => {
                self.stage = Stage::ShutDown;
                wire::response(&id, Value::Null)
            }
            (Stage::Ready, _) => {
                match Kind::from_method(method).filter(|kind| self.has(kind.feature())) {
                    Some(kind) if cancelled(ahead, &id) => {
                        outcome(self.ctx, self.id, kind.method(), "client_cancelled");
                        refuse(code::REQUEST_CANCELLED, "Request cancelled")
                    }
                    Some(kind) => return self.feature(kind, id, params).await,
                    None => {
                        Log::new(Some(&self.ctx.status_tx)).debug(format!(
                            "LSP connection {} unsupported request {}",
                            self.id,
                            crate::utils::sanitize::token(method, 64)
                        ));
                        refuse(code::METHOD_NOT_FOUND, "Method not found")
                    }
                }
            }
        };
        self.send(reply).await?;
        Ok(())
    }

    async fn notification(
        &mut self,
        method: &str,
        params: Value,
        ahead: &VecDeque<Incoming>,
    ) -> Result<Flow> {
        if method == "exit" {
            return Ok(Flow::Close);
        }
        // Before initialize and after shutdown every other notification is dropped.
        if self.stage != Stage::Ready {
            return Ok(Flow::Continue);
        }
        let Some(uri) = params["textDocument"]["uri"].as_str() else {
            return Ok(Flow::Continue);
        };
        let version = params["textDocument"]["version"].as_i64().unwrap_or(0);
        let synced = match method {
            "textDocument/didOpen" => Some((
                "opened",
                self.documents.open(
                    uri,
                    params["textDocument"]["languageId"].as_str().unwrap_or(""),
                    version,
                    params["textDocument"]["text"].as_str().unwrap_or(""),
                ),
            )),
            "textDocument/didChange" => Some((
                "changed",
                match params["contentChanges"].as_array() {
                    Some(changes) => self.documents.change(uri, version, changes),
                    None => {
                        self.documents.close(uri);
                        Err(documents::Refusal::BadChange)
                    }
                },
            )),
            "textDocument/didClose" => {
                self.documents.close(uri);
                None
            }
            _ => None,
        };
        let Some((reason, held)) = synced else {
            return Ok(Flow::Continue);
        };
        // A change to a document that was never held is the same refusal again, once per
        // keystroke; the open that refused it already said why.
        if let Some(refusal) = held.err().filter(|r| *r != documents::Refusal::NotOpen) {
            Log::new(Some(&self.ctx.status_tx)).warn(format!(
                "LSP connection {} holds no text for {}: {}",
                self.id,
                crate::utils::sanitize::token(uri, 200),
                refusal.describe()
            ));
        }
        if uri.len() > documents::MAX_URI_BYTES || !self.has("diagnostics") {
            return Ok(Flow::Continue);
        }
        if superseded(ahead, uri) {
            Log::new(Some(&self.ctx.status_tx)).debug(format!(
                "LSP connection {} skips diagnostics for a version already replaced",
                self.id
            ));
            return Ok(Flow::Continue);
        }
        let mut fields = text_fields(uri, self.documents.get(uri));
        fields.insert("reason".into(), json!(reason));
        let event = Event::new(&actions::DIAGNOSTICS_EVENT, Value::Object(fields));
        match self.decide(event).await {
            Ok(Decision {
                answer: None,
                pushes,
            }) => {
                let decision = if pushes.is_empty() {
                    "model_silent"
                } else {
                    "model_answer"
                };
                if self.push(pushes, Some(uri)).await? {
                    outcome(self.ctx, self.id, "diagnostics", decision);
                } else {
                    outcome(
                        self.ctx,
                        self.id,
                        "diagnostics",
                        "fail_closed_invalid_reply",
                    );
                }
            }
            // A notification has no reply to carry a failure; the log is where it shows.
            Ok(_) | Err(Failure::Invalid) => outcome(
                self.ctx,
                self.id,
                "diagnostics",
                "fail_closed_invalid_reply",
            ),
            Err(Failure::Llm(_)) => {
                outcome(self.ctx, self.id, "diagnostics", "fail_closed_llm_error")
            }
        }
        Ok(Flow::Continue)
    }

    /// Ask the handler and sort what it answered into the one answer and the pushes.
    async fn decide(&self, event: Event) -> Result<Decision, Failure> {
        let result = match call_llm(
            &self.ctx.llm_client,
            &self.ctx.state,
            self.ctx.server_id,
            Some(self.id),
            &event,
            &actions::LspProtocol,
        )
        .await
        {
            Ok(result) => result,
            Err(e) => {
                Log::new(Some(&self.ctx.status_tx)).debug(format!(
                    "LSP connection {} handler error on {}: {e:#}",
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
                    if matches!(
                        name.as_str(),
                        "lsp_publish_diagnostics" | "lsp_show_message"
                    ) =>
                {
                    decision.pushes.push((name, data))
                }
                ActionResult::Custom { name, data } if name.starts_with("lsp_") => {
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

    /// The reply to a request the handler could not answer: a category, never the error.
    fn failed(&self, id: &Value, operation: &str, failure: Failure) -> Vec<u8> {
        use crate::utils::WireFailure;
        match failure {
            Failure::Llm(e) => {
                outcome(self.ctx, self.id, operation, "fail_closed_llm_error");
                let category = WireFailure::classify(&e);
                if category.is_overloaded() {
                    wire::error(
                        id,
                        code::REQUEST_FAILED,
                        category.text(),
                        Some(json!({"retry": true})),
                    )
                } else {
                    wire::error(id, code::INTERNAL_ERROR, category.text(), None)
                }
            }
            Failure::Invalid => {
                outcome(self.ctx, self.id, operation, "fail_closed_invalid_reply");
                wire::error(
                    id,
                    code::INTERNAL_ERROR,
                    WireFailure::Unavailable.text(),
                    None,
                )
            }
        }
    }

    /// Send the handler's notifications. `uri` is the document of the event they answer.
    /// False when one of them could not be built; the ones before it were sent.
    async fn push(&mut self, pushes: Vec<(String, Value)>, uri: Option<&str>) -> Result<bool> {
        for (name, action) in pushes {
            let Some(bytes) = self.notification_for(&name, &action, uri) else {
                return Ok(false);
            };
            self.send(bytes).await?;
        }
        Ok(true)
    }

    fn notification_for(&self, name: &str, action: &Value, uri: Option<&str>) -> Option<Vec<u8>> {
        let bytes = if name == "lsp_show_message" {
            wire::notification("window/showMessage", convert::show_message(action).ok()?)
        } else {
            let target = Target::new(uri, uri.and_then(|uri| self.documents.get(uri)));
            let (about, diagnostics) =
                convert::diagnostics(action, &target, &self.server_name).ok()?;
            let mut params = json!({"uri": about, "diagnostics": diagnostics});
            // The version says which text the diagnostics were computed for.
            if let Some(document) = self
                .documents
                .get(&about)
                .filter(|_| uri == Some(about.as_str()))
            {
                params["version"] = json!(document.version);
            }
            wire::notification("textDocument/publishDiagnostics", params)
        };
        (bytes.len() <= wire::MAX_MESSAGE_BYTES).then_some(bytes)
    }

    async fn initialize(&mut self, id: Value, params: Value) -> Result<()> {
        let field = |v: &Value| clip(v.as_str().unwrap_or(""), 256).to_string();
        let client = field(&params["clientInfo"]["name"]);
        if self.config.ask_on_initialize {
            let event = Event::new(
                &actions::INITIALIZE_EVENT,
                json!({
                    "client_name": client,
                    "client_version": field(&params["clientInfo"]["version"]),
                    "root_uri": field(&params["rootUri"]),
                    "locale": field(&params["locale"]),
                }),
            );
            let answer = match self.decide(event).await {
                Ok(decision) if decision.pushes.is_empty() => decision.answer,
                Ok(_) => {
                    let reply = self.failed(&id, "initialize", Failure::Invalid);
                    self.send(reply).await?;
                    return Ok(());
                }
                Err(failure) => {
                    let reply = self.failed(&id, "initialize", failure);
                    self.send(reply).await?;
                    return Ok(());
                }
            };
            let chosen = match answer {
                Some((name, action)) if name == "lsp_initialize_result" => {
                    convert::initialize(&action).ok()
                }
                Some((name, action)) if name == "lsp_error" => {
                    if let Ok((code, message)) = convert::error(&action) {
                        outcome(self.ctx, self.id, "initialize", "model_reject");
                        self.send(wire::error(&id, code, &message, None)).await?;
                        return Ok(());
                    }
                    None
                }
                Some(_) => None,
                None => {
                    outcome(self.ctx, self.id, "initialize", "model_silent");
                    let text = crate::utils::WireFailure::Unavailable.text();
                    self.send(wire::error(&id, code::REQUEST_FAILED, text, None))
                        .await?;
                    return Ok(());
                }
            };
            let Some(chosen) = chosen else {
                let reply = self.failed(&id, "initialize", Failure::Invalid);
                self.send(reply).await?;
                return Ok(());
            };
            if let Some(features) = chosen.features {
                self.features = features;
            }
            if let Some(triggers) = chosen.completion_trigger_characters {
                self.triggers = triggers;
            }
            if let Some(name) = chosen.server_name.filter(|n| !n.is_empty()) {
                self.server_name = name;
            }
            if let Some(version) = chosen.server_version.filter(|v| !v.is_empty()) {
                self.server_version = version;
            }
            outcome(self.ctx, self.id, "initialize", "model_answer");
        }
        self.stage = Stage::Ready;
        let id_for_state = self.id;
        let info = json!({"client": client, "features": self.features});
        self.ctx
            .state
            .with_server_mut(self.ctx.server_id, |server| {
                if let Some(connection) = server.connections.get_mut(&id_for_state) {
                    connection.protocol_info = ProtocolConnectionInfo::new(info);
                }
            })
            .await;
        let result = json!({
            "capabilities": convert::capabilities(&self.features, &self.triggers),
            "serverInfo": {"name": self.server_name, "version": self.server_version},
        });
        self.send(wire::response(&id, result)).await?;
        Ok(())
    }

    /// One language feature: build its event, ask the handler, answer the request.
    async fn feature(&mut self, kind: Kind, id: Value, params: Value) -> Result<()> {
        let operation = kind.method();
        let Some(uri) = params["textDocument"]["uri"]
            .as_str()
            .filter(|uri| uri.len() <= documents::MAX_URI_BYTES)
        else {
            self.send(wire::error(
                &id,
                code::INVALID_PARAMS,
                "Invalid params",
                None,
            ))
            .await?;
            return Ok(());
        };
        let document = self.documents.get(uri);
        let position = match kind {
            Kind::DocumentSymbol | Kind::Formatting => Some((0, 0)),
            Kind::CodeAction => wire::range_corners(&params["range"]).map(|r| (r.0, r.1)),
            _ => wire::position(&params["position"]),
        };
        let Some((line, character)) = position else {
            self.send(wire::error(
                &id,
                code::INVALID_PARAMS,
                "Invalid params",
                None,
            ))
            .await?;
            return Ok(());
        };
        let mut fields = match kind {
            Kind::DocumentSymbol | Kind::Formatting => text_fields(uri, document),
            _ => position_fields(uri, document, line, character),
        };
        match kind {
            Kind::Completion => {
                let text = document.and_then(|d| d.line(line)).unwrap_or("");
                let before = &text[..utf16_to_byte(text, character)];
                // The end of the prefix is what completes, so a long line keeps its tail.
                let mut start = before.len().saturating_sub(EVENT_LINE_BYTES);
                while !before.is_char_boundary(start) {
                    start += 1;
                }
                let trigger = match params["context"]["triggerKind"].as_u64() {
                    Some(2) => "trigger_character",
                    Some(3) => "incomplete",
                    _ => "invoked",
                };
                fields.insert("prefix".into(), json!(&before[start..]));
                fields.insert("trigger_kind".into(), json!(trigger));
                fields.insert(
                    "trigger_character".into(),
                    json!(clip(
                        params["context"]["triggerCharacter"].as_str().unwrap_or(""),
                        8
                    )),
                );
            }
            Kind::References => {
                fields.insert(
                    "include_declaration".into(),
                    json!(params["context"]["includeDeclaration"]
                        .as_bool()
                        .unwrap_or(false)),
                );
            }
            Kind::Rename => {
                fields.insert(
                    "new_name".into(),
                    json!(clip(
                        params["newName"].as_str().unwrap_or(""),
                        EVENT_LINE_BYTES
                    )),
                );
            }
            Kind::Formatting => {
                fields.insert(
                    "tab_size".into(),
                    json!(params["options"]["tabSize"].as_u64().unwrap_or(4).min(64)),
                );
                fields.insert(
                    "insert_spaces".into(),
                    json!(params["options"]["insertSpaces"].as_bool().unwrap_or(true)),
                );
            }
            Kind::CodeAction => {
                let (_, _, end_line, end_character) = wire::range_corners(&params["range"])
                    .unwrap_or((line, character, line, character));
                let listed = |v: &Value| v.as_array().cloned().unwrap_or_default();
                let diagnostics: Vec<Value> = listed(&params["context"]["diagnostics"])
                    .iter()
                    .take(32)
                    .filter_map(diagnostic_field)
                    .collect();
                let only: Vec<Value> = listed(&params["context"]["only"])
                    .iter()
                    .take(16)
                    .filter_map(|kind| kind.as_str().map(|kind| json!(clip(kind, 64))))
                    .collect();
                fields.insert("end_line".into(), json!(end_line));
                fields.insert("end_character".into(), json!(end_character));
                fields.insert("diagnostics".into(), Value::Array(diagnostics));
                fields.insert("only".into(), Value::Array(only));
            }
            Kind::Hover | Kind::Definition | Kind::DocumentSymbol => {}
        }
        let event = Event::new(kind.event(), Value::Object(fields));
        let decision = match self.decide(event).await {
            Ok(decision) => decision,
            Err(failure) => {
                let reply = self.failed(&id, operation, failure);
                self.send(reply).await?;
                return Ok(());
            }
        };
        let target = Target::new(Some(uri), self.documents.get(uri));
        let (reply, tag) = match &decision.answer {
            None => (
                wire::error(
                    &id,
                    code::REQUEST_FAILED,
                    crate::utils::WireFailure::Unavailable.text(),
                    None,
                ),
                "model_silent",
            ),
            Some((name, _)) if name == "lsp_no_result" => {
                (wire::response(&id, Value::Null), "model_answer")
            }
            Some((name, action)) if name == "lsp_error" => match convert::error(action) {
                Ok((code, message)) => (wire::error(&id, code, &message, None), "model_reject"),
                Err(_) => (Vec::new(), "fail_closed_invalid_reply"),
            },
            Some((name, action)) if name == kind.answer() => match kind.result(action, &target) {
                Ok(result) => (wire::response(&id, result), "model_answer"),
                Err(_) => (Vec::new(), "fail_closed_invalid_reply"),
            },
            Some(_) => (Vec::new(), "fail_closed_invalid_reply"),
        };
        if reply.is_empty() || reply.len() > wire::MAX_MESSAGE_BYTES {
            let reply = self.failed(&id, operation, Failure::Invalid);
            self.send(reply).await?;
            return Ok(());
        }
        outcome(self.ctx, self.id, operation, tag);
        self.send(reply).await?;
        let uri = uri.to_string();
        if !self.push(decision.pushes, Some(&uri)).await? {
            outcome(self.ctx, self.id, operation, "fail_closed_invalid_reply");
        }
        Ok(())
    }

    /// An action sent to this connection from outside it: the dashboard's `[ message ]`, MCP
    /// `send_to_peer`, `disconnect_peer`.
    async fn command(&mut self, command: ClientCommand) -> Result<Flow> {
        let action = command.action.clone();
        let name = action["type"].as_str().unwrap_or_default().to_string();
        let mut flow = Flow::Continue;
        let result = match name.as_str() {
            "close_connection" => {
                flow = Flow::Close;
                ClientSendOutcome::Disconnected
            }
            "lsp_publish_diagnostics" | "lsp_show_message" if self.stage != Stage::Ready => {
                ClientSendOutcome::Rejected {
                    error: "the editor has not initialized (or has shut down)".into(),
                }
            }
            "lsp_publish_diagnostics" | "lsp_show_message" => {
                let uri = action["uri"].as_str();
                // Checked again here so the refusal can say why.
                let checked = if name == "lsp_show_message" {
                    convert::show_message(&action).map(drop)
                } else {
                    let target = Target::new(uri, uri.and_then(|uri| self.documents.get(uri)));
                    convert::diagnostics(&action, &target, &self.server_name).map(drop)
                };
                match (checked, self.notification_for(&name, &action, uri)) {
                    (Ok(()), Some(bytes)) => ClientSendOutcome::Sent {
                        bytes_sent: self.send(bytes).await?,
                    },
                    (Err(e), _) => ClientSendOutcome::Rejected {
                        error: e.to_string(),
                    },
                    (Ok(()), None) => ClientSendOutcome::Rejected {
                        error: "the notification is too large".into(),
                    },
                }
            }
            _ => ClientSendOutcome::Rejected {
                error: "an LSP connection accepts lsp_publish_diagnostics, lsp_show_message or close_connection".into(),
            },
        };
        self.ctx
            .state
            .record_access_log(
                crate::state::AccessLogOwner::Server(self.ctx.server_id.as_u32()),
                "LSP",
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

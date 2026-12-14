//! Language Server Protocol client over TCP.
//!
//! Rust does the handshake (`initialize`, `initialized`), numbers requests and matches their
//! answers, keeps each open document's version and answers the server's own requests; the
//! handler decides what to open, what to ask and what to make of the answers. See `AGENTS.md`
//! beside this file.
pub mod actions;
pub mod normalize;

use crate::client::llm_budget::call_llm_for_client;
use crate::llm::actions::client_trait::{Client, ClientActionResult};
use crate::logging::emit::Log;
use crate::protocol::{ConnectContext, Event};
use crate::server::lsp::actions::Kind;
use crate::server::lsp::wire::{self, code, Message};
use crate::state::client_handles::{ClientCommand, ClientSendOutcome};
use crate::state::{AccessLogOwner, ClientStatus};
use crate::utils::content_length::{FrameReader, WRITE_TIMEOUT};
pub use actions::LspClientProtocol;
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::{
    io::{AsyncWriteExt, WriteHalf},
    net::TcpStream,
    sync::mpsc,
};

/// Requests awaiting an answer at once.
pub const MAX_PENDING: usize = 64;
/// Documents open at once (Rust keeps a version number for each).
pub const MAX_OPEN_DOCUMENTS: usize = 64;
/// How long the TCP connect and then the server's answer to `initialize` may each take.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
/// How long `disconnect` waits for the server's answer to `shutdown` before sending `exit`.
pub const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);
/// Events waiting for the handler; one that does not fit is dropped and logged.
pub const EVENT_QUEUE: usize = 64;
pub const DEFAULT_CLIENT_NAME: &str = "netget";

/// One request awaiting its answer.
struct Pending {
    kind: Kind,
    uri: String,
    line: u32,
    character: u32,
    /// The injected command that sent it, which is told the answer.
    caller: Option<ClientCommand>,
}

/// What this client tells the server it can take. Only what the normalizers read is claimed.
fn client_capabilities() -> Value {
    json!({
        "general": {"positionEncodings": ["utf-16"]},
        "textDocument": {
            "synchronization": {"didSave": false},
            "hover": {"contentFormat": ["markdown", "plaintext"]},
            "completion": {"completionItem": {"snippetSupport": false, "documentationFormat": ["markdown", "plaintext"]}},
            "definition": {"linkSupport": true},
            "references": {},
            "documentSymbol": {"hierarchicalDocumentSymbolSupport": true},
            "formatting": {},
            "codeAction": {"codeActionLiteralSupport": {"codeActionKind": {"valueSet": ["quickfix", "refactor", "refactor.extract", "refactor.inline", "refactor.rewrite", "source", "source.organizeImports"]}}},
            "rename": {"prepareSupport": false},
            "publishDiagnostics": {"versionSupport": true},
        },
        "window": {"showMessage": {}},
        "workspace": {"configuration": false, "applyEdit": false, "workspaceEdit": {"documentChanges": true}},
    })
}

async fn write(writer: &mut WriteHalf<TcpStream>, bytes: &[u8]) -> Result<()> {
    tokio::time::timeout(WRITE_TIMEOUT, writer.write_all(bytes))
        .await
        .context("LSP write deadline")??;
    Ok(())
}

/// Answer a request the server sent. None of them is the handler's to decide: they ask the
/// editor for things this client does not have.
fn answer_server_request(id: &Value, method: &str, params: &Value) -> Vec<u8> {
    match method {
        "workspace/configuration" => {
            let items = params["items"].as_array().map_or(0, Vec::len).min(256);
            wire::response(id, Value::Array(vec![Value::Null; items]))
        }
        "workspace/applyEdit" => wire::response(
            id,
            json!({"applied": false, "failureReason": "NetGet's client applies no edits"}),
        ),
        "client/registerCapability"
        | "client/unregisterCapability"
        | "window/workDoneProgress/create"
        | "window/showMessageRequest"
        | "workspace/workspaceFolders" => wire::response(id, Value::Null),
        _ => wire::error(id, code::METHOD_NOT_FOUND, "Method not found", None),
    }
}

pub async fn connect(ctx: ConnectContext) -> Result<SocketAddr> {
    let params = ctx.startup_params.as_ref();
    let root_uri = params
        .map(|p| p.get_optional_string("root_uri"))
        .transpose()?
        .flatten();
    let client_name = params
        .map(|p| p.get_optional_string("client_name"))
        .transpose()?
        .flatten()
        .unwrap_or_else(|| DEFAULT_CLIENT_NAME.to_string());
    let options = params
        .map(|p| p.get_optional_object("initialization_options"))
        .transpose()?
        .flatten()
        .map(|o| Value::Object(o.clone()));

    let stream = tokio::time::timeout(HANDSHAKE_TIMEOUT, TcpStream::connect(&ctx.remote_addr))
        .await
        .context("LSP connect deadline")??;
    let local = stream.local_addr()?;
    let (reader, mut writer) = tokio::io::split(stream);
    let mut frames = FrameReader::new(reader, wire::MAX_MESSAGE_BYTES);

    // The handshake happens here so a peer that is not a language server fails the connect
    // rather than leaving a client that reads as connected and can do nothing.
    let folders = match &root_uri {
        Some(uri) => json!([{"uri": uri, "name": "workspace"}]),
        None => Value::Null,
    };
    let mut initialize = json!({
        "processId": Value::Null,
        "clientInfo": {"name": client_name, "version": env!("CARGO_PKG_VERSION")},
        "rootUri": root_uri,
        "workspaceFolders": folders,
        "capabilities": client_capabilities(),
    });
    if let Some(options) = options {
        initialize["initializationOptions"] = options;
    }
    write(&mut writer, &wire::request(0, "initialize", initialize)).await?;
    let deadline = tokio::time::Instant::now() + HANDSHAKE_TIMEOUT;
    let answer = loop {
        let left = deadline
            .checked_duration_since(tokio::time::Instant::now())
            .filter(|left| !left.is_zero())
            .context("the server did not answer initialize in time")?;
        let body = frames
            .next(Some(left))
            .await
            .context("waiting for the answer to initialize")?
            .context("the server closed the connection before answering initialize")?;
        match wire::parse(&body) {
            Ok(Message::Response { id, result }) if id == json!(0) => break result,
            Ok(Message::Request { id, method, params }) => {
                write(&mut writer, &answer_server_request(&id, &method, &params)).await?
            }
            Ok(_) => {}
            Err(_) => bail!("the server's reply to initialize is not JSON-RPC"),
        }
    };
    let answer = match answer {
        Ok(result) => result,
        Err(e) => bail!(
            "the server refused initialize: {} ({})",
            crate::utils::sanitize::token(&e.message, 200),
            e.code
        ),
    };
    write(&mut writer, &wire::notification("initialized", json!({}))).await?;

    ctx.state
        .update_client_status(ctx.client_id, ClientStatus::Connected)
        .await;
    let external =
        crate::client::command_support::register_command_channel(&ctx.state, ctx.client_id).await;
    let (msg_tx, msg_rx) = mpsc::channel::<Result<Message>>(64);
    let reader_task = tokio::spawn(async move {
        loop {
            let item = match frames.next(None).await {
                Ok(Some(body)) => wire::parse(&body)
                    .map_err(|_| anyhow::anyhow!("the server sent a message that is not JSON-RPC")),
                Ok(None) => Err(anyhow::anyhow!("server closed the connection")),
                Err(e) => Err(e.into()),
            };
            let end = item.is_err();
            if msg_tx.send(item).await.is_err() || end {
                return;
            }
        }
    });
    ctx.state
        .register_client_task(ctx.client_id, reader_task)
        .await;

    let (internal_tx, internal_rx) = mpsc::channel::<Value>(16);
    let (event_tx, mut event_rx) = mpsc::channel::<Event>(EVENT_QUEUE);
    let short = |v: &Value| crate::utils::truncate_str(v.as_str().unwrap_or(""), 256).to_string();
    event_tx.try_send(Event::new(
        &actions::CONNECTED_EVENT,
        json!({
            "remote_addr": ctx.remote_addr,
            "server_name": short(&answer["serverInfo"]["name"]),
            "server_version": short(&answer["serverInfo"]["version"]),
            "features": normalize::features(&answer["capabilities"]),
        }),
    ))?;
    let events_ctx = ctx.clone();
    let dispatcher = tokio::spawn(async move {
        let protocol = LspClientProtocol;
        while let Some(event) = event_rx.recv().await {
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
            match call_llm_for_client(
                &events_ctx.llm_client,
                &events_ctx.state,
                events_ctx.client_id.to_string(),
                &instruction,
                &memory,
                Some(&event),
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
                    Log::new(Some(&events_ctx.status_tx)).warn(format!("LSP client handler: {e}"))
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
        let mut session = Session {
            ctx: &session_ctx,
            writer,
            next_id: 0,
            pending: HashMap::new(),
            versions: HashMap::new(),
            events: event_tx,
        };
        let result = session.run(msg_rx, external, internal_rx).await;
        dispatcher_abort.abort();
        let status = match result {
            Ok(()) => ClientStatus::Disconnected,
            Err(e) => {
                Log::new(Some(&session_ctx.status_tx)).warn(format!("LSP client ended: {e}"));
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

struct Session<'a> {
    ctx: &'a ConnectContext,
    writer: WriteHalf<TcpStream>,
    next_id: u64,
    pending: HashMap<u64, Pending>,
    /// The version last sent for each open document.
    versions: HashMap<String, i64>,
    events: mpsc::Sender<Event>,
}

fn refuse(injected: &mut Option<ClientCommand>, error: String) {
    if let Some(command) = injected.take() {
        crate::client::command_support::reply(command, Ok(ClientSendOutcome::Rejected { error }));
    }
}

impl Session<'_> {
    /// Hand the handler an event. A handler that has fallen [`EVENT_QUEUE`] events behind
    /// loses the newest rather than holding the connection's reads back.
    fn raise(&self, event: Event) {
        if self.events.try_send(event).is_err() {
            Log::new(Some(&self.ctx.status_tx))
                .warn("LSP client event dropped: the handler is 64 events behind");
        }
    }

    async fn run(
        &mut self,
        mut messages: mpsc::Receiver<Result<Message>>,
        mut external: mpsc::Receiver<ClientCommand>,
        mut internal: mpsc::Receiver<Value>,
    ) -> Result<()> {
        loop {
            let (action, mut injected) = tokio::select! {
                item = messages.recv() => {
                    let Some(item) = item else { return Ok(()) };
                    self.incoming(item?).await?;
                    continue;
                }
                command = external.recv() => match command {
                    Some(command) => (command.action.clone(), Some(command)),
                    None => return Ok(()),
                },
                action = internal.recv() => match action {
                    Some(action) => (action, None),
                    None => return Ok(()),
                },
            };
            match LspClientProtocol.execute_action(action.clone()) {
                Ok(ClientActionResult::Disconnect) => {
                    self.shut_down(&mut messages).await;
                    if let Some(command) = injected.take() {
                        crate::client::command_support::reply(
                            command,
                            Ok(ClientSendOutcome::Disconnected),
                        );
                    }
                    return Ok(());
                }
                Ok(_) => {}
                Err(e) => {
                    Log::new(Some(&self.ctx.status_tx))
                        .warn(format!("LSP client action refused: {e}"));
                    refuse(&mut injected, e.to_string());
                    continue;
                }
            }
            if injected.is_some() {
                // The text of a document is the operator's own; the log names the action.
                let mut logged = action.clone();
                if let Some(text) = logged.get_mut("text") {
                    *text = json!(crate::utils::truncate_for_log(
                        text.as_str().unwrap_or(""),
                        200
                    ));
                }
                self.ctx
                    .state
                    .record_access_log(
                        AccessLogOwner::Client(self.ctx.client_id.as_u32()),
                        "LSP",
                        None,
                        "injected_action",
                        logged,
                        vec![],
                    )
                    .await;
            }
            self.act(&action, injected).await?;
        }
    }

    /// Put one checked action on the wire.
    async fn act(&mut self, action: &Value, mut injected: Option<ClientCommand>) -> Result<()> {
        let uri = action["uri"].as_str().unwrap_or_default();
        let bytes = match action["type"].as_str() {
            Some("lsp_request") => {
                if self.pending.len() >= MAX_PENDING {
                    refuse(&mut injected, "too many requests awaiting answers".into());
                    return Ok(());
                }
                let request = actions::request(action)?;
                self.next_id += 1;
                let bytes = wire::request(self.next_id, request.kind.method(), request.params);
                write(&mut self.writer, &bytes).await?;
                self.pending.insert(
                    self.next_id,
                    Pending {
                        kind: request.kind,
                        uri: request.uri,
                        line: request.line,
                        character: request.character,
                        caller: injected,
                    },
                );
                return Ok(());
            }
            Some("lsp_open_document") => {
                if !self.versions.contains_key(uri) && self.versions.len() >= MAX_OPEN_DOCUMENTS {
                    refuse(&mut injected, "too many documents open".into());
                    return Ok(());
                }
                // Opening an open document again is a close and an open to the server.
                let reopened = self.versions.insert(uri.to_string(), 1).is_some();
                let mut bytes = if reopened {
                    wire::notification(
                        "textDocument/didClose",
                        json!({"textDocument": {"uri": uri}}),
                    )
                } else {
                    Vec::new()
                };
                bytes.extend(wire::notification(
                    "textDocument/didOpen",
                    json!({"textDocument": {"uri": uri, "languageId": action["language_id"], "version": 1, "text": action["text"]}}),
                ));
                bytes
            }
            Some("lsp_change_document") => {
                let Some(version) = self.versions.get_mut(uri) else {
                    refuse(
                        &mut injected,
                        "the document is not open; open it first".into(),
                    );
                    return Ok(());
                };
                *version += 1;
                wire::notification(
                    "textDocument/didChange",
                    json!({"textDocument": {"uri": uri, "version": *version}, "contentChanges": [{"text": action["text"]}]}),
                )
            }
            Some("lsp_close_document") => {
                if self.versions.remove(uri).is_none() {
                    refuse(&mut injected, "the document is not open".into());
                    return Ok(());
                }
                wire::notification(
                    "textDocument/didClose",
                    json!({"textDocument": {"uri": uri}}),
                )
            }
            _ => return Ok(()),
        };
        write(&mut self.writer, &bytes).await?;
        if let Some(command) = injected {
            crate::client::command_support::reply(
                command,
                Ok(ClientSendOutcome::Sent {
                    bytes_sent: bytes.len(),
                }),
            );
        }
        Ok(())
    }

    /// One message from the server.
    async fn incoming(&mut self, message: Message) -> Result<()> {
        match message {
            Message::Response { id, result } => {
                // An answer to no request of ours is dropped.
                let Some(pending) = id.as_u64().and_then(|id| self.pending.remove(&id)) else {
                    return Ok(());
                };
                let mut fields = serde_json::Map::new();
                fields.insert("request".into(), json!(pending.kind.feature()));
                fields.insert("uri".into(), json!(pending.uri));
                fields.insert("line".into(), json!(pending.line));
                fields.insert("character".into(), json!(pending.character));
                match &result {
                    Ok(result) => {
                        fields.insert("ok".into(), json!(true));
                        fields.extend(normalize::result_fields(pending.kind, result));
                    }
                    Err(error) => {
                        fields.insert("ok".into(), json!(false));
                        fields.insert("error_code".into(), json!(error.code));
                        fields.insert(
                            "error_message".into(),
                            json!(crate::utils::truncate_str(
                                &error.message,
                                normalize::EVENT_TEXT_BYTES
                            )),
                        );
                    }
                }
                let event = Value::Object(fields);
                if let Some(command) = pending.caller {
                    crate::client::command_support::reply(
                        command,
                        Ok(ClientSendOutcome::Executed {
                            detail: event.to_string(),
                        }),
                    );
                }
                self.raise(Event::new(&actions::RESPONSE_EVENT, event));
            }
            Message::Notification { method, params } => match method.as_str() {
                "textDocument/publishDiagnostics" => self.raise(Event::new(
                    &actions::DIAGNOSTICS_EVENT,
                    Value::Object(normalize::diagnostics_fields(&params)),
                )),
                "window/showMessage" => self.raise(Event::new(
                    &actions::SERVER_MESSAGE_EVENT,
                    Value::Object(normalize::message_fields(&params)),
                )),
                // Log lines, progress and telemetry are the server talking to itself.
                _ => Log::new(Some(&self.ctx.status_tx)).debug(format!(
                    "LSP client ignores notification {}",
                    crate::utils::sanitize::token(&method, 64)
                )),
            },
            Message::Request { id, method, params } => {
                let bytes = answer_server_request(&id, &method, &params);
                write(&mut self.writer, &bytes).await?;
            }
        }
        Ok(())
    }

    /// `shutdown`, wait briefly for its answer, `exit`. Best effort: the connection closes
    /// whatever the server does.
    async fn shut_down(&mut self, messages: &mut mpsc::Receiver<Result<Message>>) {
        self.next_id += 1;
        let asked = self.next_id;
        if write(
            &mut self.writer,
            &wire::request(asked, "shutdown", Value::Null),
        )
        .await
        .is_err()
        {
            return;
        }
        let answered = async {
            while let Some(Ok(message)) = messages.recv().await {
                if matches!(&message, Message::Response { id, .. } if id.as_u64() == Some(asked)) {
                    return;
                }
            }
        };
        let _ = tokio::time::timeout(SHUTDOWN_TIMEOUT, answered).await;
        let _ = write(&mut self.writer, &wire::notification("exit", Value::Null)).await;
        let _ = self.writer.shutdown().await;
    }
}

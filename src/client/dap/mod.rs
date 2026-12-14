//! Debug Adapter Protocol client over TCP: a debugger, driven by the handler.
//!
//! Rust does the `initialize` handshake, numbers every request, matches each response to its
//! request and answers the adapter's own requests; the handler decides what to launch, where
//! to break and what to ask at every stop. See `AGENTS.md` beside this file.
pub mod actions;
pub mod normalize;

use crate::client::llm_budget::call_llm_for_client;
use crate::llm::actions::client_trait::{Client, ClientActionResult};
use crate::logging::emit::Log;
use crate::protocol::{ConnectContext, Event};
use crate::server::dap::wire::{self, Message, Sequence};
use crate::state::client_handles::{ClientCommand, ClientSendOutcome};
use crate::state::{AccessLogOwner, ClientStatus};
use crate::utils::content_length::{FrameReader, WRITE_TIMEOUT};
pub use actions::DapClientProtocol;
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

/// Requests awaiting a response at once.
pub const MAX_PENDING: usize = 64;
/// How long the TCP connect and then the adapter's answer to `initialize` may each take.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
/// How long `disconnect` waits for the adapter's answer before closing.
pub const DISCONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Events waiting for the handler; one that does not fit is dropped and logged.
pub const EVENT_QUEUE: usize = 64;
/// Messages that arrive during the handshake and are kept for the session.
pub const MAX_EARLY_MESSAGES: usize = 64;
pub const DEFAULT_ADAPTER_ID: &str = "netget";
pub const DEFAULT_CLIENT_ID: &str = "netget";

/// One request awaiting its response.
struct Pending {
    /// DAP's name for the command.
    command: &'static str,
    /// The injected command that sent it, which is told the answer.
    caller: Option<ClientCommand>,
}

async fn write(writer: &mut WriteHalf<TcpStream>, bytes: &[u8]) -> Result<()> {
    tokio::time::timeout(WRITE_TIMEOUT, writer.write_all(bytes))
        .await
        .context("DAP write deadline")??;
    Ok(())
}

/// What the reader hands the session.
enum Incoming {
    Message(Message),
    /// The adapter closed the connection between messages.
    Closed,
}

pub async fn connect(ctx: ConnectContext) -> Result<SocketAddr> {
    let params = ctx.startup_params.as_ref();
    let adapter_id = params
        .map(|p| p.get_optional_string("adapter_id"))
        .transpose()?
        .flatten()
        .unwrap_or_else(|| DEFAULT_ADAPTER_ID.to_string());
    let client_id = params
        .map(|p| p.get_optional_string("client_id"))
        .transpose()?
        .flatten()
        .unwrap_or_else(|| DEFAULT_CLIENT_ID.to_string());

    let stream = tokio::time::timeout(HANDSHAKE_TIMEOUT, TcpStream::connect(&ctx.remote_addr))
        .await
        .context("DAP connect deadline")??;
    let local = stream.local_addr()?;
    let (reader, mut writer) = tokio::io::split(stream);
    let mut frames = FrameReader::new(reader, wire::MAX_MESSAGE_BYTES);
    let mut sequence = Sequence::default();

    // The handshake happens here so a peer that is not a debug adapter fails the connect.
    let (asked, bytes) = sequence.request(
        "initialize",
        json!({
            "clientID": client_id,
            "clientName": "NetGet",
            "adapterID": adapter_id,
            "linesStartAt1": true,
            "columnsStartAt1": true,
            "pathFormat": "path",
            "supportsRunInTerminalRequest": false,
        }),
    );
    write(&mut writer, &bytes).await?;
    let deadline = tokio::time::Instant::now() + HANDSHAKE_TIMEOUT;
    let mut early = Vec::new();
    let capabilities = loop {
        let left = deadline
            .checked_duration_since(tokio::time::Instant::now())
            .filter(|left| !left.is_zero())
            .context("the adapter did not answer initialize in time")?;
        let body = frames
            .next(Some(left))
            .await
            .context("waiting for the answer to initialize")?
            .context("the adapter closed the connection before answering initialize")?;
        match wire::parse(&body) {
            Ok(Message::Response {
                request_seq,
                success,
                message,
                body,
                ..
            }) if request_seq == asked => {
                if !success {
                    bail!(
                        "the adapter refused initialize: {}",
                        crate::utils::sanitize::token(&message, 200)
                    );
                }
                break body;
            }
            Ok(message) if early.len() < MAX_EARLY_MESSAGES => early.push(message),
            Ok(_) => bail!("the adapter sent too much before answering initialize"),
            Err(_) => bail!("the adapter's reply to initialize is not a DAP message"),
        }
    };

    ctx.state
        .update_client_status(ctx.client_id, ClientStatus::Connected)
        .await;
    let external =
        crate::client::command_support::register_command_channel(&ctx.state, ctx.client_id).await;
    let (msg_tx, msg_rx) = mpsc::channel::<Result<Incoming>>(64);
    let reader_task = tokio::spawn(async move {
        loop {
            let item = match frames.next(None).await {
                Ok(Some(body)) => wire::parse(&body)
                    .map(Incoming::Message)
                    .map_err(|_| anyhow::anyhow!("the adapter sent a message that is not DAP")),
                Ok(None) => Ok(Incoming::Closed),
                Err(e) => Err(e.into()),
            };
            let end = !matches!(item, Ok(Incoming::Message(_)));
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
    event_tx.try_send(Event::new(
        &actions::CONNECTED_EVENT,
        json!({
            "remote_addr": ctx.remote_addr,
            "features": normalize::features(&capabilities),
        }),
    ))?;
    let events_ctx = ctx.clone();
    let dispatcher = tokio::spawn(async move {
        let protocol = DapClientProtocol;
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
                    Log::new(Some(&events_ctx.status_tx)).warn(format!("DAP client handler: {e}"))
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
            sequence,
            pending: HashMap::new(),
            events: event_tx,
        };
        let result = session.run(early, msg_rx, external, internal_rx).await;
        dispatcher_abort.abort();
        let status = match result {
            Ok(()) => ClientStatus::Disconnected,
            Err(e) => {
                Log::new(Some(&session_ctx.status_tx)).warn(format!("DAP client ended: {e}"));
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
    sequence: Sequence,
    pending: HashMap<i64, Pending>,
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
                .warn("DAP client event dropped: the handler is 64 events behind");
        }
    }

    async fn run(
        &mut self,
        early: Vec<Message>,
        mut messages: mpsc::Receiver<Result<Incoming>>,
        mut external: mpsc::Receiver<ClientCommand>,
        mut internal: mpsc::Receiver<Value>,
    ) -> Result<()> {
        for message in early {
            self.incoming(message).await?;
        }
        loop {
            let (action, mut injected) = tokio::select! {
                item = messages.recv() => {
                    match item {
                        Some(Ok(Incoming::Message(message))) => self.incoming(message).await?,
                        // An adapter closes its end when the session is over.
                        Some(Ok(Incoming::Closed)) | None => return Ok(()),
                        Some(Err(e)) => return Err(e),
                    }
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
            match DapClientProtocol.execute_action(action.clone()) {
                Ok(ClientActionResult::Disconnect) => {
                    self.disconnect(&action, &mut messages).await;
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
                        .warn(format!("DAP client action refused: {e}"));
                    refuse(&mut injected, e.to_string());
                    continue;
                }
            }
            if injected.is_some() {
                self.ctx
                    .state
                    .record_access_log(
                        AccessLogOwner::Client(self.ctx.client_id.as_u32()),
                        "DAP",
                        None,
                        "injected_action",
                        action.clone(),
                        vec![],
                    )
                    .await;
            }
            if self.pending.len() >= MAX_PENDING {
                refuse(&mut injected, "too many requests awaiting responses".into());
                continue;
            }
            let (command, arguments) = actions::request(&action)?;
            let (seq, bytes) = self.sequence.request(command, arguments);
            write(&mut self.writer, &bytes).await?;
            self.pending.insert(
                seq,
                Pending {
                    command,
                    caller: injected,
                },
            );
        }
    }

    /// One message from the adapter.
    async fn incoming(&mut self, message: Message) -> Result<()> {
        match message {
            Message::Response {
                request_seq,
                success,
                message,
                body,
                ..
            } => {
                // A response to no request of ours is dropped.
                let Some(pending) = self.pending.remove(&request_seq) else {
                    return Ok(());
                };
                let mut fields = serde_json::Map::new();
                fields.insert(
                    "command".into(),
                    json!(actions::command_name(pending.command)),
                );
                fields.insert("ok".into(), json!(success));
                if success {
                    fields.extend(normalize::result_fields(pending.command, &body));
                } else {
                    // The long form is in body.error.format; the short one in message.
                    let text = body["error"]["format"]
                        .as_str()
                        .filter(|t| !t.is_empty())
                        .unwrap_or(&message);
                    fields.insert(
                        "message".into(),
                        json!(crate::utils::truncate_str(text, normalize::EVENT_TEXT_BYTES)),
                    );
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
            Message::Event { event, body } => match event.as_str() {
                "stopped" => self.raise(Event::new(
                    &actions::STOPPED_EVENT,
                    normalize::stopped_fields(&body),
                )),
                "continued" => self.raise(Event::new(
                    &actions::CONTINUED_EVENT,
                    json!({
                        "thread_id": body["threadId"].as_i64().unwrap_or(0),
                        "all_threads_continued": body["allThreadsContinued"].as_bool().unwrap_or(false),
                    }),
                )),
                // Telemetry is the adapter reporting on itself.
                "output" if body["category"] != "telemetry" => self.raise(Event::new(
                    &actions::OUTPUT_EVENT,
                    json!({
                        "category": crate::utils::truncate_str(body["category"].as_str().unwrap_or("console"), 32),
                        "output": crate::utils::truncate_str(body["output"].as_str().unwrap_or(""), normalize::EVENT_TEXT_BYTES),
                    }),
                )),
                "initialized" | "terminated" => self.raise(Event::new(
                    &actions::SESSION_EVENT,
                    json!({"state": event}),
                )),
                "exited" => self.raise(Event::new(
                    &actions::SESSION_EVENT,
                    json!({"state": "exited", "exit_code": body["exitCode"].as_i64().unwrap_or(0)}),
                )),
                _ => Log::new(Some(&self.ctx.status_tx)).debug(format!(
                    "DAP client ignores event {}",
                    crate::utils::sanitize::token(&event, 64)
                )),
            },
            // The adapter's own requests (runInTerminal, startDebugging) ask the debugger for
            // things this client does not do.
            Message::Request { seq, command, .. } => {
                let bytes = self.sequence.failure(
                    seq,
                    &command,
                    1,
                    "unsupported",
                    "NetGet's debugger does not support this request",
                );
                write(&mut self.writer, &bytes).await?;
            }
        }
        Ok(())
    }

    /// `disconnect`, wait briefly for its answer, close. Best effort: the connection closes
    /// whatever the adapter does.
    async fn disconnect(
        &mut self,
        action: &Value,
        messages: &mut mpsc::Receiver<Result<Incoming>>,
    ) {
        let arguments = actions::disconnect(action).unwrap_or(Value::Null);
        let (asked, bytes) = self.sequence.request("disconnect", arguments);
        if write(&mut self.writer, &bytes).await.is_err() {
            return;
        }
        let answered = async {
            while let Some(Ok(Incoming::Message(message))) = messages.recv().await {
                if matches!(&message, Message::Response { request_seq, .. } if *request_seq == asked)
                {
                    return;
                }
            }
        };
        let _ = tokio::time::timeout(DISCONNECT_TIMEOUT, answered).await;
        let _ = self.writer.shutdown().await;
    }
}

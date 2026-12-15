//! Google Cast (CASTV2) receiver: what pychromecast and other Cast senders connect to on TCP
//! 8009. Rust owns TLS, the framing, virtual connections, heartbeats and device
//! authentication; handlers answer every receiver, media and application message.
//!
//! Nothing about the receiver is stored: its status, its applications and its media sessions
//! are whatever the handler says they are.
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
use serde_json::{json, Map, Value};
use std::{collections::VecDeque, net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::mpsc,
};
use tokio_rustls::TlsAcceptor;
use wire::{CastMessage, Payload};

/// How long a sender may take to finish the TLS handshake.
pub const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Frames read ahead of the session; the reader waits when they are not taken.
const READ_AHEAD: usize = 4;

fn idle_timeout(ctx: &SpawnContext) -> Result<Duration> {
    let secs = ctx
        .startup_params
        .as_ref()
        .map(|p| p.get_optional_u64("idle_timeout_secs"))
        .transpose()?
        .flatten()
        .unwrap_or(actions::IDLE_TIMEOUT_SECS);
    anyhow::ensure!(
        (1..=actions::MAX_IDLE_TIMEOUT_SECS).contains(&secs),
        "idle_timeout_secs must be between 1 and {}",
        actions::MAX_IDLE_TIMEOUT_SECS
    );
    Ok(Duration::from_secs(secs))
}

pub async fn spawn(ctx: SpawnContext) -> Result<SocketAddr> {
    let idle = idle_timeout(&ctx)?;
    let acceptor = TlsAcceptor::from(
        crate::server::tls_cert_manager::generate_default_tls_config()
            .context("generate the receiver's TLS certificate")?,
    );
    let listener = TcpListener::bind(ctx.legacy_listen_addr()).await?;
    let addr = listener.local_addr()?;
    Log::new(Some(&ctx.status_tx)).info(format!("Chromecast receiver listening on {addr}"));
    let state = ctx.state.clone();
    let server_id = ctx.server_id;
    let accept = tokio::spawn(async move {
        let limiter = crate::server::accept_bounded::ConnectionLimiter::new(
            crate::server::accept_bounded::DEFAULT_MAX_CONNECTIONS,
        );
        loop {
            // A refused connection is closed before TLS: Cast has nothing to say in clear.
            let (socket, peer, permit) = match crate::server::accept_bounded::accept_bounded(
                &listener,
                &limiter,
                b"",
                "Chromecast",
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
            let acceptor = acceptor.clone();
            ctx.state
                .spawn_server_task(server_id, async move {
                    let _permit = permit;
                    if let Err(e) = connection(&child, id, socket, acceptor, idle).await {
                        Log::new(Some(&child.status_tx))
                            .warn(format!("Chromecast connection {id} ended: {e}"));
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

type Frame = Result<Vec<u8>, String>;

/// Read frames ahead of the session so it can wait on the socket and on injected actions at
/// once without losing half a frame.
async fn read_ahead<R: AsyncRead + Unpin>(mut reader: R, frames: mpsc::Sender<Frame>) {
    loop {
        let frame = match wire::read_frame(&mut reader, Duration::MAX).await {
            Ok(Some(frame)) => Ok(frame),
            Ok(None) => return,
            Err(e) => Err(e.to_string()),
        };
        let stop = frame.is_err();
        if frames.send(frame).await.is_err() || stop {
            return;
        }
    }
}

async fn connection(
    ctx: &SpawnContext,
    id: ConnectionId,
    socket: TcpStream,
    acceptor: TlsAcceptor,
    idle: Duration,
) -> Result<()> {
    let tls = tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(socket))
        .await
        .context("TLS handshake deadline")?
        .context("TLS handshake")?;
    let (reader, writer) = tokio::io::split(tls);
    let (frames_tx, frames) = mpsc::channel(READ_AHEAD);
    let _reader = AbortOnDrop(tokio::spawn(read_ahead(reader, frames_tx)));
    let peers =
        crate::server::peer_support::register_peer_channel(&ctx.state, ctx.server_id, id.as_u32())
            .await;
    let mut session = Session {
        ctx,
        id,
        idle,
        writer,
        frames,
        peers,
    };
    let result = session.run().await;
    let _ = session.writer.shutdown().await;
    result
}

/// What arrived while the session waited.
enum Input {
    Frame(Vec<u8>),
    Command(ClientCommand),
    Closed,
}

/// Whether the connection stays open.
enum Flow {
    Continue,
    Close,
}

struct Session<'a, W> {
    ctx: &'a SpawnContext,
    id: ConnectionId,
    idle: Duration,
    writer: W,
    frames: mpsc::Receiver<Frame>,
    peers: mpsc::Receiver<ClientCommand>,
}

/// The payload's JSON object, if it is one.
fn json_payload(message: &CastMessage) -> Option<Map<String, Value>> {
    match &message.payload {
        Payload::Text(text) => serde_json::from_str::<Value>(text)
            .ok()
            .and_then(|v| v.as_object().cloned()),
        Payload::Binary(_) => None,
    }
}

impl<W: AsyncWrite + Unpin> Session<'_, W> {
    async fn send(&mut self, message: &CastMessage) -> Result<()> {
        let bytes = wire::frame(message)?;
        self.write(&bytes).await
    }

    async fn write(&mut self, bytes: &[u8]) -> Result<()> {
        tokio::time::timeout(wire::IO_TIMEOUT, self.writer.write_all(bytes))
            .await
            .context("Cast write deadline")??;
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
            "Chromecast connection {} operation={operation} decision={decision}",
            self.id
        );
        let log = Log::new(Some(&self.ctx.status_tx));
        if decision.starts_with("fail_closed_") || decision == "model_silent" {
            log.error(summary);
        } else {
            log.debug(summary);
        }
    }

    async fn next(&mut self) -> Result<Input> {
        let input = tokio::time::timeout(self.idle, async {
            tokio::select! {
                frame = self.frames.recv() => match frame {
                    Some(Ok(frame)) => Ok(Input::Frame(frame)),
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
                    .debug(format!("Chromecast connection {} idle timeout", self.id));
                Ok(Input::Closed)
            }
            Ok(Ok(input)) => Ok(input),
            // Cast has no error frame for a broken frame: the receiver drops the connection.
            Ok(Err(e)) => anyhow::bail!("{e}"),
        }
    }

    async fn run(&mut self) -> Result<()> {
        loop {
            let frame = match self.next().await? {
                Input::Closed => return Ok(()),
                Input::Command(command) => {
                    if let Flow::Close = self.command(command).await? {
                        return Ok(());
                    }
                    continue;
                }
                Input::Frame(frame) => frame,
            };
            self.ctx
                .state
                .update_connection_stats(
                    self.ctx.server_id,
                    self.id,
                    Some(frame.len() as u64 + 4),
                    None,
                    Some(1),
                    None,
                )
                .await;
            let message = wire::decode(&frame).context("malformed CastMessage")?;
            if let Flow::Close = self.message(message).await? {
                return Ok(());
            }
        }
    }

    async fn message(&mut self, message: CastMessage) -> Result<Flow> {
        let reply = |payload: String| {
            CastMessage::text(
                &message.destination_id,
                &message.source_id,
                &message.namespace,
                payload,
            )
        };
        match (message.namespace.as_str(), &message.payload) {
            (wire::NS_DEVICE_AUTH, _) => {
                // No Google-signed device certificate: refuse the challenge in its own terms.
                self.outcome("deviceauth", "refused_no_device_certificate");
                let mut answer = reply(String::new());
                answer.payload = Payload::Binary(wire::device_auth_error());
                self.send(&answer).await?;
                Ok(Flow::Continue)
            }
            (_, Payload::Binary(bytes)) => {
                Log::new(Some(&self.ctx.status_tx)).debug(format!(
                    "Chromecast connection {}: {} binary bytes on {} ignored",
                    self.id,
                    bytes.len(),
                    message.namespace
                ));
                Ok(Flow::Continue)
            }
            (wire::NS_HEARTBEAT, _) => {
                let kind = json_payload(&message)
                    .and_then(|p| p.get("type").and_then(Value::as_str).map(str::to_string));
                if kind.as_deref() == Some("PING") {
                    self.send(&reply(r#"{"type":"PONG"}"#.into())).await?;
                }
                Ok(Flow::Continue)
            }
            // CONNECT and CLOSE open and close virtual connections, which carry no state
            // here: every message is answered whether or not its channel was opened.
            (wire::NS_CONNECTION, _) => Ok(Flow::Continue),
            _ => self.ask(&message).await,
        }
    }

    /// The fail-closed reply to a request the handler could not answer.
    fn failure(
        message: &CastMessage,
        request_id: Option<&Value>,
        failure: WireFailure,
    ) -> CastMessage {
        let payload = json!({
            "type": "INVALID_REQUEST",
            "requestId": request_id.cloned().unwrap_or(json!(0)),
            "reason": if failure.is_overloaded() { "NOT_AVAILABLE" } else { "APP_ERROR" },
            "customData": {"error": failure.text()},
        });
        CastMessage::text(
            &message.destination_id,
            &message.source_id,
            &message.namespace,
            payload.to_string(),
        )
    }

    async fn ask(&mut self, message: &CastMessage) -> Result<Flow> {
        let payload = json_payload(message);
        let kind = payload
            .as_ref()
            .and_then(|p| p.get("type"))
            .and_then(Value::as_str)
            .map(str::to_string);
        let request_id = payload
            .as_ref()
            .and_then(|p| p.get("requestId"))
            .filter(|v| v.is_number())
            .cloned();
        let operation = kind.clone().unwrap_or_else(|| "message".into());
        let mut data = json!({
            "source_id": message.source_id,
            "destination_id": message.destination_id,
            "namespace": message.namespace,
            "type": kind,
            "request_id": request_id,
        });
        match (&payload, &message.payload) {
            (Some(p), _) => data["payload"] = Value::Object(p.clone()),
            (None, Payload::Text(text)) => data["payload_text"] = json!(text),
            (None, Payload::Binary(_)) => {}
        }
        let event = Event::new(&actions::MESSAGE_EVENT, data);
        // A message without a requestId expects no answer, so a failure has no one to tell.
        let fail = |failure: WireFailure| {
            request_id
                .as_ref()
                .map(|id| Self::failure(message, Some(id), failure))
        };
        let result = match call_llm(
            &self.ctx.llm_client,
            &self.ctx.state,
            self.ctx.server_id,
            Some(self.id),
            &event,
            &actions::ChromecastProtocol,
        )
        .await
        {
            Ok(result) => result,
            Err(e) => {
                self.outcome(&operation, "fail_closed_llm_error");
                if let Some(answer) = fail(WireFailure::classify(&e)) {
                    self.send(&answer).await?;
                }
                return Ok(Flow::Continue);
            }
        };
        let mut sends = Vec::new();
        let mut close = false;
        let mut invalid = !result.failures.is_empty();
        let mut pending: VecDeque<ActionResult> = result.protocol_results.into();
        while let Some(result) = pending.pop_front() {
            match result {
                ActionResult::Custom { name, data } if name == "cast_send" => {
                    match actions::outgoing(&data) {
                        Ok(out) => sends.push(out),
                        Err(_) => invalid = true,
                    }
                }
                ActionResult::CloseConnection => close = true,
                ActionResult::Multiple(items) => {
                    for item in items.into_iter().rev() {
                        pending.push_front(item);
                    }
                }
                _ => {}
            }
        }
        if invalid {
            self.outcome(&operation, "fail_closed_invalid_reply");
            if let Some(answer) = fail(WireFailure::Unavailable) {
                self.send(&answer).await?;
            }
            return Ok(if close { Flow::Close } else { Flow::Continue });
        }
        if sends.is_empty() {
            if close {
                self.outcome(&operation, "model_close");
                return Ok(Flow::Close);
            }
            if let Some(answer) = fail(WireFailure::Unavailable) {
                self.outcome(&operation, "model_silent");
                self.send(&answer).await?;
            } else {
                self.outcome(&operation, "model_no_reply");
            }
            return Ok(Flow::Continue);
        }
        let rejected = sends.iter().any(|s| {
            s.payload
                .get("type")
                .and_then(Value::as_str)
                .is_some_and(|t| t.contains("ERROR") || t.starts_with("INVALID"))
        });
        // Every answer is framed before any is sent: one that does not fit refuses them all.
        let mut frames = Vec::with_capacity(sends.len());
        for mut out in sends {
            let destination = out
                .destination_id
                .clone()
                .unwrap_or_else(|| message.source_id.clone());
            if destination == message.source_id {
                if let Some(id) = &request_id {
                    out.payload.entry("requestId").or_insert(id.clone());
                }
            }
            let answer = CastMessage::text(
                out.source_id.as_deref().unwrap_or(&message.destination_id),
                &destination,
                out.namespace.as_deref().unwrap_or(&message.namespace),
                Value::Object(out.payload).to_string(),
            );
            match wire::frame(&answer) {
                Ok(frame) => frames.push(frame),
                Err(_) => {
                    self.outcome(&operation, "fail_closed_invalid_reply");
                    if let Some(answer) = fail(WireFailure::Unavailable) {
                        self.send(&answer).await?;
                    }
                    return Ok(if close { Flow::Close } else { Flow::Continue });
                }
            }
        }
        self.outcome(
            &operation,
            if rejected {
                "model_reject"
            } else {
                "model_answer"
            },
        );
        for frame in frames {
            self.write(&frame).await?;
        }
        Ok(if close { Flow::Close } else { Flow::Continue })
    }

    /// An action sent to this connection from outside it (`send_to_peer`).
    async fn command(&mut self, command: ClientCommand) -> Result<Flow> {
        let action = command.action.clone();
        let mut flow = Flow::Continue;
        let result = match actions::ChromecastProtocol.execute_action(action.clone()) {
            Err(e) => ClientSendOutcome::Rejected {
                error: e.to_string(),
            },
            Ok(ActionResult::CloseConnection) => {
                flow = Flow::Close;
                ClientSendOutcome::Disconnected
            }
            Ok(ActionResult::Custom { data, .. }) => match actions::outgoing(&data) {
                Ok(out) => match out.namespace {
                    None => ClientSendOutcome::Rejected {
                        error: "an unprompted cast_send needs its namespace".into(),
                    },
                    Some(namespace) => {
                        let message = CastMessage::text(
                            out.source_id.as_deref().unwrap_or(wire::PLATFORM),
                            out.destination_id.as_deref().unwrap_or("*"),
                            &namespace,
                            Value::Object(out.payload).to_string(),
                        );
                        match wire::frame(&message) {
                            Ok(frame) => {
                                self.write(&frame).await?;
                                ClientSendOutcome::Sent {
                                    bytes_sent: frame.len(),
                                }
                            }
                            Err(e) => ClientSendOutcome::Rejected {
                                error: e.to_string(),
                            },
                        }
                    }
                },
                Err(e) => ClientSendOutcome::Rejected {
                    error: e.to_string(),
                },
            },
            Ok(_) => ClientSendOutcome::Rejected {
                error: "a Chromecast connection accepts cast_send or close_connection".into(),
            },
        };
        self.ctx
            .state
            .record_access_log(
                crate::state::AccessLogOwner::Server(self.ctx.server_id.as_u32()),
                "Chromecast",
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

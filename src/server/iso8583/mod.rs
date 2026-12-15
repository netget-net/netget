//! ISO 8583 card-payment host. Rust owns the length header, the bitmaps, every element's
//! length and character class, the response MTI, the elements echoed back to the acquirer,
//! network management and every bound; the handler decides the response code and the
//! elements it returns. The card number, expiry date, track data and PIN block never reach the
//! handler or the log in full.
pub mod actions;
pub mod codec;

use crate::llm::action_helper::call_llm;
use crate::llm::actions::protocol_trait::ActionResult;
use crate::logging::emit::Log;
use crate::protocol::{Event, SpawnContext};
use crate::server::connection::ConnectionId;
use crate::state::server::{ConnectionState, ConnectionStatus, ProtocolConnectionInfo};
use crate::utils::WireFailure;
use anyhow::{ensure, Context, Result};
use codec::{BitmapEncoding, Frame, LengthHeader, Message};
use std::collections::BTreeMap;
use std::{net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

pub const IDLE_TIMEOUT: Duration = Duration::from_secs(300);
pub const MAX_IDLE_TIMEOUT_SECS: u64 = 86400;
pub const DEFAULT_LENGTH_HEADER: &str = "2-byte-binary";
pub const DEFAULT_BITMAP_ENCODING: &str = "hex";
/// Response codes on the wire when no usable answer came: issuer or switch inoperative (the
/// backend is saturated, try again), system malfunction (anything else), format error.
pub const CODE_OVERLOADED: &str = "91";
pub const CODE_UNAVAILABLE: &str = "96";
pub const CODE_FORMAT_ERROR: &str = "30";

/// The framing both ends of a connection agree on.
#[derive(Clone, Copy, Debug)]
pub struct Framing {
    pub header: LengthHeader,
    pub bitmap: BitmapEncoding,
    pub max: usize,
}

/// Read the shared framing parameters (`spec`, `length_header`, `bitmap_encoding`,
/// `max_message_bytes`).
pub fn framing(params: Option<&crate::protocol::StartupParams>) -> Result<Framing> {
    let spec = params
        .map(|p| p.get_optional_string("spec"))
        .transpose()?
        .flatten()
        .unwrap_or_else(|| codec::SPEC.to_string());
    ensure!(
        spec == codec::SPEC,
        "spec must be {} (the one element table implemented)",
        codec::SPEC
    );
    let header = LengthHeader::parse(
        &params
            .map(|p| p.get_optional_string("length_header"))
            .transpose()?
            .flatten()
            .unwrap_or_else(|| DEFAULT_LENGTH_HEADER.to_string()),
    )?;
    let bitmap = BitmapEncoding::parse(
        &params
            .map(|p| p.get_optional_string("bitmap_encoding"))
            .transpose()?
            .flatten()
            .unwrap_or_else(|| DEFAULT_BITMAP_ENCODING.to_string()),
    )?;
    let max = params
        .map(|p| p.get_optional_u64("max_message_bytes"))
        .transpose()?
        .flatten()
        .unwrap_or(codec::DEFAULT_MAX_MESSAGE_BYTES as u64) as usize;
    ensure!(
        (codec::MIN_MAX_MESSAGE_BYTES..=header.limit()).contains(&max),
        "max_message_bytes must be between {} and {} for a {} header",
        codec::MIN_MAX_MESSAGE_BYTES,
        header.limit(),
        header.name()
    );
    Ok(Framing {
        header,
        bitmap,
        max,
    })
}

#[derive(Clone, Copy)]
struct Config {
    framing: Framing,
    idle: Duration,
}

pub async fn spawn(ctx: SpawnContext) -> Result<SocketAddr> {
    let params = ctx.startup_params.as_ref();
    let framing = framing(params)?;
    let idle = params
        .map(|p| p.get_optional_u64("idle_timeout_secs"))
        .transpose()?
        .flatten()
        .unwrap_or(IDLE_TIMEOUT.as_secs());
    ensure!(
        (1..=MAX_IDLE_TIMEOUT_SECS).contains(&idle),
        "idle_timeout_secs must be between 1 and {MAX_IDLE_TIMEOUT_SECS}"
    );
    let cfg = Config {
        framing,
        idle: Duration::from_secs(idle),
    };
    let listener = TcpListener::bind(ctx.legacy_listen_addr()).await?;
    let addr = listener.local_addr()?;
    Log::new(Some(&ctx.status_tx)).info(format!(
        "ISO 8583 host listening on {addr} ({}, {} length header, {} bitmaps)",
        codec::SPEC,
        framing.header.name(),
        framing.bitmap.name()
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
                "ISO8583",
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
            ctx.state
                .spawn_server_task(server_id, async move {
                    let _permit = permit;
                    if let Err(e) = serve(&child, id, socket, cfg).await {
                        Log::new(Some(&child.status_tx))
                            .warn(format!("ISO 8583 connection {id} ended: {e}"));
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

async fn serve(ctx: &SpawnContext, id: ConnectionId, socket: TcpStream, cfg: Config) -> Result<()> {
    let (mut reader, writer) = tokio::io::split(socket);
    let mut session = Session {
        ctx,
        id,
        cfg,
        writer,
    };
    loop {
        let frame =
            match codec::read_frame(&mut reader, cfg.framing.header, cfg.framing.max, cfg.idle)
                .await
            {
                Ok(frame) => frame,
                Err(e) => {
                    Log::new(Some(&ctx.status_tx))
                        .debug(format!("ISO 8583 connection {id} read ended: {e:#}"));
                    let _ = session.writer.shutdown().await;
                    return Ok(());
                }
            };
        match frame {
            Frame::End => return Ok(()),
            Frame::TooLong(declared) => {
                session.outcome("read", "fail_closed_too_long");
                Log::new(Some(&ctx.status_tx)).warn(format!(
                    "ISO 8583 connection {id} announced {declared} bytes, over {}; closing",
                    cfg.framing.max
                ));
                let _ = session.writer.shutdown().await;
                return Ok(());
            }
            Frame::Message(body) => {
                ctx.state
                    .update_connection_stats(
                        ctx.server_id,
                        id,
                        Some(body.len() as u64),
                        None,
                        Some(1),
                        None,
                    )
                    .await;
                if !session.message(&body).await? {
                    let _ = session.writer.shutdown().await;
                    return Ok(());
                }
            }
        }
    }
}

struct Session<'a, W> {
    ctx: &'a SpawnContext,
    id: ConnectionId,
    cfg: Config,
    writer: W,
}

/// The response to `request`: its MTI, the echoed elements and `fields` over them.
pub fn response(request: &Message, fields: BTreeMap<usize, String>) -> Option<Message> {
    let mti = codec::response_mti(&request.mti)?;
    let mut out: BTreeMap<usize, String> = actions::ECHOED
        .iter()
        .filter_map(|n| request.fields.get(n).map(|v| (*n, v.clone())))
        .collect();
    out.extend(fields);
    Some(Message { mti, fields: out })
}

impl<W: AsyncWrite + Unpin> Session<'_, W> {
    fn outcome(&self, operation: &str, decision: &str) {
        let summary = format!(
            "ISO 8583 connection {} operation={operation} decision={decision}",
            self.id
        );
        let log = Log::new(Some(&self.ctx.status_tx));
        if decision.starts_with("fail_closed_") || decision == "model_silent" {
            log.error(summary);
        } else {
            log.info(summary);
        }
    }

    async fn send(&mut self, message: &Message) -> Result<()> {
        let body = codec::encode(message, self.cfg.framing.bitmap)?;
        let bytes = codec::frame(&body, self.cfg.framing.header)?;
        tokio::time::timeout(codec::IO_TIMEOUT, self.writer.write_all(&bytes))
            .await
            .context("ISO 8583 write deadline")??;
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

    /// A response carrying only `code` (and the echoed elements).
    async fn send_code(&mut self, request: &Message, code: &str) -> Result<()> {
        let mut fields = BTreeMap::new();
        fields.insert(39, code.to_string());
        match response(request, fields) {
            Some(message) => self.send(&message).await,
            None => Ok(()),
        }
    }

    /// Ask the handler. `Err` is the category the acquirer is told.
    async fn ask(
        &mut self,
        request: &Message,
    ) -> std::result::Result<BTreeMap<usize, String>, WireFailure> {
        let operation = format!("iso8583_request mti={}", request.mti);
        let event = Event::new(&actions::REQUEST_EVENT, codec::event_data(request));
        let result = match call_llm(
            &self.ctx.llm_client,
            &self.ctx.state,
            self.ctx.server_id,
            Some(self.id),
            &event,
            &actions::Iso8583Protocol,
        )
        .await
        {
            Ok(result) => result,
            Err(e) => {
                self.outcome(&operation, "fail_closed_llm_error");
                Log::new(Some(&self.ctx.status_tx)).debug(format!("ISO 8583 handler error: {e:#}"));
                return Err(WireFailure::classify(&e));
            }
        };
        if !result.failures.is_empty() {
            self.outcome(&operation, "fail_closed_invalid_reply");
            return Err(WireFailure::Unavailable);
        }
        let mut found = Vec::new();
        let mut pending = result.protocol_results;
        while let Some(result) = pending.pop() {
            match result {
                ActionResult::Custom { name, data } if name == "iso8583_respond" => {
                    found.push(data)
                }
                ActionResult::Multiple(items) => pending.extend(items),
                _ => {}
            }
        }
        let [answer] = found.as_slice() else {
            let decision = if found.is_empty() {
                "model_silent"
            } else {
                "fail_closed_invalid_reply"
            };
            self.outcome(&operation, decision);
            return Err(WireFailure::Unavailable);
        };
        match actions::response_fields(answer) {
            Ok(fields) => {
                let approved = fields.get(&39).is_some_and(|c| c == "00");
                self.outcome(
                    &operation,
                    if approved {
                        "model_answer"
                    } else {
                        "model_reject"
                    },
                );
                Ok(fields)
            }
            Err(e) => {
                self.outcome(&operation, "fail_closed_invalid_reply");
                Log::new(Some(&self.ctx.status_tx))
                    .debug(format!("ISO 8583 response refused: {e:#}"));
                Err(WireFailure::Unavailable)
            }
        }
    }

    /// Answer one message. `false` ends the connection.
    async fn message(&mut self, body: &[u8]) -> Result<bool> {
        let request = match codec::decode(body, self.cfg.framing.bitmap) {
            Ok(message) => message,
            Err(e) => {
                Log::new(Some(&self.ctx.status_tx)).warn(format!(
                    "ISO 8583 connection {}: undecodable message: {e}",
                    self.id
                ));
                return match e.mti.as_deref().and_then(codec::response_mti) {
                    Some(mti) => {
                        self.outcome("decode", "fail_closed_format_error");
                        let mut fields = BTreeMap::new();
                        fields.insert(39, CODE_FORMAT_ERROR.to_string());
                        self.send(&Message { mti, fields }).await?;
                        Ok(true)
                    }
                    None => {
                        self.outcome("decode", "fail_closed_unreadable");
                        Ok(false)
                    }
                };
            }
        };
        if codec::response_mti(&request.mti).is_none() {
            // A response or acknowledgement owes nothing back.
            self.outcome(&format!("mti={}", request.mti), "ignored_not_a_request");
            return Ok(true);
        }
        if request.mti.as_bytes()[1] == b'8' {
            // Network management (class 8): sign-on, sign-off, echo. Liveness, answered without
            // a model.
            self.outcome(&format!("mti={}", request.mti), "network_management");
            self.send_code(&request, "00").await?;
            return Ok(true);
        }
        match self.ask(&request).await {
            Ok(fields) => {
                if let Some(message) = response(&request, fields) {
                    self.send(&message).await?;
                }
            }
            Err(category) => {
                let code = if category.is_overloaded() {
                    CODE_OVERLOADED
                } else {
                    CODE_UNAVAILABLE
                };
                self.send_code(&request, code).await?;
            }
        }
        Ok(true)
    }
}

/// Read side of a connection, for tests that drive the framing directly.
pub async fn read_message<R: AsyncRead + Unpin>(
    reader: &mut R,
    framing: Framing,
) -> Result<Option<Message>> {
    match codec::read_frame(reader, framing.header, framing.max, codec::IO_TIMEOUT).await? {
        Frame::End => Ok(None),
        Frame::TooLong(n) => anyhow::bail!("message of {n} bytes is over {}", framing.max),
        Frame::Message(body) => Ok(Some(
            codec::decode(&body, framing.bitmap).map_err(|e| anyhow::anyhow!(e.to_string()))?,
        )),
    }
}

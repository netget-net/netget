//! Network Time Security (RFC 8915): NTS-KE over TLS 1.3 and the NTS-protected NTPv4 it
//! negotiates.
//!
//! Rust owns TLS, the KE record grammar, key export, cookies, AEAD_AES_SIV_CMAC_256, the
//! unique identifier and NAK rules. The handler decides whether a key establishment is
//! accepted and what time each authenticated request is told. The 48-byte NTP header is the
//! `ntp` protocol's own `send_ntp_time_response`, built through `NtpProtocol::for_request`.
pub mod actions;
pub mod codec;

use crate::llm::action_helper::call_llm;
use crate::llm::actions::protocol_trait::ActionResult;
use crate::logging::emit::Log;
use crate::protocol::{Event, SpawnContext};
use crate::server::connection::ConnectionId;
use crate::server::ntp::actions::build_kod_packet;
use crate::server::ntp::actions::NtpProtocol;
use crate::state::server::{ConnectionState, ConnectionStatus, ProtocolConnectionInfo};
use crate::utils::clock::{Instant, SystemTime, UNIX_EPOCH};
use anyhow::{bail, ensure, Context, Result};
use codec::{field, ke_error, record, CookieKey, Record};
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

/// How long an NTS-KE client has for the TLS handshake and its whole request: one deadline,
/// which the handshake and every read of the request race.
pub const KE_TIMEOUT: Duration = Duration::from_secs(10);
pub const KE_TIMEOUT_LIMIT_SECS: u64 = 300;
/// NTS-KE connections open at once. A KE session is one request and one answer, so 64 is far
/// above what clients need and bounds the TLS state idle peers can make the server hold.
pub const MAX_CONNECTIONS: usize = 64;
/// One more connection is closed without a word: the peer is waiting to start TLS, and NTS-KE
/// has no plaintext way to say "busy". The log carries `decision=fail_closed_connection_cap`.
pub const CONNECTION_CAP_REFUSAL: &[u8] = &[];
/// Authenticated time requests waiting on the handler at once; one more is answered with an
/// authenticated RATE Kiss-o'-Death.
pub const MAX_PENDING_REQUESTS: usize = 64;

struct Config {
    ke_timeout: Duration,
    ntp_port: Option<u16>,
    tls: Arc<rustls::ServerConfig>,
}

fn config(ctx: &SpawnContext) -> Result<Config> {
    let params = ctx.startup_params.as_ref();
    let ke_timeout = params
        .map(|p| p.get_optional_u64("handshake_timeout_secs"))
        .transpose()?
        .flatten()
        .unwrap_or(KE_TIMEOUT.as_secs());
    ensure!(
        (1..=KE_TIMEOUT_LIMIT_SECS).contains(&ke_timeout),
        "handshake_timeout_secs must be between 1 and {KE_TIMEOUT_LIMIT_SECS}"
    );
    let ntp_port = params
        .map(|p| p.get_optional_u64("ntp_port"))
        .transpose()?
        .flatten()
        .map(|p| u16::try_from(p).context("ntp_port must be 0-65535"))
        .transpose()?;
    let cert = params
        .map(|p| p.get_optional_string("cert_path"))
        .transpose()?
        .flatten();
    let key = params
        .map(|p| p.get_optional_string("key_path"))
        .transpose()?
        .flatten();
    let base = match (cert, key) {
        (Some(cert), Some(key)) => {
            crate::server::tls_cert_manager::load_tls_config_from_files(&cert, &key)?
        }
        (None, None) => crate::server::tls_cert_manager::generate_default_tls_config()?,
        _ => bail!("cert_path and key_path go together"),
    };
    let mut tls = (*base).clone();
    tls.alpn_protocols = vec![codec::ALPN.to_vec()];
    Ok(Config {
        ke_timeout: Duration::from_secs(ke_timeout),
        ntp_port,
        tls: Arc::new(tls),
    })
}

/// What every task of one server shares.
struct Shared {
    ctx: SpawnContext,
    cookie_key: CookieKey,
    /// The port clients are told to send NTP to.
    ntp_port: u16,
    pending: AtomicUsize,
}

/// Releases one slot of a counter when dropped.
struct Slot<'a>(&'a AtomicUsize);
impl Drop for Slot<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}
fn take(counter: &AtomicUsize, limit: usize) -> Option<Slot<'_>> {
    let before = counter.fetch_add(1, Ordering::SeqCst);
    if before >= limit {
        counter.fetch_sub(1, Ordering::SeqCst);
        return None;
    }
    Some(Slot(counter))
}

pub async fn spawn(ctx: SpawnContext) -> Result<SocketAddr> {
    let cfg = config(&ctx)?;
    let listener = TcpListener::bind(ctx.legacy_listen_addr()).await?;
    let ke_addr = listener.local_addr()?;
    // NTP on the KE port's number by default, as a single port to open; an OS-assigned one
    // when that number is taken on UDP.
    let udp = match cfg.ntp_port {
        Some(port) => UdpSocket::bind(SocketAddr::new(ke_addr.ip(), port))
            .await
            .with_context(|| format!("binding NTS NTP port {port}"))?,
        None => match UdpSocket::bind(ke_addr).await {
            Ok(s) => s,
            Err(_) => UdpSocket::bind(SocketAddr::new(ke_addr.ip(), 0)).await?,
        },
    };
    let ntp_addr = udp.local_addr()?;
    Log::new(Some(&ctx.status_tx)).info(format!(
        "NTS-KE listening on {ke_addr} (TLS 1.3, ALPN ntske/1), NTS-protected NTP on udp/{}",
        ntp_addr.port()
    ));
    let shared = Arc::new(Shared {
        ctx: ctx.clone(),
        cookie_key: CookieKey::random(),
        ntp_port: ntp_addr.port(),
        pending: AtomicUsize::new(0),
    });
    let acceptor = tokio_rustls::TlsAcceptor::from(cfg.tls.clone());
    let ke_timeout = cfg.ke_timeout;

    let ke_shared = shared.clone();
    let ke_task = tokio::spawn(async move {
        let s = ke_shared;
        let limiter = crate::server::accept_bounded::ConnectionLimiter::new(MAX_CONNECTIONS);
        loop {
            let (stream, peer, permit) = match crate::server::accept_bounded::accept_bounded(
                &listener,
                &limiter,
                CONNECTION_CAP_REFUSAL,
                "NTS-KE",
                Some(&s.ctx.status_tx),
            )
            .await
            {
                Ok(v) => v,
                Err(e) => {
                    Log::new(Some(&s.ctx.status_tx)).warn(format!("NTS-KE accept failed: {e}"));
                    continue;
                }
            };
            let task_shared = s.clone();
            let acceptor = acceptor.clone();
            s.ctx
                .state
                .spawn_server_task(s.ctx.server_id, async move {
                    let _permit = permit;
                    ke_session(task_shared, acceptor, stream, peer, ke_addr, ke_timeout).await
                })
                .await;
        }
    });
    ctx.state.register_server_task(ctx.server_id, ke_task).await;

    let udp = Arc::new(udp);
    let ntp_task = tokio::spawn(async move {
        let mut buf = vec![0u8; codec::MAX_NTP_DATAGRAM + 1];
        loop {
            let (n, peer) = match udp.recv_from(&mut buf).await {
                Ok(v) => v,
                Err(e) => {
                    Log::new(Some(&shared.ctx.status_tx))
                        .debug(format!("NTS NTP receive failed: {e}"));
                    continue;
                }
            };
            if n > codec::MAX_NTP_DATAGRAM {
                Log::new(Some(&shared.ctx.status_tx)).warn(format!(
                    "NTS NTP datagram of more than {} bytes from {peer} dropped decision=fail_closed_oversized",
                    codec::MAX_NTP_DATAGRAM
                ));
                continue;
            }
            let packet = buf[..n].to_vec();
            ntp_request(&shared, &udp, peer, packet).await;
        }
    });
    ctx.state
        .register_server_task(ctx.server_id, ntp_task)
        .await;
    Ok(ke_addr)
}

// ---------------------------------------------------------------------------------------
// The handler
// ---------------------------------------------------------------------------------------

enum Answer {
    Action(String, Value, &'static str),
    Failed(&'static str, bool),
}

async fn ask(shared: &Shared, connection: Option<ConnectionId>, event: &Event) -> Answer {
    let ctx = &shared.ctx;
    let result = match call_llm(
        &ctx.llm_client,
        &ctx.state,
        ctx.server_id,
        connection,
        event,
        &actions::NtsProtocol,
    )
    .await
    {
        Ok(r) => r,
        Err(e) => {
            let overloaded = crate::utils::WireFailure::classify(&e).is_overloaded();
            Log::new(Some(&ctx.status_tx)).debug(format!("NTS handler error: {e:#}"));
            return Answer::Failed(
                if overloaded {
                    "fail_closed_llm_overloaded"
                } else {
                    "fail_closed_llm_error"
                },
                overloaded,
            );
        }
    };
    if !result.failures.is_empty() {
        return Answer::Failed("fail_closed_invalid_reply", false);
    }
    let answered = result.answer_decision();
    let mut found = Vec::new();
    let mut stack = result.protocol_results;
    while let Some(item) = stack.pop() {
        match item {
            ActionResult::Custom { name, data } => found.push((name, data)),
            ActionResult::Multiple(items) => stack.extend(items),
            _ => {}
        }
    }
    match found.len() {
        0 => Answer::Failed("model_silent", false),
        1 => {
            let (name, data) = found.pop().expect("one");
            Answer::Action(name, data, answered)
        }
        _ => Answer::Failed("fail_closed_invalid_reply", false),
    }
}

fn log_decision(ctx: &SpawnContext, what: &str, decision: &str) {
    let line = format!("{what} decision={decision}");
    if decision.starts_with("fail_closed") || decision == "model_silent" {
        Log::new(Some(&ctx.status_tx)).error(line);
    } else {
        Log::new(Some(&ctx.status_tx)).info(line);
    }
}

// ---------------------------------------------------------------------------------------
// NTS-KE
// ---------------------------------------------------------------------------------------

async fn ke_session(
    shared: Arc<Shared>,
    acceptor: tokio_rustls::TlsAcceptor,
    stream: TcpStream,
    peer: SocketAddr,
    local: SocketAddr,
    timeout: Duration,
) {
    let ctx = &shared.ctx;
    let id = ConnectionId::new(ctx.state.get_next_unified_id().await);
    let now = Instant::now();
    ctx.state
        .add_connection_to_server(
            ctx.server_id,
            ConnectionState {
                id,
                remote_addr: peer,
                local_addr: local,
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
    let _ = ctx.status_tx.send("__UPDATE_UI__".into());

    // One deadline for the whole request: the handshake and each read below race it.
    let deadline = tokio::time::Instant::now() + timeout;
    let read: Result<(
        tokio_rustls::server::TlsStream<TcpStream>,
        Vec<Record>,
        usize,
    )> = async {
        let mut tls = tokio::time::timeout_at(deadline, acceptor.accept(stream))
            .await
            .map_err(|_| Expired)?
            .context("TLS handshake")?;
        let (_, conn) = tls.get_ref();
        ensure!(
            conn.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3),
            "NTS-KE requires TLS 1.3"
        );
        ensure!(
            conn.alpn_protocol() == Some(codec::ALPN),
            "the client did not negotiate ALPN ntske/1"
        );
        let mut buf = Vec::new();
        let mut chunk = [0u8; 512];
        loop {
            let n = tokio::time::timeout_at(deadline, tls.read(&mut chunk))
                .await
                .map_err(|_| Expired)??;
            ensure!(n > 0, "closed before End of Message");
            buf.extend_from_slice(&chunk[..n]);
            ensure!(
                buf.len() <= codec::MAX_KE_REQUEST,
                "request longer than {} bytes",
                codec::MAX_KE_REQUEST
            );
            if let Some(records) = codec::parse_records(&buf)? {
                return Ok((tls, records, buf.len()));
            }
        }
    }
    .await;
    let (mut tls, records, received) = match read {
        Ok(v) => v,
        Err(e) if !e.is::<Expired>() => {
            Log::new(Some(&ctx.status_tx)).warn(format!(
                "NTS-KE from {peer} closed decision=fail_closed_bad_request: {e:#}"
            ));
            close_row(ctx, id).await;
            return;
        }
        Err(_) => {
            Log::new(Some(&ctx.status_tx)).warn(format!(
                "NTS-KE from {peer} closed: no request within {}s decision=fail_closed_timeout",
                timeout.as_secs()
            ));
            close_row(ctx, id).await;
            return;
        }
    };
    ctx.state
        .update_connection_stats(
            ctx.server_id,
            id,
            Some(received as u64),
            None,
            Some(1),
            None,
        )
        .await;

    let reply = ke_reply(&shared, &mut tls, id, peer, &records).await;
    match tls.write_all(&codec::encode_records(&reply)).await {
        Ok(()) => {
            let _ = tls.shutdown().await;
            ctx.state
                .update_connection_stats(ctx.server_id, id, None, None, None, Some(1))
                .await;
        }
        Err(e) => Log::new(Some(&ctx.status_tx)).warn(format!(
            "NTS-KE reply to {peer} not sent decision=fail_closed_write_error: {e}"
        )),
    }
    close_row(ctx, id).await;
}

/// The KE deadline passed.
#[derive(Debug)]
struct Expired;
impl std::fmt::Display for Expired {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the NTS-KE deadline passed")
    }
}
impl std::error::Error for Expired {}

async fn close_row(ctx: &SpawnContext, id: ConnectionId) {
    ctx.state
        .update_connection_status(ctx.server_id, id, ConnectionStatus::Closed)
        .await;
    let _ = ctx.status_tx.send("__UPDATE_UI__".into());
}

fn ke_error(code: u16) -> Vec<Record> {
    vec![
        Record::u16s(true, record::ERROR, &[code]),
        Record::new(true, record::END_OF_MESSAGE, vec![]),
    ]
}

/// The records answering one KE request.
async fn ke_reply(
    shared: &Shared,
    tls: &mut tokio_rustls::server::TlsStream<TcpStream>,
    id: ConnectionId,
    peer: SocketAddr,
    records: &[Record],
) -> Vec<Record> {
    let ctx = &shared.ctx;
    let what = format!("NTS-KE from {peer}");
    let mut protocols = None;
    let mut aeads = Vec::new();
    for r in records {
        match r.kind {
            record::END_OF_MESSAGE => {}
            record::NEXT_PROTOCOL => {
                if protocols.is_some() || !r.critical || r.body.len() % 2 != 0 {
                    log_decision(ctx, &what, "fail_closed_bad_request");
                    return ke_error(ke_error::BAD_REQUEST);
                }
                protocols = Some(r.values());
            }
            record::AEAD_ALGORITHM => {
                if r.body.len() % 2 != 0 {
                    log_decision(ctx, &what, "fail_closed_bad_request");
                    return ke_error(ke_error::BAD_REQUEST);
                }
                aeads.extend(r.values());
            }
            record::ERROR | record::WARNING | record::NEW_COOKIE => {
                // A client sends none of these.
                log_decision(ctx, &what, "fail_closed_bad_request");
                return ke_error(ke_error::BAD_REQUEST);
            }
            _ if r.critical => {
                log_decision(ctx, &what, "fail_closed_unrecognized_critical_record");
                return ke_error(ke_error::UNRECOGNIZED_CRITICAL_RECORD);
            }
            _ => {}
        }
    }
    let Some(protocols) = protocols else {
        log_decision(ctx, &what, "fail_closed_bad_request");
        return ke_error(ke_error::BAD_REQUEST);
    };
    // RFC 8915 §4.1.2/§4.1.5: no protocol or algorithm in common is answered with an empty
    // record, not an error.
    if !protocols.contains(&codec::NEXT_PROTOCOL_NTPV4) {
        log_decision(ctx, &what, "fail_closed_no_common_protocol");
        return vec![
            Record::new(true, record::NEXT_PROTOCOL, vec![]),
            Record::new(true, record::END_OF_MESSAGE, vec![]),
        ];
    }
    if !aeads.contains(&codec::AEAD_AES_SIV_CMAC_256) {
        log_decision(ctx, &what, "fail_closed_no_common_algorithm");
        return vec![
            Record::u16s(true, record::NEXT_PROTOCOL, &[codec::NEXT_PROTOCOL_NTPV4]),
            Record::new(true, record::AEAD_ALGORITHM, vec![]),
            Record::new(true, record::END_OF_MESSAGE, vec![]),
        ];
    }

    let server_name = tls
        .get_ref()
        .1
        .server_name()
        .map(|n| crate::utils::sanitize::token(n, 255));
    let event = Event::new(
        &actions::KE_REQUEST_EVENT,
        json!({
            "next_protocols": protocols,
            "aead_algorithms": aeads,
            "server_name": server_name,
        }),
    );
    let (name, data, answered) = match ask(shared, Some(id), &event).await {
        Answer::Action(name, data, answered) => (name, data, answered),
        Answer::Failed(decision, _) => {
            // KE has one failure word for every cause.
            log_decision(ctx, &what, decision);
            return ke_error(ke_error::INTERNAL_SERVER_ERROR);
        }
    };
    if name == "nts_ke_reject" {
        log_decision(ctx, &what, "model_reject");
        return ke_error(actions::ke_error_code(&data).unwrap_or(ke_error::BAD_REQUEST));
    }
    let Ok((cookies, server, port)) = actions::ke_accept(&data)
        .map_err(|_| ())
        .and_then(|v| (name == "nts_ke_accept").then_some(v).ok_or(()))
    else {
        log_decision(ctx, &what, "fail_closed_invalid_reply");
        return ke_error(ke_error::INTERNAL_SERVER_ERROR);
    };
    let conn = tls.get_ref().1;
    let keys = (|| -> Result<([u8; 32], [u8; 32])> {
        let c2s = conn.export_keying_material(
            [0u8; 32],
            codec::EXPORTER_LABEL,
            Some(&codec::exporter_context(0)),
        )?;
        let s2c = conn.export_keying_material(
            [0u8; 32],
            codec::EXPORTER_LABEL,
            Some(&codec::exporter_context(1)),
        )?;
        Ok((c2s, s2c))
    })();
    let Ok((c2s, s2c)) = keys else {
        log_decision(ctx, &what, "fail_closed_key_export");
        return ke_error(ke_error::INTERNAL_SERVER_ERROR);
    };
    let mut reply = vec![
        Record::u16s(true, record::NEXT_PROTOCOL, &[codec::NEXT_PROTOCOL_NTPV4]),
        Record::u16s(
            true,
            record::AEAD_ALGORITHM,
            &[codec::AEAD_AES_SIV_CMAC_256],
        ),
    ];
    for _ in 0..cookies {
        reply.push(Record::new(
            false,
            record::NEW_COOKIE,
            shared.cookie_key.seal(&c2s, &s2c),
        ));
    }
    if let Some(server) = server {
        reply.push(Record::new(true, record::NTPV4_SERVER, server.into_bytes()));
    }
    let port = port.unwrap_or(shared.ntp_port);
    if port != 123 {
        reply.push(Record::u16s(true, record::NTPV4_PORT, &[port]));
    }
    reply.push(Record::new(true, record::END_OF_MESSAGE, vec![]));
    log_decision(
        ctx,
        &format!("{what}: {cookies} cookies, NTP port {port}"),
        answered,
    );
    reply
}

// ---------------------------------------------------------------------------------------
// NTS-protected NTP
// ---------------------------------------------------------------------------------------

/// Everything about a request that passed every NTS check.
struct Authenticated {
    version: u8,
    origin: u64,
    unique_id: Vec<u8>,
    c2s: [u8; 32],
    s2c: [u8; 32],
    cookies: usize,
}

/// An unauthenticated NTS NAK (RFC 8915 §5.7): KoD NTSN plus the request's unique id.
fn nak(origin: u64, unique_id: &[u8]) -> Vec<u8> {
    let mut packet = build_kod_packet(4, Some(origin), "NTSN");
    codec::encode_field(&mut packet, field::UNIQUE_IDENTIFIER, unique_id);
    packet
}

/// A reply header carrying the unique id, authenticated under the session's S2C key, with
/// `cookies` fresh cookies inside.
fn seal_reply(
    shared: &Shared,
    request: &Authenticated,
    header: Vec<u8>,
    cookies: usize,
) -> Vec<u8> {
    let mut packet = header;
    codec::encode_field(&mut packet, field::UNIQUE_IDENTIFIER, &request.unique_id);
    let mut inner = Vec::new();
    for _ in 0..cookies {
        codec::encode_field(
            &mut inner,
            field::COOKIE,
            &shared.cookie_key.seal(&request.c2s, &request.s2c),
        );
    }
    codec::seal_authenticator(&mut packet, &request.s2c, &inner);
    packet
}

async fn ntp_request(
    shared: &Arc<Shared>,
    udp: &Arc<UdpSocket>,
    peer: SocketAddr,
    packet: Vec<u8>,
) {
    let ctx = &shared.ctx;
    let what = format!("NTS NTP request from {peer}");
    if packet.len() < 48 {
        log_decision(ctx, &what, "fail_closed_short_packet");
        return;
    }
    let version = (packet[0] >> 3) & 0x07;
    let mode = packet[0] & 0x07;
    let origin = u64::from_be_bytes(packet[40..48].try_into().expect("8 bytes"));
    if mode != 3 || version != 4 {
        log_decision(ctx, &what, "fail_closed_not_ntpv4_client");
        return;
    }
    let request = match codec::parse_fields(&packet).and_then(|f| Ok((codec::read_request(&f)?, f)))
    {
        Ok((r, _)) => r,
        Err(e) => {
            Log::new(Some(&ctx.status_tx)).debug(format!("{what}: {e:#}"));
            log_decision(ctx, &what, "fail_closed_not_nts");
            return;
        }
    };
    let (c2s, s2c) = match shared.cookie_key.open(&request.cookie) {
        Ok(keys) => keys,
        Err(e) => {
            Log::new(Some(&ctx.status_tx)).debug(format!("{what}: cookie: {e:#}"));
            log_decision(
                ctx,
                &format!("{what}: cookie not this server's, NTS NAK"),
                "fail_closed_bad_cookie",
            );
            send(ctx, udp, peer, &nak(origin, &request.unique_id)).await;
            return;
        }
    };
    let inner = match codec::open_authenticator(&packet, &request.authenticator, &c2s)
        .and_then(|plain| codec::parse_inner_fields(&plain))
    {
        Ok(inner) => inner,
        Err(e) => {
            // RFC 8915 §5.7: a request that fails authentication gets no response at all.
            Log::new(Some(&ctx.status_tx)).debug(format!("{what}: authenticator: {e:#}"));
            log_decision(ctx, &what, "fail_closed_bad_authenticator");
            return;
        }
    };
    let placeholders = request.placeholders
        + inner
            .iter()
            .filter(|f| f.kind == field::COOKIE_PLACEHOLDER)
            .count();
    let authenticated = Authenticated {
        version,
        origin,
        unique_id: request.unique_id,
        c2s,
        s2c,
        cookies: (1 + placeholders).min(codec::MAX_COOKIES),
    };
    let Some(slot) = take(&shared.pending, MAX_PENDING_REQUESTS) else {
        log_decision(
            ctx,
            &format!("{what}: {MAX_PENDING_REQUESTS} requests pending, RATE"),
            "fail_closed_pending_limit",
        );
        let reply = seal_reply(
            shared,
            &authenticated,
            build_kod_packet(4, Some(origin), "RATE"),
            1,
        );
        send(ctx, udp, peer, &reply).await;
        return;
    };
    // The task takes the slot over: it holds its own `Arc`, and the slot borrows the counter.
    std::mem::forget(slot);
    let task_shared = shared.clone();
    let udp = udp.clone();
    ctx.state
        .spawn_server_task(ctx.server_id, async move {
            let shared = task_shared;
            let _slot = Slot(&shared.pending);
            answer(&shared, &udp, peer, authenticated).await;
        })
        .await;
}

async fn answer(shared: &Shared, udp: &UdpSocket, peer: SocketAddr, request: Authenticated) {
    let ctx = &shared.ctx;
    let what = format!("NTS NTP request from {peer}");
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let event = Event::new(
        &actions::NTP_REQUEST_EVENT,
        json!({
            "current_time": now,
            "client_transmit_timestamp": request.origin,
            "client_version": request.version,
            "cookies_requested": request.cookies,
        }),
    );
    let failed = |overloaded: bool| {
        build_kod_packet(
            4,
            Some(request.origin),
            if overloaded { "RATE" } else { "INIT" },
        )
    };
    let reply = match ask(shared, None, &event).await {
        Answer::Action(name, data, answered) => match name.as_str() {
            "send_ntp_time_response" => {
                match NtpProtocol::for_request(Some(request.origin), 4).time_response_header(data) {
                    Ok(header) => {
                        log_decision(ctx, &what, answered);
                        Some(seal_reply(shared, &request, header, request.cookies))
                    }
                    _ => {
                        log_decision(ctx, &what, "fail_closed_invalid_reply");
                        Some(seal_reply(shared, &request, failed(false), 1))
                    }
                }
            }
            "nts_nak" => {
                log_decision(ctx, &format!("{what}: NTS NAK"), "model_reject");
                Some(nak(request.origin, &request.unique_id))
            }
            "ignore_request" => {
                log_decision(ctx, &format!("{what}: ignored"), "model_reject");
                None
            }
            _ => {
                log_decision(ctx, &what, "fail_closed_invalid_reply");
                Some(seal_reply(shared, &request, failed(false), 1))
            }
        },
        Answer::Failed(decision, overloaded) => {
            log_decision(ctx, &what, decision);
            Some(seal_reply(shared, &request, failed(overloaded), 1))
        }
    };
    if let Some(reply) = reply {
        send(ctx, udp, peer, &reply).await;
    }
}

async fn send(ctx: &SpawnContext, udp: &UdpSocket, peer: SocketAddr, bytes: &[u8]) {
    if let Err(e) = udp.send_to(bytes, peer).await {
        Log::new(Some(&ctx.status_tx)).warn(format!(
            "NTS NTP reply to {peer} not sent decision=fail_closed_write_error: {e}"
        ));
    }
}

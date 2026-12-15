//! IEEE 1588 (PTPv2) unicast grandmaster over UDP: the event port (319) carries Sync and
//! Delay_Req, the general port (320) Announce, Follow_Up, Delay_Resp and Signaling.
//!
//! Rust owns the wire format, the clock, renewals, cancellation, the transmission schedule
//! and every bound. The handler decides each new unicast grant (§16.1).
pub mod actions;
pub mod codec;

use crate::llm::action_helper::call_llm;
use crate::llm::actions::protocol_trait::ActionResult;
use crate::logging::emit::Log;
use crate::protocol::{Event, SpawnContext};
use crate::server::connection::ConnectionId;
use crate::state::server::{ConnectionState, ConnectionStatus, ProtocolConnectionInfo};
use crate::utils::clock::{Instant, SystemTime, UNIX_EPOCH};
use anyhow::{ensure, Context, Result};
use codec::{message, Grandmaster, Negotiation, Origin, PortIdentity, Timestamp};
use serde_json::json;
use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::net::UdpSocket;

pub const DEFAULT_DOMAIN: u8 = 0;
pub const DEFAULT_PRIORITY: u8 = 128;
pub const DEFAULT_CLOCK_CLASS: u8 = 248;
pub const DEFAULT_CLOCK_ACCURACY: u8 = 0xFE;
pub const DEFAULT_UTC_OFFSET: u8 = 37;
pub const MAX_GRANT_SECS: u32 = 300;
pub const MAX_GRANT_SECS_LIMIT: u64 = 3600;
pub const MAX_GRANTS: usize = 64;
pub const MAX_GRANTS_LIMIT: u64 = 1024;
/// The fastest message rate granted: 2^-4 s, 16 messages a second. A request for more is
/// denied without asking.
pub const MIN_LOG_PERIOD: i8 = -4;
/// The slowest rate a request may name, 2^6 s.
pub const MAX_LOG_PERIOD: i8 = 6;
/// New grants waiting on the handler at once; one more is denied.
pub const MAX_PENDING: usize = 16;
/// How often the transmission schedule is looked at.
const TICK: Duration = Duration::from_millis(20);
/// PTP time source "internal oscillator" (§7.6.2.8): software clock.
const TIME_SOURCE_INTERNAL_OSCILLATOR: u8 = 0xA0;
/// Offset variance meaning "not computed".
const VARIANCE_UNKNOWN: u16 = 0xFFFF;

#[derive(Clone, Copy)]
struct Config {
    domain: u8,
    max_grant: u32,
    max_grants: usize,
    gm: Grandmaster,
}

fn param_u8(ctx: &SpawnContext, name: &str, default: u8) -> Result<u8> {
    let value = ctx
        .startup_params
        .as_ref()
        .map(|p| p.get_optional_u64(name))
        .transpose()?
        .flatten()
        .unwrap_or(default as u64);
    u8::try_from(value).with_context(|| format!("{name} must be 0-255"))
}

fn config(ctx: &SpawnContext, identity: [u8; 8]) -> Result<Config> {
    let params = ctx.startup_params.as_ref();
    let max_grant = params
        .map(|p| p.get_optional_u64("max_grant_secs"))
        .transpose()?
        .flatten()
        .unwrap_or(MAX_GRANT_SECS as u64);
    ensure!(
        (1..=MAX_GRANT_SECS_LIMIT).contains(&max_grant),
        "max_grant_secs must be between 1 and {MAX_GRANT_SECS_LIMIT}"
    );
    let max_grants = params
        .map(|p| p.get_optional_u64("max_grants"))
        .transpose()?
        .flatten()
        .unwrap_or(MAX_GRANTS as u64);
    ensure!(
        (1..=MAX_GRANTS_LIMIT).contains(&max_grants),
        "max_grants must be between 1 and {MAX_GRANTS_LIMIT}"
    );
    Ok(Config {
        domain: param_u8(ctx, "domain", DEFAULT_DOMAIN)?,
        max_grant: max_grant as u32,
        max_grants: max_grants as usize,
        gm: Grandmaster {
            utc_offset: param_u8(ctx, "utc_offset", DEFAULT_UTC_OFFSET)? as i16,
            priority1: param_u8(ctx, "priority1", DEFAULT_PRIORITY)?,
            clock_class: param_u8(ctx, "clock_class", DEFAULT_CLOCK_CLASS)?,
            clock_accuracy: param_u8(ctx, "clock_accuracy", DEFAULT_CLOCK_ACCURACY)?,
            variance: VARIANCE_UNKNOWN,
            priority2: param_u8(ctx, "priority2", DEFAULT_PRIORITY)?,
            identity,
            time_source: TIME_SOURCE_INTERNAL_OSCILLATOR,
        },
    })
}

/// What one port was granted for one message type.
struct Grant {
    /// Where the port's general messages go; its event messages go to the port before.
    general: SocketAddr,
    log_period: i8,
    /// The duration the handler decided; a renewal is never granted for longer.
    duration: u32,
    expires: Instant,
    next_due: Instant,
    sequence: u16,
}

type Key = (PortIdentity, u8);

#[derive(Default)]
struct Master {
    grants: HashMap<Key, Grant>,
    pending: HashSet<Key>,
}

struct Shared {
    ctx: SpawnContext,
    cfg: Config,
    origin: Origin,
    event: UdpSocket,
    general: UdpSocket,
    master: Mutex<Master>,
    signaling_sequence: Mutex<u16>,
}

impl Shared {
    fn master(&self) -> std::sync::MutexGuard<'_, Master> {
        self.master.lock().unwrap_or_else(|e| e.into_inner())
    }
    fn next_signaling(&self) -> u16 {
        let mut s = self
            .signaling_sequence
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *s = s.wrapping_add(1);
        *s
    }
    /// PTP time (TAI) now.
    fn now(&self) -> Timestamp {
        let utc = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        Timestamp::from_duration(utc + Duration::from_secs(self.cfg.gm.utc_offset.max(0) as u64))
    }
}

fn interval(log_period: i8) -> Duration {
    Duration::from_secs_f64(2f64.powi(log_period as i32))
}

/// Bind the event socket at `addr` and the general one at `general` (default: next port).
async fn bind_pair(addr: SocketAddr, general: Option<u16>) -> Result<(UdpSocket, UdpSocket)> {
    if let Some(general) = general {
        let event = UdpSocket::bind(addr).await?;
        let general = UdpSocket::bind(SocketAddr::new(addr.ip(), general))
            .await
            .with_context(|| format!("binding the PTP general port {general}"))?;
        return Ok((event, general));
    }
    if addr.port() != 0 {
        let event = UdpSocket::bind(addr).await?;
        let next = addr.port().checked_add(1).context("no port after 65535")?;
        let general = UdpSocket::bind(SocketAddr::new(addr.ip(), next))
            .await
            .with_context(|| format!("binding the PTP general port {next}"))?;
        return Ok((event, general));
    }
    // Port 0: find a free pair.
    for _ in 0..32 {
        let event = UdpSocket::bind(addr).await?;
        let Some(next) = event.local_addr()?.port().checked_add(1) else {
            continue;
        };
        if let Ok(general) = UdpSocket::bind(SocketAddr::new(addr.ip(), next)).await {
            return Ok((event, general));
        }
    }
    anyhow::bail!("found no free pair of adjacent UDP ports for PTP")
}

pub async fn spawn(ctx: SpawnContext) -> Result<SocketAddr> {
    let general_port = ctx
        .startup_params
        .as_ref()
        .map(|p| p.get_optional_u64("general_port"))
        .transpose()?
        .flatten()
        .map(|p| u16::try_from(p).context("general_port must be 0-65535"))
        .transpose()?;
    let mut identity: [u8; 8] = rand::random();
    identity[3] = 0xff;
    identity[4] = 0xfe;
    let cfg = config(&ctx, identity)?;
    let (event, general) = bind_pair(ctx.legacy_listen_addr(), general_port).await?;
    let event_addr = event.local_addr()?;
    let general_addr = general.local_addr()?;
    let shared = Arc::new(Shared {
        ctx: ctx.clone(),
        cfg,
        origin: Origin {
            domain: cfg.domain,
            source: PortIdentity {
                clock: identity,
                port: 1,
            },
        },
        event,
        general,
        master: Mutex::new(Master::default()),
        signaling_sequence: Mutex::new(0),
    });
    Log::new(Some(&ctx.status_tx)).info(format!(
        "PTP grandmaster {} on event {event_addr}, general {general_addr} (domain {})",
        shared.origin.source.clock_text(),
        cfg.domain
    ));

    let s = shared.clone();
    let event_task = tokio::spawn(async move {
        let mut buf = vec![0u8; codec::MAX_MESSAGE + 1];
        loop {
            let (n, peer) = match s.event.recv_from(&mut buf).await {
                Ok(v) => v,
                Err(e) => {
                    Log::new(Some(&s.ctx.status_tx)).debug(format!("PTP event receive: {e}"));
                    continue;
                }
            };
            let received = s.now();
            if n > codec::MAX_MESSAGE {
                oversized(&s.ctx, peer);
                continue;
            }
            event_message(&s, peer, &buf[..n], received).await;
        }
    });
    ctx.state
        .register_server_task(ctx.server_id, event_task)
        .await;

    let s = shared.clone();
    let general_task = tokio::spawn(async move {
        let mut buf = vec![0u8; codec::MAX_MESSAGE + 1];
        loop {
            let (n, peer) = match s.general.recv_from(&mut buf).await {
                Ok(v) => v,
                Err(e) => {
                    Log::new(Some(&s.ctx.status_tx)).debug(format!("PTP general receive: {e}"));
                    continue;
                }
            };
            if n > codec::MAX_MESSAGE {
                oversized(&s.ctx, peer);
                continue;
            }
            let datagram = buf[..n].to_vec();
            general_message(&s, peer, general_addr, datagram).await;
        }
    });
    ctx.state
        .register_server_task(ctx.server_id, general_task)
        .await;

    let s = shared;
    let schedule = tokio::spawn(async move {
        let mut tick = tokio::time::interval(TICK);
        loop {
            tick.tick().await;
            transmit(&s).await;
        }
    });
    ctx.state
        .register_server_task(ctx.server_id, schedule)
        .await;
    Ok(event_addr)
}

fn oversized(ctx: &SpawnContext, peer: SocketAddr) {
    Log::new(Some(&ctx.status_tx)).warn(format!(
        "PTP datagram of more than {} bytes from {peer} dropped decision=fail_closed_oversized",
        codec::MAX_MESSAGE
    ));
}

fn log_decision(ctx: &SpawnContext, what: &str, decision: &str) {
    let line = format!("{what} decision={decision}");
    if decision.starts_with("fail_closed") || decision == "model_silent" {
        Log::new(Some(&ctx.status_tx)).error(line);
    } else {
        Log::new(Some(&ctx.status_tx)).info(line);
    }
}

/// A Delay_Req gets a Delay_Resp when its port holds a Delay_Resp grant.
async fn event_message(s: &Shared, peer: SocketAddr, b: &[u8], received: Timestamp) {
    let Ok(header) = codec::decode_header(b) else {
        return;
    };
    if header.version != 2 || header.domain != s.cfg.domain || header.kind != message::DELAY_REQ {
        return;
    }
    let destination = {
        let mut m = s.master();
        match m.grants.get_mut(&(header.source, message::DELAY_RESP)) {
            Some(g) if g.general.ip() == peer.ip() && g.expires > Instant::now() => {
                Some((g.general, g.log_period))
            }
            _ => None,
        }
    };
    let Some((general, log_period)) = destination else {
        Log::new(Some(&s.ctx.status_tx)).info(format!(
            "PTP Delay_Req from {peer} ({}) without a Delay_Resp grant dropped \
             decision=fail_closed_no_grant",
            header.source.clock_text()
        ));
        return;
    };
    let reply = codec::encode(
        &s.origin,
        message::DELAY_RESP,
        codec::FLAG_UNICAST,
        header.sequence,
        log_period,
        &codec::delay_resp_body(received, header.source),
    );
    let _ = s.general.send_to(&reply, general).await;
}

/// One row per Signaling datagram, as connectionless servers keep them.
async fn record(ctx: &SpawnContext, peer: SocketAddr, local: SocketAddr, n: usize) -> ConnectionId {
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
                bytes_received: n as u64,
                packets_sent: 0,
                packets_received: 1,
                last_activity: now,
                status: ConnectionStatus::Active,
                status_changed_at: now,
                protocol_info: ProtocolConnectionInfo::empty(),
            },
        )
        .await;
    let _ = ctx.status_tx.send("__UPDATE_UI__".into());
    id
}

async fn signal(
    s: &Shared,
    to: SocketAddr,
    target: PortIdentity,
    tlvs: &[Negotiation],
    row: ConnectionId,
) {
    let reply = codec::encode(
        &s.origin,
        message::SIGNALING,
        codec::FLAG_UNICAST,
        s.next_signaling(),
        0x7f,
        &codec::signaling_body(target, tlvs),
    );
    if let Ok(sent) = s.general.send_to(&reply, to).await {
        s.ctx
            .state
            .update_connection_stats(s.ctx.server_id, row, None, Some(sent as u64), None, Some(1))
            .await;
    }
}

fn deny(kind: u8, log_period: i8) -> Negotiation {
    Negotiation::Grant {
        kind,
        log_period,
        duration: 0,
        renewal: false,
    }
}

async fn general_message(s: &Arc<Shared>, peer: SocketAddr, local: SocketAddr, b: Vec<u8>) {
    let ctx = &s.ctx;
    let Ok(header) = codec::decode_header(&b) else {
        return;
    };
    if header.version != 2 || header.kind != message::SIGNALING {
        return;
    }
    let signaling = match codec::decode_signaling(&b) {
        Ok(sig) => sig,
        Err(e) => {
            Log::new(Some(&ctx.status_tx))
                .debug(format!("PTP Signaling from {peer} refused: {e:#}"));
            return;
        }
    };
    if signaling.header.domain != s.cfg.domain
        || (signaling.target != PortIdentity::ALL && signaling.target != s.origin.source)
    {
        return;
    }
    let row = record(ctx, peer, local, b.len()).await;
    let requester = signaling.header.source;
    let what = format!(
        "PTP unicast request from {peer} ({})",
        requester.clock_text()
    );
    let mut immediate = Vec::new();
    for tlv in signaling.tlvs {
        match tlv {
            Negotiation::Request {
                kind,
                log_period,
                duration,
            } => {
                let key = (requester, kind);
                let label = format!(
                    "{what}: {} every 2^{log_period} s",
                    codec::message_name(kind)
                );
                if !matches!(
                    kind,
                    message::ANNOUNCE | message::SYNC | message::DELAY_RESP
                ) {
                    log_decision(ctx, &label, "fail_closed_unsupported_message");
                    immediate.push(deny(kind, log_period));
                    continue;
                }
                if !(MIN_LOG_PERIOD..=MAX_LOG_PERIOD).contains(&log_period) || duration == 0 {
                    log_decision(ctx, &label, "fail_closed_rate");
                    immediate.push(deny(kind, log_period));
                    continue;
                }
                let admitted = {
                    let mut m = s.master();
                    let now = Instant::now();
                    m.grants.retain(|_, g| g.expires > now);
                    if let Some(g) = m.grants.get_mut(&key) {
                        if g.log_period == log_period && g.general == peer {
                            // A renewal of what was granted: no new decision, and no longer
                            // than the handler granted the first time.
                            let granted = duration.min(g.duration).min(s.cfg.max_grant);
                            g.expires = now + Duration::from_secs(granted as u64);
                            Err(Negotiation::Grant {
                                kind,
                                log_period,
                                duration: granted,
                                renewal: true,
                            })
                        } else {
                            m.grants.remove(&key);
                            admit(&mut m, s.cfg, key, log_period)
                        }
                    } else {
                        admit(&mut m, s.cfg, key, log_period)
                    }
                };
                match admitted {
                    Err(answer) => {
                        if matches!(answer, Negotiation::Grant { duration: 0, .. }) {
                            log_decision(ctx, &label, "fail_closed_capacity");
                        } else {
                            log_decision(ctx, &format!("{label}: renewed"), "rule_answer");
                        }
                        immediate.push(answer);
                    }
                    Ok(false) => {} // the same request is already being decided
                    Ok(true) => {
                        let event = Event::new(
                            &actions::UNICAST_REQUEST_EVENT,
                            json!({
                                "clock_identity": requester.clock_text(),
                                "port_number": requester.port,
                                "address": peer.ip().to_string(),
                                "message_type": codec::message_name(kind),
                                "interval_seconds": 2f64.powi(log_period as i32),
                                "log_inter_message_period": log_period,
                                "requested_duration": duration,
                                "domain": s.cfg.domain,
                            }),
                        );
                        let task = s.clone();
                        ctx.state
                            .spawn_server_task(ctx.server_id, async move {
                                let answer =
                                    decide(&task, peer, key, log_period, duration, &event, &label)
                                        .await;
                                signal(&task, peer, requester, &[answer], row).await;
                            })
                            .await;
                    }
                }
            }
            Negotiation::Cancel { kind } => {
                s.master().grants.remove(&(requester, kind));
                Log::new(Some(&ctx.status_tx))
                    .info(format!("{what}: {} cancelled", codec::message_name(kind)));
                immediate.push(Negotiation::AckCancel { kind });
            }
            _ => {}
        }
    }
    if !immediate.is_empty() {
        signal(s, peer, requester, &immediate, row).await;
    }
}

/// Admit a new grant for the handler: `Ok(true)` to ask, `Ok(false)` when the same request is
/// already being asked about, `Err(denial)` over a bound.
fn admit(
    m: &mut Master,
    cfg: Config,
    key: Key,
    log_period: i8,
) -> std::result::Result<bool, Negotiation> {
    if m.pending.contains(&key) {
        return Ok(false);
    }
    if m.pending.len() >= MAX_PENDING || m.grants.len() + m.pending.len() >= cfg.max_grants {
        return Err(deny(key.1, log_period));
    }
    m.pending.insert(key);
    Ok(true)
}

async fn decide(
    s: &Shared,
    peer: SocketAddr,
    key: Key,
    log_period: i8,
    requested: u32,
    event: &Event,
    label: &str,
) -> Negotiation {
    let ctx = &s.ctx;
    let outcome = call_llm(
        &ctx.llm_client,
        &ctx.state,
        ctx.server_id,
        None,
        event,
        &actions::PtpProtocol,
    )
    .await;
    s.master().pending.remove(&key);
    let result = match outcome {
        Ok(r) => r,
        Err(e) => {
            Log::new(Some(&ctx.status_tx)).debug(format!("PTP handler error: {e:#}"));
            let decision = if crate::utils::WireFailure::classify(&e).is_overloaded() {
                "fail_closed_llm_overloaded"
            } else {
                "fail_closed_llm_error"
            };
            log_decision(ctx, label, decision);
            return deny(key.1, log_period);
        }
    };
    if !result.failures.is_empty() {
        log_decision(ctx, label, "fail_closed_invalid_reply");
        return deny(key.1, log_period);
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
    let (name, data) = match found.len() {
        1 => found.pop().expect("one"),
        0 => {
            log_decision(ctx, label, "model_silent");
            return deny(key.1, log_period);
        }
        _ => {
            log_decision(ctx, label, "fail_closed_invalid_reply");
            return deny(key.1, log_period);
        }
    };
    if name != "ptp_grant_unicast" {
        log_decision(ctx, label, "model_reject");
        return deny(key.1, log_period);
    }
    let Ok(duration) = actions::grant_duration(&data) else {
        log_decision(ctx, label, "fail_closed_invalid_reply");
        return deny(key.1, log_period);
    };
    // Never longer than the port asked for, nor than this instance allows.
    let granted = duration
        .unwrap_or(requested)
        .min(requested)
        .min(s.cfg.max_grant);
    let now = Instant::now();
    {
        let mut m = s.master();
        if m.grants.len() >= s.cfg.max_grants {
            drop(m);
            log_decision(ctx, label, "fail_closed_capacity");
            return deny(key.1, log_period);
        }
        m.grants.insert(
            key,
            Grant {
                general: peer,
                log_period,
                duration: granted,
                expires: now + Duration::from_secs(granted as u64),
                next_due: now,
                sequence: 0,
            },
        );
    }
    log_decision(ctx, &format!("{label}: granted for {granted} s"), answered);
    Negotiation::Grant {
        kind: key.1,
        log_period,
        duration: granted,
        renewal: false,
    }
}

/// Send every Announce and Sync/Follow_Up that is due.
async fn transmit(s: &Shared) {
    let now = Instant::now();
    let due: Vec<(u8, SocketAddr, i8, u16)> = {
        let mut m = s.master();
        m.grants.retain(|_, g| g.expires > now);
        m.grants
            .iter_mut()
            .filter(|((_, kind), g)| {
                g.next_due <= now && matches!(*kind, message::ANNOUNCE | message::SYNC)
            })
            .map(|((_, kind), g)| {
                g.next_due = now + interval(g.log_period);
                g.sequence = g.sequence.wrapping_add(1);
                (*kind, g.general, g.log_period, g.sequence)
            })
            .collect()
    };
    let flags = codec::FLAG_UNICAST | codec::FLAG_PTP_TIMESCALE | codec::FLAG_UTC_OFFSET_VALID;
    for (kind, general, log_period, sequence) in due {
        if kind == message::ANNOUNCE {
            let announce = codec::encode(
                &s.origin,
                message::ANNOUNCE,
                flags,
                sequence,
                log_period,
                &codec::announce_body(s.now(), &s.cfg.gm),
            );
            let _ = s.general.send_to(&announce, general).await;
        } else {
            let event = SocketAddr::new(general.ip(), general.port().saturating_sub(1));
            let sync = codec::encode(
                &s.origin,
                message::SYNC,
                codec::FLAG_UNICAST | codec::FLAG_TWO_STEP,
                sequence,
                log_period,
                &codec::timestamp_body(Timestamp::default()),
            );
            let sent_at = s.now();
            if s.event.send_to(&sync, event).await.is_ok() {
                let follow_up = codec::encode(
                    &s.origin,
                    message::FOLLOW_UP,
                    codec::FLAG_UNICAST,
                    sequence,
                    log_period,
                    &codec::timestamp_body(sent_at),
                );
                let _ = s.general.send_to(&follow_up, general).await;
            }
        }
    }
}

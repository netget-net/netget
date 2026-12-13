//! PPPoE access concentrator (RFC 2516) — NetGet as the BRAS a DSL or fibre host dials.
//!
//! `codec.rs` is the wire format, `fsm.rs` the RFC 1661 negotiation automaton,
//! `negotiation.rs` what LCP and IPCP ask for and accept, `link.rs` the two transports. This
//! file is the discovery stage and one task per session.
//!
//! # What the model decides, and what happens when it does not
//!
//! | Moment | Event | No answer / backend failure |
//! |---|---|---|
//! | PADI | `pppoe_padi` | no PADO (RFC 2516 §5.2: an AC that will not serve stays silent) |
//! | PADR | `pppoe_padr` | PADS with SESSION_ID 0 and Generic-Error (AC-System-Error when the backend is overloaded) |
//! | PAP / CHAP | `pppoe_auth_request` | Authenticate-Nak / CHAP Failure, then LCP Terminate and PADT |
//! | IPCP | `pppoe_ipcp_request` | LCP Terminate and PADT |
//!
//! Each outcome is logged with a `decision=` tag that keeps the model's refusal
//! (`model_reject`) apart from its silence (`fail_closed_no_action`) and from a backend failure
//! (`fail_closed_llm_error`). Authentication is never an accept the model hands over: the model
//! names the secret, NetGet compares the PAP password or verifies the CHAP-MD5 response.

pub mod actions;
pub mod codec;
pub mod fsm;
pub mod link;
pub mod negotiation;

use crate::llm::action_helper::call_llm;
use crate::llm::actions::protocol_trait::{ActionResult, Protocol, Server};
use crate::logging::emit::Log;
use crate::protocol::{Event, SpawnContext};
use crate::server::connection::ConnectionId;
use crate::state::app_state::AppState;
use crate::state::client_handles::{ClientCommand, ClientSendOutcome};
use crate::state::ServerId;
use crate::utils::clock::Instant;
use crate::utils::WireFailure;
use actions::PppoeProtocol;
use anyhow::{Context, Result};
use codec::{AuthProtocol, EthernetFrame, Tag};
use fsm::{Fsm, Out, Timers};
use link::{Link, LinkTx};
use negotiation::{IpcpConcentrator, LcpPolicy};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::mpsc;

pub use actions::PppoeProtocol as PppoeServerProtocol;

pub const DEFAULT_AC_NAME: &str = "netget";
pub const DEFAULT_AUTH: &str = "chap,pap";
pub const DEFAULT_LOCAL_IP: &str = "10.64.0.1";
pub const MAX_SESSIONS: u64 = 64;
pub const DISCOVERY_PER_MAC: u64 = 10;
pub const DISCOVERY_WINDOW: Duration = Duration::from_secs(10);
pub const AUTH_TIMEOUT: Duration = Duration::from_secs(30);
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(300);
/// How long a PADO's offer stays valid for the PADR that follows it.
pub const OFFER_TTL: Duration = Duration::from_secs(60);
/// Frames queued for one session task; past it frames are dropped.
pub const SESSION_QUEUE: usize = 64;
/// Discovery decisions in flight at once; past it discovery packets are dropped.
pub const MAX_PENDING_DECISIONS: usize = 32;
/// MAC addresses the discovery rate limiter and the offer table remember.
pub const MAX_TRACKED_MACS: usize = 4096;
const CHAP_CHALLENGE_LEN: usize = 16;

struct Config {
    ac_name: String,
    auth: Vec<AuthProtocol>,
    local_ip: Ipv4Addr,
    max_sessions: usize,
    discovery_per_mac: u32,
    discovery_window: Duration,
    timers: Timers,
    auth_timeout: Duration,
    idle_timeout: Duration,
}

fn parse_auth(text: &str) -> Result<Vec<AuthProtocol>> {
    let text = text.trim().to_ascii_lowercase();
    if text == "none" {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for part in text.split(',').map(str::trim) {
        let p = match part {
            "chap" | "chap-md5" => AuthProtocol::ChapMd5,
            "pap" => AuthProtocol::Pap,
            other => anyhow::bail!(
                "auth must be 'chap', 'pap', a comma-separated preference of both, or 'none'; \
                 got {other:?}"
            ),
        };
        if !out.contains(&p) {
            out.push(p);
        }
    }
    Ok(out)
}

fn secs(params: &crate::protocol::StartupParams, key: &str, default: Duration) -> Result<Duration> {
    Ok(match params.get_optional_u64(key)? {
        Some(0) => anyhow::bail!("{key} must be at least 1"),
        Some(s) => Duration::from_secs(s),
        None => default,
    })
}

fn count(params: &crate::protocol::StartupParams, key: &str, default: u64) -> Result<u64> {
    match params.get_optional_u64(key)? {
        Some(0) => anyhow::bail!("{key} must be at least 1"),
        Some(n) => Ok(n),
        None => Ok(default),
    }
}

/// Everything the discovery handlers and session tasks share.
struct Shared {
    cfg: Config,
    state: Arc<AppState>,
    status_tx: mpsc::UnboundedSender<String>,
    server_id: ServerId,
    llm_client: crate::llm::ollama_client::OllamaClient,
    tx: LinkTx,
    mac: [u8; 6],
    local_addr: SocketAddr,
    cookie_key: [u8; 16],
    sessions: Mutex<HashMap<u16, SessionEntry>>,
    offers: Mutex<HashMap<[u8; 6], Offer>>,
    pending: AtomicUsize,
}

struct SessionEntry {
    mac: [u8; 6],
    host_uniq: Option<Vec<u8>>,
    /// The PADS that created it, re-sent when the host repeats its PADR.
    pads: Vec<u8>,
    inbound: mpsc::Sender<Inbound>,
    /// Set by the session once the host has spoken PPP; a repeated PADR after that is not a
    /// retransmission.
    started: Arc<std::sync::atomic::AtomicBool>,
}

enum Inbound {
    Ppp(Vec<u8>),
    Padt,
}

struct Offer {
    services: Vec<String>,
    any: bool,
    at: Instant,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// The model's answer to one decision event.
enum Asked {
    Action { name: String, data: Value },
    Nothing,
    Failed(anyhow::Error),
}

impl Shared {
    fn log(&self) -> Log<'_> {
        Log::new(Some(&self.status_tx))
    }

    fn cookie(&self, mac: &[u8; 6]) -> Vec<u8> {
        use md5::{Digest, Md5};
        let mut h = Md5::new();
        h.update(self.cookie_key);
        h.update(mac);
        h.finalize().to_vec()
    }

    fn send(&self, dst: [u8; 6], vlan: Option<u16>, ethertype: u16, pppoe: &[u8]) -> usize {
        match codec::build_ethernet(dst, self.mac, vlan, ethertype, pppoe)
            .map_err(anyhow::Error::from)
            .and_then(|frame| self.tx.send(dst, &frame).map(|_| frame.len()))
        {
            Ok(n) => n,
            Err(e) => {
                self.log().warn(format!(
                    "PPPoE could not send to {}: {e:#}",
                    codec::format_mac(&dst)
                ));
                0
            }
        }
    }

    fn send_discovery(
        &self,
        dst: [u8; 6],
        vlan: Option<u16>,
        code: u8,
        session: u16,
        tags: &[Tag],
    ) -> Vec<u8> {
        match codec::build_discovery(code, session, tags) {
            Ok(pkt) => {
                self.send(dst, vlan, codec::ETHERTYPE_PPPOE_DISCOVERY, &pkt);
                pkt
            }
            Err(e) => {
                self.log().warn(format!(
                    "PPPoE could not encode a {}: {e}",
                    codec::pppoe_code_name(code)
                ));
                Vec::new()
            }
        }
    }

    /// Ask the model (or a rule) one decision, keeping only an action the event offers.
    async fn ask(&self, event: Event, connection: Option<ConnectionId>) -> Asked {
        let allowed: Vec<String> = event
            .event_type
            .actions
            .iter()
            .map(|a| a.name.clone())
            .collect();
        match call_llm(
            &self.llm_client,
            &self.state,
            self.server_id,
            connection,
            &event,
            &PppoeProtocol::new(),
        )
        .await
        {
            Ok(result) => {
                for f in &result.failures {
                    tracing::debug!("PPPoE {}: an action failed: {:?}", event.id(), f);
                }
                for r in result.protocol_results {
                    if let ActionResult::Custom { name, data } = r {
                        if allowed.contains(&name) {
                            return Asked::Action { name, data };
                        }
                    }
                }
                Asked::Nothing
            }
            Err(e) => Asked::Failed(e),
        }
    }

    fn active_sessions(&self) -> usize {
        lock(&self.sessions).len()
    }
}

fn single_service_name(tags: &[Tag]) -> Option<String> {
    let mut it = tags
        .iter()
        .filter(|t| t.tag_type == codec::TAG_SERVICE_NAME);
    let first = it.next()?;
    if it.next().is_some() {
        return None;
    }
    Some(String::from_utf8_lossy(&first.value).into_owned())
}

fn tag_value(tags: &[Tag], tag_type: u16) -> Option<Vec<u8>> {
    codec::find_tag(tags, tag_type).map(|t| t.value.clone())
}

fn vlan_json(vlan: Option<u16>) -> Value {
    vlan.map(|t| json!(codec::vlan_id(t)))
        .unwrap_or(Value::Null)
}

// ---------------------------------------------------------------------------
// Startup
// ---------------------------------------------------------------------------

pub async fn spawn(ctx: SpawnContext) -> Result<SocketAddr> {
    let socket_addr = ctx.socket_addr();
    let legacy = ctx.legacy_listen_addr();
    let interface = ctx.interface().map(str::to_string);
    let SpawnContext {
        llm_client,
        state,
        status_tx,
        server_id,
        startup_params,
        ..
    } = ctx;
    let params = match startup_params {
        Some(p) => p,
        None => crate::protocol::StartupParams::new(
            json!({}),
            PppoeProtocol::new().get_startup_parameters(),
        )?,
    };
    let transport = params
        .get_optional_string("transport")?
        .unwrap_or_else(|| link::TRANSPORT_RAW.to_string())
        .to_ascii_lowercase();
    let local_ip: Ipv4Addr = params
        .get_optional_string("local_ip")?
        .unwrap_or_else(|| DEFAULT_LOCAL_IP.to_string())
        .parse()
        .context("local_ip must be an IPv4 address")?;
    let ac_name = params
        .get_optional_string("ac_name")?
        .unwrap_or_else(|| DEFAULT_AC_NAME.to_string());
    anyhow::ensure!(
        !ac_name.is_empty()
            && ac_name.len() <= 255
            && !crate::utils::sanitize::has_controls(&ac_name),
        "ac_name must be 1 to 255 printable octets"
    );
    let cfg = Config {
        ac_name,
        auth: parse_auth(
            &params
                .get_optional_string("auth")?
                .unwrap_or_else(|| DEFAULT_AUTH.to_string()),
        )?,
        local_ip,
        max_sessions: count(&params, "max_sessions", MAX_SESSIONS)? as usize,
        discovery_per_mac: count(&params, "discovery_per_mac", DISCOVERY_PER_MAC)?
            .min(u32::MAX as u64) as u32,
        discovery_window: secs(&params, "discovery_window_secs", DISCOVERY_WINDOW)?,
        timers: Timers {
            restart: secs(&params, "restart_timer_secs", fsm::RESTART_TIMER)?,
            max_configure: count(&params, "max_configure", fsm::MAX_CONFIGURE as u64)?.min(255)
                as u32,
            max_terminate: count(&params, "max_terminate", fsm::MAX_TERMINATE as u64)?.min(255)
                as u32,
            max_failure: count(&params, "max_failure", fsm::MAX_FAILURE as u64)?.min(255) as u32,
        },
        auth_timeout: secs(&params, "auth_timeout_secs", AUTH_TIMEOUT)?,
        idle_timeout: secs(&params, "idle_timeout_secs", IDLE_TIMEOUT)?,
    };
    let local_mac = params.get_optional_string("local_mac")?;

    let link = match transport.as_str() {
        link::TRANSPORT_UDP => {
            let mac = match local_mac {
                Some(m) => link::parse_mac(&m)?,
                None => link::test_mac(0x4e, server_id.as_u32()),
            };
            Link::open_udp(socket_addr.unwrap_or(legacy), mac, None).await?
        }
        link::TRANSPORT_RAW => {
            anyhow::ensure!(
                local_mac.is_none(),
                "local_mac applies to the udp transport only; the raw transport uses the \
                 interface's own address"
            );
            let interface = interface
                .context("PPPoE with transport 'raw' needs an interface to serve on (e.g. eth1)")?;
            Link::open_raw(&interface)?
        }
        other => anyhow::bail!(
            "Unknown PPPoE transport '{other}'. Use 'raw' (real Ethernet, needs packet-capture \
             privilege) or 'udp' (the test transport)."
        ),
    };
    let local_addr = link
        .local_addr()
        .unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
    let log = Log::new(Some(&status_tx));
    log.info(format!(
        "PPPoE access concentrator listening on {local_addr}"
    ));
    log.info(format!(
        "PPPoE {} as {} (AC-Name {:?}, auth {}, local {})",
        link.describe(),
        codec::format_mac(&link.mac()),
        cfg.ac_name,
        if cfg.auth.is_empty() {
            "none".to_string()
        } else {
            cfg.auth
                .iter()
                .map(|a| a.name())
                .collect::<Vec<_>>()
                .join(",")
        },
        cfg.local_ip
    ));

    let shared = Arc::new(Shared {
        cfg,
        state: state.clone(),
        status_tx,
        server_id,
        llm_client,
        tx: link.sender(),
        mac: link.mac(),
        local_addr,
        cookie_key: rand::random(),
        sessions: Mutex::new(HashMap::new()),
        offers: Mutex::new(HashMap::new()),
        pending: AtomicUsize::new(0),
    });
    let handle = tokio::spawn(run(shared, link));
    state.register_server_task(server_id, handle).await;
    Ok(local_addr)
}

// ---------------------------------------------------------------------------
// The receive loop
// ---------------------------------------------------------------------------

/// Fixed-window counter of discovery packets per MAC.
struct RateLimit {
    seen: HashMap<[u8; 6], (Instant, u32)>,
}

impl RateLimit {
    fn allow(&mut self, mac: [u8; 6], limit: u32, window: Duration) -> bool {
        let now = Instant::now();
        if self.seen.len() >= MAX_TRACKED_MACS && !self.seen.contains_key(&mac) {
            self.seen
                .retain(|_, (start, _)| now.duration_since(*start) < window);
            if self.seen.len() >= MAX_TRACKED_MACS {
                return false;
            }
        }
        let entry = self.seen.entry(mac).or_insert((now, 0));
        if now.duration_since(entry.0) >= window {
            *entry = (now, 0);
        }
        entry.1 += 1;
        entry.1 <= limit
    }
}

async fn run(shared: Arc<Shared>, mut link: Link) {
    let mut rate = RateLimit {
        seen: HashMap::new(),
    };
    let mut rate_drops: u64 = 0;
    while let Some(received) = link.recv().await {
        let frame = received.frame;
        match frame.ethertype {
            codec::ETHERTYPE_PPPOE_DISCOVERY => {
                if !rate.allow(
                    frame.source,
                    shared.cfg.discovery_per_mac,
                    shared.cfg.discovery_window,
                ) {
                    rate_drops += 1;
                    if rate_drops.is_power_of_two() {
                        shared.log().warn(format!(
                            "PPPoE dropped discovery from {}: more than {} in {}s \
                             decision=dropped_rate_limit ({rate_drops} dropped so far)",
                            codec::format_mac(&frame.source),
                            shared.cfg.discovery_per_mac,
                            shared.cfg.discovery_window.as_secs()
                        ));
                    }
                    continue;
                }
                discovery(&shared, frame, received.udp_from).await;
            }
            codec::ETHERTYPE_PPPOE_SESSION => {
                if frame.destination != shared.mac {
                    continue;
                }
                let Ok(packet) = codec::parse_pppoe(&frame.payload) else {
                    continue;
                };
                if packet.code != codec::CODE_SESSION_DATA {
                    continue;
                }
                let sender = {
                    let sessions = lock(&shared.sessions);
                    sessions
                        .get(&packet.session_id)
                        .filter(|s| s.mac == frame.source)
                        .map(|s| s.inbound.clone())
                };
                match sender {
                    Some(tx) => {
                        if tx.try_send(Inbound::Ppp(packet.payload)).is_err() {
                            tracing::debug!(
                                "PPPoE session {} queue full, frame dropped",
                                packet.session_id
                            );
                        }
                    }
                    None => tracing::debug!(
                        "PPPoE session frame for unknown session {} from {}",
                        packet.session_id,
                        codec::format_mac(&frame.source)
                    ),
                }
            }
            _ => {}
        }
    }
    shared
        .log()
        .warn("PPPoE link closed; the access concentrator stops");
}

async fn discovery(shared: &Arc<Shared>, frame: EthernetFrame, udp_from: Option<SocketAddr>) {
    let packet = match codec::parse_pppoe(&frame.payload) {
        Ok(p) => p,
        Err(e) => {
            tracing::debug!(
                "PPPoE discovery packet from {} dropped: {e}",
                codec::format_mac(&frame.source)
            );
            return;
        }
    };
    let for_us = frame.destination == shared.mac;
    match packet.code {
        codec::CODE_PADI if frame.destination == codec::BROADCAST_MAC || for_us => {}
        codec::CODE_PADR if for_us => {}
        codec::CODE_PADT if for_us => {
            let sender = {
                let sessions = lock(&shared.sessions);
                sessions
                    .get(&packet.session_id)
                    .filter(|s| s.mac == frame.source)
                    .map(|s| s.inbound.clone())
            };
            if let Some(tx) = sender {
                let _ = tx.try_send(Inbound::Padt);
            }
            return;
        }
        _ => return,
    }
    let tags = match codec::parse_tags(&packet.payload) {
        Ok(t) => t,
        Err(e) => {
            shared.log().debug(format!(
                "PPPoE {} from {} dropped: {e} decision=dropped_malformed",
                codec::pppoe_code_name(packet.code),
                codec::format_mac(&frame.source)
            ));
            return;
        }
    };
    if shared.pending.fetch_add(1, Ordering::SeqCst) >= MAX_PENDING_DECISIONS {
        shared.pending.fetch_sub(1, Ordering::SeqCst);
        shared.log().warn(format!(
            "PPPoE dropped a {} from {}: {MAX_PENDING_DECISIONS} discovery decisions already \
             pending decision=dropped_busy",
            codec::pppoe_code_name(packet.code),
            codec::format_mac(&frame.source)
        ));
        return;
    }
    let task_shared = shared.clone();
    let code = packet.code;
    shared
        .state
        .spawn_server_task(shared.server_id, async move {
            if code == codec::CODE_PADI {
                on_padi(&task_shared, &frame, &tags).await;
            } else {
                on_padr(&task_shared, &frame, &tags, udp_from).await;
            }
            task_shared.pending.fetch_sub(1, Ordering::SeqCst);
        })
        .await;
}

/// Tags every reply echoes: Host-Uniq and Relay-Session-Id (RFC 2516 §5, Appendix A).
fn echoed(tags: &[Tag]) -> Vec<Tag> {
    tags.iter()
        .filter(|t| t.tag_type == codec::TAG_HOST_UNIQ || t.tag_type == codec::TAG_RELAY_SESSION_ID)
        .cloned()
        .collect()
}

async fn on_padi(shared: &Arc<Shared>, frame: &EthernetFrame, tags: &[Tag]) {
    let mac = codec::format_mac(&frame.source);
    let Some(service) = single_service_name(tags) else {
        shared.log().debug(format!(
            "PPPoE PADI from {mac} without exactly one Service-Name dropped decision=dropped_malformed"
        ));
        return;
    };
    let active = shared.active_sessions();
    if active >= shared.cfg.max_sessions {
        shared.log().warn(format!(
            "PPPoE PADI from {mac} unanswered: {active} sessions open, the cap decision=at_capacity"
        ));
        return;
    }
    let event = Event::new(
        &actions::PPPOE_PADI_EVENT,
        json!({
            "source_mac": mac,
            "vlan_id": vlan_json(frame.vlan_tci),
            "service_name": crate::utils::sanitize::line_field(&service),
            "host_uniq_present": codec::find_tag(tags, codec::TAG_HOST_UNIQ).is_some(),
            "relay_session_id_present": codec::find_tag(tags, codec::TAG_RELAY_SESSION_ID).is_some(),
            "active_sessions": active,
            "max_sessions": shared.cfg.max_sessions,
        }),
    );
    let (name, data) =
        match shared.ask(event, None).await {
            Asked::Action { name, data } => (name, data),
            Asked::Nothing => {
                shared.log().info(format!(
                    "PPPoE PADI from {mac}: no answer, no PADO decision=fail_closed_no_action"
                ));
                return;
            }
            Asked::Failed(e) => {
                let category = WireFailure::classify(&e);
                shared.log().warn(format!(
                "PPPoE PADI from {mac}: model unavailable, no PADO decision=fail_closed_llm_error \
                 category={}",
                if category.is_overloaded() { "overloaded" } else { "unavailable" }
            ));
                shared
                    .log()
                    .debug(format!("PPPoE PADI decision error: {e:#}"));
                return;
            }
        };
    if name != "offer_pppoe_service" {
        shared.log().info(format!(
            "PPPoE PADI from {mac} ignored by the model decision=model_reject"
        ));
        return;
    }
    let offered: Vec<String> = data["service_names"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let any = offered.iter().any(String::is_empty);
    if !service.is_empty() && !any && !offered.contains(&service) {
        shared.log().info(format!(
            "PPPoE PADI from {mac} asked for service {:?}, which the answer does not offer; no \
             PADO decision=service_not_offered",
            crate::utils::sanitize::line_field(&service)
        ));
        return;
    }
    let ac_name = data["ac_name"]
        .as_str()
        .map(str::to_string)
        .unwrap_or_else(|| shared.cfg.ac_name.clone());
    // The PADO repeats the requested Service-Name first, then the others offered.
    let mut names = vec![service.clone()];
    for n in offered.iter().filter(|n| !n.is_empty() && **n != service) {
        names.push(n.clone());
    }
    let mut out = vec![Tag::new(codec::TAG_AC_NAME, ac_name.into_bytes())];
    out.extend(
        names
            .iter()
            .map(|n| Tag::new(codec::TAG_SERVICE_NAME, n.clone().into_bytes())),
    );
    out.push(Tag::new(codec::TAG_AC_COOKIE, shared.cookie(&frame.source)));
    out.extend(echoed(tags));
    {
        let mut offers = lock(&shared.offers);
        if offers.len() >= MAX_TRACKED_MACS {
            offers.retain(|_, o| o.at.elapsed() < OFFER_TTL);
            if offers.len() >= MAX_TRACKED_MACS {
                offers.clear();
            }
        }
        offers.insert(
            frame.source,
            Offer {
                services: names.clone(),
                any,
                at: Instant::now(),
            },
        );
    }
    shared.send_discovery(frame.source, frame.vlan_tci, codec::CODE_PADO, 0, &out);
    shared.log().info(format!(
        "PPPoE PADO to {mac} offering {:?} decision=model_offer",
        names
    ));
}

async fn on_padr(
    shared: &Arc<Shared>,
    frame: &EthernetFrame,
    tags: &[Tag],
    udp_from: Option<SocketAddr>,
) {
    let mac_text = codec::format_mac(&frame.source);
    if tag_value(tags, codec::TAG_AC_COOKIE).as_deref()
        != Some(shared.cookie(&frame.source).as_slice())
    {
        shared.log().info(format!(
            "PPPoE PADR from {mac_text} without this server's AC-Cookie dropped \
             decision=dropped_bad_cookie"
        ));
        return;
    }
    let Some(service) = single_service_name(tags) else {
        shared.log().debug(format!(
            "PPPoE PADR from {mac_text} without exactly one Service-Name dropped decision=dropped_malformed"
        ));
        return;
    };
    let host_uniq = tag_value(tags, codec::TAG_HOST_UNIQ);
    let mut reply_tags = vec![Tag::new(
        codec::TAG_SERVICE_NAME,
        service.clone().into_bytes(),
    )];
    reply_tags.extend(echoed(tags));
    let refuse = |tag: u16, text: &str| {
        let mut t = reply_tags.clone();
        t.push(Tag::new(tag, text.as_bytes().to_vec()));
        shared.send_discovery(frame.source, frame.vlan_tci, codec::CODE_PADS, 0, &t);
    };

    // A repeated PADR whose PADS was lost: send the same PADS again, ask nothing.
    let repeat = {
        let sessions = lock(&shared.sessions);
        sessions
            .iter()
            .find(|(_, s)| {
                s.mac == frame.source
                    && s.host_uniq == host_uniq
                    && !s.started.load(Ordering::SeqCst)
            })
            .map(|(_, s)| s.pads.clone())
    };
    if let Some(pads) = repeat {
        shared.send(
            frame.source,
            frame.vlan_tci,
            codec::ETHERTYPE_PPPOE_DISCOVERY,
            &pads,
        );
        shared
            .log()
            .debug(format!("PPPoE repeated PADS to {mac_text}"));
        return;
    }

    let offered = {
        let offers = lock(&shared.offers);
        offers
            .get(&frame.source)
            .filter(|o| o.at.elapsed() < OFFER_TTL)
            .map(|o| o.any || o.services.contains(&service))
    };
    if offered != Some(true) {
        refuse(codec::TAG_SERVICE_NAME_ERROR, "service not offered");
        shared.log().info(format!(
            "PPPoE PADR from {mac_text} for service {:?}, which no current PADO offered: \
             Service-Name-Error decision=service_not_offered",
            crate::utils::sanitize::line_field(&service)
        ));
        return;
    }
    let active = shared.active_sessions();
    if active >= shared.cfg.max_sessions {
        refuse(codec::TAG_AC_SYSTEM_ERROR, "no free session");
        shared.log().warn(format!(
            "PPPoE PADR from {mac_text} refused: {active} sessions open, the cap \
             decision=at_capacity"
        ));
        return;
    }
    let event = Event::new(
        &actions::PPPOE_PADR_EVENT,
        json!({
            "source_mac": mac_text,
            "vlan_id": vlan_json(frame.vlan_tci),
            "service_name": crate::utils::sanitize::line_field(&service),
            "active_sessions": active,
            "max_sessions": shared.cfg.max_sessions,
        }),
    );
    match shared.ask(event, None).await {
        Asked::Action { name, .. } if name == "accept_pppoe_session" => {}
        Asked::Action { data, .. } => {
            let reason = data["reason"]
                .as_str()
                .unwrap_or("session refused")
                .to_string();
            refuse(codec::TAG_GENERIC_ERROR, &reason);
            shared.log().info(format!(
                "PPPoE PADR from {mac_text} refused by the model decision=model_reject"
            ));
            return;
        }
        Asked::Nothing => {
            refuse(codec::TAG_GENERIC_ERROR, "session refused");
            shared.log().info(format!(
                "PPPoE PADR from {mac_text}: no answer, Generic-Error PADS \
                 decision=fail_closed_no_action"
            ));
            return;
        }
        Asked::Failed(e) => {
            let category = WireFailure::classify(&e);
            let tag = if category.is_overloaded() {
                codec::TAG_AC_SYSTEM_ERROR
            } else {
                codec::TAG_GENERIC_ERROR
            };
            refuse(tag, category.prefixed_text());
            shared.log().warn(format!(
                "PPPoE PADR from {mac_text}: model unavailable, refused \
                 decision=fail_closed_llm_error category={}",
                if category.is_overloaded() {
                    "overloaded"
                } else {
                    "unavailable"
                }
            ));
            shared
                .log()
                .debug(format!("PPPoE PADR decision error: {e:#}"));
            return;
        }
    }

    // Allocate a session id and register the session before the PADS goes out, so the
    // host's first LCP frame finds it.
    let (inbound_tx, inbound_rx) = mpsc::channel(SESSION_QUEUE);
    let started = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let session_id = {
        let mut sessions = lock(&shared.sessions);
        if sessions.len() >= shared.cfg.max_sessions {
            None
        } else {
            let span = u32::from(codec::LAST_SESSION_ID - codec::FIRST_SESSION_ID) + 1;
            let start: u32 = rand::random::<u32>() % span;
            (0..span)
                .map(|i| codec::FIRST_SESSION_ID + ((start + i) % span) as u16)
                .find(|id| !sessions.contains_key(id))
                .inspect(|id| {
                    sessions.insert(
                        *id,
                        SessionEntry {
                            mac: frame.source,
                            host_uniq: host_uniq.clone(),
                            pads: Vec::new(),
                            inbound: inbound_tx.clone(),
                            started: started.clone(),
                        },
                    );
                })
        }
    };
    let Some(session_id) = session_id else {
        refuse(codec::TAG_AC_SYSTEM_ERROR, "no free session");
        shared.log().warn(format!(
            "PPPoE PADR from {mac_text} refused: the session cap was reached meanwhile \
             decision=at_capacity"
        ));
        return;
    };
    reply_tags.insert(
        0,
        Tag::new(codec::TAG_AC_NAME, shared.cfg.ac_name.clone().into_bytes()),
    );
    let pads = match codec::build_discovery(codec::CODE_PADS, session_id, &reply_tags) {
        Ok(p) => p,
        Err(e) => {
            lock(&shared.sessions).remove(&session_id);
            shared
                .log()
                .warn(format!("PPPoE could not encode a PADS: {e}"));
            return;
        }
    };
    if let Some(entry) = lock(&shared.sessions).get_mut(&session_id) {
        entry.pads = pads.clone();
    }

    let connection_id = ConnectionId::new(shared.state.get_next_unified_id().await);
    {
        use crate::state::server::{ConnectionState, ConnectionStatus, ProtocolConnectionInfo};
        let now = Instant::now();
        shared
            .state
            .add_connection_to_server(
                shared.server_id,
                ConnectionState {
                    id: connection_id,
                    remote_addr: udp_from
                        .unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)),
                    local_addr: shared.local_addr,
                    bytes_sent: 0,
                    bytes_received: 0,
                    packets_sent: 0,
                    packets_received: 0,
                    last_activity: now,
                    status: ConnectionStatus::Active,
                    status_changed_at: now,
                    protocol_info: ProtocolConnectionInfo::new(json!({
                        "host_mac": mac_text,
                        "session_id": session_id,
                        "service_name": crate::utils::sanitize::line_field(&service),
                    })),
                },
            )
            .await;
    }
    let commands = crate::server::peer_support::register_peer_channel(
        &shared.state,
        shared.server_id,
        connection_id.as_u32(),
    )
    .await;
    let _ = shared.status_tx.send("__UPDATE_UI__".to_string());

    let session = Session::new(
        shared.clone(),
        session_id,
        frame.source,
        frame.vlan_tci,
        connection_id,
        started,
    );
    // The PADS goes out before the session's first Configure-Request, which a host would
    // drop as belonging to no session.
    shared.send(
        frame.source,
        frame.vlan_tci,
        codec::ETHERTYPE_PPPOE_DISCOVERY,
        &pads,
    );
    shared
        .state
        .spawn_server_task(shared.server_id, session.run(inbound_rx, commands))
        .await;
    shared.log().info(format!(
        "PPPoE PADS to {mac_text}: session {session_id} for service {:?} decision=model_accept",
        crate::utils::sanitize::line_field(&service)
    ));
}

// ---------------------------------------------------------------------------
// One session
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Establish,
    Authenticate,
    Network,
    Terminating,
    Dead,
}

struct Chap {
    identifier: u8,
    challenge: Vec<u8>,
    sends_left: u32,
    deadline: Option<Instant>,
}

struct Session {
    sh: Arc<Shared>,
    id: u16,
    mac: [u8; 6],
    vlan: Option<u16>,
    conn: ConnectionId,
    started: Arc<std::sync::atomic::AtomicBool>,
    lcp: Fsm,
    lcp_policy: LcpPolicy,
    ipcp: Fsm,
    ipcp_policy: Option<IpcpConcentrator>,
    phase: Phase,
    auth_deadline: Option<Instant>,
    chap: Option<Chap>,
    next_chap_id: u8,
    /// The last authentication reply, by identifier, for a peer that repeats its request.
    auth_reply: Option<(u8, u16, Vec<u8>)>,
    peer_name: String,
    next_echo_id: u8,
    last_heard: Instant,
    padt_from_peer: bool,
    end_reason: String,
    ip_packets: u64,
    ip_octets: u64,
    oversize_drops: u64,
    /// Octets and frames sent since the dashboard row was last updated.
    unreported_sent: [std::sync::atomic::AtomicU64; 2],
}

impl Session {
    fn new(
        sh: Arc<Shared>,
        id: u16,
        mac: [u8; 6],
        vlan: Option<u16>,
        conn: ConnectionId,
        started: Arc<std::sync::atomic::AtomicBool>,
    ) -> Self {
        let timers = sh.cfg.timers;
        let lcp_policy = LcpPolicy::concentrator(sh.cfg.auth.clone());
        Self {
            sh,
            id,
            mac,
            vlan,
            conn,
            started,
            lcp: Fsm::new(codec::PPP_LCP, timers),
            lcp_policy,
            ipcp: Fsm::new(codec::PPP_IPCP, timers),
            ipcp_policy: None,
            phase: Phase::Establish,
            auth_deadline: None,
            chap: None,
            next_chap_id: rand::random(),
            auth_reply: None,
            peer_name: String::new(),
            next_echo_id: 1,
            last_heard: Instant::now(),
            padt_from_peer: false,
            end_reason: String::new(),
            ip_packets: 0,
            ip_octets: 0,
            oversize_drops: 0,
            unreported_sent: Default::default(),
        }
    }

    fn label(&self) -> String {
        format!(
            "PPPoE session {} ({})",
            self.id,
            codec::format_mac(&self.mac)
        )
    }

    fn send_ppp(&self, protocol: u16, information: &[u8]) -> usize {
        match codec::build_session(self.id, protocol, information) {
            Ok(pkt) => {
                let n = self
                    .sh
                    .send(self.mac, self.vlan, codec::ETHERTYPE_PPPOE_SESSION, &pkt);
                if n > 0 {
                    self.unreported_sent[0].fetch_add(n as u64, Ordering::Relaxed);
                    self.unreported_sent[1].fetch_add(1, Ordering::Relaxed);
                }
                n
            }
            Err(e) => {
                self.sh.log().warn(format!(
                    "{}: could not encode a PPP frame: {e}",
                    self.label()
                ));
                0
            }
        }
    }

    fn next_deadline(&self) -> Option<Instant> {
        let chap = self.chap.as_ref().and_then(|c| c.deadline);
        let idle = Some(self.last_heard + self.sh.cfg.idle_timeout);
        [
            self.lcp.deadline,
            self.ipcp.deadline,
            self.auth_deadline,
            chap,
            idle,
        ]
        .into_iter()
        .flatten()
        .min()
    }

    async fn run(
        mut self,
        mut inbound: mpsc::Receiver<Inbound>,
        mut commands: mpsc::Receiver<ClientCommand>,
    ) {
        let outs = self.lcp.open(&self.lcp_policy);
        self.apply_lcp(outs).await;
        let mut commands_open = true;
        while self.phase != Phase::Dead {
            let wait = self
                .next_deadline()
                .map(|d| d.saturating_duration_since(Instant::now()))
                .unwrap_or(Duration::from_secs(3600));
            tokio::select! {
                message = inbound.recv() => match message {
                    Some(Inbound::Ppp(payload)) => {
                        self.last_heard = Instant::now();
                        self.on_ppp(payload).await;
                    }
                    Some(Inbound::Padt) => {
                        self.padt_from_peer = true;
                        self.end("the host sent PADT");
                    }
                    None => self.end("the access concentrator stopped"),
                },
                command = commands.recv(), if commands_open => match command {
                    Some(c) => self.on_command(c).await,
                    None => commands_open = false,
                },
                _ = tokio::time::sleep(wait) => self.on_timer().await,
            }
        }
        self.finish().await;
    }

    fn end(&mut self, reason: &str) {
        if self.phase != Phase::Dead {
            self.end_reason = reason.to_string();
            self.phase = Phase::Dead;
        }
    }

    /// Close LCP politely; the session ends when the Terminate-Ack comes or the retries run out.
    fn terminate(&mut self, reason: &str) {
        if matches!(self.phase, Phase::Terminating | Phase::Dead) {
            return;
        }
        self.end_reason = reason.to_string();
        self.phase = Phase::Terminating;
        self.auth_deadline = None;
        self.chap = None;
        let outs = self.lcp.close(reason);
        self.apply_lcp_sync(outs);
    }

    async fn finish(&mut self) {
        if !self.padt_from_peer {
            self.sh
                .send_discovery(self.mac, self.vlan, codec::CODE_PADT, self.id, &[]);
        }
        lock(&self.sh.sessions).remove(&self.id);
        self.sh
            .state
            .remove_peer_handle(self.sh.server_id, self.conn.as_u32())
            .await;
        self.sh
            .state
            .close_connection_on_server(self.sh.server_id, self.conn)
            .await;
        let _ = self.sh.status_tx.send("__UPDATE_UI__".to_string());
        self.sh.log().info(format!(
            "{} ended: {} ({} IPv4 packets, {} octets{})",
            self.label(),
            self.end_reason,
            self.ip_packets,
            self.ip_octets,
            if self.oversize_drops > 0 {
                format!(", {} frames over the MRU dropped", self.oversize_drops)
            } else {
                String::new()
            }
        ));
    }

    // ----- LCP ------------------------------------------------------------------------

    async fn apply_lcp(&mut self, outs: Vec<Out>) {
        if self.apply_lcp_sync(outs) {
            self.lcp_up().await;
        }
    }

    /// Everything but This-Layer-Up, which needs the model; returns whether LCP came up.
    fn apply_lcp_sync(&mut self, outs: Vec<Out>) -> bool {
        let mut up = false;
        for out in outs {
            match out {
                Out::Send(p) => {
                    self.send_ppp(codec::PPP_LCP, &p);
                }
                Out::Up => up = true,
                Out::Down => {
                    // Renegotiation: everything above LCP starts over.
                    self.phase = Phase::Establish;
                    self.ipcp = Fsm::new(codec::PPP_IPCP, self.sh.cfg.timers);
                    self.ipcp_policy = None;
                    self.chap = None;
                    self.auth_deadline = None;
                }
                Out::Finished(reason) => {
                    let reason = if self.end_reason.is_empty() {
                        format!("LCP: {reason}")
                    } else {
                        self.end_reason.clone()
                    };
                    self.end(&reason);
                }
            }
        }
        up
    }

    async fn lcp_up(&mut self) {
        self.sh.log().info(format!(
            "{}: LCP open (peer MRU {}, auth {})",
            self.label(),
            self.lcp_policy.peer_mru,
            self.lcp_policy
                .request_auth
                .map(|a| a.name())
                .unwrap_or("none")
        ));
        match self.lcp_policy.request_auth {
            None => self.enter_network().await,
            Some(method) => {
                self.phase = Phase::Authenticate;
                self.auth_deadline = Some(Instant::now() + self.sh.cfg.auth_timeout);
                if method == AuthProtocol::ChapMd5 {
                    let identifier = self.next_chap_id;
                    self.next_chap_id = self.next_chap_id.wrapping_add(1);
                    let challenge: Vec<u8> =
                        (0..CHAP_CHALLENGE_LEN).map(|_| rand::random()).collect();
                    self.chap = Some(Chap {
                        identifier,
                        challenge,
                        sends_left: self.sh.cfg.timers.max_configure,
                        deadline: None,
                    });
                    self.send_challenge();
                }
            }
        }
    }

    fn send_challenge(&mut self) {
        let restart = self.sh.cfg.timers.restart;
        let name = self.sh.cfg.ac_name.clone();
        let Some(chap) = self.chap.as_mut() else {
            return;
        };
        chap.sends_left = chap.sends_left.saturating_sub(1);
        chap.deadline = Some(Instant::now() + restart);
        if let Ok(p) =
            codec::encode_chap_challenge(chap.identifier, &chap.challenge, name.as_bytes())
        {
            let p = p.clone();
            self.send_ppp(codec::PPP_CHAP, &p);
        }
    }

    async fn on_ppp(&mut self, payload: Vec<u8>) {
        if !self.started.load(Ordering::SeqCst) {
            self.started.store(true, Ordering::SeqCst);
        }
        let frame = match codec::parse_ppp(&payload) {
            Ok(f) => f,
            Err(e) => {
                tracing::debug!("{}: unparseable PPP frame: {e}", self.label());
                return;
            }
        };
        if frame.information.len() > usize::from(self.lcp_policy.receive_mru()) {
            self.oversize_drops += 1;
            if self.oversize_drops == 1 {
                self.sh.log().warn(format!(
                    "{}: dropped a {}-octet {} frame over the {}-octet MRU decision=dropped_oversize",
                    self.label(),
                    frame.information.len(),
                    codec::ppp_protocol_name(frame.protocol),
                    self.lcp_policy.receive_mru()
                ));
            }
            return;
        }
        let sent_bytes = self.unreported_sent[0].swap(0, Ordering::Relaxed);
        let sent_packets = self.unreported_sent[1].swap(0, Ordering::Relaxed);
        self.sh
            .state
            .update_connection_stats(
                self.sh.server_id,
                self.conn,
                Some(payload.len() as u64),
                Some(sent_bytes),
                Some(1),
                Some(sent_packets),
            )
            .await;
        match frame.protocol {
            codec::PPP_LCP => self.on_lcp(&frame.information).await,
            codec::PPP_PAP if self.phase == Phase::Authenticate => {
                self.on_pap(&frame.information).await
            }
            codec::PPP_CHAP if self.phase == Phase::Authenticate => {
                self.on_chap(&frame.information).await
            }
            codec::PPP_PAP | codec::PPP_CHAP => {
                // A repeated request after the verdict: answer it the same way.
                if let Ok(p) = codec::parse_control(&frame.information) {
                    if let Some((id, proto, reply)) = self.auth_reply.clone() {
                        if id == p.identifier && proto == frame.protocol {
                            self.send_ppp(proto, &reply);
                        }
                    }
                }
            }
            codec::PPP_IPCP if self.phase == Phase::Network => {
                self.on_ipcp(&frame.information).await
            }
            codec::PPP_IPV4 if self.ipcp.is_opened() => self.on_ipv4(&frame.information),
            // RFC 1661 §3.4: network-layer packets before the Network phase are discarded.
            codec::PPP_IPCP | codec::PPP_IPV4 => {}
            other if self.lcp.is_opened() => {
                // Protocol-Reject for anything else once LCP is open (IPv6CP, CCP, …).
                let mut data = other.to_be_bytes().to_vec();
                data.extend_from_slice(&frame.information);
                let max = usize::from(self.lcp_policy.peer_mru).saturating_sub(4);
                data.truncate(max);
                let id = self.next_echo_id;
                self.next_echo_id = self.next_echo_id.wrapping_add(1);
                if let Ok(p) = codec::encode_control(codec::PROTOCOL_REJECT, id, &data) {
                    self.send_ppp(codec::PPP_LCP, &p);
                }
            }
            _ => {}
        }
    }

    async fn on_lcp(&mut self, information: &[u8]) {
        let packet = match codec::parse_control(information) {
            Ok(p) => p,
            Err(e) => {
                tracing::debug!("{}: unparseable LCP packet: {e}", self.label());
                return;
            }
        };
        match packet.code {
            codec::CONFIGURE_REQUEST..=codec::CODE_REJECT => {
                if packet.code == codec::CODE_REJECT {
                    self.sh
                        .log()
                        .debug(format!("{}: the peer sent Code-Reject", self.label()));
                    return;
                }
                let outs = self.lcp.input(&packet, &mut self.lcp_policy);
                self.apply_lcp(outs).await;
            }
            codec::PROTOCOL_REJECT => {
                let rejected = (packet.data.len() >= 2)
                    .then(|| u16::from_be_bytes([packet.data[0], packet.data[1]]));
                if rejected == Some(codec::PPP_IPCP) {
                    self.terminate("the peer rejected IPCP");
                }
            }
            codec::ECHO_REQUEST if self.lcp.is_opened() => {
                let mut data = self
                    .lcp_policy
                    .our_magic
                    .unwrap_or(0)
                    .to_be_bytes()
                    .to_vec();
                data.extend_from_slice(packet.data.get(4..).unwrap_or_default());
                if let Ok(p) = codec::encode_control(codec::ECHO_REPLY, packet.identifier, &data) {
                    self.send_ppp(codec::PPP_LCP, &p);
                }
            }
            codec::ECHO_REPLY if self.lcp.is_opened() => {
                self.sh.log().info(format!(
                    "{}: LCP Echo-Reply id {}",
                    self.label(),
                    packet.identifier
                ));
            }
            codec::ECHO_REQUEST | codec::ECHO_REPLY | codec::DISCARD_REQUEST => {}
            _ => {
                // RFC 1661 §5.6: an unknown code is answered with Code-Reject.
                let mut data = information.to_vec();
                data.truncate(usize::from(self.lcp_policy.peer_mru).saturating_sub(4));
                let id = self.next_echo_id;
                self.next_echo_id = self.next_echo_id.wrapping_add(1);
                if let Ok(p) = codec::encode_control(codec::CODE_REJECT, id, &data) {
                    self.send_ppp(codec::PPP_LCP, &p);
                }
            }
        }
    }

    // ----- Authentication --------------------------------------------------------------

    async fn ask_auth(&mut self, method: &str) -> Result<String, (&'static str, String)> {
        let event = Event::new(
            &actions::PPPOE_AUTH_EVENT,
            json!({
                "source_mac": codec::format_mac(&self.mac),
                "session_id": self.id,
                "method": method,
                "peer_name": self.peer_name,
            }),
        );
        match self.sh.ask(event, Some(self.conn)).await {
            Asked::Action { name, data } if name == "authenticate_peer" => {
                Ok(data["secret"].as_str().unwrap_or_default().to_string())
            }
            Asked::Action { data, .. } => Err((
                "model_reject",
                data["message"]
                    .as_str()
                    .unwrap_or("authentication failed")
                    .to_string(),
            )),
            Asked::Nothing => Err(("fail_closed_no_action", "authentication failed".into())),
            Asked::Failed(e) => {
                let category = WireFailure::classify(&e);
                tracing::debug!("PPPoE auth decision error: {e:#}");
                Err((
                    if category.is_overloaded() {
                        "fail_closed_llm_error category=overloaded"
                    } else {
                        "fail_closed_llm_error category=unavailable"
                    },
                    category.prefixed_text().to_string(),
                ))
            }
        }
    }

    async fn on_pap(&mut self, information: &[u8]) {
        if self.lcp_policy.request_auth != Some(AuthProtocol::Pap) {
            return;
        }
        let Ok(packet) = codec::parse_control(information) else {
            return;
        };
        if packet.code != codec::PAP_AUTHENTICATE_REQUEST {
            return;
        }
        let Ok(request) = codec::parse_pap_request(&packet.data) else {
            tracing::debug!("{}: malformed PAP request", self.label());
            return;
        };
        self.peer_name =
            crate::utils::sanitize::line_field(&String::from_utf8_lossy(&request.peer_id));
        let verdict = match self.ask_auth("pap").await {
            Ok(secret) if codec::constant_time_eq(secret.as_bytes(), &request.password) => Ok(()),
            Ok(_) => Err(("credentials_mismatch", "authentication failed".to_string())),
            Err(e) => Err(e),
        };
        let reply = match &verdict {
            Ok(()) => codec::encode_pap_ack(packet.identifier, b"Login ok"),
            Err((_, message)) => codec::encode_pap_nak(packet.identifier, message.as_bytes()),
        };
        if let Ok(reply) = reply {
            self.send_ppp(codec::PPP_PAP, &reply);
            self.auth_reply = Some((packet.identifier, codec::PPP_PAP, reply));
        }
        self.auth_done("pap", verdict).await;
    }

    async fn on_chap(&mut self, information: &[u8]) {
        let Ok(packet) = codec::parse_control(information) else {
            return;
        };
        if packet.code != codec::CHAP_RESPONSE {
            return;
        }
        let Some((identifier, challenge)) = self
            .chap
            .as_ref()
            .map(|c| (c.identifier, c.challenge.clone()))
        else {
            return;
        };
        if packet.identifier != identifier {
            return;
        }
        let Ok(response) = codec::parse_chap_value(&packet.data) else {
            tracing::debug!("{}: malformed CHAP Response", self.label());
            return;
        };
        if let Some(c) = self.chap.as_mut() {
            c.deadline = None;
        }
        self.peer_name =
            crate::utils::sanitize::line_field(&String::from_utf8_lossy(&response.name));
        let verdict = match self.ask_auth("chap").await {
            Ok(secret)
                if codec::chap_md5_matches(
                    identifier,
                    secret.as_bytes(),
                    &challenge,
                    &response.value,
                ) =>
            {
                Ok(())
            }
            Ok(_) => Err(("credentials_mismatch", "authentication failed".to_string())),
            Err(e) => Err(e),
        };
        let reply = match &verdict {
            Ok(()) => codec::encode_chap_success(identifier, b"Access granted"),
            Err((_, message)) => codec::encode_chap_failure(identifier, message.as_bytes()),
        };
        if let Ok(reply) = reply {
            self.send_ppp(codec::PPP_CHAP, &reply);
            self.auth_reply = Some((identifier, codec::PPP_CHAP, reply));
        }
        self.chap = None;
        self.auth_done("chap", verdict).await;
    }

    async fn auth_done(&mut self, method: &str, verdict: Result<(), (&'static str, String)>) {
        self.auth_deadline = None;
        match verdict {
            Ok(()) => {
                self.sh.log().info(format!(
                    "{}: {method} authentication of {:?} verified decision=model_admit",
                    self.label(),
                    self.peer_name
                ));
                self.enter_network().await;
            }
            Err((decision, _)) => {
                self.sh.log().info(format!(
                    "{}: {method} authentication of {:?} refused decision={decision}",
                    self.label(),
                    self.peer_name
                ));
                self.terminate("authentication failed");
            }
        }
    }

    // ----- IPCP ------------------------------------------------------------------------

    async fn enter_network(&mut self) {
        self.phase = Phase::Network;
        let event = Event::new(
            &actions::PPPOE_IPCP_EVENT,
            json!({
                "source_mac": codec::format_mac(&self.mac),
                "session_id": self.id,
                "peer_name": self.peer_name,
                "local_address": self.sh.cfg.local_ip.to_string(),
            }),
        );
        let refused = match self.sh.ask(event, Some(self.conn)).await {
            Asked::Action { name, data } if name == "assign_ip_address" => {
                let address = actions::unicast_ipv4(&data, "address", true).ok().flatten();
                let primary = actions::unicast_ipv4(&data, "primary_dns", false)
                    .ok()
                    .flatten();
                let secondary = actions::unicast_ipv4(&data, "secondary_dns", false)
                    .ok()
                    .flatten();
                match address {
                    Some(a) => {
                        self.sh.log().info(format!(
                            "{}: IPCP will assign {a} (DNS {}) decision=model_assign",
                            self.label(),
                            [primary, secondary]
                                .iter()
                                .flatten()
                                .map(|d| d.to_string())
                                .collect::<Vec<_>>()
                                .join(", ")
                        ));
                        self.ipcp_policy = Some(IpcpConcentrator {
                            local: Some(self.sh.cfg.local_ip),
                            assigned: a,
                            dns: [primary, secondary],
                        });
                        None
                    }
                    None => Some("fail_closed_no_action"),
                }
            }
            Asked::Action { .. } => Some("model_reject"),
            Asked::Nothing => Some("fail_closed_no_action"),
            Asked::Failed(e) => {
                tracing::debug!("PPPoE IPCP decision error: {e:#}");
                Some(if WireFailure::classify(&e).is_overloaded() {
                    "fail_closed_llm_error category=overloaded"
                } else {
                    "fail_closed_llm_error category=unavailable"
                })
            }
        };
        if let Some(decision) = refused {
            self.sh.log().info(format!(
                "{}: no address for the peer, terminating decision={decision}",
                self.label()
            ));
            self.terminate("no address assigned");
            return;
        }
        if self.phase != Phase::Network {
            return;
        }
        let outs = match self.ipcp_policy.as_ref() {
            Some(policy) => self.ipcp.open(policy),
            None => return,
        };
        self.apply_ipcp(outs);
    }

    async fn on_ipcp(&mut self, information: &[u8]) {
        let Ok(packet) = codec::parse_control(information) else {
            return;
        };
        let Some(mut policy) = self.ipcp_policy.take() else {
            return;
        };
        let outs = if packet.code <= codec::TERMINATE_ACK {
            self.ipcp.input(&packet, &mut policy)
        } else {
            Vec::new()
        };
        self.ipcp_policy = Some(policy);
        self.apply_ipcp(outs);
    }

    fn apply_ipcp(&mut self, outs: Vec<Out>) {
        for out in outs {
            match out {
                Out::Send(p) => {
                    self.send_ppp(codec::PPP_IPCP, &p);
                }
                Out::Up => {
                    if let Some(p) = &self.ipcp_policy {
                        self.sh.log().info(format!(
                            "{}: IPCP open, peer {} via {}",
                            self.label(),
                            p.assigned,
                            p.local.map(|a| a.to_string()).unwrap_or_else(|| "-".into())
                        ));
                    }
                }
                Out::Down => {}
                Out::Finished(reason) => self.terminate(&format!("IPCP: {reason}")),
            }
        }
    }

    fn on_ipv4(&mut self, packet: &[u8]) {
        self.ip_packets += 1;
        self.ip_octets += packet.len() as u64;
        match codec::summarise_ipv4(packet) {
            Ok(s) => tracing::debug!(
                "{}: IPv4 {} -> {} proto {} len {} (counted, not routed)",
                self.label(),
                s.source,
                s.destination,
                s.protocol,
                s.total_length
            ),
            Err(e) => tracing::debug!("{}: malformed IPv4 packet: {e}", self.label()),
        }
    }

    // ----- Timers and commands ---------------------------------------------------------

    async fn on_timer(&mut self) {
        let now = Instant::now();
        if now >= self.last_heard + self.sh.cfg.idle_timeout {
            self.sh.log().info(format!(
                "{}: nothing from the peer for {}s decision=idle_timeout",
                self.label(),
                self.sh.cfg.idle_timeout.as_secs()
            ));
            if self.phase == Phase::Terminating {
                self.end("idle");
            } else {
                self.last_heard = now;
                self.terminate("idle timeout");
            }
            return;
        }
        if self.lcp.deadline.is_some_and(|d| now >= d) {
            let outs = self.lcp.timeout(&self.lcp_policy);
            self.apply_lcp(outs).await;
        }
        if self.ipcp.deadline.is_some_and(|d| now >= d) {
            if let Some(policy) = self.ipcp_policy.as_ref() {
                let outs = self.ipcp.timeout(policy);
                self.apply_ipcp(outs);
            }
        }
        if self.auth_deadline.is_some_and(|d| now >= d) {
            self.sh.log().info(format!(
                "{}: no authentication within {}s decision=fail_closed_auth_timeout",
                self.label(),
                self.sh.cfg.auth_timeout.as_secs()
            ));
            self.terminate("authentication timed out");
            return;
        }
        let chap_due = self
            .chap
            .as_ref()
            .and_then(|c| c.deadline.map(|d| (d, c.sends_left)));
        if let Some((due, left)) = chap_due {
            if now >= due {
                if left == 0 {
                    self.sh.log().info(format!(
                        "{}: no CHAP Response decision=fail_closed_auth_timeout",
                        self.label()
                    ));
                    self.terminate("no CHAP Response");
                } else {
                    self.send_challenge();
                }
            }
        }
    }

    async fn on_command(&mut self, command: ClientCommand) {
        let outcome = match PppoeProtocol::new().execute_action(command.action.clone()) {
            Err(e) => ClientSendOutcome::Rejected {
                error: e.to_string(),
            },
            Ok(ActionResult::Custom { name, data }) => match name.as_str() {
                "send_lcp_echo_request" if self.lcp.is_opened() => {
                    let mut body = self
                        .lcp_policy
                        .our_magic
                        .unwrap_or(0)
                        .to_be_bytes()
                        .to_vec();
                    body.extend_from_slice(data["data"].as_str().unwrap_or_default().as_bytes());
                    let id = self.next_echo_id;
                    self.next_echo_id = self.next_echo_id.wrapping_add(1);
                    match codec::encode_control(codec::ECHO_REQUEST, id, &body) {
                        Ok(p) => ClientSendOutcome::Sent {
                            bytes_sent: self.send_ppp(codec::PPP_LCP, &p),
                        },
                        Err(e) => ClientSendOutcome::Rejected {
                            error: e.to_string(),
                        },
                    }
                }
                "send_lcp_echo_request" => ClientSendOutcome::Rejected {
                    error: "LCP is not open on this session yet".into(),
                },
                "terminate_pppoe_session" => {
                    let reason = data["reason"]
                        .as_str()
                        .unwrap_or("administrative")
                        .to_string();
                    self.sh.log().info(format!(
                        "{}: terminated on request decision=operator_terminate",
                        self.label()
                    ));
                    self.terminate(&reason);
                    ClientSendOutcome::Executed {
                        detail: "LCP Terminate-Request sent; PADT follows".into(),
                    }
                }
                other => ClientSendOutcome::Rejected {
                    error: format!(
                        "{other} answers an event; a live session accepts send_lcp_echo_request \
                         and terminate_pppoe_session"
                    ),
                },
            },
            Ok(_) => ClientSendOutcome::Rejected {
                error: "unexpected action result".into(),
            },
        };
        crate::client::command_support::reply(command, Ok(outcome));
    }
}

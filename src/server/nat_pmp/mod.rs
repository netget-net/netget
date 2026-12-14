//! NAT-PMP (RFC 6886) and PCP (RFC 6887) gateway on UDP 5351.
//!
//! Rust owns both wire formats, the external-address answer, renewals, deletions, the PCP
//! nonce and client-address checks, quotas and the duplicate suppression that keeps a
//! client's retransmissions from becoming model calls. The handler decides each new mapping.
pub mod actions;
pub mod codec;

use crate::llm::action_helper::call_llm;
use crate::llm::actions::protocol_trait::ActionResult;
use crate::logging::emit::Log;
use crate::protocol::{Event, SpawnContext};
use crate::server::connection::ConnectionId;
use crate::state::server::{ConnectionState, ConnectionStatus, ProtocolConnectionInfo};
use crate::utils::clock::Instant;
use anyhow::{ensure, Context, Result};
use codec::{natpmp_result, pcp_result, NatPmpRequest, PcpMap, Transport};
use serde_json::{json, Value};
use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::net::UdpSocket;

pub const DEFAULT_EXTERNAL_ADDRESS: &str = "192.0.2.1";
/// RFC 6886 recommends 7200 seconds for a mapping.
pub const MAX_LIFETIME_SECS: u64 = 7200;
pub const MAX_LIFETIME_LIMIT: u64 = 604_800;
pub const MAX_MAPPINGS_PER_CLIENT: u64 = 64;
pub const MAX_MAPPINGS_PER_CLIENT_LIMIT: u64 = 4096;
/// Mappings the whole gateway holds.
pub const MAX_MAPPINGS: usize = 16384;
/// New mappings waiting on the handler at once; one more is answered out of resources.
pub const MAX_PENDING: usize = 64;
/// How long a PCP error result stays valid (RFC 6887 §7.2: short-lived errors, 30 seconds).
const PCP_ERROR_LIFETIME: u32 = 30;

#[derive(Clone, Copy)]
struct Config {
    external: Ipv4Addr,
    max_lifetime: u32,
    per_client: usize,
    started: Instant,
}

fn config(ctx: &SpawnContext) -> Result<Config> {
    let params = ctx.startup_params.as_ref();
    let external = params
        .map(|p| p.get_optional_string("external_address"))
        .transpose()?
        .flatten()
        .unwrap_or_else(|| DEFAULT_EXTERNAL_ADDRESS.into());
    let external: Ipv4Addr = external
        .parse()
        .context("external_address must be an IPv4 address")?;
    let max_lifetime = params
        .map(|p| p.get_optional_u64("max_lifetime_secs"))
        .transpose()?
        .flatten()
        .unwrap_or(MAX_LIFETIME_SECS);
    ensure!(
        (1..=MAX_LIFETIME_LIMIT).contains(&max_lifetime),
        "max_lifetime_secs must be between 1 and {MAX_LIFETIME_LIMIT}"
    );
    let per_client = params
        .map(|p| p.get_optional_u64("max_mappings_per_client"))
        .transpose()?
        .flatten()
        .unwrap_or(MAX_MAPPINGS_PER_CLIENT);
    ensure!(
        (1..=MAX_MAPPINGS_PER_CLIENT_LIMIT).contains(&per_client),
        "max_mappings_per_client must be between 1 and {MAX_MAPPINGS_PER_CLIENT_LIMIT}"
    );
    Ok(Config {
        external,
        max_lifetime: max_lifetime as u32,
        per_client: per_client as usize,
        started: Instant::now(),
    })
}

impl Config {
    fn epoch(&self) -> u32 {
        Instant::now().duration_since(self.started).as_secs() as u32
    }
}

type Key = (IpAddr, Transport, u16);

struct Mapping {
    external_port: u16,
    external_address: IpAddr,
    expires: Instant,
    nonce: Option<[u8; 12]>,
}

#[derive(Default)]
struct Gateway {
    mappings: HashMap<Key, Mapping>,
    pending: HashSet<Key>,
}

type Shared = Arc<Mutex<Gateway>>;

fn lock(g: &Shared) -> std::sync::MutexGuard<'_, Gateway> {
    g.lock().unwrap_or_else(|e| e.into_inner())
}

impl Gateway {
    fn sweep(&mut self) {
        let now = Instant::now();
        self.mappings.retain(|_, m| m.expires > now);
    }
    fn count_for(&self, client: IpAddr) -> usize {
        self.mappings.keys().filter(|k| k.0 == client).count()
            + self.pending.iter().filter(|k| k.0 == client).count()
    }
    /// `wanted`, or the next port no other mapping of this transport holds.
    fn free_port(&self, key: &Key, wanted: u16) -> u16 {
        let taken = |port: u16| {
            self.mappings
                .iter()
                .any(|(k, m)| k != key && k.1 == key.1 && m.external_port == port)
        };
        let mut port = wanted;
        while taken(port) {
            port = if port == u16::MAX { 1024 } else { port + 1 };
        }
        port
    }
}

pub async fn spawn(ctx: SpawnContext) -> Result<SocketAddr> {
    let cfg = config(&ctx)?;
    let socket = Arc::new(UdpSocket::bind(ctx.legacy_listen_addr()).await?);
    let addr = socket.local_addr()?;
    Log::new(Some(&ctx.status_tx)).info(format!(
        "NAT-PMP/PCP gateway listening on {addr} (external address {})",
        cfg.external
    ));
    let gateway: Shared = Arc::new(Mutex::new(Gateway::default()));
    let state = ctx.state.clone();
    let server_id = ctx.server_id;
    let task = tokio::spawn(async move {
        let mut buf = vec![0u8; codec::MAX_MESSAGE + 1];
        loop {
            let (n, peer) = match socket.recv_from(&mut buf).await {
                Ok(v) => v,
                Err(e) => {
                    Log::new(Some(&ctx.status_tx)).error(format!("NAT-PMP receive failed: {e}"));
                    break;
                }
            };
            if n > codec::MAX_MESSAGE {
                Log::new(Some(&ctx.status_tx)).warn(format!(
                    "NAT-PMP/PCP datagram of more than {} bytes from {peer} dropped decision=fail_closed_oversized",
                    codec::MAX_MESSAGE
                ));
                continue;
            }
            let datagram = buf[..n].to_vec();
            let row = record(&ctx, peer, addr, n).await;
            lock(&gateway).sweep();
            let reply = match datagram.first() {
                Some(&codec::NAT_PMP_VERSION) => {
                    natpmp(&ctx, &gateway, &socket, cfg, peer, row, &datagram).await
                }
                Some(&codec::PCP_VERSION) => {
                    pcp(&ctx, &gateway, &socket, cfg, peer, row, &datagram).await
                }
                Some(_) if n >= 4 => Some(codec::encode_pcp_response(
                    datagram[1] & 0x7f,
                    pcp_result::UNSUPP_VERSION,
                    PCP_ERROR_LIFETIME,
                    cfg.epoch(),
                    None,
                )),
                _ => None,
            };
            if let Some(reply) = reply {
                send(&ctx, &socket, peer, row, &reply).await;
            }
        }
    });
    state.register_server_task(server_id, task).await;
    Ok(addr)
}

/// One row per datagram, as connectionless servers keep them; the idle sweep reaps them.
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

async fn send(
    ctx: &SpawnContext,
    socket: &UdpSocket,
    peer: SocketAddr,
    row: ConnectionId,
    bytes: &[u8],
) {
    match socket.send_to(bytes, peer).await {
        Ok(sent) => {
            ctx.state
                .update_connection_stats(ctx.server_id, row, None, Some(sent as u64), None, Some(1))
                .await
        }
        Err(e) => Log::new(Some(&ctx.status_tx)).warn(format!(
            "NAT-PMP reply to {peer} not sent decision=fail_closed_write_error: {e}"
        )),
    }
}

/// What the handler decided about one new mapping.
enum Decision {
    Grant(Value, &'static str),
    Refuse(Value),
    Failed(&'static str, bool),
}

async fn decide(ctx: &SpawnContext, event: &Event) -> Decision {
    let result = match call_llm(
        &ctx.llm_client,
        &ctx.state,
        ctx.server_id,
        None,
        event,
        &actions::NatPmpProtocol,
    )
    .await
    {
        Ok(result) => result,
        Err(e) => {
            let overloaded = crate::utils::WireFailure::classify(&e).is_overloaded();
            Log::new(Some(&ctx.status_tx)).debug(format!("NAT-PMP handler error: {e:#}"));
            return Decision::Failed(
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
        return Decision::Failed("fail_closed_invalid_reply", false);
    }
    let answered = result.answer_decision();
    let mut found = Vec::new();
    let mut pending = result.protocol_results;
    while let Some(item) = pending.pop() {
        match item {
            ActionResult::Custom { name, data } => found.push((name, data)),
            ActionResult::Multiple(items) => pending.extend(items),
            _ => {}
        }
    }
    match found.len() {
        0 => Decision::Failed("model_silent", false),
        1 => {
            let (name, data) = found.pop().expect("one");
            if name == "grant_mapping" {
                Decision::Grant(data, answered)
            } else {
                Decision::Refuse(data)
            }
        }
        _ => Decision::Failed("fail_closed_invalid_reply", false),
    }
}

fn log_decision(ctx: &SpawnContext, peer: SocketAddr, what: &str, decision: &str) {
    let line = format!("NAT-PMP/PCP {what} from {peer} decision={decision}");
    if decision.starts_with("fail_closed") || decision == "model_silent" {
        Log::new(Some(&ctx.status_tx)).error(line);
    } else {
        Log::new(Some(&ctx.status_tx)).info(line);
    }
}

/// A new mapping the handler is to decide, already admitted against quotas and duplicates.
struct Ask {
    key: Key,
    requested_lifetime: u32,
    suggested_port: u16,
    suggested_address: Option<IpAddr>,
    nonce: Option<[u8; 12]>,
}

/// The outcome of a decided mapping: Ok((port, lifetime, address)) or Err((natpmp, pcp)).
type Outcome = std::result::Result<(u16, u32, IpAddr), (u16, u8)>;

/// Ask the handler, record a grant, and release the pending slot.
async fn decide_mapping(
    ctx: &SpawnContext,
    gateway: &Shared,
    cfg: Config,
    peer: SocketAddr,
    ask: &Ask,
    event: Event,
) -> Outcome {
    let decision = decide(ctx, &event).await;
    let mut g = lock(gateway);
    g.pending.remove(&ask.key);
    match decision {
        Decision::Grant(value, answered) => match actions::grant(&value) {
            Ok((port, lifetime, address)) => {
                if g.mappings.len() >= MAX_MAPPINGS {
                    log_decision(ctx, peer, "mapping", "fail_closed_table_full");
                    return Err((natpmp_result::OUT_OF_RESOURCES, pcp_result::NO_RESOURCES));
                }
                let wanted = port.unwrap_or(if ask.suggested_port != 0 {
                    ask.suggested_port
                } else {
                    ask.key.2
                });
                let port = g.free_port(&ask.key, wanted);
                let lifetime = lifetime
                    .unwrap_or(ask.requested_lifetime)
                    .clamp(1, cfg.max_lifetime);
                let address = address
                    .or(ask.suggested_address)
                    .unwrap_or(IpAddr::V4(cfg.external));
                g.mappings.insert(
                    ask.key,
                    Mapping {
                        external_port: port,
                        external_address: address,
                        expires: Instant::now() + Duration::from_secs(lifetime as u64),
                        nonce: ask.nonce,
                    },
                );
                log_decision(
                    ctx,
                    peer,
                    &format!("mapping {} {} -> {port}", ask.key.1.name(), ask.key.2),
                    answered,
                );
                Ok((port, lifetime, address))
            }
            Err(_) => {
                log_decision(ctx, peer, "mapping", "fail_closed_invalid_reply");
                Err((natpmp_result::NETWORK_FAILURE, pcp_result::NETWORK_FAILURE))
            }
        },
        Decision::Refuse(value) => {
            log_decision(ctx, peer, "mapping", "model_reject");
            Err(actions::refusal_codes(&value)
                .unwrap_or((natpmp_result::NOT_AUTHORIZED, pcp_result::NOT_AUTHORIZED)))
        }
        // The peer gets a category: out of resources when the handler is saturated,
        // a network failure otherwise.
        Decision::Failed(decision, overloaded) => {
            log_decision(ctx, peer, "mapping", decision);
            Err(if overloaded {
                (natpmp_result::OUT_OF_RESOURCES, pcp_result::NO_RESOURCES)
            } else {
                (natpmp_result::NETWORK_FAILURE, pcp_result::NETWORK_FAILURE)
            })
        }
    }
}

/// Admit a new mapping for the handler, or say why not: a duplicate in flight (`Ok(None)`,
/// no reply — the first request's answer serves it) or a quota (`Err`).
fn admit(g: &mut Gateway, cfg: Config, key: Key) -> std::result::Result<bool, (u16, u8)> {
    if g.pending.contains(&key) {
        return Ok(false);
    }
    if g.pending.len() >= MAX_PENDING {
        return Err((natpmp_result::OUT_OF_RESOURCES, pcp_result::NO_RESOURCES));
    }
    if g.count_for(key.0) >= cfg.per_client {
        return Err((natpmp_result::OUT_OF_RESOURCES, pcp_result::USER_EX_QUOTA));
    }
    g.pending.insert(key);
    Ok(true)
}

fn mapping_event(
    version: &str,
    opcode: &str,
    key: &Key,
    suggested_port: u16,
    lifetime: u32,
) -> Value {
    json!({
        "protocol_version": version,
        "opcode": opcode,
        "transport": key.1.name(),
        "client_address": key.0.to_string(),
        "internal_port": key.2,
        "suggested_external_port": suggested_port,
        "requested_lifetime": lifetime,
    })
}

async fn natpmp(
    ctx: &SpawnContext,
    gateway: &Shared,
    socket: &Arc<UdpSocket>,
    cfg: Config,
    peer: SocketAddr,
    row: ConnectionId,
    datagram: &[u8],
) -> Option<Vec<u8>> {
    let request = match codec::decode_natpmp_request(datagram) {
        Ok(r) => r,
        Err(e) => {
            Log::new(Some(&ctx.status_tx))
                .debug(format!("NAT-PMP request from {peer} refused: {e:#}"));
            let opcode = datagram.get(1).copied()?;
            // Opcodes 0-127 are requests; a reply to anything else would be a reply to a reply.
            return (opcode < 128).then(|| {
                codec::natpmp_header(opcode, natpmp_result::UNSUPPORTED_OPCODE, cfg.epoch())
            });
        }
    };
    let (transport, internal_port, suggested, lifetime) = match request {
        NatPmpRequest::Address => {
            return Some(codec::encode_natpmp_address(
                natpmp_result::SUCCESS,
                cfg.epoch(),
                cfg.external,
            ))
        }
        NatPmpRequest::Map {
            transport,
            internal_port,
            suggested_external_port,
            lifetime,
        } => (transport, internal_port, suggested_external_port, lifetime),
    };
    let client = peer.ip();
    let key = (client, transport, internal_port);
    let reply = move |result: u16, external: u16, lifetime: u32| {
        codec::encode_natpmp_map(
            transport,
            result,
            cfg.epoch(),
            internal_port,
            external,
            lifetime,
        )
    };
    {
        let mut g = lock(gateway);
        if lifetime == 0 {
            // Deletion; internal port 0 deletes every mapping of this host and transport.
            g.mappings.retain(|k, _| {
                !(k.0 == client && k.1 == transport && (internal_port == 0 || k.2 == internal_port))
            });
            return Some(reply(natpmp_result::SUCCESS, 0, 0));
        }
        if let Some(existing) = g.mappings.get_mut(&key) {
            let granted = lifetime.min(cfg.max_lifetime);
            existing.expires = Instant::now() + Duration::from_secs(granted as u64);
            return Some(reply(
                natpmp_result::SUCCESS,
                existing.external_port,
                granted,
            ));
        }
        match admit(&mut g, cfg, key) {
            Ok(true) => {}
            Ok(false) => return None,
            Err((result, _)) => {
                drop(g);
                log_decision(ctx, peer, "mapping", "fail_closed_quota");
                return Some(reply(result, 0, 0));
            }
        }
    }
    let ask = Ask {
        key,
        requested_lifetime: lifetime,
        suggested_port: suggested,
        suggested_address: None,
        nonce: None,
    };
    let event = Event::new(
        &actions::MAPPING_REQUEST_EVENT,
        mapping_event("nat-pmp", "map", &key, suggested, lifetime),
    );
    let ctx = ctx.clone();
    let gateway = gateway.clone();
    let socket = socket.clone();
    ctx.state
        .clone()
        .spawn_server_task(ctx.server_id, async move {
            let bytes = match decide_mapping(&ctx, &gateway, cfg, peer, &ask, event).await {
                Ok((port, lifetime, _)) => reply(natpmp_result::SUCCESS, port, lifetime),
                Err((result, _)) => reply(result, 0, 0),
            };
            send(&ctx, &socket, peer, row, &bytes).await;
        })
        .await;
    None
}

async fn pcp(
    ctx: &SpawnContext,
    gateway: &Shared,
    socket: &Arc<UdpSocket>,
    cfg: Config,
    peer: SocketAddr,
    row: ConnectionId,
    datagram: &[u8],
) -> Option<Vec<u8>> {
    let opcode = datagram.get(1).copied().unwrap_or(0) & 0x7f;
    if datagram.get(1).is_some_and(|b| b & 0x80 != 0) {
        // A response: never answered.
        return None;
    }
    let error = |result: u8, map: Option<&PcpMap>| {
        Some(codec::encode_pcp_response(
            opcode,
            result,
            PCP_ERROR_LIFETIME,
            cfg.epoch(),
            map,
        ))
    };
    let request = match codec::decode_pcp_request(datagram) {
        Ok(r) => r,
        Err(codec::PcpError(result, why)) => {
            Log::new(Some(&ctx.status_tx)).debug(format!("PCP request from {peer} refused: {why}"));
            return error(result, None);
        }
    };
    let map = request.map.clone();
    if request.client_address != peer.ip() {
        return error(pcp_result::ADDRESS_MISMATCH, map.as_ref());
    }
    if request.options.iter().any(|code| *code < 128) {
        return error(pcp_result::UNSUPP_OPTION, map.as_ref());
    }
    let Some(map) = map else {
        // ANNOUNCE: lifetime zero, nothing else.
        return Some(codec::encode_pcp_response(
            opcode,
            pcp_result::SUCCESS,
            0,
            cfg.epoch(),
            None,
        ));
    };
    let Some(transport) = codec::Transport::from_ip_protocol(map.protocol) else {
        return error(pcp_result::UNSUPP_PROTOCOL, Some(&map));
    };
    let key = (peer.ip(), transport, map.internal_port);
    let answer = |result: u8, lifetime: u32, port: u16, address: IpAddr| {
        pcp_answer(opcode, cfg, &map, result, lifetime, port, address)
    };
    {
        let mut g = lock(gateway);
        if let Some(existing) = g.mappings.get(&key) {
            if existing.nonce != Some(map.nonce) {
                return error(pcp_result::NOT_AUTHORIZED, Some(&map));
            }
        }
        if request.lifetime == 0 {
            g.mappings.remove(&key);
            return Some(answer(pcp_result::SUCCESS, 0, 0, map.external_address));
        }
        if let Some(existing) = g.mappings.get_mut(&key) {
            let granted = request.lifetime.min(cfg.max_lifetime);
            existing.expires = Instant::now() + Duration::from_secs(granted as u64);
            return Some(answer(
                pcp_result::SUCCESS,
                granted,
                existing.external_port,
                existing.external_address,
            ));
        }
        match admit(&mut g, cfg, key) {
            Ok(true) => {}
            Ok(false) => return None,
            Err((_, result)) => {
                drop(g);
                log_decision(ctx, peer, "mapping", "fail_closed_quota");
                return error(result, Some(&map));
            }
        }
    }
    let suggested_address =
        (!map.external_address.is_unspecified()).then_some(map.external_address);
    let mut data = mapping_event(
        "pcp",
        if opcode == codec::PCP_PEER {
            "peer"
        } else {
            "map"
        },
        &key,
        map.external_port,
        request.lifetime,
    );
    if let Some(address) = suggested_address {
        data["suggested_external_address"] = json!(address.to_string());
    }
    if let Some((port, address)) = map.peer {
        data["remote_peer_port"] = json!(port);
        data["remote_peer_address"] = json!(address.to_string());
    }
    let ask = Ask {
        key,
        requested_lifetime: request.lifetime,
        suggested_port: map.external_port,
        suggested_address,
        nonce: Some(map.nonce),
    };
    let event = Event::new(&actions::MAPPING_REQUEST_EVENT, data);
    let ctx = ctx.clone();
    let gateway = gateway.clone();
    let socket = socket.clone();
    ctx.state
        .clone()
        .spawn_server_task(ctx.server_id, async move {
            let bytes = match decide_mapping(&ctx, &gateway, cfg, peer, &ask, event).await {
                Ok((port, lifetime, address)) => pcp_answer(
                    opcode,
                    cfg,
                    &map,
                    pcp_result::SUCCESS,
                    lifetime,
                    port,
                    address,
                ),
                Err((_, result)) => codec::encode_pcp_response(
                    opcode,
                    result,
                    PCP_ERROR_LIFETIME,
                    cfg.epoch(),
                    Some(&map),
                ),
            };
            send(&ctx, &socket, peer, row, &bytes).await;
        })
        .await;
    None
}

/// A PCP MAP or PEER response echoing the request's opcode data with the assigned port and
/// address.
#[allow(clippy::too_many_arguments)]
fn pcp_answer(
    opcode: u8,
    cfg: Config,
    map: &PcpMap,
    result: u8,
    lifetime: u32,
    port: u16,
    address: IpAddr,
) -> Vec<u8> {
    let mut out = map.clone();
    out.external_port = port;
    out.external_address = address;
    codec::encode_pcp_response(opcode, result, lifetime, cfg.epoch(), Some(&out))
}

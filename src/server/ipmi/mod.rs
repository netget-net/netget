//! IPMI over LAN baseboard management controller: RMCP+ (IPMI v2.0) on UDP 623.
//!
//! Rust owns RMCP, the ASF presence ping, channel capabilities, cipher suites, the Open
//! Session / RAKP key exchange, integrity, encryption, sequence windows, privilege levels and
//! session lifetime. The handler decides who may log in (with which password and privilege)
//! and answers every other command.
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
use codec::{cc, cmd, netfn, payload, rakp_status, AuthAlg, Keys, Packet};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::net::UdpSocket;

pub const SESSION_TIMEOUT: Duration = Duration::from_secs(60);
pub const MAX_SESSION_TIMEOUT_SECS: u64 = 3600;
pub const MAX_SESSIONS: usize = 32;
pub const MAX_SESSIONS_LIMIT: u64 = 256;
/// Commands of one session that may wait on the handler at once; one more is answered
/// "node busy" without asking.
pub const MAX_PENDING_COMMANDS: usize = 4;
/// How far behind the highest sequence number seen a packet may arrive (IPMI v2.0 6.12.13).
const SEQ_WINDOW: u32 = 16;

#[derive(Clone, Copy)]
struct Config {
    timeout: Duration,
    max_sessions: usize,
}

fn config(ctx: &SpawnContext) -> Result<Config> {
    let params = ctx.startup_params.as_ref();
    let timeout = params
        .map(|p| p.get_optional_u64("session_timeout_secs"))
        .transpose()?
        .flatten()
        .unwrap_or(SESSION_TIMEOUT.as_secs());
    ensure!(
        (1..=MAX_SESSION_TIMEOUT_SECS).contains(&timeout),
        "session_timeout_secs must be between 1 and {MAX_SESSION_TIMEOUT_SECS}"
    );
    let max_sessions = params
        .map(|p| p.get_optional_u64("max_sessions"))
        .transpose()?
        .flatten()
        .unwrap_or(MAX_SESSIONS as u64);
    ensure!(
        (1..=MAX_SESSIONS_LIMIT).contains(&max_sessions),
        "max_sessions must be between 1 and {MAX_SESSIONS_LIMIT}"
    );
    Ok(Config {
        timeout: Duration::from_secs(timeout),
        max_sessions: max_sessions as usize,
    })
}

enum Phase {
    /// Open Session answered; RAKP 1 expected.
    Opened,
    /// RAKP 1 is with the handler.
    Deciding,
    /// RAKP 2 sent; RAKP 3 expected.
    Challenged {
        rm: [u8; 16],
        rc: [u8; 16],
        role: u8,
        username: Vec<u8>,
        password: Vec<u8>,
        max_privilege: u8,
    },
    Active {
        keys: Keys,
        username: String,
        privilege: u8,
        max_privilege: u8,
        highest_seq: u32,
        /// Bit n set: `highest_seq - n` has been received.
        seen: u32,
    },
}

struct Session {
    row: ConnectionId,
    peer: SocketAddr,
    console_sid: u32,
    alg: AuthAlg,
    encrypt: bool,
    phase: Phase,
    last: Instant,
    out_seq: u32,
    pending: usize,
}

struct Bmc {
    sessions: HashMap<u32, Session>,
    guid: [u8; 16],
}

type Shared = Arc<Mutex<Bmc>>;

fn lock(bmc: &Shared) -> std::sync::MutexGuard<'_, Bmc> {
    bmc.lock().unwrap_or_else(|e| e.into_inner())
}

pub async fn spawn(ctx: SpawnContext) -> Result<SocketAddr> {
    let cfg = config(&ctx)?;
    let socket = Arc::new(UdpSocket::bind(ctx.legacy_listen_addr()).await?);
    let addr = socket.local_addr()?;
    Log::new(Some(&ctx.status_tx)).info(format!("IPMI BMC (RMCP+) listening on {addr}"));
    let bmc: Shared = Arc::new(Mutex::new(Bmc {
        sessions: HashMap::new(),
        guid: rand::random(),
    }));
    let state = ctx.state.clone();
    let server_id = ctx.server_id;
    let task = tokio::spawn(async move {
        let mut buf = vec![0u8; codec::MAX_DATAGRAM + 1];
        loop {
            let (n, peer) = match socket.recv_from(&mut buf).await {
                Ok(v) => v,
                Err(e) => {
                    Log::new(Some(&ctx.status_tx)).error(format!("IPMI receive failed: {e}"));
                    break;
                }
            };
            expire(&ctx, &bmc, cfg.timeout).await;
            if n > codec::MAX_DATAGRAM {
                Log::new(Some(&ctx.status_tx)).warn(format!(
                    "IPMI datagram of more than {} bytes from {peer} dropped decision=fail_closed_oversized",
                    codec::MAX_DATAGRAM
                ));
                continue;
            }
            let datagram = buf[..n].to_vec();
            if let Err(e) = Bmc::handle(&ctx, &bmc, &socket, cfg, peer, datagram).await {
                Log::new(Some(&ctx.status_tx)).debug(format!(
                    "IPMI datagram from {peer} dropped decision=fail_closed_malformed: {e:#}"
                ));
            }
        }
    });
    state.register_server_task(server_id, task).await;
    Ok(addr)
}

/// Drop sessions silent for longer than the timeout and close their rows.
async fn expire(ctx: &SpawnContext, bmc: &Shared, timeout: Duration) {
    let expired: Vec<ConnectionId> = {
        let mut guard = lock(bmc);
        let now = Instant::now();
        let gone: Vec<u32> = guard
            .sessions
            .iter()
            .filter(|(_, s)| now.duration_since(s.last) > timeout)
            .map(|(id, _)| *id)
            .collect();
        gone.into_iter()
            .filter_map(|id| guard.sessions.remove(&id).map(|s| s.row))
            .collect()
    };
    for row in expired {
        Log::new(Some(&ctx.status_tx)).info(format!("IPMI session {row} timed out"));
        close_row(ctx, row).await;
    }
}

async fn close_row(ctx: &SpawnContext, row: ConnectionId) {
    ctx.state
        .update_connection_status(ctx.server_id, row, ConnectionStatus::Closed)
        .await;
    let _ = ctx.status_tx.send("__UPDATE_UI__".into());
}

async fn send(ctx: &SpawnContext, socket: &UdpSocket, peer: SocketAddr, bytes: &[u8]) {
    if let Err(e) = socket.send_to(bytes, peer).await {
        Log::new(Some(&ctx.status_tx)).warn(format!(
            "IPMI reply to {peer} not sent decision=fail_closed_write_error: {e}"
        ));
    }
}

/// The answer to a command NetGet handles itself, outside or inside a session.
fn channel_command(request: &codec::Request) -> Option<(u8, Vec<u8>)> {
    if request.netfn != netfn::APP {
        return None;
    }
    match request.cmd {
        cmd::GET_CHANNEL_AUTH_CAPABILITIES => Some((
            cc::OK,
            // Channel 1; IPMI v2.0 extended data; no v1.5 authentication types; non-null
            // user names; IPMI v2.0 connections supported; no OEM.
            vec![0x01, 0x80, 0x04, 0x02, 0, 0, 0, 0],
        )),
        cmd::GET_CHANNEL_CIPHER_SUITES => {
            let Some(&index) = request.data.get(2) else {
                return Some((cc::REQUEST_DATA_LENGTH_INVALID, vec![]));
            };
            if request.data[1] != payload::IPMI {
                return Some((cc::INVALID_DATA_FIELD, vec![]));
            }
            let records = codec::cipher_suite_records();
            let start = ((index & 0x3f) as usize * 16).min(records.len());
            let end = (start + 16).min(records.len());
            let mut data = vec![0x01];
            data.extend_from_slice(&records[start..end]);
            Some((cc::OK, data))
        }
        // IPMI v1.5 sessions are not supported: the console falls back or reports it.
        cmd::GET_SESSION_CHALLENGE | cmd::ACTIVATE_SESSION => Some((cc::INVALID_COMMAND, vec![])),
        _ => None,
    }
}

/// What the handler said about one event.
enum Answer {
    Reply(String, Value, &'static str),
    Failed(&'static str, bool),
}

async fn ask(ctx: &SpawnContext, row: ConnectionId, event: &Event, expected: &[&str]) -> Answer {
    let result = match call_llm(
        &ctx.llm_client,
        &ctx.state,
        ctx.server_id,
        Some(row),
        event,
        &actions::IpmiProtocol,
    )
    .await
    {
        Ok(result) => result,
        Err(e) => {
            let overloaded = crate::utils::WireFailure::classify(&e).is_overloaded();
            Log::new(Some(&ctx.status_tx)).debug(format!("IPMI handler error: {e:#}"));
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
    let decision = result.answer_decision();
    let mut found = None;
    let mut pending = result.protocol_results;
    while let Some(item) = pending.pop() {
        match item {
            ActionResult::Custom { name, data } if expected.contains(&name.as_str()) => {
                if found.is_some() {
                    return Answer::Failed("fail_closed_invalid_reply", false);
                }
                found = Some((name, data));
            }
            ActionResult::Multiple(items) => pending.extend(items),
            _ => {}
        }
    }
    match found {
        Some((name, data)) => Answer::Reply(name, data, decision),
        None => Answer::Failed("model_silent", false),
    }
}

fn outcome(ctx: &SpawnContext, row: ConnectionId, what: &str, decision: &str) {
    let line = format!("IPMI session {row} {what} decision={decision}");
    let log = Log::new(Some(&ctx.status_tx));
    if decision.starts_with("fail_closed") || decision == "model_silent" {
        log.error(line);
    } else {
        log.info(line);
    }
}

impl Bmc {
    async fn handle(
        ctx: &SpawnContext,
        bmc: &Shared,
        socket: &Arc<UdpSocket>,
        cfg: Config,
        peer: SocketAddr,
        datagram: Vec<u8>,
    ) -> Result<()> {
        match codec::decode(&datagram)? {
            Packet::Ping { tag } => {
                send(ctx, socket, peer, &codec::encode_pong(tag)).await;
                Ok(())
            }
            Packet::Pong { .. } => Ok(()),
            Packet::V15 {
                session_id,
                message,
                ..
            } => {
                ensure!(session_id == 0, "IPMI v1.5 sessions are not supported");
                let request = codec::decode_request(&message)?;
                let (completion, data) =
                    channel_command(&request).unwrap_or((cc::INSUFFICIENT_PRIVILEGE, vec![]));
                let reply = codec::encode_response(&request, completion, &data);
                send(ctx, socket, peer, &codec::encode_v15(0, 0, &reply)).await;
                Ok(())
            }
            Packet::V20(frame) => match frame.payload_type {
                payload::OPEN_SESSION_REQUEST => {
                    Self::open_session(ctx, bmc, socket, cfg, peer, &frame.payload).await
                }
                payload::RAKP1 => Self::rakp1(ctx, bmc, socket, peer, &frame.payload).await,
                payload::RAKP3 => Self::rakp3(ctx, bmc, socket, peer, &frame.payload).await,
                payload::IPMI if frame.session_id == 0 => {
                    ensure!(
                        !frame.authenticated,
                        "an authenticated packet outside a session"
                    );
                    let request = codec::decode_request(&frame.payload)?;
                    let (completion, data) =
                        channel_command(&request).unwrap_or((cc::INSUFFICIENT_PRIVILEGE, vec![]));
                    let reply = codec::encode_response(&request, completion, &data);
                    let packet = codec::encode_v20(payload::IPMI, 0, 0, &reply, None);
                    send(ctx, socket, peer, &packet).await;
                    Ok(())
                }
                payload::IPMI => Self::command(ctx, bmc, socket, peer, frame).await,
                other => anyhow::bail!("payload type {other:#04x} is not handled"),
            },
        }
    }

    async fn open_session(
        ctx: &SpawnContext,
        bmc: &Shared,
        socket: &Arc<UdpSocket>,
        cfg: Config,
        peer: SocketAddr,
        payload_bytes: &[u8],
    ) -> Result<()> {
        let request = codec::decode_open_request(payload_bytes)?;
        let mut response = codec::OpenSessionResponse {
            tag: request.tag,
            status: rakp_status::OK,
            max_privilege: if request.max_privilege == 0 {
                4
            } else {
                request.max_privilege
            },
            console_sid: request.console_sid,
            managed_sid: 0,
            auth: request.auth,
            integrity: request.integrity,
            confidentiality: request.confidentiality,
        };
        let alg = AuthAlg::from_ids(request.auth, request.integrity);
        let mut row = None;
        if !matches!(request.auth, 1 | 3) {
            response.status = rakp_status::INVALID_AUTH_ALGORITHM;
        } else if alg.is_none() {
            response.status = rakp_status::INVALID_INTEGRITY_ALGORITHM;
        } else if request.confidentiality > 1 {
            response.status = rakp_status::INVALID_CONFIDENTIALITY_ALGORITHM;
        } else if request.max_privilege > 5 {
            response.status = rakp_status::INVALID_ROLE;
        } else if request.console_sid == 0 {
            response.status = rakp_status::INVALID_SESSION_ID;
        } else {
            let id = ConnectionId::new(ctx.state.get_next_unified_id().await);
            let mut guard = lock(bmc);
            if guard.sessions.len() >= cfg.max_sessions {
                response.status = rakp_status::INSUFFICIENT_RESOURCES;
            } else {
                let mut managed: u32 = rand::random();
                while managed == 0 || guard.sessions.contains_key(&managed) {
                    managed = rand::random();
                }
                response.managed_sid = managed;
                guard.sessions.insert(
                    managed,
                    Session {
                        row: id,
                        peer,
                        console_sid: request.console_sid,
                        alg: alg.expect("checked"),
                        encrypt: request.confidentiality == 1,
                        phase: Phase::Opened,
                        last: Instant::now(),
                        out_seq: 0,
                        pending: 0,
                    },
                );
                row = Some(id);
            }
        }
        if let Some(id) = row {
            let now = Instant::now();
            ctx.state
                .add_connection_to_server(
                    ctx.server_id,
                    ConnectionState {
                        id,
                        remote_addr: peer,
                        local_addr: socket.local_addr()?,
                        bytes_sent: 0,
                        bytes_received: payload_bytes.len() as u64,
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
        } else {
            Log::new(Some(&ctx.status_tx)).warn(format!(
                "IPMI Open Session from {peer} refused with status {:#04x} decision=fail_closed_open_session",
                response.status
            ));
        }
        let packet = codec::encode_v20(
            payload::OPEN_SESSION_RESPONSE,
            0,
            0,
            &codec::encode_open_response(&response),
            None,
        );
        send(ctx, socket, peer, &packet).await;
        Ok(())
    }

    async fn rakp1(
        ctx: &SpawnContext,
        bmc: &Shared,
        socket: &Arc<UdpSocket>,
        peer: SocketAddr,
        payload_bytes: &[u8],
    ) -> Result<()> {
        let rakp = codec::decode_rakp1(payload_bytes)?;
        let (row, console_sid, alg, encrypt) = {
            let mut guard = lock(bmc);
            let session = guard
                .sessions
                .get_mut(&rakp.managed_sid)
                .filter(|s| s.peer == peer)
                .context("RAKP 1 names no session of this console")?;
            ensure!(
                matches!(session.phase, Phase::Opened),
                "RAKP 1 for a session past it"
            );
            session.phase = Phase::Deciding;
            session.last = Instant::now();
            (
                session.row,
                session.console_sid,
                session.alg,
                session.encrypt,
            )
        };
        let username = crate::utils::sanitize::line_field(&String::from_utf8_lossy(&rakp.username));
        let (auth, integrity, confidentiality) = actions::algorithm_names(alg, encrypt);
        let event = Event::new(
            &actions::SESSION_REQUEST_EVENT,
            json!({
                "username": username,
                "requested_privilege": codec::privilege_name(rakp.role),
                "name_only_lookup": rakp.role & 0x10 != 0,
                "authentication": auth,
                "integrity": integrity,
                "confidentiality": confidentiality,
            }),
        );
        let ctx = ctx.clone();
        let bmc = bmc.clone();
        let socket = socket.clone();
        ctx.state
            .clone()
            .spawn_server_task(ctx.server_id, async move {
                let answer = ask(
                    &ctx,
                    row,
                    &event,
                    &["ipmi_accept_session", "ipmi_reject_session"],
                )
                .await;
                let rc: [u8; 16] = rand::random();
                let requested = rakp.role & 0x0f;
                let (status, decision) = match answer {
                    Answer::Reply(name, value, decision) if name == "ipmi_accept_session" => {
                        match actions::accepted_session(&value) {
                            Ok((password, granted)) if requested <= granted => {
                                let max = if requested == 0 { granted } else { requested };
                                let mut guard = lock(&bmc);
                                match guard.sessions.get_mut(&rakp.managed_sid) {
                                    Some(session) => {
                                        session.phase = Phase::Challenged {
                                            rm: rakp.rm,
                                            rc,
                                            role: rakp.role,
                                            username: rakp.username.clone(),
                                            password,
                                            max_privilege: max,
                                        };
                                        (rakp_status::OK, decision)
                                    }
                                    None => return,
                                }
                            }
                            Ok(_) => (rakp_status::UNAUTHORIZED_ROLE, "model_reject"),
                            Err(_) => (rakp_status::UNAUTHORIZED_NAME, "fail_closed_invalid_reply"),
                        }
                    }
                    Answer::Reply(_, value, _) => (
                        actions::rejection_status(&value).unwrap_or(rakp_status::UNAUTHORIZED_NAME),
                        "model_reject",
                    ),
                    // The peer gets a category: out of resources when the handler is
                    // saturated, an unauthorised name otherwise.
                    Answer::Failed(decision, true) => {
                        (rakp_status::INSUFFICIENT_RESOURCES, decision)
                    }
                    Answer::Failed(decision, false) => (rakp_status::UNAUTHORIZED_NAME, decision),
                };
                outcome(&ctx, row, "session request", decision);
                let reply = if status == rakp_status::OK {
                    let guard = lock(&bmc);
                    let Some(session) = guard.sessions.get(&rakp.managed_sid) else {
                        return;
                    };
                    let Phase::Challenged { password, .. } = &session.phase else {
                        return;
                    };
                    let guid = guard.guid;
                    let exchange = codec::Exchange {
                        console_sid,
                        managed_sid: rakp.managed_sid,
                        rm: &rakp.rm,
                        rc: &rc,
                        guid: &guid,
                        role: rakp.role,
                        username: &rakp.username,
                    };
                    let mut rest = rc.to_vec();
                    rest.extend_from_slice(&guid);
                    rest.extend_from_slice(&exchange.rakp2_code(alg, password));
                    codec::encode_rakp_reply(rakp.tag, status, console_sid, &rest)
                } else {
                    let removed = lock(&bmc).sessions.remove(&rakp.managed_sid);
                    if let Some(session) = removed {
                        close_row(&ctx, session.row).await;
                    }
                    codec::encode_rakp_reply(rakp.tag, status, console_sid, &[])
                };
                let packet = codec::encode_v20(payload::RAKP2, 0, 0, &reply, None);
                send(&ctx, &socket, peer, &packet).await;
            })
            .await;
        Ok(())
    }

    async fn rakp3(
        ctx: &SpawnContext,
        bmc: &Shared,
        socket: &Arc<UdpSocket>,
        peer: SocketAddr,
        payload_bytes: &[u8],
    ) -> Result<()> {
        let head = codec::decode_rakp_head(payload_bytes)?;
        let refused = {
            let mut guard = lock(bmc);
            let session = guard
                .sessions
                .get(&head.session_id)
                .filter(|s| s.peer == peer)
                .context("RAKP 3 names no session of this console")?;
            ensure!(
                matches!(session.phase, Phase::Challenged { .. }),
                "RAKP 3 for a session not waiting for it"
            );
            if head.status != rakp_status::OK {
                guard.sessions.remove(&head.session_id).map(|s| s.row)
            } else {
                None
            }
        };
        if let Some(row) = refused {
            // The console refused our RAKP 2 (its password differs): no reply is owed.
            outcome(ctx, row, "RAKP 3 refusal from the console", "peer_reject");
            close_row(ctx, row).await;
            return Ok(());
        }
        let (reply, row, closed) = {
            let mut guard = lock(bmc);
            let guid = guard.guid;
            let session = guard
                .sessions
                .get_mut(&head.session_id)
                .context("RAKP 3 names no session")?;
            let row = session.row;
            let console_sid = session.console_sid;
            let alg = session.alg;
            let Phase::Challenged {
                rm,
                rc,
                role,
                username,
                password,
                max_privilege,
            } = &session.phase
            else {
                anyhow::bail!("RAKP 3 for a session not waiting for it");
            };
            let exchange = codec::Exchange {
                console_sid,
                managed_sid: head.session_id,
                rm,
                rc,
                guid: &guid,
                role: *role,
                username,
            };
            let expected = exchange.rakp3_code(alg, password);
            let given = &payload_bytes[8..];
            if !codec::constant_time_eq(&expected, given) {
                (
                    codec::encode_rakp_reply(
                        head.tag,
                        rakp_status::INVALID_INTEGRITY_CHECK,
                        console_sid,
                        &[],
                    ),
                    row,
                    true,
                )
            } else {
                let sik = exchange.sik(alg, password);
                let icv = exchange.rakp4_icv(alg, &sik);
                let keys = Keys::derive(alg, session.encrypt, &sik);
                let username =
                    crate::utils::sanitize::line_field(&String::from_utf8_lossy(username));
                let max_privilege = *max_privilege;
                session.phase = Phase::Active {
                    keys,
                    username,
                    privilege: max_privilege.min(2),
                    max_privilege,
                    highest_seq: 0,
                    seen: 0,
                };
                session.last = Instant::now();
                (
                    codec::encode_rakp_reply(head.tag, rakp_status::OK, console_sid, &icv),
                    row,
                    false,
                )
            }
        };
        if closed {
            lock(bmc).sessions.remove(&head.session_id);
            outcome(
                ctx,
                row,
                "RAKP 3 with the wrong password",
                "fail_closed_bad_rakp3",
            );
            close_row(ctx, row).await;
        } else {
            Log::new(Some(&ctx.status_tx)).info(format!("IPMI session {row} established"));
        }
        let packet = codec::encode_v20(payload::RAKP4, 0, 0, &reply, None);
        send(ctx, socket, peer, &packet).await;
        Ok(())
    }

    async fn command(
        ctx: &SpawnContext,
        bmc: &Shared,
        socket: &Arc<UdpSocket>,
        peer: SocketAddr,
        frame: codec::Frame,
    ) -> Result<()> {
        // Authenticate, check the sequence window, and take what the request needs.
        let (request, row, username, privilege, max_privilege) = {
            let mut guard = lock(bmc);
            let session = guard
                .sessions
                .get_mut(&frame.session_id)
                .filter(|s| s.peer == peer)
                .context("a command for no session of this console")?;
            let Phase::Active {
                keys,
                username,
                privilege,
                max_privilege,
                highest_seq,
                seen,
            } = &mut session.phase
            else {
                anyhow::bail!("a command before the session is established");
            };
            let message = frame.open(keys)?;
            ensure!(frame.seq != 0, "sequence number 0 in a session");
            if frame.seq > *highest_seq {
                let shift = frame.seq - *highest_seq;
                *seen = if shift >= 32 { 0 } else { *seen << shift } | 1;
                *highest_seq = frame.seq;
            } else {
                let behind = *highest_seq - frame.seq;
                ensure!(behind < SEQ_WINDOW, "sequence number outside the window");
                ensure!(*seen & (1 << behind) == 0, "a replayed sequence number");
                *seen |= 1 << behind;
            }
            session.last = Instant::now();
            let request = codec::decode_request(&message)?;
            (
                request,
                session.row,
                username.clone(),
                *privilege,
                *max_privilege,
            )
        };
        ctx.state
            .update_connection_stats(
                ctx.server_id,
                row,
                Some(frame.payload.len() as u64),
                None,
                Some(1),
                None,
            )
            .await;
        let mechanical =
            if request.netfn == netfn::APP && request.cmd == cmd::SET_SESSION_PRIVILEGE_LEVEL {
                let wanted = request.data.first().copied().unwrap_or(0) & 0x0f;
                Some(if wanted == 0 {
                    (cc::OK, vec![privilege])
                } else if !(2..=5).contains(&wanted) {
                    (cc::INVALID_DATA_FIELD, vec![])
                } else if wanted > max_privilege {
                    (cc::PRIVILEGE_EXCEEDS_LIMIT, vec![])
                } else {
                    if let Some(Session {
                        phase: Phase::Active { privilege, .. },
                        ..
                    }) = lock(bmc).sessions.get_mut(&frame.session_id)
                    {
                        *privilege = wanted;
                    }
                    (cc::OK, vec![wanted])
                })
            } else if request.netfn == netfn::APP && request.cmd == cmd::CLOSE_SESSION {
                let named = request
                    .data
                    .get(..4)
                    .map(|b| u32::from_le_bytes(b.try_into().expect("4 bytes")));
                Some(if named == Some(frame.session_id) {
                    (cc::OK, vec![])
                } else {
                    // Closing another console's session is not offered.
                    (0x87, vec![])
                })
            } else {
                channel_command(&request)
            };
        if let Some((completion, data)) = mechanical {
            let closing = request.cmd == cmd::CLOSE_SESSION
                && request.netfn == netfn::APP
                && completion == cc::OK;
            Self::reply(
                ctx,
                bmc,
                socket,
                peer,
                frame.session_id,
                &request,
                completion,
                &data,
            )
            .await;
            if closing {
                let removed = lock(bmc).sessions.remove(&frame.session_id).map(|s| s.row);
                if let Some(row) = removed {
                    Log::new(Some(&ctx.status_tx))
                        .info(format!("IPMI session {row} closed by the console"));
                    close_row(ctx, row).await;
                }
            }
            return Ok(());
        }
        let admitted = {
            let mut guard = lock(bmc);
            match guard.sessions.get_mut(&frame.session_id) {
                Some(session) if session.pending < MAX_PENDING_COMMANDS => {
                    session.pending += 1;
                    true
                }
                _ => false,
            }
        };
        if !admitted {
            outcome(
                ctx,
                row,
                "command beyond the pending limit",
                "fail_closed_busy",
            );
            Self::reply(
                ctx,
                bmc,
                socket,
                peer,
                frame.session_id,
                &request,
                cc::NODE_BUSY,
                &[],
            )
            .await;
            return Ok(());
        }
        let mut data = json!({
            "netfn": request.netfn,
            "netfn_name": codec::netfn_name(request.netfn),
            "command": request.cmd,
            "command_name": codec::command_name(request.netfn, request.cmd),
            "data": hex::encode(&request.data),
            "encoding": "hex",
            "username": username,
            "privilege": codec::privilege_name(privilege),
        });
        if request.netfn == netfn::CHASSIS && request.cmd == cmd::CHASSIS_CONTROL {
            if let Some(op) = request
                .data
                .first()
                .and_then(|b| codec::CHASSIS_OPERATIONS.get((*b & 0x0f) as usize))
            {
                data["operation"] = json!(op);
            }
        }
        let event = Event::new(&actions::COMMAND_EVENT, data);
        let ctx = ctx.clone();
        let bmc = bmc.clone();
        let socket = socket.clone();
        let session_id = frame.session_id;
        ctx.state
            .clone()
            .spawn_server_task(ctx.server_id, async move {
                let answer = ask(
                    &ctx,
                    row,
                    &event,
                    &["ipmi_response", "ipmi_device_id", "ipmi_chassis_status"],
                )
                .await;
                let (completion, data, decision) = match answer {
                    Answer::Reply(name, value, decision) => {
                        match actions::command_reply(&name, &value) {
                            Ok((completion, data)) => (completion, data, decision),
                            Err(_) => (cc::UNSPECIFIED, vec![], "fail_closed_invalid_reply"),
                        }
                    }
                    Answer::Failed(decision, true) => (cc::NODE_BUSY, vec![], decision),
                    Answer::Failed(decision, false) => (cc::UNSPECIFIED, vec![], decision),
                };
                outcome(
                    &ctx,
                    row,
                    &format!(
                        "{} completion={completion:#04x}",
                        codec::command_name(request.netfn, request.cmd)
                    ),
                    decision,
                );
                if let Some(session) = lock(&bmc).sessions.get_mut(&session_id) {
                    session.pending = session.pending.saturating_sub(1);
                }
                Self::reply(
                    &ctx, &bmc, &socket, peer, session_id, &request, completion, &data,
                )
                .await;
            })
            .await;
        Ok(())
    }

    /// Send a response inside an established session, with its keys and next sequence number.
    #[allow(clippy::too_many_arguments)]
    async fn reply(
        ctx: &SpawnContext,
        bmc: &Shared,
        socket: &UdpSocket,
        peer: SocketAddr,
        session_id: u32,
        request: &codec::Request,
        completion: u8,
        data: &[u8],
    ) {
        let message = codec::encode_response(request, completion, data);
        let packet = {
            let mut guard = lock(bmc);
            let Some(session) = guard.sessions.get_mut(&session_id) else {
                return;
            };
            let Phase::Active { keys, .. } = &session.phase else {
                return;
            };
            let keys = keys.clone();
            session.out_seq = session.out_seq.wrapping_add(1).max(1);
            (
                codec::encode_v20(
                    payload::IPMI,
                    session.console_sid,
                    session.out_seq,
                    &message,
                    Some(&keys),
                ),
                session.row,
            )
        };
        send(ctx, socket, peer, &packet.0).await;
        ctx.state
            .update_connection_stats(
                ctx.server_id,
                packet.1,
                None,
                Some(packet.0.len() as u64),
                None,
                Some(1),
            )
            .await;
    }
}

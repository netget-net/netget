//! Consumer-group coordination: FindCoordinator, JoinGroup, SyncGroup, Heartbeat, LeaveGroup,
//! OffsetFetch and ListOffsets.
//!
//! # Who decides what
//!
//! The split is the one the rest of the broker already makes: Rust owns what is transport,
//! the model (or a script, static or manual rule) owns what is content.
//!
//! - **Rust**: FindCoordinator (the coordinator is this broker — transport truth, the same
//!   reason the Metadata broker list defaults to it), and the group *mechanics* — member ids,
//!   generations, SyncGroup relaying the leader's assignment, Heartbeat, LeaveGroup. None of
//!   them carries data a client reads back except its own membership.
//! - **The model**: whether a member may join a group (`kafka_join_group_request`), which
//!   offsets a group has committed (`kafka_offset_fetch_request`, answered from what the
//!   model was told by `kafka_offset_commit_request`), and where a partition's log starts and
//!   ends (`kafka_list_offsets_request`). The broker stores no offsets: a model keeps them in
//!   its memory, a script in whatever it likes.
//!
//! # Every group has at most one member
//!
//! Coordinating several members needs a rebalance barrier: the coordinator holds every
//! member's JoinGroup response until all of them have rejoined, then relays one leader's
//! assignment to the rest. This broker does not implement that. It runs every group the way
//! Apache Kafka runs one with `group.max.size=1`: a JoinGroup from a second member while the
//! first is live is refused `GROUP_MAX_SIZE_REACHED` (81), which is Kafka's own answer to a
//! full group. A single member is its own leader, so it assigns itself every partition and
//! SyncGroup hands its assignment straight back — no data the broker would have to keep.
//!
//! What Rust does keep is membership, and only membership: for each group the live member's
//! id, its generation and when it was last heard from. That is session state, like the topic
//! ids `TopicIds` remembers, not storage: it is bounded ([`MAX_GROUPS`], [`MAX_GROUP_ID_LEN`]),
//! a member expires when its own session timeout passes without a heartbeat, and nothing in
//! it is data a client produced. Member ids are generated here, so their length is ours.
//!
//! Static membership (`group.instance.id`) is not implemented: the id is echoed, and the
//! member is treated as dynamic.

use super::{
    KafkaServer, Reply, RequestCtx, ERR_NONE, ERR_UNKNOWN_SERVER_ERROR,
    ERR_UNKNOWN_TOPIC_OR_PARTITION, MAX_PARTITIONS, MAX_TOPIC_NAME_LEN, MAX_UNITS_PER_REQUEST,
};
use crate::llm::ollama_client::OllamaClient;
use crate::logging::emit::Log;
use crate::protocol::Event;
use crate::server::KafkaProtocol;
use crate::state::app_state::AppState;
use crate::utils::clock::Instant;
use bytes::Bytes;
use kafka_protocol::messages::{
    ApiKey, BrokerId, ConsumerProtocolSubscription, FindCoordinatorRequest,
    FindCoordinatorResponse, HeartbeatRequest, HeartbeatResponse, JoinGroupRequest,
    JoinGroupResponse, LeaveGroupRequest, LeaveGroupResponse, ListOffsetsRequest,
    ListOffsetsResponse, OffsetFetchRequest, OffsetFetchResponse, ResponseHeader, SyncGroupRequest,
    SyncGroupResponse,
};
use kafka_protocol::protocol::{Decodable, Encodable, StrBytes};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;

use super::actions::{
    JOIN_GROUP_REQUEST_EVENT, LIST_OFFSETS_REQUEST_EVENT, OFFSET_FETCH_REQUEST_EVENT,
};

/// Shortest session timeout a member may ask for: Apache Kafka's
/// `group.min.session.timeout.ms` default. Below it, `INVALID_SESSION_TIMEOUT`.
pub const MIN_SESSION_TIMEOUT_MS: i32 = 6_000;

/// Longest session timeout a member may ask for: Kafka's `group.max.session.timeout.ms`
/// default (30 minutes). Above it, `INVALID_SESSION_TIMEOUT`.
pub const MAX_SESSION_TIMEOUT_MS: i32 = 1_800_000;

/// Groups whose membership this broker tracks at once.
///
/// A group with no live member and no pending join is forgotten first; past this many live
/// groups a new group's JoinGroup is answered `COORDINATOR_NOT_AVAILABLE` (15), which every
/// client retries. Kafka has no such bound because it stores groups on disk; this one is what
/// makes the table's memory a number. With [`MAX_GROUP_ID_LEN`] and generated member ids it is
/// well under a megabyte.
pub const MAX_GROUPS: usize = 1024;

/// Longest group id this broker accepts, in bytes. NetGet's own bound — Kafka sets none — so
/// that [`MAX_GROUPS`] bounds memory. A longer id is answered `INVALID_GROUP_ID` (24) by
/// JoinGroup, OffsetFetch and OffsetCommit; every client's default group id is far shorter.
pub const MAX_GROUP_ID_LEN: usize = 255;

/// How much of the client id a generated member id carries. Kafka's member ids are
/// `<client.id>-<uuid>`; the prefix is cut here so a long client id cannot grow the table.
const MEMBER_ID_CLIENT_PREFIX: usize = 64;

/// Topics of a JoinGroup subscription described to the model (and protocol names offered).
const MAX_EVENT_TOPICS: usize = 64;

const ERR_COORDINATOR_NOT_AVAILABLE: i16 = 15;
const ERR_ILLEGAL_GENERATION: i16 = 22;
const ERR_INCONSISTENT_GROUP_PROTOCOL: i16 = 23;
pub(super) const ERR_INVALID_GROUP_ID: i16 = 24;
const ERR_UNKNOWN_MEMBER_ID: i16 = 25;
const ERR_INVALID_SESSION_TIMEOUT: i16 = 26;
const ERR_MEMBER_ID_REQUIRED: i16 = 79;
const ERR_GROUP_MAX_SIZE_REACHED: i16 = 81;

/// FindCoordinator `key_type`: 0 is a consumer group, 1 a transactional id.
const KEY_TYPE_GROUP: i8 = 0;

struct Member {
    id: String,
    protocol_type: String,
    protocol_name: String,
    session: Duration,
    last_seen: Instant,
}

impl Member {
    fn is_live(&self, now: Instant) -> bool {
        now < self.last_seen + self.session
    }
}

/// A member id handed out with `MEMBER_ID_REQUIRED`, waiting for the client to rejoin with it.
struct Pending {
    id: String,
    expires: Instant,
}

#[derive(Default)]
struct GroupState {
    /// The generation the group is at; the first member to join is generation 1.
    generation: i32,
    member: Option<Member>,
    pending: Option<Pending>,
}

impl GroupState {
    /// Drop what has expired, so every check below sees only the live member.
    fn expire(&mut self, now: Instant) {
        if self.member.as_ref().is_some_and(|m| !m.is_live(now)) {
            self.member = None;
        }
        if self.pending.as_ref().is_some_and(|p| now >= p.expires) {
            self.pending = None;
        }
    }

    fn is_idle(&self) -> bool {
        self.member.is_none() && self.pending.is_none()
    }
}

/// What the membership check before a JoinGroup decided.
#[derive(Debug, PartialEq)]
pub enum JoinCheck {
    /// Refuse with this error code; the model is not asked.
    Refuse(i16),
    /// KIP-394: answer `MEMBER_ID_REQUIRED` carrying this id, which the client rejoins with.
    MemberIdRequired(String),
    /// Ask the model whether this member may join; it will be admitted under this id.
    Proceed(String),
}

/// Membership of every group this broker coordinates. See the module docs.
#[derive(Default)]
pub struct GroupTable {
    groups: std::sync::Mutex<HashMap<String, GroupState>>,
}

impl GroupTable {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, GroupState>> {
        // A poisoned lock only means another connection panicked mid-update; the map is
        // still a map, and refusing every later group operation would be worse.
        self.groups.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Room for `group` in `groups`: true if it is there already, or if there is space, after
    /// forgetting idle groups when the table is full.
    fn make_room(groups: &mut HashMap<String, GroupState>, group: &str, now: Instant) -> bool {
        if groups.contains_key(group) || groups.len() < MAX_GROUPS {
            return true;
        }
        groups.retain(|_, state| {
            state.expire(now);
            !state.is_idle()
        });
        groups.len() < MAX_GROUPS
    }

    /// Decide what a JoinGroup gets before the model is asked.
    pub fn check_join(
        &self,
        group: &str,
        member_id: &str,
        api_version: i16,
        client_id: &str,
        session: Duration,
    ) -> JoinCheck {
        let now = Instant::now();
        let mut groups = self.lock();
        if let Some(state) = groups.get_mut(group) {
            state.expire(now);
        }
        let state = groups.get(group);
        let live = state.and_then(|s| s.member.as_ref());

        if member_id.is_empty() {
            if live.is_some() {
                return JoinCheck::Refuse(ERR_GROUP_MAX_SIZE_REACHED);
            }
            if !Self::make_room(&mut groups, group, now) {
                return JoinCheck::Refuse(ERR_COORDINATOR_NOT_AVAILABLE);
            }
            let id = new_member_id(client_id);
            if api_version >= 4 {
                groups.entry(group.to_string()).or_default().pending = Some(Pending {
                    id: id.clone(),
                    expires: now + session,
                });
                return JoinCheck::MemberIdRequired(id);
            }
            return JoinCheck::Proceed(id);
        }

        match live {
            Some(m) if m.id == member_id => JoinCheck::Proceed(member_id.to_string()),
            Some(_) => JoinCheck::Refuse(ERR_GROUP_MAX_SIZE_REACHED),
            None if state
                .and_then(|s| s.pending.as_ref())
                .is_some_and(|p| p.id == member_id) =>
            {
                JoinCheck::Proceed(member_id.to_string())
            }
            // Kafka refuses a member id it did not hand out the same way.
            None => JoinCheck::Refuse(ERR_UNKNOWN_MEMBER_ID),
        }
    }

    /// Admit `member_id` (the model said yes). Rechecked under the lock, because another
    /// member may have joined while the model was answering. Returns the new generation.
    pub fn admit(
        &self,
        group: &str,
        member_id: &str,
        protocol_type: &str,
        protocol_name: &str,
        session: Duration,
    ) -> Result<i32, i16> {
        let now = Instant::now();
        let mut groups = self.lock();
        if let Some(state) = groups.get_mut(group) {
            state.expire(now);
            if state.member.as_ref().is_some_and(|m| m.id != member_id) {
                return Err(ERR_GROUP_MAX_SIZE_REACHED);
            }
        }
        if !Self::make_room(&mut groups, group, now) {
            return Err(ERR_COORDINATOR_NOT_AVAILABLE);
        }
        let state = groups.entry(group.to_string()).or_default();
        state.generation = state.generation.saturating_add(1);
        state.pending = None;
        state.member = Some(Member {
            id: member_id.to_string(),
            protocol_type: protocol_type.to_string(),
            protocol_name: protocol_name.to_string(),
            session,
            last_seen: now,
        });
        Ok(state.generation)
    }

    /// The live member of `group`, checked against what the request claims; refreshes its
    /// session on success. Returns the group's `(protocol_type, protocol_name)`.
    pub fn check_member(
        &self,
        group: &str,
        member_id: &str,
        generation: i32,
    ) -> Result<(String, String), i16> {
        let now = Instant::now();
        let mut groups = self.lock();
        let Some(state) = groups.get_mut(group) else {
            return Err(ERR_UNKNOWN_MEMBER_ID);
        };
        state.expire(now);
        let current = state.generation;
        let Some(member) = state.member.as_mut().filter(|m| m.id == member_id) else {
            return Err(ERR_UNKNOWN_MEMBER_ID);
        };
        if generation != current {
            return Err(ERR_ILLEGAL_GENERATION);
        }
        member.last_seen = now;
        Ok((member.protocol_type.clone(), member.protocol_name.clone()))
    }

    /// Whether an OffsetCommit may go to the model, as Kafka's classic coordinator decides it:
    /// a commit with no generation and no member (a consumer with manual assignment) is
    /// accepted only while the group has no live member; otherwise it must come from the live
    /// member at the current generation.
    pub fn check_commit(&self, group: &str, member_id: &str, generation: i32) -> i16 {
        if generation < 0 && member_id.is_empty() {
            let now = Instant::now();
            let mut groups = self.lock();
            let live = groups.get_mut(group).is_some_and(|state| {
                state.expire(now);
                state.member.is_some()
            });
            return if live {
                ERR_UNKNOWN_MEMBER_ID
            } else {
                ERR_NONE
            };
        }
        match self.check_member(group, member_id, generation) {
            Ok(_) => ERR_NONE,
            Err(code) => code,
        }
    }

    /// Whether `member_id` is the live member of `group` (a rejoin rather than a first join).
    pub fn is_live_member(&self, group: &str, member_id: &str) -> bool {
        let now = Instant::now();
        let mut groups = self.lock();
        groups.get_mut(group).is_some_and(|state| {
            state.expire(now);
            state.member.as_ref().is_some_and(|m| m.id == member_id)
        })
    }

    /// Remove `member_id` from `group`.
    pub fn leave(&self, group: &str, member_id: &str) -> i16 {
        let now = Instant::now();
        let mut groups = self.lock();
        let Some(state) = groups.get_mut(group) else {
            return ERR_UNKNOWN_MEMBER_ID;
        };
        state.expire(now);
        if state.member.as_ref().is_some_and(|m| m.id == member_id) {
            state.member = None;
            ERR_NONE
        } else {
            ERR_UNKNOWN_MEMBER_ID
        }
    }

    /// How many groups the table holds (live or not yet forgotten).
    pub fn len(&self) -> usize {
        self.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

fn new_member_id(client_id: &str) -> String {
    let prefix: String = client_id.chars().take(MEMBER_ID_CLIENT_PREFIX).collect();
    let prefix = if prefix.is_empty() {
        "member".to_string()
    } else {
        prefix
    };
    format!("{prefix}-{}", uuid::Uuid::new_v4())
}

/// The topics a `consumer` member subscribes to, decoded from its JoinGroup protocol
/// metadata (`ConsumerProtocolSubscription`, a version then the body). `None` if it does not
/// decode — the event says so rather than guessing.
pub fn subscription_topics(metadata: &Bytes) -> Option<Vec<String>> {
    if metadata.len() < 2 {
        return None;
    }
    let version = i16::from_be_bytes([metadata[0], metadata[1]]);
    let mut cursor = std::io::Cursor::new(&metadata[2..]);
    // Newer subscription versions only add fields at the end, so a client speaking one past
    // what the codec knows is read at the newest it does.
    let version = version.clamp(0, 3);
    let sub = ConsumerProtocolSubscription::decode(&mut cursor, version).ok()?;
    Some(sub.topics.iter().map(|t| t.to_string()).collect())
}

fn header(correlation_id: i32, api_key: ApiKey, api_version: i16) -> anyhow::Result<Vec<u8>> {
    let mut buf = Vec::new();
    ResponseHeader::default()
        .with_correlation_id(correlation_id)
        .encode(&mut buf, api_key.response_header_version(api_version))?;
    Ok(buf)
}

fn group_id_too_long(group: &str) -> bool {
    group.len() > MAX_GROUP_ID_LEN
}

impl KafkaServer {
    /// FindCoordinator: this broker coordinates every group. Answered by Rust; there is
    /// nothing for a model to decide about where the coordinator is.
    pub(super) fn find_coordinator_response(
        &self,
        cursor: &mut std::io::Cursor<&[u8]>,
        ctx: &RequestCtx,
        status_tx: &mpsc::UnboundedSender<String>,
    ) -> anyhow::Result<Vec<u8>> {
        use kafka_protocol::messages::find_coordinator_response::Coordinator;
        let request = FindCoordinatorRequest::decode(cursor, ctx.api_version)?;
        let port = ctx.local_addr.port() as i32;
        // Transactions are not implemented (InitProducerId is not advertised), so there is no
        // transaction coordinator to name.
        let code = if request.key_type == KEY_TYPE_GROUP {
            ERR_NONE
        } else {
            ERR_COORDINATOR_NOT_AVAILABLE
        };
        Log::new(Some(status_tx)).debug(format!(
            "Kafka FindCoordinator v{} key_type={}: {}",
            ctx.api_version,
            request.key_type,
            if code == ERR_NONE {
                "this broker"
            } else {
                "no transaction coordinator"
            }
        ));
        let mut response = FindCoordinatorResponse::default();
        if ctx.api_version >= 4 {
            response.coordinators = request
                .coordinator_keys
                .iter()
                .map(|key| {
                    let c = Coordinator::default()
                        .with_key(key.clone())
                        .with_error_code(code);
                    if code == ERR_NONE {
                        c.with_node_id(BrokerId(self.broker_id))
                            .with_host(StrBytes::from_string(self.advertised_host.clone()))
                            .with_port(port)
                    } else {
                        c.with_node_id(BrokerId(-1)).with_port(-1)
                    }
                })
                .collect();
        } else {
            response.error_code = code;
            if code == ERR_NONE {
                response.node_id = BrokerId(self.broker_id);
                response.host = StrBytes::from_string(self.advertised_host.clone());
                response.port = port;
            } else {
                response.node_id = BrokerId(-1);
                response.port = -1;
            }
        }
        let mut buf = header(ctx.correlation_id, ApiKey::FindCoordinator, ctx.api_version)?;
        response.encode(&mut buf, ctx.api_version)?;
        Ok(buf)
    }

    /// JoinGroup: membership is checked here, admission is the model's.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn handle_join_group(
        &self,
        cursor: &mut std::io::Cursor<&[u8]>,
        ctx: &RequestCtx,
        llm_client: &OllamaClient,
        app_state: &Arc<AppState>,
        status_tx: &mpsc::UnboundedSender<String>,
        protocol: &Arc<KafkaProtocol>,
    ) -> anyhow::Result<Vec<u8>> {
        use kafka_protocol::messages::join_group_response::JoinGroupResponseMember;
        let request = JoinGroupRequest::decode(cursor, ctx.api_version)?;
        let group = request.group_id.to_string();
        let requested_member = request.member_id.to_string();
        let protocol_type = request.protocol_type.to_string();
        let log = Log::new(Some(status_tx));

        let refuse = |code: i16, member_id: &str| -> anyhow::Result<Vec<u8>> {
            let response = JoinGroupResponse::default()
                .with_error_code(code)
                .with_generation_id(-1)
                .with_member_id(StrBytes::from_string(member_id.to_string()));
            let mut buf = header(ctx.correlation_id, ApiKey::JoinGroup, ctx.api_version)?;
            response.encode(&mut buf, ctx.api_version)?;
            Ok(buf)
        };

        if group.is_empty() || group_id_too_long(&group) {
            log.warn(format!(
                "Kafka JoinGroup: group id of {} bytes refused INVALID_GROUP_ID (1..={MAX_GROUP_ID_LEN})",
                group.len()
            ));
            return refuse(ERR_INVALID_GROUP_ID, &requested_member);
        }
        if !(MIN_SESSION_TIMEOUT_MS..=MAX_SESSION_TIMEOUT_MS).contains(&request.session_timeout_ms)
        {
            log.warn(format!(
                "Kafka JoinGroup '{group}': session timeout {} ms outside \
                 {MIN_SESSION_TIMEOUT_MS}..={MAX_SESSION_TIMEOUT_MS}; INVALID_SESSION_TIMEOUT",
                request.session_timeout_ms
            ));
            return refuse(ERR_INVALID_SESSION_TIMEOUT, &requested_member);
        }
        let Some(chosen) = request.protocols.first() else {
            return refuse(ERR_INCONSISTENT_GROUP_PROTOCOL, &requested_member);
        };
        if protocol_type.is_empty() {
            return refuse(ERR_INCONSISTENT_GROUP_PROTOCOL, &requested_member);
        }
        let session = Duration::from_millis(request.session_timeout_ms as u64);

        let member_id = match self.groups.check_join(
            &group,
            &requested_member,
            ctx.api_version,
            &ctx.client_id,
            session,
        ) {
            JoinCheck::Refuse(code) => {
                log.info(format!(
                    "Kafka JoinGroup '{group}' member '{requested_member}' refused with error {code} \
                     (decision=protocol_error)"
                ));
                return refuse(code, &requested_member);
            }
            JoinCheck::MemberIdRequired(id) => {
                log.debug(format!(
                    "Kafka JoinGroup '{group}': MEMBER_ID_REQUIRED, issued '{id}'"
                ));
                return refuse(ERR_MEMBER_ID_REQUIRED, &id);
            }
            JoinCheck::Proceed(id) => id,
        };

        let topics = if protocol_type == "consumer" {
            subscription_topics(&chosen.metadata)
        } else {
            None
        };
        let event = Event::new(
            &JOIN_GROUP_REQUEST_EVENT,
            json!({
                "group_id": group,
                "member_id": member_id,
                "rejoin": self.groups.is_live_member(&group, &member_id),
                "protocol_type": protocol_type,
                "protocols": request.protocols.iter().take(MAX_EVENT_TOPICS)
                    .map(|p| p.name.to_string()).collect::<Vec<_>>(),
                "subscribed_topics": topics.as_ref().map(|t| t.iter().take(MAX_EVENT_TOPICS)
                    .map(|n| crate::utils::truncate::truncate_for_llm(n, MAX_TOPIC_NAME_LEN))
                    .collect::<Vec<_>>()),
                "subscribed_topic_count": topics.as_ref().map(|t| t.len()),
                "session_timeout_ms": request.session_timeout_ms,
                "group_instance_id": request.group_instance_id.as_ref().map(|s| s.to_string()),
                "client_id": ctx.client_id,
                "api_version": ctx.api_version,
            }),
        );
        let reply = Self::ask_model(
            &event,
            "join_group_response",
            llm_client,
            app_state,
            status_tx,
            ctx,
            protocol,
        )
        .await;
        match reply {
            Reply::Data(_) => {}
            Reply::Error(code) | Reply::NoAnswer(code) => return refuse(code, &member_id),
        }

        let protocol_name = chosen.name.to_string();
        let generation =
            match self
                .groups
                .admit(&group, &member_id, &protocol_type, &protocol_name, session)
            {
                Ok(g) => g,
                Err(code) => return refuse(code, &member_id),
            };
        log.info(format!(
            "Kafka JoinGroup '{group}': member '{member_id}' joined at generation {generation} \
             (protocol {protocol_type}/{protocol_name}); it leads the group"
        ));

        let mut me = JoinGroupResponseMember::default()
            .with_member_id(StrBytes::from_string(member_id.clone()))
            .with_metadata(chosen.metadata.clone());
        if ctx.api_version >= 5 {
            me = me.with_group_instance_id(request.group_instance_id.clone());
        }
        let mut response = JoinGroupResponse::default()
            .with_generation_id(generation)
            .with_protocol_name(Some(chosen.name.clone()))
            .with_leader(StrBytes::from_string(member_id.clone()))
            .with_member_id(StrBytes::from_string(member_id))
            .with_members(vec![me]);
        if ctx.api_version >= 7 {
            response = response.with_protocol_type(Some(request.protocol_type.clone()));
        }
        let mut buf = header(ctx.correlation_id, ApiKey::JoinGroup, ctx.api_version)?;
        response.encode(&mut buf, ctx.api_version)?;
        Ok(buf)
    }

    /// SyncGroup: the member leads its own group, so the assignment it sends for itself is
    /// the assignment it gets back.
    pub(super) fn sync_group_response(
        &self,
        cursor: &mut std::io::Cursor<&[u8]>,
        ctx: &RequestCtx,
        status_tx: &mpsc::UnboundedSender<String>,
    ) -> anyhow::Result<Vec<u8>> {
        let request = SyncGroupRequest::decode(cursor, ctx.api_version)?;
        let group = request.group_id.to_string();
        let member_id = request.member_id.to_string();
        let mut response = SyncGroupResponse::default();
        match self
            .groups
            .check_member(&group, &member_id, request.generation_id)
        {
            Ok((protocol_type, protocol_name)) => {
                let named_type = request.protocol_type.as_ref().map(|s| s.to_string());
                let named_name = request.protocol_name.as_ref().map(|s| s.to_string());
                if named_type.is_some_and(|t| t != protocol_type)
                    || named_name.is_some_and(|n| n != protocol_name)
                {
                    response.error_code = ERR_INCONSISTENT_GROUP_PROTOCOL;
                } else {
                    response.assignment = request
                        .assignments
                        .iter()
                        .find(|a| a.member_id.as_str() == member_id)
                        .map(|a| a.assignment.clone())
                        .unwrap_or_default();
                    if ctx.api_version >= 5 {
                        response.protocol_type = Some(StrBytes::from_string(protocol_type));
                        response.protocol_name = Some(StrBytes::from_string(protocol_name));
                    }
                }
            }
            Err(code) => response.error_code = code,
        }
        Log::new(Some(status_tx)).debug(format!(
            "Kafka SyncGroup '{group}' member '{member_id}' generation {}: error {}",
            request.generation_id, response.error_code
        ));
        let mut buf = header(ctx.correlation_id, ApiKey::SyncGroup, ctx.api_version)?;
        response.encode(&mut buf, ctx.api_version)?;
        Ok(buf)
    }

    /// Heartbeat: keeps the member's session alive, or tells it to rejoin.
    pub(super) fn heartbeat_response(
        &self,
        cursor: &mut std::io::Cursor<&[u8]>,
        ctx: &RequestCtx,
    ) -> anyhow::Result<Vec<u8>> {
        let request = HeartbeatRequest::decode(cursor, ctx.api_version)?;
        let code = match self.groups.check_member(
            &request.group_id,
            &request.member_id,
            request.generation_id,
        ) {
            Ok(_) => ERR_NONE,
            Err(code) => code,
        };
        let response = HeartbeatResponse::default().with_error_code(code);
        let mut buf = header(ctx.correlation_id, ApiKey::Heartbeat, ctx.api_version)?;
        response.encode(&mut buf, ctx.api_version)?;
        Ok(buf)
    }

    /// LeaveGroup: v0–2 name one member, v3+ a list.
    pub(super) fn leave_group_response(
        &self,
        cursor: &mut std::io::Cursor<&[u8]>,
        ctx: &RequestCtx,
        status_tx: &mpsc::UnboundedSender<String>,
    ) -> anyhow::Result<Vec<u8>> {
        use kafka_protocol::messages::leave_group_response::MemberResponse;
        let request = LeaveGroupRequest::decode(cursor, ctx.api_version)?;
        let group = request.group_id.to_string();
        let mut response = LeaveGroupResponse::default();
        if ctx.api_version >= 3 {
            response.members = request
                .members
                .iter()
                .map(|m| {
                    MemberResponse::default()
                        .with_member_id(m.member_id.clone())
                        .with_group_instance_id(m.group_instance_id.clone())
                        .with_error_code(self.groups.leave(&group, &m.member_id))
                })
                .collect();
        } else {
            response.error_code = self.groups.leave(&group, &request.member_id);
        }
        Log::new(Some(status_tx)).info(format!("Kafka LeaveGroup '{group}'"));
        let mut buf = header(ctx.correlation_id, ApiKey::LeaveGroup, ctx.api_version)?;
        response.encode(&mut buf, ctx.api_version)?;
        Ok(buf)
    }

    /// OffsetFetch: which offsets a group has committed is the model's to say — it was told
    /// each commit by `kafka_offset_commit_request`. One event per group, naming every
    /// partition asked about; a partition the answer leaves out has no committed offset (-1),
    /// which is Kafka's own answer when nothing was committed.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn handle_offset_fetch(
        &self,
        cursor: &mut std::io::Cursor<&[u8]>,
        ctx: &RequestCtx,
        llm_client: &OllamaClient,
        app_state: &Arc<AppState>,
        status_tx: &mpsc::UnboundedSender<String>,
        protocol: &Arc<KafkaProtocol>,
    ) -> anyhow::Result<Vec<u8>> {
        let request = OffsetFetchRequest::decode(cursor, ctx.api_version)?;
        // v8+ carries a list of groups; v0–7 one. Normalised to (group, topics) where
        // `None` topics means "every partition the group has committed".
        let asks: Vec<(String, Option<Vec<(String, Vec<i32>)>>)> = if ctx.api_version >= 8 {
            request
                .groups
                .iter()
                .map(|g| {
                    (
                        g.group_id.to_string(),
                        g.topics.as_ref().map(|ts| {
                            ts.iter()
                                .map(|t| (t.name.to_string(), t.partition_indexes.clone()))
                                .collect()
                        }),
                    )
                })
                .collect()
        } else {
            vec![(
                request.group_id.to_string(),
                request.topics.as_ref().map(|ts| {
                    ts.iter()
                        .map(|t| (t.name.to_string(), t.partition_indexes.clone()))
                        .collect()
                }),
            )]
        };

        let mut units = 0usize;
        let mut answers: Vec<GroupAnswer> = Vec::new();
        for (group, topics) in asks {
            answers.push(
                self.answer_offset_fetch(
                    group, topics, &mut units, ctx, llm_client, app_state, status_tx, protocol,
                )
                .await,
            );
        }

        let mut buf = header(ctx.correlation_id, ApiKey::OffsetFetch, ctx.api_version)?;
        encode_offset_fetch(&answers, ctx.api_version)?.encode(&mut buf, ctx.api_version)?;
        Ok(buf)
    }

    #[allow(clippy::too_many_arguments)]
    async fn answer_offset_fetch(
        &self,
        group: String,
        topics: Option<Vec<(String, Vec<i32>)>>,
        units: &mut usize,
        ctx: &RequestCtx,
        llm_client: &OllamaClient,
        app_state: &Arc<AppState>,
        status_tx: &mpsc::UnboundedSender<String>,
        protocol: &Arc<KafkaProtocol>,
    ) -> GroupAnswer {
        let requested: Option<Vec<(String, i32)>> = topics.map(|ts| {
            ts.into_iter()
                .flat_map(|(t, ps)| ps.into_iter().map(move |p| (t.clone(), p)))
                .collect()
        });
        let mut answer = GroupAnswer {
            group: group.clone(),
            error_code: ERR_NONE,
            partitions: Vec::new(),
        };
        if group_id_too_long(&group) {
            answer.error_code = ERR_INVALID_GROUP_ID;
            answer.partitions = requested
                .unwrap_or_default()
                .into_iter()
                .map(|(t, p)| PartitionAnswer::error(t, p, ERR_INVALID_GROUP_ID))
                .collect();
            return answer;
        }

        // Partitions past MAX_UNITS_PER_REQUEST (counted across the request's groups) and
        // outside 0..=MAX_PARTITIONS are answered here and never described to the model.
        let mut asked = Vec::new();
        if let Some(list) = &requested {
            for (topic, partition) in list {
                if !(0..=MAX_PARTITIONS).contains(partition) {
                    answer.partitions.push(PartitionAnswer::error(
                        topic.clone(),
                        *partition,
                        ERR_UNKNOWN_TOPIC_OR_PARTITION,
                    ));
                    continue;
                }
                *units += 1;
                if *units > MAX_UNITS_PER_REQUEST {
                    answer.partitions.push(PartitionAnswer::error(
                        topic.clone(),
                        *partition,
                        ERR_UNKNOWN_SERVER_ERROR,
                    ));
                    continue;
                }
                asked.push((topic.clone(), *partition));
            }
            if asked.is_empty() {
                return answer;
            }
        } else {
            *units += 1;
            if *units > MAX_UNITS_PER_REQUEST {
                answer.error_code = ERR_UNKNOWN_SERVER_ERROR;
                return answer;
            }
        }

        let event = Event::new(
            &OFFSET_FETCH_REQUEST_EVENT,
            json!({
                "group_id": group,
                "all_topics": requested.is_none(),
                "partitions": asked.iter().map(|(t, p)| json!({"topic": t, "partition": p}))
                    .collect::<Vec<_>>(),
                "client_id": ctx.client_id,
                "api_version": ctx.api_version,
            }),
        );
        let reply = Self::ask_model(
            &event,
            "offset_fetch_response",
            llm_client,
            app_state,
            status_tx,
            ctx,
            protocol,
        )
        .await;

        match reply {
            Reply::Data(data) => {
                let given: Vec<PartitionAnswer> = data
                    .get("offsets")
                    .and_then(|v| v.as_array())
                    .map(|list| {
                        list.iter()
                            .filter_map(PartitionAnswer::from_model)
                            .collect()
                    })
                    .unwrap_or_default();
                if requested.is_none() {
                    // "Every committed partition": exactly what the answer lists, within the
                    // same bounds a named request has.
                    answer.partitions.extend(
                        given
                            .into_iter()
                            .filter(|p| {
                                p.topic.len() <= MAX_TOPIC_NAME_LEN
                                    && (0..=MAX_PARTITIONS).contains(&p.partition)
                            })
                            .take(MAX_UNITS_PER_REQUEST),
                    );
                } else {
                    for (topic, partition) in asked {
                        let found = given
                            .iter()
                            .find(|g| g.topic == topic && g.partition == partition)
                            .cloned();
                        answer.partitions.push(found.unwrap_or(PartitionAnswer {
                            topic,
                            partition,
                            offset: -1,
                            metadata: None,
                            error_code: ERR_NONE,
                        }));
                    }
                }
            }
            Reply::Error(code) | Reply::NoAnswer(code) => {
                answer.error_code = code;
                for (topic, partition) in asked {
                    answer
                        .partitions
                        .push(PartitionAnswer::error(topic, partition, code));
                }
            }
        }
        answer
    }

    /// ListOffsets: where a partition's log starts and ends — content, since the broker
    /// keeps no log. One event per partition, like Produce and Fetch.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn handle_list_offsets(
        &self,
        cursor: &mut std::io::Cursor<&[u8]>,
        ctx: &RequestCtx,
        llm_client: &OllamaClient,
        app_state: &Arc<AppState>,
        status_tx: &mpsc::UnboundedSender<String>,
        protocol: &Arc<KafkaProtocol>,
    ) -> anyhow::Result<Vec<u8>> {
        use kafka_protocol::messages::list_offsets_response::{
            ListOffsetsPartitionResponse, ListOffsetsTopicResponse,
        };
        let request = ListOffsetsRequest::decode(cursor, ctx.api_version)?;
        let isolation = if request.isolation_level == 1 {
            "read_committed"
        } else {
            "read_uncommitted"
        };
        let v0 = ctx.api_version == 0;
        let answered = |index: i32, code: i16, offset: i64, timestamp: i64| {
            let p = ListOffsetsPartitionResponse::default()
                .with_partition_index(index)
                .with_error_code(code);
            if v0 {
                p.with_old_style_offsets(if code == ERR_NONE {
                    vec![offset]
                } else {
                    Vec::new()
                })
            } else {
                p.with_offset(offset).with_timestamp(timestamp)
            }
        };

        let mut units = 0usize;
        let mut topics = Vec::new();
        for topic in &request.topics {
            let name = topic.name.to_string();
            let mut partitions = Vec::new();
            for partition in &topic.partitions {
                let index = partition.partition_index;
                if !(0..=MAX_PARTITIONS).contains(&index) {
                    partitions.push(answered(index, ERR_UNKNOWN_TOPIC_OR_PARTITION, -1, -1));
                    continue;
                }
                units += 1;
                if units > MAX_UNITS_PER_REQUEST {
                    partitions.push(answered(index, ERR_UNKNOWN_SERVER_ERROR, -1, -1));
                    continue;
                }
                let position = match partition.timestamp {
                    -1 => "latest",
                    -2 => "earliest",
                    -3 => "max_timestamp",
                    -4 => "earliest_local",
                    t if t >= 0 => "at_time",
                    _ => "unknown",
                };
                let event = Event::new(
                    &LIST_OFFSETS_REQUEST_EVENT,
                    json!({
                        "topic": name,
                        "partition": index,
                        "position": position,
                        "timestamp": partition.timestamp,
                        "isolation_level": isolation,
                        "client_id": ctx.client_id,
                        "api_version": ctx.api_version,
                    }),
                );
                let reply = Self::ask_model(
                    &event,
                    "list_offsets_response",
                    llm_client,
                    app_state,
                    status_tx,
                    ctx,
                    protocol,
                )
                .await;
                partitions.push(match reply {
                    Reply::Data(data) => match data.get("offset").and_then(|v| v.as_i64()) {
                        Some(offset) if offset >= -1 => answered(
                            index,
                            ERR_NONE,
                            offset,
                            data.get("timestamp").and_then(|v| v.as_i64()).unwrap_or(-1),
                        ),
                        other => {
                            Log::new(Some(status_tx)).warn(format!(
                                "Kafka list_offsets_response for '{name}' partition {index} \
                                 carried no usable offset ({other:?}): decision=model_silent \
                                 error_code={ERR_UNKNOWN_SERVER_ERROR}"
                            ));
                            answered(index, ERR_UNKNOWN_SERVER_ERROR, -1, -1)
                        }
                    },
                    Reply::Error(code) | Reply::NoAnswer(code) => answered(index, code, -1, -1),
                });
            }
            topics.push(
                ListOffsetsTopicResponse::default()
                    .with_name(StrBytes::from_string(name).into())
                    .with_partitions(partitions),
            );
        }
        let response = ListOffsetsResponse::default().with_topics(topics);
        let mut buf = header(ctx.correlation_id, ApiKey::ListOffsets, ctx.api_version)?;
        response.encode(&mut buf, ctx.api_version)?;
        Ok(buf)
    }
}

#[derive(Clone)]
struct PartitionAnswer {
    topic: String,
    partition: i32,
    offset: i64,
    metadata: Option<String>,
    error_code: i16,
}

impl PartitionAnswer {
    fn error(topic: String, partition: i32, error_code: i16) -> Self {
        Self {
            topic,
            partition,
            offset: -1,
            metadata: None,
            error_code,
        }
    }

    fn from_model(v: &Value) -> Option<Self> {
        Some(Self {
            topic: v.get("topic")?.as_str()?.to_string(),
            partition: i32::try_from(v.get("partition")?.as_i64()?).ok()?,
            offset: v
                .get("offset")
                .and_then(|o| o.as_i64())
                .unwrap_or(-1)
                .max(-1),
            metadata: v
                .get("metadata")
                .and_then(|m| m.as_str())
                .map(|m| crate::utils::truncate::truncate_for_llm(m, 4096)),
            error_code: super::clamp_error_code(v.get("error_code").and_then(|c| c.as_i64())),
        })
    }
}

struct GroupAnswer {
    group: String,
    error_code: i16,
    partitions: Vec<PartitionAnswer>,
}

/// Lay the answers out in the response shape the version has: one group at v0–7 (a
/// top-level error from v2), a list of groups from v8.
fn encode_offset_fetch(
    answers: &[GroupAnswer],
    api_version: i16,
) -> anyhow::Result<OffsetFetchResponse> {
    use kafka_protocol::messages::offset_fetch_response::{
        OffsetFetchResponseGroup, OffsetFetchResponsePartition, OffsetFetchResponsePartitions,
        OffsetFetchResponseTopic, OffsetFetchResponseTopics,
    };
    // Topics in the order they first appear.
    fn by_topic(parts: &[PartitionAnswer]) -> Vec<(String, Vec<&PartitionAnswer>)> {
        let mut out: Vec<(String, Vec<&PartitionAnswer>)> = Vec::new();
        for p in parts {
            match out.iter_mut().find(|(t, _)| *t == p.topic) {
                Some((_, list)) => list.push(p),
                None => out.push((p.topic.clone(), vec![p])),
            }
        }
        out
    }
    let metadata = |p: &PartitionAnswer| {
        Some(StrBytes::from_string(
            p.metadata.clone().unwrap_or_default(),
        ))
    };
    let mut response = OffsetFetchResponse::default();
    if api_version >= 8 {
        response.groups = answers
            .iter()
            .map(|g| {
                OffsetFetchResponseGroup::default()
                    .with_group_id(StrBytes::from_string(g.group.clone()).into())
                    .with_error_code(g.error_code)
                    .with_topics(
                        by_topic(&g.partitions)
                            .into_iter()
                            .map(|(topic, parts)| {
                                OffsetFetchResponseTopics::default()
                                    .with_name(StrBytes::from_string(topic).into())
                                    .with_partitions(
                                        parts
                                            .into_iter()
                                            .map(|p| {
                                                OffsetFetchResponsePartitions::default()
                                                    .with_partition_index(p.partition)
                                                    .with_committed_offset(p.offset)
                                                    .with_metadata(metadata(p))
                                                    .with_error_code(p.error_code)
                                            })
                                            .collect(),
                                    )
                            })
                            .collect(),
                    )
            })
            .collect();
    } else if let Some(g) = answers.first() {
        if api_version >= 2 {
            response.error_code = g.error_code;
        }
        response.topics = by_topic(&g.partitions)
            .into_iter()
            .map(|(topic, parts)| {
                OffsetFetchResponseTopic::default()
                    .with_name(StrBytes::from_string(topic).into())
                    .with_partitions(
                        parts
                            .into_iter()
                            .map(|p| {
                                OffsetFetchResponsePartition::default()
                                    .with_partition_index(p.partition)
                                    .with_committed_offset(p.offset)
                                    .with_metadata(metadata(p))
                                    .with_error_code(p.error_code)
                            })
                            .collect(),
                    )
            })
            .collect();
    }
    Ok(response)
}

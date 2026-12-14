//! The consumer-group APIs on the wire, every exchange also read by tshark's Kafka dissector
//! (the pcap oracle, Stable condition 2), at a pre-flexible and a flexible version of each:
//!
//! | API | pre-flexible | flexible |
//! |---|---|---|
//! | FindCoordinator | v2 | v4 (coordinator keys) |
//! | JoinGroup | v5 | v9 |
//! | SyncGroup | v3 | v5 |
//! | Heartbeat | v3 | v4 |
//! | OffsetCommit | v7 | v9 |
//! | OffsetFetch | v5 | v7, and v8 (groups) |
//! | ListOffsets | v5 | v8 |
//! | LeaveGroup | v3 | v5 |
//!
//! One session per row set: find the coordinator, join (KIP-394's `MEMBER_ID_REQUIRED`, then
//! again with the issued id), sync, heartbeat, commit, fetch the commit, list offsets, rejoin,
//! leave — with the refusals the broker owns asserted in place (a second member, an unknown
//! member id, a stale generation, a standalone commit while the group has a member) and what
//! the handler was asked read back from the access log. `older_versions_*` covers JoinGroup
//! v3 (no `MEMBER_ID_REQUIRED`) and ListOffsets v0 (the `old_style_offsets` array).
//!
//! The handler is a script; the offsets it answers are constants, since what is under test
//! here is the broker's framing and membership, not a store (`consumer_group_test.rs` drives
//! the round trip through real clients).

use bytes::Bytes;
use netget::server::kafka::kafka_protocol::messages::consumer_protocol_assignment::TopicPartition as AssignedPartition;
use netget::server::kafka::kafka_protocol::messages::join_group_request::JoinGroupRequestProtocol;
use netget::server::kafka::kafka_protocol::messages::leave_group_request::MemberIdentity;
use netget::server::kafka::kafka_protocol::messages::list_offsets_request::{
    ListOffsetsPartition, ListOffsetsTopic,
};
use netget::server::kafka::kafka_protocol::messages::offset_commit_request::{
    OffsetCommitRequestPartition, OffsetCommitRequestTopic,
};
use netget::server::kafka::kafka_protocol::messages::offset_fetch_request::{
    OffsetFetchRequestGroup, OffsetFetchRequestTopic, OffsetFetchRequestTopics,
};
use netget::server::kafka::kafka_protocol::messages::sync_group_request::SyncGroupRequestAssignment;
use netget::server::kafka::kafka_protocol::messages::{
    ApiKey, ConsumerProtocolAssignment, ConsumerProtocolSubscription, FindCoordinatorRequest,
    FindCoordinatorResponse, HeartbeatRequest, HeartbeatResponse, JoinGroupRequest,
    JoinGroupResponse, LeaveGroupRequest, LeaveGroupResponse, ListOffsetsRequest,
    ListOffsetsResponse, OffsetCommitRequest, OffsetCommitResponse, OffsetFetchRequest,
    OffsetFetchResponse, SyncGroupRequest, SyncGroupResponse,
};
use netget::server::kafka::kafka_protocol::protocol::{Encodable, StrBytes};
use serde_json::json;

use super::support::{asked, broker, script, Conn};

const HANDLER: &str = r#"import json,sys
i=json.load(sys.stdin); t=i['event_type_id']; e=i['event']
a=[]
if t=='kafka_join_group_request':
  a=[{'type':'error_response','error_code':30}] if e['group_id'].startswith('closed') else [{'type':'join_group_response'}]
elif t=='kafka_offset_commit_request':
  a=[{'type':'offset_commit_response','topic':e['topic'],'partition':e['partition'],'error_code':0}]
elif t=='kafka_offset_fetch_request':
  a=[{'type':'offset_fetch_response','offsets':[{'topic':'orders','partition':0,'offset':3,'metadata':'m'}]}]
elif t=='kafka_list_offsets_request':
  a=[{'type':'list_offsets_response','topic':e['topic'],'partition':e['partition'],'offset':0 if e['position']=='earliest' else 5}]
print(json.dumps({'actions':a}))"#;

fn s(v: &str) -> StrBytes {
    StrBytes::from_string(v.to_string())
}

/// A `ConsumerProtocolSubscription` v1, as a consumer puts it in JoinGroup's metadata.
fn subscription(topics: &[&str]) -> Bytes {
    let mut buf = 1i16.to_be_bytes().to_vec();
    ConsumerProtocolSubscription::default()
        .with_topics(topics.iter().map(|t| s(t)).collect())
        .encode(&mut buf, 1)
        .unwrap();
    Bytes::from(buf)
}

fn assignment(topic: &str, partitions: Vec<i32>) -> Bytes {
    let mut buf = 1i16.to_be_bytes().to_vec();
    ConsumerProtocolAssignment::default()
        .with_assigned_partitions(vec![AssignedPartition::default()
            .with_topic(s(topic).into())
            .with_partitions(partitions)])
        .encode(&mut buf, 1)
        .unwrap();
    Bytes::from(buf)
}

struct Versions {
    find: i16,
    join: i16,
    sync: i16,
    heartbeat: i16,
    commit: i16,
    fetch: i16,
    list: i16,
    leave: i16,
}

const PRE_FLEXIBLE: Versions = Versions {
    find: 2,
    join: 5,
    sync: 3,
    heartbeat: 3,
    commit: 7,
    fetch: 5,
    list: 5,
    leave: 3,
};

const FLEXIBLE: Versions = Versions {
    find: 4,
    join: 9,
    sync: 5,
    heartbeat: 4,
    commit: 9,
    fetch: 7,
    list: 8,
    leave: 5,
};

fn join(group: &str, member: &str, session_ms: i32) -> JoinGroupRequest {
    JoinGroupRequest::default()
        .with_group_id(s(group).into())
        .with_session_timeout_ms(session_ms)
        .with_rebalance_timeout_ms(30_000)
        .with_member_id(s(member))
        .with_protocol_type(s("consumer"))
        .with_protocols(vec![
            JoinGroupRequestProtocol::default()
                .with_name(s("range"))
                .with_metadata(subscription(&["orders"])),
            JoinGroupRequestProtocol::default()
                .with_name(s("roundrobin"))
                .with_metadata(subscription(&["orders"])),
        ])
}

fn commit(group: &str, member: &str, generation: i32, offset: i64) -> OffsetCommitRequest {
    OffsetCommitRequest::default()
        .with_group_id(s(group).into())
        .with_generation_id_or_member_epoch(generation)
        .with_member_id(s(member))
        .with_topics(vec![OffsetCommitRequestTopic::default()
            .with_name(s("orders").into())
            .with_partitions(vec![OffsetCommitRequestPartition::default()
                .with_partition_index(0)
                .with_committed_offset(offset)
                .with_committed_metadata(Some(s("m")))])])
}

fn commit_codes(r: &OffsetCommitResponse) -> Vec<i16> {
    r.topics
        .iter()
        .flat_map(|t| t.partitions.iter().map(|p| p.error_code))
        .collect()
}

async fn session(v: &Versions, group: &str) {
    let (state, id, port) = broker(vec![script(HANDLER)], json!({})).await;
    let mut conn = Conn::open(port).await.with_oracle();

    // FindCoordinator: this broker, by its advertised host and bound port.
    let find = FindCoordinatorRequest::default().with_key_type(0);
    let find = if v.find >= 4 {
        find.with_coordinator_keys(vec![s(group)])
    } else {
        find.with_key(s(group))
    };
    let found: FindCoordinatorResponse = conn.call(ApiKey::FindCoordinator, v.find, &find).await;
    let (code, host, cport) = if v.find >= 4 {
        let c = &found.coordinators[0];
        assert_eq!(c.key.as_str(), group);
        (c.error_code, c.host.to_string(), c.port)
    } else {
        (found.error_code, found.host.to_string(), found.port)
    };
    assert_eq!(
        (code, host.as_str(), cport),
        (0, "127.0.0.1", port as i32),
        "FindCoordinator v{} must name this broker",
        v.find
    );

    // JoinGroup with no member id: KIP-394 hands one out first.
    let first: JoinGroupResponse = conn
        .call(ApiKey::JoinGroup, v.join, &join(group, "", 10_000))
        .await;
    assert_eq!(first.error_code, 79, "MEMBER_ID_REQUIRED");
    let member = first.member_id.to_string();
    assert!(member.starts_with("netget-test-"), "{member}");
    assert!(
        asked(&state, id, "kafka_join_group_request")
            .await
            .is_empty(),
        "the model is asked only once the member rejoins with its id"
    );

    let joined: JoinGroupResponse = conn
        .call(ApiKey::JoinGroup, v.join, &join(group, &member, 10_000))
        .await;
    assert_eq!(joined.error_code, 0);
    assert_eq!(joined.generation_id, 1);
    assert_eq!(joined.member_id.as_str(), member);
    assert_eq!(
        joined.leader.as_str(),
        member,
        "a member of one leads its group"
    );
    assert_eq!(
        joined.protocol_name.as_deref(),
        Some("range"),
        "the member's first choice"
    );
    if v.join >= 7 {
        assert_eq!(joined.protocol_type.as_deref(), Some("consumer"));
    }
    assert_eq!(joined.members.len(), 1);
    assert_eq!(joined.members[0].member_id.as_str(), member);
    assert_eq!(
        joined.members[0].metadata,
        subscription(&["orders"]),
        "the leader is handed its own subscription to assign from"
    );
    let joins = asked(&state, id, "kafka_join_group_request").await;
    assert_eq!(joins.len(), 1, "{joins:?}");
    assert_eq!(joins[0]["member_id"], member.as_str());
    assert_eq!(joins[0]["rejoin"], false);
    assert_eq!(joins[0]["subscribed_topics"], json!(["orders"]));
    assert_eq!(joins[0]["protocols"], json!(["range", "roundrobin"]));

    // A second member is refused unasked, whatever member id it names: Kafka's coordinator
    // checks the group's size before the id (`acceptJoiningMember`). A member id the broker
    // never issued is UNKNOWN_MEMBER_ID once the group has room, asserted after LeaveGroup.
    let mut other = Conn::open(port).await.with_oracle();
    let second: JoinGroupResponse = other
        .call(ApiKey::JoinGroup, v.join, &join(group, "", 10_000))
        .await;
    assert_eq!(second.error_code, 81, "GROUP_MAX_SIZE_REACHED");
    let stranger: JoinGroupResponse = other
        .call(ApiKey::JoinGroup, v.join, &join(group, "stranger", 10_000))
        .await;
    assert_eq!(
        stranger.error_code, 81,
        "GROUP_MAX_SIZE_REACHED, not UNKNOWN_MEMBER_ID"
    );
    assert_eq!(asked(&state, id, "kafka_join_group_request").await.len(), 1);

    // SyncGroup hands the leader's assignment for itself back; a stale generation is refused.
    let mine = assignment("orders", vec![0]);
    let sync = |generation: i32| {
        let r = SyncGroupRequest::default()
            .with_group_id(s(group).into())
            .with_generation_id(generation)
            .with_member_id(s(&member))
            .with_assignments(vec![SyncGroupRequestAssignment::default()
                .with_member_id(s(&member))
                .with_assignment(mine.clone())]);
        if v.sync >= 5 {
            r.with_protocol_type(Some(s("consumer")))
                .with_protocol_name(Some(s("range")))
        } else {
            r
        }
    };
    let synced: SyncGroupResponse = conn.call(ApiKey::SyncGroup, v.sync, &sync(1)).await;
    assert_eq!(synced.error_code, 0);
    assert_eq!(synced.assignment, mine);
    let stale: SyncGroupResponse = conn.call(ApiKey::SyncGroup, v.sync, &sync(2)).await;
    assert_eq!(stale.error_code, 22, "ILLEGAL_GENERATION");

    let heartbeat = |m: &str, generation: i32| {
        HeartbeatRequest::default()
            .with_group_id(s(group).into())
            .with_generation_id(generation)
            .with_member_id(s(m))
    };
    let beat: HeartbeatResponse = conn
        .call(ApiKey::Heartbeat, v.heartbeat, &heartbeat(&member, 1))
        .await;
    assert_eq!(beat.error_code, 0);
    let beat: HeartbeatResponse = conn
        .call(ApiKey::Heartbeat, v.heartbeat, &heartbeat("stranger", 1))
        .await;
    assert_eq!(beat.error_code, 25);

    // OffsetCommit from the member reaches the handler with its member id and generation.
    let committed: OffsetCommitResponse = conn
        .call(
            ApiKey::OffsetCommit,
            v.commit,
            &commit(group, &member, 1, 3),
        )
        .await;
    assert_eq!(commit_codes(&committed), vec![0]);
    let commits = asked(&state, id, "kafka_offset_commit_request").await;
    assert_eq!(commits.len(), 1);
    assert_eq!(commits[0]["member_id"], member.as_str());
    assert_eq!(commits[0]["generation_id"], 1);
    assert_eq!(commits[0]["offset"], 3);
    assert_eq!(commits[0]["metadata"], "m");
    // A commit from outside the group while it has a member, and one at a stale generation.
    let outside: OffsetCommitResponse = conn
        .call(ApiKey::OffsetCommit, v.commit, &commit(group, "", -1, 9))
        .await;
    assert_eq!(commit_codes(&outside), vec![25]);
    let stale: OffsetCommitResponse = conn
        .call(
            ApiKey::OffsetCommit,
            v.commit,
            &commit(group, &member, 7, 9),
        )
        .await;
    assert_eq!(commit_codes(&stale), vec![22]);
    assert_eq!(
        asked(&state, id, "kafka_offset_commit_request").await.len(),
        1
    );

    // OffsetFetch: partition 0 is what the handler said, partition 1 it left out (-1).
    let fetch = OffsetFetchRequest::default()
        .with_group_id(s(group).into())
        .with_topics(Some(vec![OffsetFetchRequestTopic::default()
            .with_name(s("orders").into())
            .with_partition_indexes(vec![0, 1])]));
    let fetched: OffsetFetchResponse = conn.call(ApiKey::OffsetFetch, v.fetch, &fetch).await;
    assert_eq!(fetched.error_code, 0);
    let parts = &fetched.topics[0].partitions;
    assert_eq!(
        parts
            .iter()
            .map(|p| (p.partition_index, p.committed_offset, p.error_code))
            .collect::<Vec<_>>(),
        vec![(0, 3, 0), (1, -1, 0)]
    );
    assert_eq!(parts[0].metadata.as_deref(), Some("m"));
    let fetches = asked(&state, id, "kafka_offset_fetch_request").await;
    assert_eq!(
        fetches[0]["partitions"],
        json!([{"topic": "orders", "partition": 0}, {"topic": "orders", "partition": 1}])
    );
    assert_eq!(fetches[0]["group_id"], group);

    // ListOffsets: where the log starts and ends is the handler's.
    let list = |timestamp: i64| {
        ListOffsetsRequest::default()
            .with_replica_id((-1).into())
            .with_topics(vec![ListOffsetsTopic::default()
                .with_name(s("orders").into())
                .with_partitions(vec![ListOffsetsPartition::default()
                    .with_partition_index(0)
                    .with_timestamp(timestamp)])])
    };
    let earliest: ListOffsetsResponse = conn.call(ApiKey::ListOffsets, v.list, &list(-2)).await;
    let latest: ListOffsetsResponse = conn.call(ApiKey::ListOffsets, v.list, &list(-1)).await;
    let p = |r: &ListOffsetsResponse| {
        let p = &r.topics[0].partitions[0];
        (p.partition_index, p.error_code, p.offset, p.timestamp)
    };
    assert_eq!(p(&earliest), (0, 0, 0, -1));
    assert_eq!(p(&latest), (0, 0, 5, -1));
    let lists = asked(&state, id, "kafka_list_offsets_request").await;
    assert_eq!(lists[0]["position"], "earliest");
    assert_eq!(lists[1]["position"], "latest");

    // A rejoin moves the generation on; the old one is stale from then on.
    let rejoined: JoinGroupResponse = conn
        .call(ApiKey::JoinGroup, v.join, &join(group, &member, 10_000))
        .await;
    assert_eq!((rejoined.error_code, rejoined.generation_id), (0, 2));
    assert_eq!(
        asked(&state, id, "kafka_join_group_request").await[1]["rejoin"],
        true
    );
    let beat: HeartbeatResponse = conn
        .call(ApiKey::Heartbeat, v.heartbeat, &heartbeat(&member, 1))
        .await;
    assert_eq!(beat.error_code, 22);

    // LeaveGroup empties the group: the member is gone, and a commit from outside a group
    // is the handler's to answer again.
    let leave = LeaveGroupRequest::default()
        .with_group_id(s(group).into())
        .with_members(vec![MemberIdentity::default().with_member_id(s(&member))]);
    let left: LeaveGroupResponse = conn.call(ApiKey::LeaveGroup, v.leave, &leave).await;
    assert_eq!(left.error_code, 0);
    assert_eq!(left.members.len(), 1);
    assert_eq!(left.members[0].error_code, 0);
    let beat: HeartbeatResponse = conn
        .call(ApiKey::Heartbeat, v.heartbeat, &heartbeat(&member, 2))
        .await;
    assert_eq!(beat.error_code, 25, "a member that left is unknown");
    let joins_before = asked(&state, id, "kafka_join_group_request").await.len();
    let stranger: JoinGroupResponse = other
        .call(ApiKey::JoinGroup, v.join, &join(group, "stranger", 10_000))
        .await;
    assert_eq!(stranger.error_code, 25, "UNKNOWN_MEMBER_ID");
    assert_eq!(
        asked(&state, id, "kafka_join_group_request").await.len(),
        joins_before,
        "an unissued member id is refused without asking the handler"
    );
    let outside: OffsetCommitResponse = conn
        .call(ApiKey::OffsetCommit, v.commit, &commit(group, "", -1, 4))
        .await;
    assert_eq!(commit_codes(&outside), vec![0]);
    assert_eq!(
        asked(&state, id, "kafka_offset_commit_request").await.len(),
        2
    );

    // The handler refusing a join is the member's answer, and it is not admitted.
    let closed = format!("closed-{group}");
    let refused: JoinGroupResponse = other
        .call(ApiKey::JoinGroup, v.join, &join(&closed, "", 10_000))
        .await;
    let refused: JoinGroupResponse = other
        .call(
            ApiKey::JoinGroup,
            v.join,
            &join(&closed, &refused.member_id.to_string(), 10_000),
        )
        .await;
    assert_eq!(
        refused.error_code, 30,
        "the handler's GROUP_AUTHORIZATION_FAILED"
    );
    let beat: HeartbeatResponse = other
        .call(
            ApiKey::Heartbeat,
            v.heartbeat,
            &HeartbeatRequest::default()
                .with_group_id(s(&closed).into())
                .with_generation_id(1)
                .with_member_id(refused.member_id.clone()),
        )
        .await;
    assert_eq!(beat.error_code, 25, "a refused member never joined");

    state.remove_server(id).await;
}

#[tokio::test]
async fn a_group_session_at_pre_flexible_versions() {
    session(&PRE_FLEXIBLE, "group-pre-flexible").await;
}

#[tokio::test]
async fn a_group_session_at_flexible_versions() {
    session(&FLEXIBLE, "group-flexible").await;
}

/// OffsetFetch v8+ asks for several groups in one request, each its own event.
#[tokio::test]
async fn offset_fetch_v8_answers_each_group() {
    let (state, id, port) = broker(vec![script(HANDLER)], json!({})).await;
    let mut conn = Conn::open(port).await.with_oracle();
    let group = |name: &str| {
        OffsetFetchRequestGroup::default()
            .with_group_id(s(name).into())
            .with_topics(Some(vec![OffsetFetchRequestTopics::default()
                .with_name(s("orders").into())
                .with_partition_indexes(vec![0])]))
    };
    let fetched: OffsetFetchResponse = conn
        .call(
            ApiKey::OffsetFetch,
            8,
            &OffsetFetchRequest::default().with_groups(vec![group("g-one"), group("g-two")]),
        )
        .await;
    assert_eq!(fetched.groups.len(), 2);
    for (g, name) in fetched.groups.iter().zip(["g-one", "g-two"]) {
        assert_eq!(g.group_id.as_str(), name);
        assert_eq!(g.error_code, 0);
        assert_eq!(g.topics[0].partitions[0].committed_offset, 3);
    }
    let asked = asked(&state, id, "kafka_offset_fetch_request").await;
    assert_eq!(
        asked
            .iter()
            .map(|a| a["group_id"].clone())
            .collect::<Vec<_>>(),
        vec![json!("g-one"), json!("g-two")]
    );
    state.remove_server(id).await;
}

/// JoinGroup v3 predates KIP-394: the member id comes back with the first answer. ListOffsets
/// v0 answers in its `old_style_offsets` array.
#[tokio::test]
async fn older_versions_join_at_once_and_list_offsets_in_the_old_array() {
    let (state, id, port) = broker(vec![script(HANDLER)], json!({})).await;
    let mut conn = Conn::open(port).await.with_oracle();
    let joined: JoinGroupResponse = conn
        .call(ApiKey::JoinGroup, 3, &join("old-group", "", 10_000))
        .await;
    assert_eq!((joined.error_code, joined.generation_id), (0, 1));
    assert!(joined.member_id.starts_with("netget-test-"));

    let listed: ListOffsetsResponse = conn
        .call(
            ApiKey::ListOffsets,
            0,
            &ListOffsetsRequest::default()
                .with_replica_id((-1).into())
                .with_topics(vec![ListOffsetsTopic::default()
                    .with_name(s("orders").into())
                    .with_partitions(vec![ListOffsetsPartition::default()
                        .with_partition_index(0)
                        .with_timestamp(-1)
                        .with_max_num_offsets(1)])]),
        )
        .await;
    let p = &listed.topics[0].partitions[0];
    assert_eq!((p.error_code, p.old_style_offsets.clone()), (0, vec![5]));
    state.remove_server(id).await;
}

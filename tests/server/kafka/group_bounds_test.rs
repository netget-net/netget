//! The consumer-group bounds, each on both sides of its number:
//!
//! | bound | taken | refused |
//! |---|---|---|
//! | `MIN_SESSION_TIMEOUT_MS` (6 000) | 6 000 | 5 999: INVALID_SESSION_TIMEOUT (26), not asked |
//! | `MAX_SESSION_TIMEOUT_MS` (1 800 000) | 1 800 000 | 1 800 001: 26, not asked |
//! | `MAX_GROUP_ID_LEN` (255 bytes) | a 255-byte group joins, fetches and commits | 256 bytes: INVALID_GROUP_ID (24) from all three, not asked |
//! | `MAX_GROUPS` (1 024) | 1 024 groups each with a live member | the 1 025th: COORDINATOR_NOT_AVAILABLE (15); taken once one group is left |
//! | `MAX_UNITS_PER_REQUEST` (64), OffsetFetch | 64 partitions described to the handler | the 65th: -1, not described |
//! | `MAX_UNITS_PER_REQUEST` (64), ListOffsets | 64 partitions asked | the 65th: -1, not asked |
//! | `MAX_PARTITIONS` (1 024), ListOffsets and OffsetFetch | partition 1 024 asked | 1 025 and -1: UNKNOWN_TOPIC_OR_PARTITION (3), not asked |
//! | a member's session timeout | heartbeats keep it; it holds the group | silent past its timeout: UNKNOWN_MEMBER_ID (25), and the group takes a new member |
//! | `MAX_EVENT_TOPICS` (64) | 64 subscribed topics and 64 offered protocols, all described | 65 of each: the first 64 described, `subscribed_topic_count` 65 |
//! | `MEMBER_ID_CLIENT_PREFIX` (64 characters) | a 64-character client id, whole in the member id | 65 characters: the first 64 |
//!
//! The numbers are duplicated here rather than imported, so moving one in `src/` fails this file
//! rather than silently moving it too.

use std::time::Duration;

use bytes::Bytes;

use netget::server::kafka::kafka_protocol::messages::join_group_request::JoinGroupRequestProtocol;
use netget::server::kafka::kafka_protocol::messages::leave_group_request::MemberIdentity;
use netget::server::kafka::kafka_protocol::messages::list_offsets_request::{
    ListOffsetsPartition, ListOffsetsTopic,
};
use netget::server::kafka::kafka_protocol::messages::offset_commit_request::{
    OffsetCommitRequestPartition, OffsetCommitRequestTopic,
};
use netget::server::kafka::kafka_protocol::messages::offset_fetch_request::OffsetFetchRequestTopic;
use netget::server::kafka::kafka_protocol::messages::{
    ApiKey, ConsumerProtocolSubscription, HeartbeatRequest, HeartbeatResponse, JoinGroupRequest,
    JoinGroupResponse, LeaveGroupRequest, LeaveGroupResponse, ListOffsetsRequest,
    ListOffsetsResponse, OffsetCommitRequest, OffsetCommitResponse, OffsetFetchRequest,
    OffsetFetchResponse,
};
use netget::server::kafka::kafka_protocol::protocol::{Encodable, StrBytes};
use serde_json::json;

use super::support::{asked, broker, Conn};

const MIN_SESSION_TIMEOUT_MS: i32 = 6_000;
const MAX_SESSION_TIMEOUT_MS: i32 = 1_800_000;
const MAX_GROUP_ID_LEN: usize = 255;
const MAX_GROUPS: usize = 1024;
const MAX_UNITS: i32 = 64;
const MAX_PARTITIONS: i32 = 1024;
const MAX_EVENT_TOPICS: usize = 64;
const MEMBER_ID_CLIENT_PREFIX: usize = 64;

/// Static rules: no script process per event, so a thousand joins stay quick.
fn rules() -> Vec<serde_json::Value> {
    vec![
        json!({"event_pattern": "kafka_join_group_request",
               "handler": {"type": "static", "actions": [{"type": "join_group_response"}]}}),
        json!({"event_pattern": "kafka_offset_fetch_request",
               "handler": {"type": "static", "actions": [{"type": "offset_fetch_response", "offsets": []}]}}),
        json!({"event_pattern": "kafka_offset_commit_request",
               "handler": {"type": "static", "actions": [{"type": "offset_commit_response", "topic": "t", "partition": 0}]}}),
        json!({"event_pattern": "kafka_list_offsets_request",
               "handler": {"type": "static", "actions": [{"type": "list_offsets_response", "topic": "t", "partition": 0, "offset": 7}]}}),
    ]
}

fn s(v: &str) -> StrBytes {
    StrBytes::from_string(v.to_string())
}

/// JoinGroup v3: no MEMBER_ID_REQUIRED round, so one request is one join.
fn join(group: &str, member: &str, session_ms: i32) -> JoinGroupRequest {
    JoinGroupRequest::default()
        .with_group_id(s(group).into())
        .with_session_timeout_ms(session_ms)
        .with_rebalance_timeout_ms(30_000)
        .with_member_id(s(member))
        .with_protocol_type(s("consumer"))
        .with_protocols(vec![
            JoinGroupRequestProtocol::default().with_name(s("range"))
        ])
}

async fn join_code(conn: &mut Conn, group: &str, session_ms: i32) -> (i16, String) {
    let r: JoinGroupResponse = conn
        .call(ApiKey::JoinGroup, 3, &join(group, "", session_ms))
        .await;
    (r.error_code, r.member_id.to_string())
}

#[tokio::test]
async fn the_session_timeout_range_is_kafkas() {
    let (state, id, port) = broker(rules(), json!({})).await;
    let mut conn = Conn::open(port).await;
    assert_eq!(
        join_code(&mut conn, "a", MIN_SESSION_TIMEOUT_MS - 1)
            .await
            .0,
        26
    );
    assert_eq!(
        join_code(&mut conn, "b", MAX_SESSION_TIMEOUT_MS + 1)
            .await
            .0,
        26
    );
    assert!(asked(&state, id, "kafka_join_group_request")
        .await
        .is_empty());
    assert_eq!(join_code(&mut conn, "c", MIN_SESSION_TIMEOUT_MS).await.0, 0);
    assert_eq!(join_code(&mut conn, "d", MAX_SESSION_TIMEOUT_MS).await.0, 0);
    assert_eq!(asked(&state, id, "kafka_join_group_request").await.len(), 2);
    state.remove_server(id).await;
}

#[tokio::test]
async fn a_group_id_past_255_bytes_is_refused_by_join_fetch_and_commit() {
    let (state, id, port) = broker(rules(), json!({})).await;
    let mut conn = Conn::open(port).await;
    let fits = "g".repeat(MAX_GROUP_ID_LEN);
    let over = "g".repeat(MAX_GROUP_ID_LEN + 1);

    let fetch = |group: &str| {
        OffsetFetchRequest::default()
            .with_group_id(s(group).into())
            .with_topics(Some(vec![OffsetFetchRequestTopic::default()
                .with_name(s("t").into())
                .with_partition_indexes(vec![0])]))
    };
    let commit = |group: &str| {
        OffsetCommitRequest::default()
            .with_group_id(s(group).into())
            .with_topics(vec![OffsetCommitRequestTopic::default()
                .with_name(s("t").into())
                .with_partitions(vec![OffsetCommitRequestPartition::default()
                    .with_partition_index(0)
                    .with_committed_offset(1)])])
    };

    assert_eq!(join_code(&mut conn, &over, 10_000).await.0, 24);
    let f: OffsetFetchResponse = conn.call(ApiKey::OffsetFetch, 7, &fetch(&over)).await;
    assert_eq!(
        (f.error_code, f.topics[0].partitions[0].error_code),
        (24, 24)
    );
    let c: OffsetCommitResponse = conn.call(ApiKey::OffsetCommit, 7, &commit(&over)).await;
    assert_eq!(c.topics[0].partitions[0].error_code, 24);
    for event in [
        "kafka_join_group_request",
        "kafka_offset_fetch_request",
        "kafka_offset_commit_request",
    ] {
        assert!(
            asked(&state, id, event).await.is_empty(),
            "{event} was asked"
        );
    }

    // The commit first, while the 255-byte group has no member to own it.
    let c: OffsetCommitResponse = conn.call(ApiKey::OffsetCommit, 7, &commit(&fits)).await;
    assert_eq!(c.topics[0].partitions[0].error_code, 0);
    let f: OffsetFetchResponse = conn.call(ApiKey::OffsetFetch, 7, &fetch(&fits)).await;
    assert_eq!(f.error_code, 0);
    assert_eq!(join_code(&mut conn, &fits, 10_000).await.0, 0);
    for event in [
        "kafka_join_group_request",
        "kafka_offset_fetch_request",
        "kafka_offset_commit_request",
    ] {
        assert_eq!(asked(&state, id, event).await.len(), 1, "{event}");
    }
    state.remove_server(id).await;
}

#[tokio::test]
async fn the_group_table_holds_1024_live_groups_and_frees_room_when_one_leaves() {
    let (state, id, port) = broker(rules(), json!({})).await;
    let mut conn = Conn::open(port).await;
    let mut first_member = String::new();
    for i in 0..MAX_GROUPS {
        let (code, member) = join_code(&mut conn, &format!("group-{i}"), 60_000).await;
        assert_eq!(code, 0, "group {i} of {MAX_GROUPS} was refused");
        if i == 0 {
            first_member = member;
        }
    }
    assert_eq!(
        join_code(&mut conn, "one-too-many", 60_000).await.0,
        15,
        "the 1025th live group must be COORDINATOR_NOT_AVAILABLE"
    );

    let left: LeaveGroupResponse = conn
        .call(
            ApiKey::LeaveGroup,
            3,
            &LeaveGroupRequest::default()
                .with_group_id(s("group-0").into())
                .with_members(vec![
                    MemberIdentity::default().with_member_id(s(&first_member))
                ]),
        )
        .await;
    assert_eq!(left.members[0].error_code, 0);
    assert_eq!(
        join_code(&mut conn, "one-too-many", 60_000).await.0,
        0,
        "a group left empty must give up its place in the table"
    );
    state.remove_server(id).await;
}

#[tokio::test]
async fn offset_fetch_and_list_offsets_describe_at_most_64_partitions_inside_0_to_1024() {
    let (state, id, port) = broker(rules(), json!({})).await;
    let mut conn = Conn::open(port).await;

    // OffsetFetch: 65 in range plus two out of it.
    let mut partitions: Vec<i32> = (0..=MAX_UNITS).collect();
    partitions.extend([MAX_PARTITIONS + 1, -1]);
    let f: OffsetFetchResponse = conn
        .call(
            ApiKey::OffsetFetch,
            7,
            &OffsetFetchRequest::default()
                .with_group_id(s("units").into())
                .with_topics(Some(vec![OffsetFetchRequestTopic::default()
                    .with_name(s("t").into())
                    .with_partition_indexes(partitions)])),
        )
        .await;
    let codes: Vec<(i32, i16)> = f.topics[0]
        .partitions
        .iter()
        .map(|p| (p.partition_index, p.error_code))
        .collect();
    assert!(codes.contains(&(MAX_PARTITIONS + 1, 3)), "{codes:?}");
    assert!(codes.contains(&(-1, 3)), "{codes:?}");
    assert!(codes.contains(&(MAX_UNITS, -1)), "the 65th: {codes:?}");
    assert!(codes.contains(&(MAX_UNITS - 1, 0)), "the 64th: {codes:?}");
    let described = &asked(&state, id, "kafka_offset_fetch_request").await[0]["partitions"];
    assert_eq!(described.as_array().unwrap().len(), MAX_UNITS as usize);

    // ListOffsets: partition 1024 is asked, 1025 and -1 are not; then 65 in range.
    let list = |partitions: Vec<i32>| {
        ListOffsetsRequest::default()
            .with_replica_id((-1).into())
            .with_topics(vec![ListOffsetsTopic::default()
                .with_name(s("t").into())
                .with_partitions(
                    partitions
                        .into_iter()
                        .map(|p| {
                            ListOffsetsPartition::default()
                                .with_partition_index(p)
                                .with_timestamp(-1)
                        })
                        .collect(),
                )])
    };
    let r: ListOffsetsResponse = conn
        .call(
            ApiKey::ListOffsets,
            5,
            &list(vec![MAX_PARTITIONS, MAX_PARTITIONS + 1, -1]),
        )
        .await;
    let got: Vec<(i32, i16, i64)> = r.topics[0]
        .partitions
        .iter()
        .map(|p| (p.partition_index, p.error_code, p.offset))
        .collect();
    assert_eq!(
        got,
        vec![
            (MAX_PARTITIONS, 0, 7),
            (MAX_PARTITIONS + 1, 3, -1),
            (-1, 3, -1)
        ]
    );
    let r: ListOffsetsResponse = conn
        .call(ApiKey::ListOffsets, 5, &list((0..=MAX_UNITS).collect()))
        .await;
    let codes: Vec<i16> = r.topics[0]
        .partitions
        .iter()
        .map(|p| p.error_code)
        .collect();
    assert_eq!(&codes[..MAX_UNITS as usize], &[0i16; 64][..]);
    assert_eq!(codes[MAX_UNITS as usize], -1);
    assert_eq!(
        asked(&state, id, "kafka_list_offsets_request").await.len(),
        1 + MAX_UNITS as usize
    );
    state.remove_server(id).await;
}

#[tokio::test]
async fn a_member_that_stops_heartbeating_leaves_its_group_at_its_session_timeout() {
    let (state, id, port) = broker(rules(), json!({})).await;
    let mut conn = Conn::open(port).await;
    let (code, member) = join_code(&mut conn, "expiring", MIN_SESSION_TIMEOUT_MS).await;
    assert_eq!(code, 0);
    let heartbeat = |m: &str| {
        HeartbeatRequest::default()
            .with_group_id(s("expiring").into())
            .with_generation_id(1)
            .with_member_id(s(m))
    };

    // Heartbeats inside the session keep the member, past the session's length in total.
    for _ in 0..4 {
        tokio::time::sleep(Duration::from_secs(2)).await;
        let beat: HeartbeatResponse = conn.call(ApiKey::Heartbeat, 3, &heartbeat(&member)).await;
        assert_eq!(beat.error_code, 0, "a heartbeating member was dropped");
    }
    assert_eq!(
        join_code(&mut conn, "expiring", MIN_SESSION_TIMEOUT_MS)
            .await
            .0,
        81,
        "a live member holds its group"
    );

    // Then silence past the session timeout.
    tokio::time::sleep(Duration::from_millis(MIN_SESSION_TIMEOUT_MS as u64 + 1_500)).await;
    let beat: HeartbeatResponse = conn.call(ApiKey::Heartbeat, 3, &heartbeat(&member)).await;
    assert_eq!(
        beat.error_code, 25,
        "an expired member must be told to rejoin"
    );
    assert_eq!(
        join_code(&mut conn, "expiring", MIN_SESSION_TIMEOUT_MS)
            .await
            .0,
        0,
        "the expired member's group must take a new one"
    );
    state.remove_server(id).await;
}

/// A JoinGroup v3 offering `protocols` protocols, the first subscribing to `topics` topics.
fn wide_join(group: &str, protocols: usize, topics: usize) -> JoinGroupRequest {
    let mut subscription = 1i16.to_be_bytes().to_vec();
    ConsumerProtocolSubscription::default()
        .with_topics((0..topics).map(|i| s(&format!("t{i}"))).collect())
        .encode(&mut subscription, 1)
        .unwrap();
    join(group, "", MIN_SESSION_TIMEOUT_MS).with_protocols(
        (0..protocols)
            .map(|i| {
                JoinGroupRequestProtocol::default()
                    .with_name(s(&format!("p{i}")))
                    .with_metadata(Bytes::from(subscription.clone()))
            })
            .collect(),
    )
}

#[tokio::test]
async fn a_join_event_describes_at_most_64_topics_and_64_protocols() {
    let (state, id, port) = broker(rules(), json!({})).await;
    let mut conn = Conn::open(port).await;
    for (group, count) in [
        ("exactly", MAX_EVENT_TOPICS),
        ("one-more", MAX_EVENT_TOPICS + 1),
    ] {
        let joined: JoinGroupResponse = conn
            .call(ApiKey::JoinGroup, 3, &wide_join(group, count, count))
            .await;
        assert_eq!(joined.error_code, 0, "{group}: the join itself is taken");
    }
    let events = asked(&state, id, "kafka_join_group_request").await;
    assert_eq!(events.len(), 2);
    for (event, count) in events.iter().zip([MAX_EVENT_TOPICS, MAX_EVENT_TOPICS + 1]) {
        let topics = event["subscribed_topics"].as_array().unwrap();
        let protocols = event["protocols"].as_array().unwrap();
        assert_eq!(topics.len(), MAX_EVENT_TOPICS, "{count} topics subscribed");
        assert_eq!(
            protocols.len(),
            MAX_EVENT_TOPICS,
            "{count} protocols offered"
        );
        assert_eq!(topics[MAX_EVENT_TOPICS - 1], "t63");
        assert_eq!(protocols[MAX_EVENT_TOPICS - 1], "p63");
        assert_eq!(
            event["subscribed_topic_count"], count,
            "the event says how many there were"
        );
    }
    state.remove_server(id).await;
}

#[tokio::test]
async fn a_member_id_carries_at_most_64_characters_of_the_client_id() {
    let (state, id, port) = broker(rules(), json!({})).await;
    let fits = "c".repeat(MEMBER_ID_CLIENT_PREFIX);
    let over = "c".repeat(MEMBER_ID_CLIENT_PREFIX + 1);
    // `<client id>-<uuid>`: a hyphen and 36 characters after the prefix.
    let issued = MEMBER_ID_CLIENT_PREFIX + 1 + 36;

    let mut conn = Conn::open(port).await.as_client(&fits);
    let (code, member) = join_code(&mut conn, "prefix-fits", MIN_SESSION_TIMEOUT_MS).await;
    assert_eq!(code, 0);
    assert!(
        member.starts_with(&format!("{fits}-")),
        "a 64-character client id is kept whole: {member}"
    );
    assert_eq!(member.len(), issued);

    let mut conn = Conn::open(port).await.as_client(&over);
    let (code, member) = join_code(&mut conn, "prefix-over", MIN_SESSION_TIMEOUT_MS).await;
    assert_eq!(code, 0);
    assert!(
        member.starts_with(&format!("{fits}-")),
        "a 65-character client id is cut at 64: {member}"
    );
    assert_eq!(member.len(), issued);
    state.remove_server(id).await;
}

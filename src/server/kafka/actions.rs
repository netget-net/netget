//! Kafka protocol actions and LLM integration
//!
//! Rust owns the Kafka wire format; the model owns the content. Every event declared
//! here is emitted by `src/server/kafka/mod.rs`, and every action declared here is
//! consumed there. ApiVersions is the one request the model never sees — it advertises
//! what this code can parse, which is not a content decision.

use crate::llm::actions::protocol_trait::{ActionResult, Protocol};
use crate::llm::actions::{ActionDefinition, Parameter, ParameterDefinition, Server};
use crate::protocol::log_template::LogTemplate;
use crate::protocol::EventType;
use crate::state::app_state::AppState;
use anyhow::{anyhow, Result};
use once_cell::sync::Lazy;
use serde_json::{json, Value};

/// Event: Kafka produce request received.
///
/// Emitted once per (topic, partition) in a Produce request, after Rust has decoded and
/// decompressed the record batch. A batch that cannot be decoded never reaches the
/// model: the producer gets CORRUPT_MESSAGE.
pub static PRODUCE_REQUEST_EVENT: Lazy<EventType> = Lazy::new(|| {
    EventType::new(
        "kafka_produce_request",
        "Triggered when a Kafka producer sends records to a topic partition",
        json!({
            "type": "produce_response",
            "topic": "orders",
            "partition": 0,
            "offset": 42,
            "error_code": 0
        }),
    )
    .with_actions(vec![produce_response_action(), error_response_action()])
    .with_parameters(vec![
        Parameter {
            name: "topic".to_string(),
            type_hint: "string".to_string(),
            description: "Topic name".to_string(),
            required: true,
        },
        Parameter {
            name: "partition".to_string(),
            type_hint: "number".to_string(),
            description: "Partition number".to_string(),
            required: true,
        },
        Parameter {
            name: "record_count".to_string(),
            type_hint: "number".to_string(),
            description: "Number of records in the batch".to_string(),
            required: true,
        },
        Parameter {
            name: "first_key".to_string(),
            type_hint: "string".to_string(),
            description: "Key of the first record, null if it has none".to_string(),
            required: false,
        },
        Parameter {
            name: "first_value_preview".to_string(),
            type_hint: "string".to_string(),
            description: "Value of the first record, truncated for the prompt".to_string(),
            required: true,
        },
        Parameter {
            name: "records".to_string(),
            type_hint: "array".to_string(),
            description: "Up to 20 decoded records: [{offset, timestamp, key, key_encoding, \
                          value, value_encoding}]. `*_encoding` is \"utf8\" when the bytes were \
                          printable text and \"hex\" when they were not"
                .to_string(),
            required: true,
        },
        Parameter {
            name: "acks".to_string(),
            type_hint: "number".to_string(),
            description: "Producer's requested acknowledgement level. With acks=0 the producer \
                          is not waiting for a reply and no response is sent"
                .to_string(),
            required: false,
        },
        Parameter {
            name: "client_id".to_string(),
            type_hint: "string".to_string(),
            description: "client_id from the request header (empty if absent)".to_string(),
            required: false,
        },
        Parameter {
            name: "api_version".to_string(),
            type_hint: "number".to_string(),
            description: "Produce API version the client negotiated".to_string(),
            required: false,
        },
    ])
    .with_log_template(
        LogTemplate::new()
            .with_info("Kafka produce {topic}")
            .with_debug(
                "Kafka produce topic={topic}, partition={partition}, records={record_count}",
            )
            .with_trace("Kafka produce: {json_pretty(.)}"),
    )
});

/// Event: Kafka fetch request received.
///
/// Emitted once per (topic, partition) in a Fetch request. The broker keeps no log, so
/// the records in the reply are whatever the model, script or static handler supplies.
pub static FETCH_REQUEST_EVENT: Lazy<EventType> = Lazy::new(|| {
    EventType::new(
        "kafka_fetch_request",
        "Triggered when a Kafka consumer requests records from a topic partition",
        json!({
            "type": "fetch_response",
            "topic": "orders",
            "partition": 0,
            "records": [
                {"offset": 40, "key": "order123", "value": "{\"item\": \"laptop\"}"},
                {"offset": 41, "key": "order124", "value": "{\"item\": \"mouse\"}"}
            ]
        }),
    )
    .with_actions(vec![fetch_response_action(), error_response_action()])
    .with_parameters(vec![
        Parameter {
            name: "topic".to_string(),
            type_hint: "string".to_string(),
            description: "Topic name".to_string(),
            required: true,
        },
        Parameter {
            name: "partition".to_string(),
            type_hint: "number".to_string(),
            description: "Partition number".to_string(),
            required: true,
        },
        Parameter {
            name: "fetch_offset".to_string(),
            type_hint: "number".to_string(),
            description: "Offset the consumer wants to read from. Returned records start here"
                .to_string(),
            required: true,
        },
        Parameter {
            name: "max_bytes".to_string(),
            type_hint: "number".to_string(),
            description: "Maximum bytes the consumer will accept for this partition".to_string(),
            required: true,
        },
        Parameter {
            name: "client_id".to_string(),
            type_hint: "string".to_string(),
            description: "client_id from the request header (empty if absent)".to_string(),
            required: false,
        },
        Parameter {
            name: "api_version".to_string(),
            type_hint: "number".to_string(),
            description: "Fetch API version the client negotiated".to_string(),
            required: false,
        },
    ])
    .with_log_template(
        LogTemplate::new()
            .with_info("Kafka fetch {topic}")
            .with_debug("Kafka fetch topic={topic}, partition={partition}, offset={fetch_offset}")
            .with_trace("Kafka fetch: {json_pretty(.)}"),
    )
});

/// Event: Kafka metadata request received.
///
/// Emitted once per Metadata request. This is the request that decides whether a client
/// can do anything at all: it must learn which topics exist and which broker leads each
/// partition.
pub static METADATA_REQUEST_EVENT: Lazy<EventType> = Lazy::new(|| {
    EventType::new(
        "kafka_metadata_request",
        "Triggered when a client requests cluster/topic metadata",
        json!({
            "type": "metadata_response",
            "brokers": [{"id": 0, "host": "localhost", "port": 9092}],
            "topics": [
                {
                    "name": "orders",
                    "partitions": [{"partition": 0, "leader": 0, "replicas": [0]}]
                }
            ]
        }),
    )
    .with_actions(vec![metadata_response_action(), error_response_action()])
    .with_parameters(vec![
        Parameter {
            name: "requested_topics".to_string(),
            type_hint: "array".to_string(),
            description:
                "Topic names the client asked about. Any name here that your response \
                          does not describe is reported to the client as UNKNOWN_TOPIC_OR_PARTITION"
                    .to_string(),
            required: true,
        },
        Parameter {
            name: "all_topics".to_string(),
            type_hint: "boolean".to_string(),
            description: "True when the client asked for every topic rather than named ones"
                .to_string(),
            required: true,
        },
        Parameter {
            name: "client_id".to_string(),
            type_hint: "string".to_string(),
            description: "client_id from the request header (empty if absent)".to_string(),
            required: false,
        },
        Parameter {
            name: "api_version".to_string(),
            type_hint: "number".to_string(),
            description: "Metadata API version the client negotiated".to_string(),
            required: false,
        },
    ])
    .with_log_template(
        LogTemplate::new()
            .with_info("Kafka metadata request")
            .with_debug("Kafka metadata request, topics={requested_topics}")
            .with_trace("Kafka metadata: {json_pretty(.)}"),
    )
});

/// Event: Kafka offset commit request received.
///
/// Emitted once per (topic, partition) in an OffsetCommit request. Nothing is stored, and
/// OffsetFetch is not implemented, so an accepted commit is an acknowledgement and
/// nothing more.
pub static OFFSET_COMMIT_REQUEST_EVENT: Lazy<EventType> = Lazy::new(|| {
    EventType::new(
        "kafka_offset_commit_request",
        "Triggered when a consumer commits offsets for a topic partition",
        json!({
            "type": "offset_commit_response",
            "topic": "orders",
            "partition": 0,
            "error_code": 0
        }),
    )
    .with_actions(vec![
        offset_commit_response_action(),
        error_response_action(),
    ])
    .with_parameters(vec![
        Parameter {
            name: "group_id".to_string(),
            type_hint: "string".to_string(),
            description: "Consumer group ID".to_string(),
            required: true,
        },
        Parameter {
            name: "topic".to_string(),
            type_hint: "string".to_string(),
            description: "Topic name".to_string(),
            required: true,
        },
        Parameter {
            name: "partition".to_string(),
            type_hint: "number".to_string(),
            description: "Partition number".to_string(),
            required: true,
        },
        Parameter {
            name: "offset".to_string(),
            type_hint: "number".to_string(),
            description: "Offset the consumer wants to commit: the next record it will read, \
                          so a later kafka_offset_fetch_request for this group and partition \
                          should answer it"
                .to_string(),
            required: true,
        },
        Parameter {
            name: "metadata".to_string(),
            type_hint: "string".to_string(),
            description: "The client's metadata string for this commit (usually empty)"
                .to_string(),
            required: false,
        },
        Parameter {
            name: "member_id".to_string(),
            type_hint: "string".to_string(),
            description: "The committing group member, empty for a consumer that assigns its \
                          own partitions. The broker has already checked it is the group's live \
                          member at the current generation"
                .to_string(),
            required: false,
        },
        Parameter {
            name: "generation_id".to_string(),
            type_hint: "number".to_string(),
            description: "The group generation the commit was made in, -1 for a consumer that \
                          assigns its own partitions"
                .to_string(),
            required: false,
        },
        Parameter {
            name: "client_id".to_string(),
            type_hint: "string".to_string(),
            description: "client_id from the request header (empty if absent)".to_string(),
            required: false,
        },
        Parameter {
            name: "api_version".to_string(),
            type_hint: "number".to_string(),
            description: "OffsetCommit API version the client negotiated".to_string(),
            required: false,
        },
    ])
    .with_log_template(
        LogTemplate::new()
            .with_info("Kafka offset commit {topic}")
            .with_debug("Kafka offset commit group={group_id}, topic={topic}, partition={partition}, offset={offset}")
            .with_trace("Kafka offset commit: {json_pretty(.)}"),
    )
});

fn string_param(name: &str, description: &str, required: bool) -> Parameter {
    Parameter {
        name: name.to_string(),
        type_hint: "string".to_string(),
        description: description.to_string(),
        required,
    }
}

fn typed_param(name: &str, type_hint: &str, description: &str, required: bool) -> Parameter {
    Parameter {
        name: name.to_string(),
        type_hint: type_hint.to_string(),
        description: description.to_string(),
        required,
    }
}

/// Event: a consumer asks to join a group.
///
/// Raised once per JoinGroup that passes the broker's own membership checks (group id length,
/// session timeout range, one live member per group). The broker hands out member ids and
/// generations itself; the model decides only whether this member may join.
pub static JOIN_GROUP_REQUEST_EVENT: Lazy<EventType> = Lazy::new(|| {
    EventType::new(
        "kafka_join_group_request",
        "Triggered when a consumer asks to join a consumer group. Every group has at most one \
         member: a second consumer is refused GROUP_MAX_SIZE_REACHED by the broker before this \
         event is raised",
        json!({"type": "join_group_response"}),
    )
    .with_actions(vec![join_group_response_action(), error_response_action()])
    .with_parameters(vec![
        string_param("group_id", "Consumer group the member wants to join", true),
        string_param(
            "member_id",
            "Member id the broker assigned to this consumer",
            true,
        ),
        typed_param(
            "rejoin",
            "boolean",
            "True when this member already belongs to the group and is rejoining it",
            true,
        ),
        string_param(
            "protocol_type",
            "Group protocol type, \"consumer\" for a consumer group",
            true,
        ),
        typed_param(
            "protocols",
            "array",
            "Partition assignors the member offered, most preferred first; the broker picks \
             the first",
            true,
        ),
        typed_param(
            "subscribed_topics",
            "array",
            "Topics the consumer subscribes to (at most 64 listed), null when the protocol \
             metadata is not a consumer subscription",
            false,
        ),
        typed_param(
            "subscribed_topic_count",
            "number",
            "How many topics the subscription names",
            false,
        ),
        typed_param(
            "session_timeout_ms",
            "number",
            "How long the member may go without a heartbeat before it leaves the group",
            true,
        ),
        string_param(
            "group_instance_id",
            "Static member id, if the client set one (treated as a dynamic member)",
            false,
        ),
        string_param(
            "client_id",
            "client_id from the request header (empty if absent)",
            false,
        ),
        typed_param(
            "api_version",
            "number",
            "JoinGroup API version the client negotiated",
            false,
        ),
    ])
    .with_log_template(
        LogTemplate::new()
            .with_info("Kafka join group {group_id}")
            .with_debug("Kafka join group={group_id} member={member_id} rejoin={rejoin}")
            .with_trace("Kafka join group: {json_pretty(.)}"),
    )
});

/// Event: a consumer asks which offsets its group has committed.
///
/// Raised once per group in an OffsetFetch request. The broker stores no offsets: the answer
/// is whatever the model (or a handler) recorded from `kafka_offset_commit_request`.
pub static OFFSET_FETCH_REQUEST_EVENT: Lazy<EventType> = Lazy::new(|| {
    EventType::new(
        "kafka_offset_fetch_request",
        "Triggered when a consumer asks for the offsets its group has committed",
        json!({
            "type": "offset_fetch_response",
            "offsets": [{"topic": "orders", "partition": 0, "offset": 42}]
        }),
    )
    .with_actions(vec![
        offset_fetch_response_action(),
        error_response_action(),
    ])
    .with_parameters(vec![
        string_param(
            "group_id",
            "Consumer group whose commits are asked for",
            true,
        ),
        typed_param(
            "partitions",
            "array",
            "The [{topic, partition}] asked about (at most 64). Empty when all_topics is true",
            true,
        ),
        typed_param(
            "all_topics",
            "boolean",
            "True when the consumer asked for every partition the group has committed",
            true,
        ),
        string_param(
            "client_id",
            "client_id from the request header (empty if absent)",
            false,
        ),
        typed_param(
            "api_version",
            "number",
            "OffsetFetch API version the client negotiated",
            false,
        ),
    ])
    .with_log_template(
        LogTemplate::new()
            .with_info("Kafka offset fetch {group_id}")
            .with_debug("Kafka offset fetch group={group_id}, partitions={partitions}")
            .with_trace("Kafka offset fetch: {json_pretty(.)}"),
    )
});

/// Event: a client asks where a partition's log starts or ends, or which offset a time maps to.
///
/// Raised once per (topic, partition) of a ListOffsets request. A consumer with no committed
/// offset asks this to apply `auto.offset.reset`.
pub static LIST_OFFSETS_REQUEST_EVENT: Lazy<EventType> = Lazy::new(|| {
    EventType::new(
        "kafka_list_offsets_request",
        "Triggered when a client asks for a partition's earliest or latest offset, or the \
         offset of a timestamp",
        json!({
            "type": "list_offsets_response",
            "topic": "orders",
            "partition": 0,
            "offset": 0
        }),
    )
    .with_actions(vec![
        list_offsets_response_action(),
        error_response_action(),
    ])
    .with_parameters(vec![
        string_param("topic", "Topic name", true),
        typed_param("partition", "number", "Partition number", true),
        string_param(
            "position",
            "\"earliest\" (first offset), \"latest\" (the offset the next record will get), \
             \"max_timestamp\", \"earliest_local\", or \"at_time\" (the first offset whose \
             record timestamp is at or after `timestamp`)",
            true,
        ),
        typed_param(
            "timestamp",
            "number",
            "The raw request timestamp: -2 earliest, -1 latest, otherwise milliseconds",
            true,
        ),
        string_param(
            "isolation_level",
            "\"read_uncommitted\" or \"read_committed\"",
            false,
        ),
        string_param(
            "client_id",
            "client_id from the request header (empty if absent)",
            false,
        ),
        typed_param(
            "api_version",
            "number",
            "ListOffsets API version the client negotiated",
            false,
        ),
    ])
    .with_log_template(
        LogTemplate::new()
            .with_info("Kafka list offsets {topic}")
            .with_debug(
                "Kafka list offsets topic={topic}, partition={partition}, position={position}",
            )
            .with_trace("Kafka list offsets: {json_pretty(.)}"),
    )
});

fn join_group_response_action() -> ActionDefinition {
    ActionDefinition {
        name: "join_group_response".to_string(),
        description: "Admit the member to the group. The broker makes it the group's leader, \
                      so it assigns itself the partitions of every topic it subscribes to; \
                      refuse with error_response instead (e.g. 30 = GROUP_AUTHORIZATION_FAILED)"
            .to_string(),
        parameters: vec![],
        example: json!({"type": "join_group_response"}),
        log_template: Some(
            LogTemplate::new()
                .with_info("-> Kafka join group admitted")
                .with_debug("Kafka join_group_response"),
        ),
    }
}

fn offset_fetch_response_action() -> ActionDefinition {
    ActionDefinition {
        name: "offset_fetch_response".to_string(),
        description: "Tell the consumer which offsets its group has committed. A partition \
                      it asked about that you leave out has no committed offset (-1), and the \
                      consumer then applies its auto.offset.reset policy"
            .to_string(),
        parameters: vec![Parameter {
            name: "offsets".to_string(),
            type_hint: "array".to_string(),
            description: "[{topic, partition, offset, metadata}]: the last offset committed for \
                          each partition (the next record the group will read); offset -1 means \
                          none committed"
                .to_string(),
            required: true,
        }],
        example: json!({
            "type": "offset_fetch_response",
            "offsets": [{"topic": "orders", "partition": 0, "offset": 42}]
        }),
        log_template: Some(
            LogTemplate::new()
                .with_info("-> Kafka offset fetch {offsets_len} offsets")
                .with_debug("Kafka offset_fetch_response: {offsets_len} offsets"),
        ),
    }
}

fn list_offsets_response_action() -> ActionDefinition {
    ActionDefinition {
        name: "list_offsets_response".to_string(),
        description: "Answer a ListOffsets request with the offset at the asked position"
            .to_string(),
        parameters: vec![
            Parameter {
                name: "topic".to_string(),
                type_hint: "string".to_string(),
                description: "Topic name (echo the topic from the event)".to_string(),
                required: true,
            },
            Parameter {
                name: "partition".to_string(),
                type_hint: "number".to_string(),
                description: "Partition number (echo the partition from the event)".to_string(),
                required: true,
            },
            Parameter {
                name: "offset".to_string(),
                type_hint: "number".to_string(),
                description: "The offset: for \"earliest\" the first offset, for \"latest\" one \
                              past the last record; -1 for an \"at_time\" no record reaches"
                    .to_string(),
                required: true,
            },
            Parameter {
                name: "timestamp".to_string(),
                type_hint: "number".to_string(),
                description: "Timestamp of the record at that offset, -1 (default) if none"
                    .to_string(),
                required: false,
            },
        ],
        example: json!({
            "type": "list_offsets_response",
            "topic": "orders",
            "partition": 0,
            "offset": 0
        }),
        log_template: Some(
            LogTemplate::new()
                .with_info("-> Kafka list offsets {offset}")
                .with_debug(
                    "Kafka list_offsets_response: topic={topic}, partition={partition}, offset={offset}",
                ),
        ),
    }
}

/// Kafka protocol implementation
pub struct KafkaProtocol;

impl KafkaProtocol {
    pub fn new() -> Self {
        Self
    }
}

impl Default for KafkaProtocol {
    fn default() -> Self {
        Self::new()
    }
}

// Helper functions for action definitions

fn produce_response_action() -> ActionDefinition {
    ActionDefinition {
        name: "produce_response".to_string(),
        description: "Answer a Kafka produce request: accept the records at an offset, or \
                      reject them with an error code"
            .to_string(),
        parameters: vec![
            Parameter {
                name: "topic".to_string(),
                type_hint: "string".to_string(),
                description: "Topic name (echo the topic from the event)".to_string(),
                required: true,
            },
            Parameter {
                name: "partition".to_string(),
                type_hint: "number".to_string(),
                description: "Partition number (echo the partition from the event)".to_string(),
                required: true,
            },
            Parameter {
                name: "offset".to_string(),
                type_hint: "number".to_string(),
                description: "Base offset assigned to the first record in the batch".to_string(),
                required: true,
            },
            Parameter {
                name: "error_code".to_string(),
                type_hint: "number".to_string(),
                description: "Kafka error code; 0 (default) accepts the batch".to_string(),
                required: false,
            },
        ],
        example: json!({
            "type": "produce_response",
            "topic": "orders",
            "partition": 0,
            "offset": 42,
            "error_code": 0
        }),
        log_template: Some(
            LogTemplate::new()
                .with_info("-> Kafka produce OK offset={offset}")
                .with_debug(
                    "Kafka produce_response: topic={topic}, partition={partition}, offset={offset}",
                ),
        ),
    }
}

fn fetch_response_action() -> ActionDefinition {
    ActionDefinition {
        name: "fetch_response".to_string(),
        description: "Answer a Kafka fetch request with the records the consumer should see. \
                      An empty array is a valid answer meaning 'nothing new'"
            .to_string(),
        parameters: vec![
            Parameter {
                name: "topic".to_string(),
                type_hint: "string".to_string(),
                description: "Topic name (echo the topic from the event)".to_string(),
                required: true,
            },
            Parameter {
                name: "partition".to_string(),
                type_hint: "number".to_string(),
                description: "Partition number (echo the partition from the event)".to_string(),
                required: true,
            },
            Parameter {
                name: "records".to_string(),
                type_hint: "array".to_string(),
                description: "Records to return: [{offset, key, value, key_encoding, \
                              value_encoding}]. `key`/`value` are text by default; set \
                              `value_encoding` to \"hex\" to send raw bytes as a hex string. \
                              Offsets are made contiguous starting at the first record's offset, \
                              which is never lower than the request's fetch_offset"
                    .to_string(),
                required: true,
            },
        ],
        example: json!({
            "type": "fetch_response",
            "topic": "orders",
            "partition": 0,
            "records": [
                {"offset": 40, "key": "order123", "value": "{\"item\": \"laptop\"}"},
                {"offset": 41, "key": "order124", "value": "{\"item\": \"mouse\"}"}
            ]
        }),
        log_template: Some(
            LogTemplate::new()
                .with_info("-> Kafka fetch {records_len} records")
                .with_debug("Kafka fetch_response: topic={topic}, partition={partition}, {records_len} records"),
        ),
    }
}

fn metadata_response_action() -> ActionDefinition {
    ActionDefinition {
        name: "metadata_response".to_string(),
        description: "Answer a Kafka metadata request: which brokers exist and which topics and \
                      partitions they lead"
            .to_string(),
        parameters: vec![
            Parameter {
                name: "brokers".to_string(),
                type_hint: "array".to_string(),
                description: "Brokers [{id, host, port}]. Omit this to advertise this NetGet \
                              server itself, which is almost always what you want — a client \
                              cannot connect to a broker address that does not exist"
                    .to_string(),
                required: false,
            },
            Parameter {
                name: "topics".to_string(),
                type_hint: "array".to_string(),
                description: "Topics [{name, partitions: [{partition, leader, replicas}]}]. \
                              `leader` defaults to this broker's id. A topic listed with no \
                              partitions is given one partition led by this broker. Any topic \
                              the client asked about but you omit is reported as unknown"
                    .to_string(),
                required: true,
            },
        ],
        example: json!({
            "type": "metadata_response",
            "brokers": [{"id": 0, "host": "localhost", "port": 9092}],
            "topics": [
                {
                    "name": "orders",
                    "partitions": [{"partition": 0, "leader": 0, "replicas": [0]}]
                }
            ]
        }),
        log_template: Some(
            LogTemplate::new()
                .with_info("-> Kafka metadata {topics_len} topics")
                .with_debug("Kafka metadata_response: {brokers_len} brokers, {topics_len} topics"),
        ),
    }
}

fn offset_commit_response_action() -> ActionDefinition {
    ActionDefinition {
        name: "offset_commit_response".to_string(),
        description: "Acknowledge (or reject) an offset commit".to_string(),
        parameters: vec![
            Parameter {
                name: "topic".to_string(),
                type_hint: "string".to_string(),
                description: "Topic name (echo the topic from the event)".to_string(),
                required: true,
            },
            Parameter {
                name: "partition".to_string(),
                type_hint: "number".to_string(),
                description: "Partition number (echo the partition from the event)".to_string(),
                required: true,
            },
            Parameter {
                name: "error_code".to_string(),
                type_hint: "number".to_string(),
                description: "Kafka error code; 0 (default) accepts the commit".to_string(),
                required: false,
            },
        ],
        example: json!({
            "type": "offset_commit_response",
            "topic": "orders",
            "partition": 0,
            "error_code": 0
        }),
        log_template: Some(
            LogTemplate::new()
                .with_info("-> Kafka offset commit OK")
                .with_debug("Kafka offset_commit_response: topic={topic}, partition={partition}"),
        ),
    }
}

fn error_response_action() -> ActionDefinition {
    ActionDefinition {
        name: "error_response".to_string(),
        description: "Refuse the request. The error code is carried in the correct response type \
                      for whichever API was called, so the client sees a proper Kafka error \
                      rather than silence"
            .to_string(),
        parameters: vec![
            Parameter {
                name: "error_code".to_string(),
                type_hint: "number".to_string(),
                description: "Kafka error code, e.g. 3 = UNKNOWN_TOPIC_OR_PARTITION, \
                              -1 = UNKNOWN_SERVER_ERROR. 0 is not accepted here: an error \
                              response that says success is treated as -1"
                    .to_string(),
                required: true,
            },
            Parameter {
                name: "error_message".to_string(),
                type_hint: "string".to_string(),
                description: "Human-readable description, logged only — Kafka's wire format has \
                              no place for it in these responses"
                    .to_string(),
                required: false,
            },
        ],
        example: json!({
            "type": "error_response",
            "error_code": 3,
            "error_message": "Unknown topic or partition"
        }),
        log_template: Some(
            LogTemplate::new()
                .with_info("-> Kafka error {error_code}")
                .with_debug("Kafka error_response: code={error_code}, message={error_message}"),
        ),
    }
}

// Implement Protocol trait (common functionality)
impl Protocol for KafkaProtocol {
    fn get_startup_parameters(&self) -> Vec<ParameterDefinition> {
        vec![
            ParameterDefinition {
                name: "cluster_id".to_string(),
                type_hint: "string".to_string(),
                description: "Cluster identifier reported in Metadata responses (v2 and above; \
                              earlier Metadata versions have no such field)"
                    .to_string(),
                required: false,
                example: json!("netget-kafka-1"),
                default: None,
            },
            ParameterDefinition {
                name: "broker_id".to_string(),
                type_hint: "number".to_string(),
                description: "Broker ID reported in Metadata, and the default partition leader"
                    .to_string(),
                required: false,
                example: json!(0),
                default: None,
            },
            ParameterDefinition {
                name: "advertised_host".to_string(),
                type_hint: "string".to_string(),
                description: "Hostname advertised to clients in Metadata when the response does \
                              not name one. Defaults to the bound address, or localhost when \
                              bound to a wildcard address"
                    .to_string(),
                required: false,
                example: json!("localhost"),
                default: None,
            },
            ParameterDefinition {
                name: "first_byte_timeout_secs".to_string(),
                type_hint: "number".to_string(),
                description: "Seconds a connected client may send nothing before its first \
                              whole request arrives; then the connection is closed. Every \
                              Kafka client opens with ApiVersions at once"
                    .to_string(),
                required: false,
                example: json!(30),
                default: Some(json!(super::FIRST_REQUEST_READ_TIMEOUT.as_secs())),
            },
            ParameterDefinition {
                name: "idle_timeout_secs".to_string(),
                type_hint: "number".to_string(),
                description: "Seconds a client may go between requests (or stall part-way \
                              through one) before the connection is closed: Kafka's own \
                              connections.max.idle.ms. A request waiting on the model or a \
                              person never counts as idle"
                    .to_string(),
                required: false,
                example: json!(600),
                default: Some(json!(super::IDLE_BETWEEN_REQUESTS_TIMEOUT.as_secs())),
            },
        ]
    }

    /// Kafka is strictly pull-based: a broker cannot push a record to a consumer, it can
    /// only answer a Fetch. And this broker stores nothing, so there is no topic list to
    /// create or delete against. There is therefore no useful server-initiated action —
    /// an earlier version declared `publish_message`, `create_topic`, `delete_topic` and
    /// `set_retention`, none of which had, or could have, an implementation.
    fn get_async_actions(&self, _state: &AppState) -> Vec<ActionDefinition> {
        Vec::new()
    }

    fn get_sync_actions(&self) -> Vec<ActionDefinition> {
        vec![
            produce_response_action(),
            fetch_response_action(),
            metadata_response_action(),
            offset_commit_response_action(),
            join_group_response_action(),
            offset_fetch_response_action(),
            list_offsets_response_action(),
            error_response_action(),
        ]
    }
    fn protocol_name(&self) -> &'static str {
        "KAFKA"
    }
    fn get_event_types(&self) -> Vec<EventType> {
        vec![
            PRODUCE_REQUEST_EVENT.clone(),
            FETCH_REQUEST_EVENT.clone(),
            METADATA_REQUEST_EVENT.clone(),
            OFFSET_COMMIT_REQUEST_EVENT.clone(),
            JOIN_GROUP_REQUEST_EVENT.clone(),
            OFFSET_FETCH_REQUEST_EVENT.clone(),
            LIST_OFFSETS_REQUEST_EVENT.clone(),
        ]
    }
    fn stack_name(&self) -> &'static str {
        "ETH>IP>TCP>KAFKA"
    }
    fn keywords(&self) -> Vec<&'static str> {
        vec!["kafka", "kafka broker", "via kafka"]
    }
    fn metadata(&self) -> crate::protocol::metadata::ProtocolMetadataV2 {
        use crate::protocol::metadata::{DevelopmentState, ProtocolMetadataV2};

        ProtocolMetadataV2::builder()
            // Stable since 13 December 2026, measured against the six conditions in the root
            // AGENTS.md; src/server/kafka/AGENTS.md ("Maturity: the six conditions") has the
            // evidence for each, and the one open item (a request decodes to many times its
            // size) a reviewer should weigh. The rating covers the surface this broker
            // implements, which is a subset of Kafka: no transactions, no idempotent
            // producers, no groups of more than one member.
            .state(DevelopmentState::Stable)
            .well_known_port(9092)
            .implementation(
                "kafka-protocol v0.14 wire format. Implements ApiVersions v0-3 (answered by Rust), \
                 Metadata v0-12, Produce v0-11, Fetch v0-16, ListOffsets v0-8, OffsetCommit v0-9, \
                 OffsetFetch v0-9, and consumer groups: FindCoordinator v0-5, JoinGroup v0-9, \
                 SyncGroup v0-5, Heartbeat v0-4, LeaveGroup v0-5 (src/server/kafka/groups.rs). \
                 These are the newest versions the crate knows, flexible (tagged-field) ones \
                 included. Topic ids (Metadata v10+, Fetch v13+) are derived from the topic name, \
                 since nothing is stored to keep an assigned one",
            )
            .llm_control(
                "Metadata, Produce, Fetch, ListOffsets, OffsetCommit, OffsetFetch and JoinGroup \
                 admission. The model chooses which topics and partitions exist, whether a \
                 produce is accepted and at what offset, exactly which records a fetch returns, \
                 where a partition's log starts and ends, which offsets a group has committed \
                 (from the commits it was told about), and who may join a group",
            )
            .e2e_testing(
                "Three independent clients, none built on the kafka-protocol crate this server \
                 frames with. kcat on librdkafka (tests/server/kafka/real_client_test.rs) \
                 produces and then fetches and prints the key and value back. Apache Kafka's own \
                 Java client 3.9.1 and franz-go 1.18.1 (flexible_versions_test.rs) each produce \
                 and consume at the newest versions, Metadata v12, Produce v11 and Fetch v16 by \
                 topic id. All three again as consumer-group members (consumer_group_test.rs): \
                 FindCoordinator, JoinGroup with MEMBER_ID_REQUIRED, SyncGroup, OffsetFetch, \
                 ListOffsets, Fetch, OffsetCommit and LeaveGroup, twice in one group — the Java \
                 client and franz-go read their commit back with OffsetFetch, and every client's \
                 second process resumes from the offset its first committed; kcat and the Java \
                 client also hold a group on Heartbeats alone past the session timeout. kcat \
                 and the Java client produce gzip, snappy, lz4 and zstd batches and acks=0 \
                 (producer_options_test.rs); the Java client's snappy is snappy-java's stream \
                 framing, which the broker refused as corrupt until this pass. None is \
                 #[ignore]d; all fail rather than skip. Also the pcap oracle over every API, \
                 pre-flexible and flexible (e2e_test.rs, group_protocol_test.rs), and every \
                 declared bound on both sides, each checked by removing it \
                 (request_bounds_test.rs, group_bounds_test.rs, connection_bounds_test.rs, \
                 event_description_bound_test.rs, metadata_topic_bound_test.rs, \
                 inflation_bound_test.rs, topic_id_cache_test.rs). UNPROVEN: groups of more \
                 than one member (refused GROUP_MAX_SIZE_REACHED), transactions, TLS/SASL, \
                 multi-broker metadata. FUZZ: \
                 fuzz/fuzz_targets/kafka_request.rs drives every request decoder the broker uses, \
                 decode_record_batches (CRC fixed up so the decompressors are reached) and the \
                 JoinGroup subscription decoder, with a legacy nesting bomb and a gzip inflation \
                 bomb in its corpus.",
            )
            .notes(
                "Supports twelve API keys: ApiVersions (18), Metadata (3), Produce (0), Fetch (1), \
                 ListOffsets (2), OffsetCommit (8), OffsetFetch (9), FindCoordinator (10), \
                 JoinGroup (11), Heartbeat (12), LeaveGroup (13), SyncGroup (14). Every consumer \
                 group has at most one member: a second is refused GROUP_MAX_SIZE_REACHED (81), \
                 as Kafka does with group.max.size=1, so one consumer per group id. Topic ids are \
                 a hash of the name (stable across restarts); one this broker never reported gets \
                 UNKNOWN_TOPIC_ID (100). Any other API key — the admin APIs, InitProducerId and \
                 transactions, DescribeGroups, OffsetForLeaderEpoch, KIP-848 — is not advertised \
                 and closes the connection with a logged error if sent. The broker stores no \
                 records and no offsets: a Fetch returns only what the model supplies for that \
                 request, and an OffsetFetch only the offsets the model names (it is told every \
                 commit). Rust keeps only group membership (member id, generation, last \
                 heartbeat; at most 1024 groups). A Fetch is answered at once, never held for \
                 max_wait_ms. When the model returns no usable action the client gets \
                 UNKNOWN_SERVER_ERROR (-1) in the correct response type, never a fabricated \
                 success.",
            )
            .max_inbound_bytes(crate::server::kafka::MAX_REQUEST_BYTES)
            .history(crate::protocol::metadata::HistoryMode::Last(crate::protocol::metadata::SESSION_HISTORY_ENTRIES))
            .batching(crate::protocol::metadata::BatchingMode::Unsupported)
            .build()
    }
    fn description(&self) -> &'static str {
        "Apache Kafka broker: Metadata, Produce, Fetch, ListOffsets, offset commits and \
         single-member consumer groups, with the LLM deciding topics, offsets and record contents"
    }
    fn example_prompt(&self) -> &'static str {
        "Start a Kafka broker on port 9092 with a topic 'orders' with one partition; accept \
         produces and return the produced records when a consumer fetches"
    }
    fn group_name(&self) -> &'static str {
        "Database"
    }

    fn get_startup_examples(&self) -> crate::llm::actions::StartupExamples {
        use crate::llm::actions::StartupExamples;

        StartupExamples::new(
            // LLM mode: the model answers each request
            json!({
                "type": "open_server",
                "port": 9092,
                "base_stack": "kafka",
                "instruction": "Kafka broker with a single topic 'orders' with one partition. \
                                Accept every produce and assign sequential offsets. Return the \
                                produced records on fetch."
            }),
            // Script mode: deterministic responses, no LLM call
            json!({
                "type": "open_server",
                "port": 9092,
                "base_stack": "kafka",
                "event_handlers": [{
                    "event_pattern": "kafka_metadata_request",
                    "handler": {
                        "type": "script",
                        "language": "python",
                        "code": "actions = [{'type': 'metadata_response', 'topics': [{'name': 'orders', 'partitions': [{'partition': 0}]}]}]"
                    }
                }]
            }),
            // Static mode: fixed responses
            json!({
                "type": "open_server",
                "port": 9092,
                "base_stack": "kafka",
                "event_handlers": [{
                    "event_pattern": "kafka_produce_request",
                    "handler": {
                        "type": "static",
                        "actions": [{
                            "type": "produce_response",
                            "topic": "orders",
                            "partition": 0,
                            "offset": 0,
                            "error_code": 0
                        }]
                    }
                }]
            }),
        )
    }
}

// Implement Server trait (server-specific functionality)
impl Server for KafkaProtocol {
    fn spawn(
        &self,
        ctx: crate::protocol::SpawnContext,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<std::net::SocketAddr>> + Send>>
    {
        Box::pin(async move {
            use crate::server::kafka::KafkaServer;
            KafkaServer::spawn_with_llm_actions(
                ctx.legacy_listen_addr(),
                ctx.llm_client,
                ctx.state,
                ctx.status_tx,
                ctx.server_id,
                ctx.startup_params,
            )
            .await
        })
    }
    fn execute_action(&self, action: Value) -> Result<ActionResult> {
        let action_type = action
            .get("type")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("Missing 'type' field in action"))?;

        match action_type {
            // Every one of these is consumed by src/server/kafka/mod.rs, which turns it
            // into the corresponding Kafka response body.
            "produce_response"
            | "fetch_response"
            | "metadata_response"
            | "offset_commit_response"
            | "join_group_response"
            | "offset_fetch_response"
            | "list_offsets_response"
            | "error_response" => Ok(ActionResult::Custom {
                name: action_type.to_string(),
                data: action,
            }),
            // The dashboard's "[ disconnect this peer ]" injects a bare
            // `{"type": "close_connection"}` through the peer handle, whatever a protocol
            // calls its own close verb. Deliberately NOT advertised in `get_sync_actions`
            // or `get_async_actions`: Kafka has no close message, so the model has nothing
            // to gain from it, and adding it to the tool list would change what the model
            // sees. The generic peer-command task half-closes the write side; the reader's
            // `UnexpectedEof` path then runs the normal teardown.
            "close_connection" => Ok(ActionResult::CloseConnection),
            _ => Err(anyhow!("Unknown Kafka action type: {}", action_type)),
        }
    }
}

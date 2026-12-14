//! What a `kafka_produce_request` event tells the handler about a partition's records, bounded
//! on both sides of each number:
//!
//! | bound | taken | cut |
//! |---|---|---|
//! | `MAX_EVENT_RECORDS` (20) | 20 records, all described | 21: the first 20 described, `record_count` 21 |
//! | `MAX_EVENT_VALUE_BYTES` (1 024), text | a 1 024-byte value, whole | 1 025 bytes: the first 1 024 and the truncation marker |
//! | `MAX_EVENT_VALUE_BYTES`, hex | 512 binary bytes, as 1 024 hex digits | 513: still 1 024 hex digits |
//!
//! The produce itself is answered by the handler either way; only the description is cut.

use bytes::Bytes;
use netget::server::kafka::kafka_protocol::messages::produce_request::{
    PartitionProduceData, TopicProduceData,
};
use netget::server::kafka::kafka_protocol::messages::{ApiKey, ProduceRequest, ProduceResponse};
use netget::server::kafka::kafka_protocol::protocol::StrBytes;
use netget::server::kafka::kafka_protocol::records::{
    Compression, Record, RecordBatchEncoder, RecordEncodeOptions, TimestampType,
};
use serde_json::json;

use super::support::{asked, broker, script, Conn};

const MAX_EVENT_RECORDS: usize = 20;
const MAX_EVENT_VALUE_BYTES: usize = 1024;

const HANDLER: &str = r#"import json,sys
i=json.load(sys.stdin); e=i['event']
print(json.dumps({'actions':[{'type':'produce_response','topic':e['topic'],'partition':e['partition'],'offset':0}]}))"#;

type Compressor = fn(&mut bytes::BytesMut, &mut Vec<u8>, Compression) -> anyhow::Result<()>;

fn batch(values: Vec<Vec<u8>>) -> Bytes {
    let records: Vec<Record> = values
        .into_iter()
        .enumerate()
        .map(|(i, v)| Record {
            transactional: false,
            control: false,
            partition_leader_epoch: 0,
            producer_id: -1,
            producer_epoch: -1,
            timestamp_type: TimestampType::Creation,
            offset: i as i64,
            sequence: i as i32,
            timestamp: 1_700_000_000_000,
            key: None,
            value: Some(Bytes::from(v)),
            headers: Default::default(),
        })
        .collect();
    let mut buf = Vec::new();
    RecordBatchEncoder::encode_with_custom_compression::<_, _, Compressor>(
        &mut buf,
        &records,
        &RecordEncodeOptions {
            version: 2,
            compression: Compression::None,
        },
        None,
    )
    .unwrap();
    Bytes::from(buf)
}

async fn produce(conn: &mut Conn, topic: &str, values: Vec<Vec<u8>>) {
    let request = ProduceRequest::default()
        .with_acks(1)
        .with_timeout_ms(5000)
        .with_topic_data(vec![TopicProduceData::default()
            .with_name(StrBytes::from_string(topic.to_string()).into())
            .with_partition_data(vec![PartitionProduceData::default()
                .with_index(0)
                .with_records(Some(batch(values)))])]);
    let response: ProduceResponse = conn.call(ApiKey::Produce, 3, &request).await;
    assert_eq!(response.responses[0].partition_responses[0].error_code, 0);
}

async fn event(
    state: &netget::state::app_state::AppState,
    id: netget::state::ServerId,
    topic: &str,
) -> serde_json::Value {
    asked(state, id, "kafka_produce_request")
        .await
        .into_iter()
        .find(|e| e["topic"] == topic)
        .unwrap_or_else(|| panic!("no produce event for {topic}"))
}

#[tokio::test]
async fn a_produce_event_describes_20_records_of_at_most_1024_bytes() {
    let (state, id, port) = broker(vec![script(HANDLER)], json!({})).await;
    let mut conn = Conn::open(port).await;
    produce(&mut conn, "twenty", vec![b"v".to_vec(); MAX_EVENT_RECORDS]).await;
    produce(
        &mut conn,
        "twenty-one",
        vec![b"v".to_vec(); MAX_EVENT_RECORDS + 1],
    )
    .await;
    let e = event(&state, id, "twenty").await;
    assert_eq!(e["records"].as_array().unwrap().len(), MAX_EVENT_RECORDS);
    assert_eq!(e["record_count"], MAX_EVENT_RECORDS);
    let e = event(&state, id, "twenty-one").await;
    assert_eq!(e["records"].as_array().unwrap().len(), MAX_EVENT_RECORDS);
    assert_eq!(e["record_count"], MAX_EVENT_RECORDS + 1);

    produce(
        &mut conn,
        "text",
        vec![
            vec![b'a'; MAX_EVENT_VALUE_BYTES],
            vec![b'b'; MAX_EVENT_VALUE_BYTES + 1],
        ],
    )
    .await;
    let e = event(&state, id, "text").await;
    let whole = e["records"][0]["value"].as_str().unwrap();
    assert_eq!(whole, "a".repeat(MAX_EVENT_VALUE_BYTES));
    assert_eq!(e["records"][0]["value_encoding"], "utf8");
    let cut = e["records"][1]["value"].as_str().unwrap();
    assert!(
        cut.starts_with(&"b".repeat(MAX_EVENT_VALUE_BYTES)) && cut.len() > MAX_EVENT_VALUE_BYTES,
        "a 1025-byte value must be cut to 1024 and marked: {} bytes",
        cut.len()
    );
    assert!(
        !cut.starts_with(&"b".repeat(MAX_EVENT_VALUE_BYTES + 1)),
        "the 1025th byte must not be described"
    );

    produce(
        &mut conn,
        "binary",
        vec![
            vec![0u8; MAX_EVENT_VALUE_BYTES / 2],
            vec![0u8; MAX_EVENT_VALUE_BYTES / 2 + 1],
        ],
    )
    .await;
    let e = event(&state, id, "binary").await;
    for i in 0..2 {
        assert_eq!(e["records"][i]["value_encoding"], "hex");
        assert_eq!(
            e["records"][i]["value"].as_str().unwrap().len(),
            MAX_EVENT_VALUE_BYTES,
            "record {i}: binary is described as at most 512 bytes of hex"
        );
    }
    state.remove_server(id).await;
}

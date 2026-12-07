//! The broker's per-request bounds, each on both sides of its number:
//!
//! | bound | taken | refused |
//! |---|---|---|
//! | `MAX_PARTITIONS` (1024, inclusive) | partition 1024 | 1025 and -1: UNKNOWN_TOPIC_OR_PARTITION (3), handler not asked |
//! | `MAX_UNITS_PER_REQUEST` (64) | 64 partitions in one Produce, each asked | the 65th: UNKNOWN_SERVER_ERROR (-1), not asked |
//! | `MAX_RECORDS_PER_FETCH` (1000) | an answer of 1000 records, all sent | 1001: the first 1000 sent |
//! | `MIN_REQUEST_BYTES` (8) | an 8-byte ApiVersions v99 is answered UNSUPPORTED_VERSION | a 7-byte request: the connection is closed |
//! | `MAX_TRACE_HEX_BYTES` (4 KiB) | a 4 KiB frame is dumped whole | of 4 KiB + 1 (and of 100 MiB), the first 4 KiB |
//! | `MAX_REQUEST_BYTES` (100 MiB) | an ApiVersions v99 request of exactly 100 MiB is read whole and answered | a size prefix of 100 MiB + 1: the connection is closed before anything is read |
//!
//! | `MAX_FETCH_PAYLOAD_BYTES` (4 MiB of keys and values) | an answer of exactly 4 MiB, sent whole | one byte more: the record that crosses it is not sent |
//!
//! The handler is a script; what it was asked is read from the access log. The payload test
//! parks the fetch for a person and answers it through `resolve_intercept`, which runs the
//! answer as a static rule — bounded at 8 MiB of JSON, which is why the payload bound is 4 MiB.

use std::time::Duration;

use netget::cli::management::ServerForm;
use netget::server::kafka::kafka_protocol::messages::fetch_request::{FetchPartition, FetchTopic};
use netget::server::kafka::kafka_protocol::messages::{
    ApiKey, BrokerId, FetchRequest, FetchResponse, ProduceResponse, RequestHeader, ResponseHeader,
};
use netget::server::kafka::kafka_protocol::protocol::{Decodable, Encodable, StrBytes};
use netget::state::app_state::AppState;
use netget::state::{AccessLogOwner, ServerId};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

const HANDLER: &str = r#"import json,sys
i=json.load(sys.stdin); t=i['event_type_id']; e=i['event']
a=[]
if t=='kafka_produce_request':
  a=[{'type':'produce_response','topic':e['topic'],'partition':e['partition'],'offset':5}]
elif t=='kafka_fetch_request' and e['topic'].startswith('count'):
  recs=[{'key':'k','value':'v'} for _ in range(int(e['topic'][5:]))]
  a=[{'type':'fetch_response','topic':e['topic'],'partition':e['partition'],'records':recs}]
print(json.dumps({'actions':a}))"#;

const MIB: usize = 1024 * 1024;

async fn broker() -> (AppState, ServerId, u16) {
    let state = AppState::new_with_options(false, "http://127.0.0.1:1".to_string());
    let (tx, _rx) = mpsc::unbounded_channel();
    let id = ServerForm {
        protocol: "kafka".to_string(),
        port: Some(0),
        host: Some("127.0.0.1".into()),
        instruction: Some(String::new()),
        event_handlers: Some(vec![
            json!({"event_pattern":"*","handler":{"type":"script","language":"python","code":HANDLER}}),
        ]),
        ..Default::default()
    }
    .create(&state, tx)
    .await
    .expect("create kafka broker");
    let port = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            if let Some(a) = state.get_server(id).await.and_then(|s| s.local_addr) {
                break a.port();
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the Kafka broker never bound");
    (state, id, port)
}

/// The partitions the handler was asked about for `event_type`, in order.
async fn asked(state: &AppState, id: ServerId, event_type: &str) -> Vec<i64> {
    state
        .list_access_logs_for(Some(AccessLogOwner::Server(id.as_u32())), None)
        .await
        .iter()
        .map(|e| serde_json::to_value(e).unwrap())
        .filter(|v| v["event_type"] == event_type)
        .map(|v| v["request"]["partition"].as_i64().unwrap_or(i64::MIN))
        .collect()
}

/// CRC-32 (IEEE), what a legacy message carries over everything after its CRC field.
fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// One uncompressed magic-1 message carrying `value`, as a one-message message set.
fn legacy_message(value: &[u8]) -> Vec<u8> {
    let mut tail = vec![1u8, 0];
    tail.extend(0i64.to_be_bytes());
    tail.extend((-1i32).to_be_bytes());
    tail.extend((value.len() as i32).to_be_bytes());
    tail.extend_from_slice(value);
    let mut out = 0i64.to_be_bytes().to_vec();
    out.extend(((4 + tail.len()) as i32).to_be_bytes());
    out.extend(crc32_ieee(&tail).to_be_bytes());
    out.extend(tail);
    out
}

/// A Produce v2 request message (no size prefix) for topic `t`, one legacy message in each of
/// `partitions`.
fn produce_v2(correlation_id: i32, partitions: &[i32]) -> Vec<u8> {
    let records = legacy_message(b"bounded");
    let mut req = 0i16.to_be_bytes().to_vec();
    req.extend(2i16.to_be_bytes());
    req.extend(correlation_id.to_be_bytes());
    req.extend(4i16.to_be_bytes());
    req.extend(b"test");
    req.extend((-1i16).to_be_bytes());
    req.extend(1000i32.to_be_bytes());
    req.extend(1i32.to_be_bytes());
    req.extend(1i16.to_be_bytes());
    req.extend(b"t");
    req.extend((partitions.len() as i32).to_be_bytes());
    for p in partitions {
        req.extend(p.to_be_bytes());
        req.extend((records.len() as i32).to_be_bytes());
        req.extend_from_slice(&records);
    }
    req
}

/// Write one size-prefixed request message and read the response body after its size prefix.
async fn exchange(c: &mut TcpStream, message: &[u8]) -> Vec<u8> {
    let mut frame = (message.len() as i32).to_be_bytes().to_vec();
    frame.extend_from_slice(message);
    c.write_all(&frame).await.unwrap();
    let mut size = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(60), c.read_exact(&mut size))
        .await
        .expect("the broker did not answer")
        .expect("the broker closed the connection");
    let mut body = vec![0u8; i32::from_be_bytes(size) as usize];
    c.read_exact(&mut body).await.unwrap();
    body
}

/// Produce v2 to `partitions`; (partition, error code) per partition answered.
async fn produce(c: &mut TcpStream, correlation_id: i32, partitions: &[i32]) -> Vec<(i32, i16)> {
    let body = exchange(c, &produce_v2(correlation_id, partitions)).await;
    assert_eq!(&body[..4], &correlation_id.to_be_bytes());
    let response = ProduceResponse::decode(&mut std::io::Cursor::new(&body[4..]), 2).unwrap();
    response.responses[0]
        .partition_responses
        .iter()
        .map(|p| (p.index, p.error_code))
        .collect()
}

type Decompressor = fn(
    &mut bytes::Bytes,
    netget::server::kafka::kafka_protocol::records::Compression,
) -> anyhow::Result<std::io::Cursor<bytes::Bytes>>;

/// Fetch v11 of `topic` partition 0 from offset 0; the records the broker sent.
async fn fetch(
    c: &mut TcpStream,
    correlation_id: i32,
    topic: &str,
) -> Vec<netget::server::kafka::kafka_protocol::records::Record> {
    let mut message = Vec::new();
    RequestHeader::default()
        .with_request_api_key(ApiKey::Fetch as i16)
        .with_request_api_version(11)
        .with_correlation_id(correlation_id)
        .encode(&mut message, ApiKey::Fetch.request_header_version(11))
        .unwrap();
    FetchRequest::default()
        .with_replica_id(BrokerId(-1))
        .with_max_wait_ms(0)
        .with_max_bytes(64 * MIB as i32)
        .with_topics(vec![FetchTopic::default()
            .with_topic(StrBytes::from_string(topic.to_string()).into())
            .with_partitions(vec![FetchPartition::default()
                .with_partition(0)
                .with_fetch_offset(0)
                .with_partition_max_bytes(64 * MIB as i32)])])
        .encode(&mut message, 11)
        .unwrap();
    let body = exchange(c, &message).await;
    let mut cursor = std::io::Cursor::new(body.as_slice());
    let header =
        ResponseHeader::decode(&mut cursor, ApiKey::Fetch.response_header_version(11)).unwrap();
    assert_eq!(header.correlation_id, correlation_id);
    let response = FetchResponse::decode(&mut cursor, 11).unwrap();
    let partition = &response.responses[0].partitions[0];
    assert_eq!(partition.error_code, 0, "{topic}: the fetch was refused");
    let raw = partition.records.clone().unwrap_or_default();
    let mut cursor = std::io::Cursor::new(raw);
    let mut records = Vec::new();
    while cursor.position() < cursor.get_ref().len() as u64 {
        records.extend(
            netget::server::kafka::kafka_protocol::records::RecordBatchDecoder::decode_with_custom_compression::<
                _,
                Decompressor,
            >(&mut cursor, None)
            .expect("the broker's record batch must decode"),
        );
    }
    records
}

#[tokio::test]
async fn partition_indices_are_bounded_at_1024() {
    let (state, id, port) = broker().await;
    let mut c = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    assert_eq!(
        produce(&mut c, 1, &[1024, 1025, -1]).await,
        vec![(1024, 0), (1025, 3), (-1, 3)]
    );
    assert_eq!(
        asked(&state, id, "kafka_produce_request").await,
        vec![1024],
        "only the partition inside the bound may reach the handler"
    );
    state.remove_server(id).await;
}

#[tokio::test]
async fn one_request_reaches_the_handler_for_at_most_64_partitions() {
    let (state, id, port) = broker().await;
    let mut c = TcpStream::connect(("127.0.0.1", port)).await.unwrap();

    let exactly: Vec<i32> = (0..64).collect();
    let answered = produce(&mut c, 1, &exactly).await;
    assert!(
        answered.iter().all(|&(_, e)| e == 0),
        "64 partitions are inside the bound: {answered:?}"
    );
    assert_eq!(asked(&state, id, "kafka_produce_request").await.len(), 64);

    let one_more: Vec<i32> = (100..165).collect();
    let answered = produce(&mut c, 2, &one_more).await;
    assert_eq!(answered.len(), 65);
    assert!(answered[..64].iter().all(|&(_, e)| e == 0), "{answered:?}");
    assert_eq!(
        answered[64],
        (164, -1),
        "the 65th unit is UNKNOWN_SERVER_ERROR"
    );
    let asked_now = asked(&state, id, "kafka_produce_request").await;
    assert_eq!(
        asked_now.len(),
        128,
        "the 65th unit must not reach the handler"
    );
    assert!(!asked_now.contains(&164));
    state.remove_server(id).await;
}

#[tokio::test]
async fn a_fetch_answer_is_cut_at_1000_records() {
    let (state, id, port) = broker().await;
    let mut c = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    assert_eq!(fetch(&mut c, 1, "count1000").await.len(), 1000);
    assert_eq!(fetch(&mut c, 2, "count1001").await.len(), 1000);
    state.remove_server(id).await;
}

/// `MAX_FETCH_PAYLOAD_BYTES` (4 MiB of key and value bytes per Fetch answer), reached by a
/// person's answer: the fetch is parked by a `manual` rule and answered through
/// `resolve_intercept`. The answer runs as a static rule does, bounded at 8 MiB of JSON, so
/// two 2 MiB values fit in it with room to spare.
#[tokio::test]
async fn a_fetch_answer_is_cut_at_4_mib_of_keys_and_values() {
    let (state, id, port) = super::support::broker(
        vec![json!({"event_pattern": "kafka_fetch_request",
                    "handler": {"type": "manual", "timeout_secs": 600}})],
        json!({}),
    )
    .await;
    let half = 2 * MIB;
    for (correlation_id, second_value, expected) in [(1, half, 2usize), (2, half + 1, 1)] {
        let mut c = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let fetched = tokio::spawn(async move { fetch(&mut c, correlation_id, "payload").await });
        let intercept = tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                if let Some(i) = state.list_intercepts().await.into_iter().next() {
                    break i;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("the fetch was never parked");
        state
            .resolve_intercept(
                intercept.id,
                vec![
                    json!({"type": "fetch_response", "topic": "payload", "partition": 0,
                            "records": [{"value": "a".repeat(half)},
                                        {"value": "b".repeat(second_value)}]}),
                ],
            )
            .await
            .expect("answer the parked fetch");
        let records = fetched.await.unwrap();
        assert_eq!(
            records.len(),
            expected,
            "an answer of {} bytes: the record that would cross 4 MiB, and every one after, \
             must not be sent; one that ends exactly at it must",
            half + second_value
        );
        assert_eq!(records[0].value.as_ref().map(|v| v.len()), Some(half));
    }
    state.remove_server(id).await;
}

#[tokio::test]
async fn a_request_shorter_than_its_fixed_header_closes_the_connection() {
    let (state, id, port) = broker().await;

    // Control: ApiVersions at a version this broker does not implement is answered from the
    // 8-byte fixed header alone (UNSUPPORTED_VERSION and the table, at v0).
    let mut c = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let mut eight = 18i16.to_be_bytes().to_vec();
    eight.extend(99i16.to_be_bytes());
    eight.extend(7i32.to_be_bytes());
    let body = exchange(&mut c, &eight).await;
    assert_eq!(&body[..4], &7i32.to_be_bytes());

    let mut c = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let mut frame = 7i32.to_be_bytes().to_vec();
    frame.extend_from_slice(&eight[..7]);
    c.write_all(&frame).await.unwrap();
    let mut buf = [0u8; 16];
    let n = tokio::time::timeout(Duration::from_secs(10), c.read(&mut buf))
        .await
        .expect("a 7-byte request must close the connection, not hold it")
        .unwrap_or(0);
    assert_eq!(n, 0, "a 7-byte request must get no answer");
    state.remove_server(id).await;
}

/// `MAX_REQUEST_BYTES` on both sides. The request is an ApiVersions at a version the broker
/// does not implement, which is answered from its 8-byte fixed header, padded to the size under
/// test: the broker must read all of it before it answers, so an answer proves the size was
/// taken.
#[tokio::test]
async fn a_request_of_exactly_100_mib_is_read_and_one_byte_more_is_refused() {
    const MAX_REQUEST_BYTES: usize = 100 * MIB;
    let (state, id, port) = broker().await;

    let mut request = 18i16.to_be_bytes().to_vec();
    request.extend(99i16.to_be_bytes());
    request.extend(11i32.to_be_bytes());
    request.resize(MAX_REQUEST_BYTES, 0);
    let mut c = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let body = exchange(&mut c, &request).await;
    assert_eq!(
        &body[..4],
        &11i32.to_be_bytes(),
        "a request of exactly MAX_REQUEST_BYTES is read whole and answered"
    );
    drop(request);

    // One byte more: only the size prefix is sent. The broker must refuse it from the prefix,
    // not wait for (or allocate) the body.
    let mut c = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    c.write_all(&((MAX_REQUEST_BYTES + 1) as i32).to_be_bytes())
        .await
        .unwrap();
    let mut buf = [0u8; 16];
    let n = tokio::time::timeout(Duration::from_secs(10), c.read(&mut buf))
        .await
        .expect("a size prefix past MAX_REQUEST_BYTES must close the connection at once")
        .unwrap_or(0);
    assert_eq!(n, 0, "a request past MAX_REQUEST_BYTES gets no answer");
    state.remove_server(id).await;
}

/// `MAX_TRACE_HEX_BYTES`: what the TRACE line for one request or response holds. It is built
/// for every frame whatever the log level, which is what makes it a bound rather than a
/// logging nicety, so it is tested where it is built.
#[test]
fn the_trace_dump_shows_at_most_4_kib_of_a_frame() {
    const MAX_TRACE_HEX_BYTES: usize = 4096;
    let line = |len: usize| netget::server::kafka::trace_hex("request", &vec![0xab; len]);
    let hex_digits = |line: &str| line.rsplit(' ').next().unwrap().len();

    let whole = line(MAX_TRACE_HEX_BYTES);
    assert_eq!(hex_digits(&whole), 2 * MAX_TRACE_HEX_BYTES);
    assert!(whole.starts_with("Kafka raw request: 4096 bytes, first 4096 hex: abab"));
    for len in [MAX_TRACE_HEX_BYTES + 1, 100 * MIB] {
        let cut = line(len);
        assert_eq!(
            hex_digits(&cut),
            2 * MAX_TRACE_HEX_BYTES,
            "a {len}-byte frame is dumped to its first 4096 bytes"
        );
        assert!(cut.starts_with(&format!("Kafka raw request: {len} bytes, first 4096 hex:")));
    }
}

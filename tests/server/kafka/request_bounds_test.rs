//! The broker's per-request bounds, each on both sides of its number:
//!
//! | bound | taken | refused |
//! |---|---|---|
//! | `MAX_PARTITIONS` (1024, inclusive) | partition 1024 | 1025 and -1: UNKNOWN_TOPIC_OR_PARTITION (3), handler not asked |
//! | `MAX_UNITS_PER_REQUEST` (64) | 64 partitions in one Produce, each asked | the 65th: UNKNOWN_SERVER_ERROR (-1), not asked |
//! | `MAX_RECORDS_PER_FETCH` (1000) | an answer of 1000 records, all sent | 1001: the first 1000 sent |
//! | `MIN_REQUEST_BYTES` (8) | an 8-byte ApiVersions v99 is answered UNSUPPORTED_VERSION | a 7-byte request: the connection is closed |
//! | `MAX_TRACE_HEX_BYTES` (4 KiB) | a 4 KiB frame is dumped whole | of 4 KiB + 1 (and of 100 MiB), the first 4 KiB |
//! | `MAX_REQUEST_BYTES` (100 MiB) | a Produce request of exactly 100 MiB is read whole and answered | a size prefix of 100 MiB + 1: the connection is closed before anything is read |
//! | `MAX_REQUEST_BYTES_EXCEPT_PRODUCE` (1 MiB) | a Metadata request of exactly 1 MiB is decoded and answered within 10 s | 1 MiB + 1: closed after its 8-byte fixed header, the body never read; a 100 MiB ApiVersions likewise |
//! | `MAX_PRODUCE_ELEMENTS` (8 192) | 1 topic and 8 191 partitions answered within 10 s; at v9, 8 192 topics, partitions and tagged fields across header and body | one element more, either way: the connection is closed |
//!
//! | `MAX_FETCH_PAYLOAD_BYTES` (4 MiB of keys and values) | an answer of exactly 4 MiB, sent whole | one byte more: the record that crosses it is not sent |
//!
//! The handler is a script; what it was asked is read from the access log. The payload test
//! parks the fetch for a person and answers it through `resolve_intercept`, which runs the
//! answer as a static rule. The payload bound is 4 MiB, half of a script's 8 MiB of stdout.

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
/// `resolve_intercept`. The answer runs as a static rule does, bounded by the shared JSON
/// budget, so two 2 MiB values fit in it with room to spare.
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

/// A Produce v3 request whose one partition carries `records`, as a hand-built message.
fn produce_v3_with_records(correlation_id: i32, records_len: usize) -> Vec<u8> {
    let mut req = Vec::new();
    req.extend(0i16.to_be_bytes()); // Produce
    req.extend(3i16.to_be_bytes());
    req.extend(correlation_id.to_be_bytes());
    req.extend((-1i16).to_be_bytes()); // client id: null
    req.extend((-1i16).to_be_bytes()); // transactional id: null
    req.extend(1i16.to_be_bytes()); // acks
    req.extend(5000i32.to_be_bytes());
    req.extend(1i32.to_be_bytes());
    req.extend(6i16.to_be_bytes());
    req.extend_from_slice(b"padded");
    req.extend(1i32.to_be_bytes());
    req.extend(0i32.to_be_bytes()); // partition 0
    req.extend((records_len as i32).to_be_bytes());
    req.resize(req.len() + records_len, 0);
    req
}

/// `MAX_REQUEST_BYTES` on both sides. Only Produce may be this large, so the request is a
/// Produce whose one partition's records fill it to exactly 100 MiB: the broker must read all
/// of it before it answers, so an answer proves the size was taken. (The records are zeros,
/// which the record screen refuses at once; what matters is that they were read.)
#[tokio::test]
async fn a_request_of_exactly_100_mib_is_read_and_one_byte_more_is_refused() {
    const MAX_REQUEST_BYTES: usize = 100 * MIB;
    let (state, id, port) = broker().await;

    let header_and_body = produce_v3_with_records(11, 0).len();
    let request = produce_v3_with_records(11, MAX_REQUEST_BYTES - header_and_body);
    assert_eq!(request.len(), MAX_REQUEST_BYTES);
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

/// The connection was closed: EOF, or a reset if the broker closed while the test was still
/// writing.
async fn closed(c: &mut TcpStream, what: &str) {
    let mut buf = [0u8; 16];
    match tokio::time::timeout(Duration::from_secs(10), c.read(&mut buf)).await {
        Ok(Ok(0)) | Ok(Err(_)) => {}
        Ok(Ok(n)) => panic!("{what}: the broker answered ({n} bytes) instead of closing"),
        Err(_) => panic!("{what}: the connection was held open instead of closed"),
    }
}

/// A Metadata v1 request of exactly `size` bytes: topics named by 8-byte names, the last one
/// lengthened to fill the request.
fn metadata_v1_of(size: usize, correlation_id: i32) -> Vec<u8> {
    let head = 2 + 2 + 4 + 2 + "netget-test".len() + 4;
    let per = 2 + 8;
    let count = (size - head) / per;
    let spare = size - head - count * per;
    let mut req = Vec::new();
    req.extend(3i16.to_be_bytes());
    req.extend(1i16.to_be_bytes());
    req.extend(correlation_id.to_be_bytes());
    req.extend(11i16.to_be_bytes());
    req.extend_from_slice(b"netget-test");
    req.extend((count as i32).to_be_bytes());
    for i in 0..count {
        let mut name = format!("t{i:07}");
        if i == count - 1 {
            name.push_str(&"x".repeat(spare));
        }
        req.extend((name.len() as i16).to_be_bytes());
        req.extend_from_slice(name.as_bytes());
    }
    assert_eq!(req.len(), size);
    req
}

/// `MAX_REQUEST_BYTES_EXCEPT_PRODUCE` on both sides, and the decode at it timed: a Metadata
/// request of exactly 1 MiB names ~105 000 topics and is decoded and answered in seconds; one
/// byte more is refused from its 8-byte fixed header, so the broker never reads (or allocates
/// for) the body. A non-Produce request at the 100 MiB transport cap is refused the same way.
#[tokio::test]
async fn a_request_other_than_produce_is_held_to_1_mib() {
    const MAX_REQUEST_BYTES_EXCEPT_PRODUCE: usize = MIB;
    let (state, id, port) = broker().await;

    let mut c = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let started = std::time::Instant::now();
    let body = exchange(
        &mut c,
        &metadata_v1_of(MAX_REQUEST_BYTES_EXCEPT_PRODUCE, 21),
    )
    .await;
    let took = started.elapsed();
    assert_eq!(
        &body[..4],
        &21i32.to_be_bytes(),
        "a 1 MiB Metadata request is answered"
    );
    assert!(
        took < Duration::from_secs(10),
        "decoding and answering a 1 MiB Metadata request took {took:?}"
    );

    let mut c = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let over = metadata_v1_of(MAX_REQUEST_BYTES_EXCEPT_PRODUCE + 1, 22);
    let mut frame = (over.len() as i32).to_be_bytes().to_vec();
    frame.extend_from_slice(&over[..8]);
    c.write_all(&frame).await.unwrap();
    closed(
        &mut c,
        "a 1 MiB + 1 Metadata request, its fixed header sent",
    )
    .await;

    let mut c = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let mut frame = ((100 * MIB) as i32).to_be_bytes().to_vec();
    frame.extend(18i16.to_be_bytes());
    frame.extend(3i16.to_be_bytes());
    frame.extend(23i32.to_be_bytes());
    c.write_all(&frame).await.unwrap();
    closed(
        &mut c,
        "a 100 MiB ApiVersions request, its fixed header sent",
    )
    .await;
    state.remove_server(id).await;
}

/// A Produce v3 naming one topic with `partitions` partitions, no records.
fn produce_v3_partitions(correlation_id: i32, partitions: usize) -> Vec<u8> {
    let mut req = Vec::new();
    req.extend(0i16.to_be_bytes());
    req.extend(3i16.to_be_bytes());
    req.extend(correlation_id.to_be_bytes());
    req.extend((-1i16).to_be_bytes());
    req.extend((-1i16).to_be_bytes());
    req.extend(1i16.to_be_bytes());
    req.extend(5000i32.to_be_bytes());
    req.extend(1i32.to_be_bytes());
    req.extend(4i16.to_be_bytes());
    req.extend_from_slice(b"wide");
    req.extend((partitions as i32).to_be_bytes());
    for i in 0..partitions {
        req.extend((i as i32).to_be_bytes());
        req.extend((-1i32).to_be_bytes());
    }
    req
}

/// A Produce v9 request with `header_tags` unknown tagged fields in its header and
/// `body_tags` in its body, around one topic with one partition and no records.
fn produce_v9_tagged(correlation_id: i32, header_tags: usize, body_tags: usize) -> Vec<u8> {
    use netget::server::kafka::kafka_protocol::messages::produce_request::{
        PartitionProduceData, TopicProduceData,
    };
    use netget::server::kafka::kafka_protocol::messages::ProduceRequest;
    let tags = |n: usize| {
        (0..n)
            .map(|t| (t as i32, bytes::Bytes::new()))
            .collect::<std::collections::BTreeMap<_, _>>()
    };
    let mut header = RequestHeader::default()
        .with_request_api_key(ApiKey::Produce as i16)
        .with_request_api_version(9)
        .with_correlation_id(correlation_id)
        .with_client_id(Some(StrBytes::from_static_str("netget-test")));
    header.unknown_tagged_fields = tags(header_tags);
    let mut body = ProduceRequest::default()
        .with_acks(1)
        .with_timeout_ms(5000)
        .with_topic_data(vec![TopicProduceData::default()
            .with_name(StrBytes::from_static_str("tagged").into())
            .with_partition_data(vec![PartitionProduceData::default()
                .with_index(0)
                .with_records(None)])]);
    body.unknown_tagged_fields = tags(body_tags);
    let mut out = Vec::new();
    header
        .encode(&mut out, ApiKey::Produce.request_header_version(9))
        .unwrap();
    body.encode(&mut out, 9).unwrap();
    out
}

/// `MAX_PRODUCE_ELEMENTS` on both sides, counted before decoding: partitions at v3, and tagged
/// fields split across the header and the body at v9. Each is answered at the bound, with the
/// decode timed, and closed one element past it.
#[tokio::test]
async fn a_produce_request_names_at_most_8192_topics_partitions_and_tagged_fields() {
    const MAX_PRODUCE_ELEMENTS: usize = 8192;
    let (state, id, port) = broker().await;

    // 1 topic + 8191 partitions.
    let mut c = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let started = std::time::Instant::now();
    let body = exchange(&mut c, &produce_v3_partitions(31, MAX_PRODUCE_ELEMENTS - 1)).await;
    let took = started.elapsed();
    assert_eq!(&body[..4], &31i32.to_be_bytes());
    let response = ProduceResponse::decode(&mut std::io::Cursor::new(&body[4..]), 3).unwrap();
    assert_eq!(
        response.responses[0].partition_responses.len(),
        MAX_PRODUCE_ELEMENTS - 1,
        "every partition of a request at the bound is answered"
    );
    assert!(
        took < Duration::from_secs(30),
        "a Produce at the element bound took {took:?}"
    );

    let mut c = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let mut frame = Vec::new();
    let over = produce_v3_partitions(32, MAX_PRODUCE_ELEMENTS);
    frame.extend((over.len() as i32).to_be_bytes());
    frame.extend_from_slice(&over);
    c.write_all(&frame).await.unwrap();
    closed(&mut c, "a Produce naming 8193 topics and partitions").await;

    // At v9: 1 topic + 1 partition + 4000 header tagged fields + 4190 body tagged fields.
    let header_tags = 4000;
    let body_tags = MAX_PRODUCE_ELEMENTS - 2 - header_tags;
    let mut c = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let body = exchange(&mut c, &produce_v9_tagged(33, header_tags, body_tags)).await;
    assert_eq!(
        &body[..4],
        &33i32.to_be_bytes(),
        "8192 elements at v9 are answered"
    );

    let mut c = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let over = produce_v9_tagged(34, header_tags, body_tags + 1);
    let mut frame = (over.len() as i32).to_be_bytes().to_vec();
    frame.extend_from_slice(&over);
    c.write_all(&frame).await.unwrap();
    closed(&mut c, "a Produce v9 with one tagged field past the bound").await;
    state.remove_server(id).await;
}

/// `produce_request_elements` must frame every Produce request the decoder accepts, or the
/// broker closes on a valid request. The codec reads an unsigned varint as at most five bytes
/// and stops there even when the fifth says more follow; the walker refused that and the fuzz
/// target found it. Here a v9 request whose one body tagged field has such a five-byte tag
/// decodes, and the walker must count it: 1 topic, 1 partition, 1 tagged field.
#[test]
fn the_produce_element_walker_frames_a_five_byte_varint_as_the_decoder_does() {
    use netget::server::kafka::kafka_protocol::messages::ProduceRequest;
    let mut req = Vec::new();
    req.extend(0i16.to_be_bytes());
    req.extend(9i16.to_be_bytes());
    req.extend(7i32.to_be_bytes());
    req.extend(4i16.to_be_bytes());
    req.extend_from_slice(b"fuzz");
    req.push(0); // header: no tagged fields
    let body_at = req.len();
    req.push(0); // transactional id: null
    req.extend(1i16.to_be_bytes());
    req.extend(30_000i32.to_be_bytes());
    req.push(2); // one topic
    req.push(7);
    req.extend_from_slice(b"orders");
    req.push(2); // one partition
    req.extend(0i32.to_be_bytes());
    req.push(0); // records: null
    req.push(0); // partition: no tagged fields
    req.push(0); // topic: no tagged fields
    req.push(1); // one request tagged field ...
    req.extend_from_slice(&[0xff, 0xff, 0xff, 0xff, 0xdf]); // ... whose tag runs five bytes
    req.push(0); // size 0

    let decoded = ProduceRequest::decode(&mut std::io::Cursor::new(&req[body_at..]), 9)
        .expect("the codec decodes the five-byte tag");
    assert_eq!(decoded.unknown_tagged_fields.len(), 1);
    assert_eq!(
        netget::server::kafka::produce_request_elements(&req, usize::MAX),
        Some(3),
        "the walker must frame what the decoder frames"
    );
}

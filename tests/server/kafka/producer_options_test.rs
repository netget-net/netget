//! What a real producer can ask for beyond a plain acknowledged batch, driven by two independent
//! clients — **kcat** (librdkafka) and Apache Kafka's **Java client** — with the bytes they
//! put on the wire read back from a recording relay:
//!
//! - **Compressed batches**, in each of the four codecs. The relay shows the client's Produce
//!   request carrying a batch with that codec in its attributes, and the handler is shown the
//!   record's value inflated. The two clients do not frame snappy the same way: librdkafka
//!   writes one raw snappy block, the Java client snappy-java's stream format (a header and
//!   length-prefixed blocks), and a broker has to read both.
//! - **`acks=0`**: the handler is asked as usual (with `acks` 0), and the broker writes no
//!   response — no frame with the request's correlation id crosses the relay towards the
//!   client.
//!
//! The clients reach the broker through the relay for every connection, not only the first:
//! the handler's Metadata answer names the relay as the broker. `kcat` must be on `PATH` and
//! `NETGET_KAFKA_PEERS` must hold the Java client and Kafka's own `libs/` (snappy-java,
//! lz4-java and zstd-jni ship there); `tests/server/kafka/install_peers.py` installs both.
//! Nothing skips.

use std::process::Stdio;
use std::time::Duration;

use netget::server::kafka::kafka_protocol::messages::{ApiKey, ProduceRequest, RequestHeader};
use netget::server::kafka::kafka_protocol::protocol::Decodable;
use serde_json::{json, Value};

use super::support::{asked, broker, script};

const TOPIC: &str = "orders";
/// (the name both clients use, the codec id in a v2 batch's attributes)
const CODECS: [(&str, i16); 4] = [("gzip", 1), ("snappy", 2), ("lz4", 3), ("zstd", 4)];

/// Compressible, and short enough to be described to the handler whole.
fn value(tag: &str) -> String {
    format!("{tag}-{}", "a".repeat(600))
}

/// Answers Metadata naming the relay (whose port it reads from `port_file`) as the broker, and
/// acknowledges every produce at offset 0.
fn handler(port_file: &std::path::Path) -> Value {
    script(&format!(
        r#"import json,sys
i=json.load(sys.stdin); t=i['event_type_id']; e=i['event']
a=[]
if t=='kafka_metadata_request':
  port=int(open({port_file:?}).read())
  a=[{{'type':'metadata_response','brokers':[{{'id':0,'host':'127.0.0.1','port':port}}],
      'topics':[{{'name':n,'partitions':[{{'partition':0}}]}} for n in (e['requested_topics'] or ['{TOPIC}'])]}}]
elif t=='kafka_produce_request':
  a=[{{'type':'produce_response','topic':e['topic'],'partition':e['partition'],'offset':0}}]
print(json.dumps({{'actions':a}}))"#,
        port_file = port_file.display().to_string(),
    ))
}

type Streams = std::sync::Arc<std::sync::Mutex<Vec<crate::helpers::recording_relay::Recording>>>;

struct Relayed {
    state: netget::state::app_state::AppState,
    id: netget::state::ServerId,
    relay: std::net::SocketAddr,
    streams: Streams,
    dir: tempfile::TempDir,
}

async fn relayed_broker() -> Relayed {
    let dir = tempfile::tempdir().expect("temp dir");
    let port_file = dir.path().join("relay-port");
    let (state, id, port) = broker(vec![handler(&port_file)], json!({})).await;
    let (relay, streams) =
        crate::helpers::recording_relay::tcp_relay(format!("127.0.0.1:{port}").parse().unwrap())
            .await;
    std::fs::write(&port_file, relay.port().to_string()).unwrap();
    Relayed {
        state,
        id,
        relay,
        streams,
        dir,
    }
}

async fn run(mut command: tokio::process::Command, what: &str) -> String {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let out = tokio::time::timeout(Duration::from_secs(120), command.output())
        .await
        .unwrap_or_else(|_| panic!("{what} did not finish within 120s"))
        .unwrap_or_else(|e| {
            panic!(
                "{what} could not run ({e}). The producer evidence needs it; install it rather \
                 than skipping"
            )
        });
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    println!("[{what}] status={} stdout:\n{stdout}", out.status);
    if !stderr.trim().is_empty() {
        println!("[{what}] stderr:\n{stderr}");
    }
    assert!(
        out.status.success(),
        "{what} failed:\nstdout: {stdout}\nstderr: {stderr}"
    );
    stdout
}

fn kcat(relayed: &Relayed, codec: &str, acks: &str, value: &str) -> tokio::process::Command {
    // kcat sends each file named on its command line as one message.
    let file = relayed.dir.path().join(format!("kcat-{codec}-{acks}"));
    std::fs::write(&file, value).unwrap();
    let mut c = tokio::process::Command::new("kcat");
    c.args([
        "-P",
        "-b",
        &relayed.relay.to_string(),
        "-t",
        TOPIC,
        "-p",
        "0",
        "-z",
        codec,
        "-X",
        &format!("acks={acks}"),
        "-X",
        "message.timeout.ms=20000",
    ]);
    c.arg(file);
    c
}

fn java(relayed: &Relayed, codec: &str, acks: &str, value: &str) -> tokio::process::Command {
    let peers = std::path::PathBuf::from(std::env::var("NETGET_KAFKA_PEERS").expect(
        "NETGET_KAFKA_PEERS is required: run python3 tests/server/kafka/install_peers.py <dir> \
         and export what it prints. Skipping would leave the compressed-batch and acks=0 \
         evidence resting on one client.",
    ));
    let libs = peers.join("kafka_2.13-3.9.1").join("libs");
    let classpath = [
        peers.join("kafka-clients-3.9.1.jar"),
        peers.join("slf4j-api-1.7.36.jar"),
        libs.join("snappy-java-1.1.10.5.jar"),
        libs.join("lz4-java-1.8.0.jar"),
        libs.join("zstd-jni-1.5.6-4.jar"),
    ];
    for jar in &classpath {
        assert!(
            jar.is_file(),
            "{} is missing; tests/server/kafka/install_peers.py installs it",
            jar.display()
        );
    }
    let classpath: Vec<String> = classpath.iter().map(|j| j.display().to_string()).collect();
    let mut c = tokio::process::Command::new("java");
    c.args([
        "-cp",
        &classpath.join(":"),
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/server/kafka/peer/JavaPeer.java"
        ),
        &relayed.relay.to_string(),
        TOPIC,
        "produce",
        codec,
        acks,
        value,
    ]);
    c
}

/// One Produce request a client put on the wire.
#[derive(Debug)]
struct Produced {
    correlation_id: i32,
    acks: i16,
    /// The codec in the first batch's attributes.
    codec: i16,
    /// Whether a frame with this correlation id came back on the same connection.
    answered: bool,
    /// Whether the batch's payload opens with snappy-java's stream header.
    snappy_stream: bool,
}

/// Size-prefixed frames out of one direction of a recorded connection.
fn frames(chunks: &[(bool, Vec<u8>)], to_server: bool) -> Vec<Vec<u8>> {
    let bytes: Vec<u8> = chunks
        .iter()
        .filter(|(dir, _)| *dir == to_server)
        .flat_map(|(_, b)| b.iter().copied())
        .collect();
    let mut out = Vec::new();
    let mut at = 0;
    while at + 4 <= bytes.len() {
        let len =
            i32::from_be_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]) as usize;
        if at + 4 + len > bytes.len() {
            break;
        }
        out.push(bytes[at + 4..at + 4 + len].to_vec());
        at += 4 + len;
    }
    out
}

/// Every Produce request that crossed the relay, decoded with `kafka-protocol`'s codecs.
fn produced(relayed: &Relayed) -> Vec<Produced> {
    let mut out = Vec::new();
    for chunks in crate::helpers::recording_relay::recorded(&relayed.streams) {
        let answered: Vec<i32> = frames(&chunks, false)
            .iter()
            .filter(|f| f.len() >= 4)
            .map(|f| i32::from_be_bytes([f[0], f[1], f[2], f[3]]))
            .collect();
        for frame in frames(&chunks, true) {
            if frame.len() < 8 || i16::from_be_bytes([frame[0], frame[1]]) != ApiKey::Produce as i16
            {
                continue;
            }
            let version = i16::from_be_bytes([frame[2], frame[3]]);
            let mut cursor = std::io::Cursor::new(frame.as_slice());
            let header =
                RequestHeader::decode(&mut cursor, ApiKey::Produce.request_header_version(version))
                    .expect("the client's Produce header decodes");
            let request = ProduceRequest::decode(&mut cursor, version)
                .expect("the client's Produce request decodes");
            let records = request.topic_data[0].partition_data[0]
                .records
                .clone()
                .expect("a Produce request carries records");
            assert_eq!(records[16], 2, "both clients write v2 record batches");
            out.push(Produced {
                correlation_id: header.correlation_id,
                acks: request.acks,
                codec: i16::from_be_bytes([records[21], records[22]]) & 0x07,
                // A v2 batch header is 61 bytes; the (compressed) records follow it.
                snappy_stream: records[61..].starts_with(b"\x82SNAPPY\0"),
                answered: answered.contains(&header.correlation_id),
            });
        }
    }
    out
}

/// The produce event that carried `value`, as the handler was shown it.
async fn event_with(relayed: &Relayed, value: &str) -> Value {
    asked(&relayed.state, relayed.id, "kafka_produce_request")
        .await
        .into_iter()
        .find(|e| e["records"][0]["value"] == value)
        .unwrap_or_else(|| panic!("the handler was never shown a record with the value {value}"))
}

async fn compressed_batches_from(client: &str) {
    let relayed = relayed_broker().await;
    for (codec, id) in CODECS {
        let value = value(&format!("{client}-{codec}"));
        let command = match client {
            "kcat" => kcat(&relayed, codec, "1", &value),
            _ => java(&relayed, codec, "1", &value),
        };
        let stdout = run(command, &format!("{client} producing {codec}")).await;
        if client == "java" {
            assert!(
                stdout.contains(&format!("PRODUCED compression={codec} acks=1 offset=0")),
                "the Java client must be told its {codec} batch landed at offset 0: {stdout}"
            );
        }
        let event = event_with(&relayed, &value).await;
        assert_eq!(event["record_count"], 1, "{client} {codec}: {event}");
        assert_eq!(event["acks"], 1, "{client} {codec}: {event}");
        let on_the_wire = produced(&relayed);
        let batch = on_the_wire
            .iter()
            .find(|p| p.codec == id && p.answered)
            .unwrap_or_else(|| {
                panic!(
                    "{client}: no answered Produce request carried a {codec} batch (codec \
                     {id}); what crossed the relay: {on_the_wire:?}"
                )
            });
        if codec == "snappy" {
            println!("[{client}] snappy stream framing: {}", batch.snappy_stream);
            if client == "java" {
                assert!(
                    batch.snappy_stream,
                    "the Java client frames snappy as snappy-java's stream format, which is \
                     the form this test exists to put in front of the broker"
                );
            }
        }
    }
    relayed.state.remove_server(relayed.id).await;
}

#[tokio::test]
async fn kcat_produces_gzip_snappy_lz4_and_zstd_batches_the_handler_reads() {
    compressed_batches_from("kcat").await;
}

#[tokio::test]
async fn the_java_client_produces_gzip_snappy_lz4_and_zstd_batches_the_handler_reads() {
    compressed_batches_from("java").await;
}

async fn acks_zero_from(client: &str) {
    let relayed = relayed_broker().await;
    let value = value(&format!("{client}-acks0"));
    let command = match client {
        "kcat" => kcat(&relayed, "none", "0", &value),
        _ => java(&relayed, "none", "0", &value),
    };
    run(command, &format!("{client} producing with acks=0")).await;

    // Nothing answers an acks=0 produce, so the client can exit before the handler has run.
    let event = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let seen = asked(&relayed.state, relayed.id, "kafka_produce_request")
                .await
                .into_iter()
                .find(|e| e["records"][0]["value"] == value.as_str());
            if let Some(event) = seen {
                break event;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("the handler was never asked about {client}'s acks=0 record"));
    assert_eq!(event["acks"], 0, "{client}: {event}");

    let on_the_wire = produced(&relayed);
    let unacknowledged: Vec<&Produced> = on_the_wire.iter().filter(|p| p.acks == 0).collect();
    assert_eq!(
        unacknowledged.len(),
        1,
        "{client}: one acks=0 Produce request was expected on the wire: {on_the_wire:?}"
    );
    assert!(
        !unacknowledged[0].answered,
        "{client}: the broker wrote a response to an acks=0 Produce (correlation id {})",
        unacknowledged[0].correlation_id
    );
    relayed.state.remove_server(relayed.id).await;
}

#[tokio::test]
async fn kcats_acks_0_produce_reaches_the_handler_and_gets_no_response() {
    acks_zero_from("kcat").await;
}

#[tokio::test]
async fn the_java_clients_acks_0_produce_reaches_the_handler_and_gets_no_response() {
    acks_zero_from("java").await;
}

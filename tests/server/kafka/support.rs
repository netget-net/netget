//! Shared plumbing for the Kafka suites that talk to the broker with `kafka-protocol`'s
//! client-side codecs: start a model-free broker, send one request, read and decode its answer,
//! and read back what the handler was asked from the access log.
#![allow(dead_code)]

use std::time::Duration;

use netget::cli::management::ServerForm;
use netget::server::kafka::kafka_protocol::messages::{ApiKey, RequestHeader, ResponseHeader};
use netget::server::kafka::kafka_protocol::protocol::{Decodable, Encodable, StrBytes};
use netget::state::app_state::AppState;
use netget::state::{AccessLogOwner, ServerId};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

pub const IO_TIMEOUT: Duration = Duration::from_secs(30);

/// A model-free broker (an empty instruction really is model-free) answering through
/// `handlers`, started with `startup_params`.
pub async fn broker(handlers: Vec<Value>, startup_params: Value) -> (AppState, ServerId, u16) {
    let (state, id, port, _status) = broker_with_status(handlers, startup_params).await;
    (state, id, port)
}

/// Every line the broker wrote to its status stream (INFO and above), oldest first.
pub type StatusLines = std::sync::Arc<std::sync::Mutex<Vec<String>>>;

/// `broker`, also collecting the status stream.
pub async fn broker_with_status(
    handlers: Vec<Value>,
    startup_params: Value,
) -> (AppState, ServerId, u16, StatusLines) {
    let state = AppState::new_with_options(false, "http://127.0.0.1:1".to_string());
    state
        .set_llm_client(netget::llm::OllamaClient::new(
            "http://127.0.0.1:1".to_string(),
        ))
        .await;
    let (tx, mut rx) = mpsc::unbounded_channel::<String>();
    let lines: StatusLines = Default::default();
    let sink = lines.clone();
    tokio::spawn(async move {
        while let Some(line) = rx.recv().await {
            sink.lock().unwrap().push(line);
        }
    });
    let id = ServerForm {
        protocol: "kafka".to_string(),
        port: Some(0),
        host: Some("127.0.0.1".into()),
        instruction: Some(String::new()),
        startup_params: Some(startup_params),
        event_handlers: Some(handlers),
        ..Default::default()
    }
    .create(&state, tx)
    .await
    .expect("create kafka broker");
    let port = tokio::time::timeout(IO_TIMEOUT, async {
        loop {
            if let Some(a) = state.get_server(id).await.and_then(|s| s.local_addr) {
                break a.port();
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the Kafka broker never bound");
    (state, id, port, lines)
}

/// A python script handler for every event.
pub fn script(code: &str) -> Value {
    serde_json::json!({
        "event_pattern": "*",
        "handler": {"type": "script", "language": "python", "code": code}
    })
}

/// A request frame: size prefix, header at the version the API implies, body.
pub fn frame<B: Encodable>(
    api_key: ApiKey,
    version: i16,
    correlation_id: i32,
    body: &B,
) -> Vec<u8> {
    frame_from("netget-test", api_key, version, correlation_id, body)
}

/// `frame`, with the client id the request header carries.
pub fn frame_from<B: Encodable>(
    client_id: &str,
    api_key: ApiKey,
    version: i16,
    correlation_id: i32,
    body: &B,
) -> Vec<u8> {
    let mut buf = Vec::new();
    RequestHeader::default()
        .with_request_api_key(api_key as i16)
        .with_request_api_version(version)
        .with_correlation_id(correlation_id)
        .with_client_id(Some(StrBytes::from_string(client_id.to_string())))
        .encode(&mut buf, api_key.request_header_version(version))
        .expect("request header encodes");
    body.encode(&mut buf, version)
        .expect("request body encodes");
    let mut out = (buf.len() as i32).to_be_bytes().to_vec();
    out.extend_from_slice(&buf);
    out
}

/// One response frame's body (size prefix stripped), or `None` on EOF.
pub async fn read_frame(stream: &mut TcpStream) -> Option<Vec<u8>> {
    let mut len = [0u8; 4];
    match tokio::time::timeout(IO_TIMEOUT, stream.read_exact(&mut len)).await {
        Ok(Ok(_)) => {}
        Ok(Err(_)) => return None,
        Err(_) => panic!("no response within {IO_TIMEOUT:?}"),
    }
    let n = i32::from_be_bytes(len);
    assert!(n >= 4, "implausible response size {n}");
    let mut body = vec![0u8; n as usize];
    tokio::time::timeout(IO_TIMEOUT, stream.read_exact(&mut body))
        .await
        .expect("response body within the timeout")
        .expect("read response body");
    Some(body)
}

/// A connection that can send a request and decode its response, optionally checking every
/// frame with the pcap oracle.
pub struct Conn {
    pub stream: TcpStream,
    next_id: i32,
    oracle: bool,
    client_id: String,
}

impl Conn {
    pub async fn open(port: u16) -> Self {
        Self {
            stream: TcpStream::connect(("127.0.0.1", port))
                .await
                .expect("connect to the broker"),
            next_id: 1,
            oracle: false,
            client_id: "netget-test".to_string(),
        }
    }

    /// Every exchange is also handed to tshark's Kafka dissector.
    pub fn with_oracle(mut self) -> Self {
        self.oracle = true;
        self
    }

    /// Every request names `client_id` in its header.
    pub fn as_client(mut self, client_id: &str) -> Self {
        self.client_id = client_id.to_string();
        self
    }

    pub async fn call<B: Encodable, R: Decodable>(
        &mut self,
        api_key: ApiKey,
        version: i16,
        body: &B,
    ) -> R {
        let correlation_id = self.next_id;
        self.next_id += 1;
        let request = frame_from(&self.client_id, api_key, version, correlation_id, body);
        self.stream
            .write_all(&request)
            .await
            .expect("write request");
        let response = read_frame(&mut self.stream).await.unwrap_or_else(|| {
            panic!("the broker closed instead of answering {api_key:?} v{version}")
        });
        if self.oracle {
            let mut framed = (response.len() as u32).to_be_bytes().to_vec();
            framed.extend_from_slice(&response);
            crate::helpers::pcap_oracle::PcapOracle::tcp("kafka")
                // The dissector's own version table is older than the broker's ApiVersions
                // answer; that warning is about the dissector, not these bytes.
                .allow_expert_containing(" version. Supports v0-")
                .to_server(&request)
                .from_server(&framed)
                .assert_clean();
        }
        let mut cursor = std::io::Cursor::new(response.as_slice());
        let header = ResponseHeader::decode(&mut cursor, api_key.response_header_version(version))
            .expect("response header decodes");
        assert_eq!(
            header.correlation_id, correlation_id,
            "{api_key:?} v{version}: correlation id not echoed"
        );
        let decoded = R::decode(&mut cursor, version)
            .unwrap_or_else(|e| panic!("{api_key:?} v{version} response does not decode: {e}"));
        assert_eq!(
            cursor.position() as usize,
            response.len(),
            "{api_key:?} v{version}: bytes left over after the response body"
        );
        decoded
    }
}

/// The `request` objects of every `event_type` the handler was asked, oldest first.
pub async fn asked(state: &AppState, id: ServerId, event_type: &str) -> Vec<Value> {
    let mut out: Vec<Value> = state
        .list_access_logs_for(Some(AccessLogOwner::Server(id.as_u32())), None)
        .await
        .iter()
        .map(|e| serde_json::to_value(e).unwrap())
        .filter(|v| v["event_type"] == event_type)
        .map(|v| v["request"].clone())
        .collect();
    // The access log is newest first.
    out.reverse();
    out
}

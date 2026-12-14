//! NetGet's own observability: the per-instance counters (`netget::state::metrics`), the
//! Prometheus endpoint `--metrics-port` serves (`netget::cli::observability`), the opt-in
//! `--access-log-file` (`netget::state::access_log_file`), and the connect hint `start_server`
//! and `server_status` give (`netget::protocol::connect_hint`).
//!
//! Run with:
//!   ./cargo-isolated.sh test --no-default-features --features mcp-stdio,sqlite \
//!       --test inprocess -- metrics_and_access_log_file_test:: --test-threads=32

use std::path::Path;
use std::time::Duration;

use netget::state::access_log_file::AccessLogFile;
use netget::state::app_state::{AccessLogOwner, AppState};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Wait (bounded) until `f` holds.
async fn wait_until<F, Fut>(what: &str, mut f: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    for _ in 0..400 {
        if f().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("timed out waiting for {what}");
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

// ---------------------------------------------------------------------------------------
// --access-log-file
// ---------------------------------------------------------------------------------------

/// Every entry reaches the file as one JSON line, and no credential does: a password, a
/// nested Authorization header and an api_key in the response are written as `<redacted>`.
/// The control is the in-memory entry, which still holds the secrets — so the redaction is
/// the file's, not an accident of what was recorded.
#[tokio::test]
async fn the_access_log_file_has_every_entry_and_no_secret() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("logs").join("access.jsonl");
    let state = AppState::new();
    state
        .set_access_log_file(AccessLogFile::open(&path, 1024 * 1024, 2).unwrap())
        .unwrap();

    let id = state
        .record_access_log(
            AccessLogOwner::Server(7),
            "HTTP",
            Some(3),
            "http_request",
            serde_json::json!({
                "method": "POST",
                "path": "/login",
                "password": "hunter2-SECRET-VALUE",
                "headers": {"Authorization": "Bearer TOKEN-SECRET-VALUE", "Accept": "*/*"},
            }),
            vec![serde_json::json!({
                "type": "send_http_response",
                "status": 200,
                "body": "ok",
                "api_key": "APIKEY-SECRET-VALUE",
            })],
        )
        .await;
    state
        .record_access_log(
            AccessLogOwner::Client(9),
            "Redis",
            None,
            "redis_response",
            serde_json::json!({"reply": "PONG"}),
            vec![],
        )
        .await;

    wait_until("two lines in the access-log file", || {
        let path = path.clone();
        async move { read(&path).lines().count() >= 2 }
    })
    .await;
    let text = read(&path);
    for secret in [
        "hunter2-SECRET-VALUE",
        "TOKEN-SECRET-VALUE",
        "APIKEY-SECRET-VALUE",
    ] {
        assert!(!text.contains(secret), "{secret} reached the file:\n{text}");
    }
    let lines: Vec<serde_json::Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).expect("each line is one JSON value"))
        .collect();
    assert_eq!(lines.len(), 2, "{text}");
    let first = &lines[0];
    assert_eq!(first["id"], id);
    assert_eq!(first["server_id"], 7);
    assert_eq!(first["protocol"], "HTTP");
    assert_eq!(first["event_type"], "http_request");
    assert_eq!(first["request"]["password"], "<redacted>");
    assert_eq!(first["request"]["headers"]["Authorization"], "<redacted>");
    assert_eq!(
        first["request"]["headers"]["Accept"], "*/*",
        "the rest is kept"
    );
    assert_eq!(first["response"][0]["api_key"], "<redacted>");
    assert_eq!(first["response"][0]["status"], 200);
    assert_eq!(lines[1]["client_id"], 9);

    // Control: the in-memory log still has the secrets, so the file did the redacting.
    let kept = state.get_access_log(id).await.unwrap();
    assert_eq!(kept.request["password"], "hunter2-SECRET-VALUE");
}

/// Past `max_bytes` the file rotates to `.1` and `.2`, the oldest beyond `keep` is deleted, no
/// file grows past the cap, and the newest entry is in the live file.
#[tokio::test]
async fn the_access_log_file_rotates_at_its_size_cap_and_keeps_only_keep_copies() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("access.jsonl");
    let max = 400u64;
    let state = AppState::new();
    state
        .set_access_log_file(AccessLogFile::open(&path, max, 2).unwrap())
        .unwrap();
    let mut last = 0;
    for n in 0..20 {
        last = state
            .record_access_log(
                AccessLogOwner::Server(1),
                "TCP",
                Some(1),
                "tcp_data_received",
                serde_json::json!({"data": format!("line number {n:03} padded to a size")}),
                vec![serde_json::json!({"type": "send_tcp_data", "data": "ok"})],
            )
            .await;
    }
    let marker = format!("\"id\":{last},");
    wait_until("the newest entry in the live file", || {
        let (path, marker) = (path.clone(), marker.clone());
        async move { read(&path).contains(&marker) }
    })
    .await;
    let rotated = |n: usize| {
        let mut name = path.as_os_str().to_owned();
        name.push(format!(".{n}"));
        std::path::PathBuf::from(name)
    };
    assert!(rotated(1).exists(), "rotated once");
    assert!(rotated(2).exists(), "rotated twice");
    assert!(!rotated(3).exists(), "keep = 2: no third copy");
    for file in [path.clone(), rotated(1), rotated(2)] {
        let size = std::fs::metadata(&file).unwrap().len();
        assert!(
            size <= max,
            "{} is {size} bytes, over {max}",
            file.display()
        );
        assert!(size > 0, "{} is empty", file.display());
    }
    // The rotated copies hold older entries than the live file.
    let first_id = |p: &Path| -> u64 {
        let line = read(p).lines().next().unwrap().to_string();
        serde_json::from_str::<serde_json::Value>(&line).unwrap()["id"]
            .as_u64()
            .unwrap()
    };
    assert!(first_id(&rotated(2)) < first_id(&rotated(1)));
    assert!(first_id(&rotated(1)) < first_id(&path));
}

// ---------------------------------------------------------------------------------------
// The metrics endpoint
// ---------------------------------------------------------------------------------------

async fn http(addr: std::net::SocketAddr, request: &[u8]) -> String {
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    stream.write_all(request).await.unwrap();
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut out))
        .await
        .expect("the endpoint answers and closes")
        .unwrap();
    String::from_utf8_lossy(&out).into_owned()
}

/// `GET /metrics` answers Prometheus text with every family declared and the counters an
/// instance has; any other path is 404, any other method 405; a request head one byte past
/// the cap is refused with 431 while one exactly at the cap is still answered.
#[tokio::test]
async fn the_metrics_endpoint_serves_prometheus_text_on_loopback() {
    let state = AppState::new();
    state.metrics.connection_opened(AccessLogOwner::Server(42));
    let addr = netget::cli::observability::serve_metrics(state.clone(), "127.0.0.1", 0)
        .await
        .unwrap();
    assert!(addr.ip().is_loopback());
    assert_eq!(state.metrics_endpoint(), Some(addr));

    let ok = http(addr, b"GET /metrics HTTP/1.1\r\nHost: x\r\n\r\n").await;
    assert!(ok.starts_with("HTTP/1.1 200 OK\r\n"), "{ok}");
    assert!(
        ok.contains("Content-Type: text/plain; version=0.0.4"),
        "{ok}"
    );
    for family in [
        "# TYPE netget_connections_total counter",
        "# TYPE netget_events_total counter",
        "# TYPE netget_rule_hits_total counter",
        "# TYPE netget_model_calls_total counter",
        "# TYPE netget_failed_events_total counter",
        "# TYPE netget_event_duration_seconds histogram",
        "# TYPE netget_model_call_duration_seconds histogram",
        "netget_access_log_file_dropped_lines_total 0",
    ] {
        assert!(ok.contains(family), "{family} missing:\n{ok}");
    }

    let missing = http(addr, b"GET / HTTP/1.1\r\n\r\n").await;
    assert!(missing.starts_with("HTTP/1.1 404"), "{missing}");
    let post = http(addr, b"POST /metrics HTTP/1.1\r\n\r\n").await;
    assert!(post.starts_with("HTTP/1.1 405"), "{post}");

    let cap = netget::cli::observability::MAX_REQUEST_HEAD_BYTES;
    let head = |total: usize| {
        let start = b"GET /metrics HTTP/1.1\r\nX-Pad: ".to_vec();
        let end = b"\r\n\r\n";
        let mut request = start.clone();
        request.resize(total - end.len(), b'a');
        request.extend_from_slice(end);
        request
    };
    let at_cap = http(addr, &head(cap)).await;
    assert!(at_cap.starts_with("HTTP/1.1 200"), "{at_cap}");
    let over = http(addr, &head(cap + 1)).await;
    assert!(over.starts_with("HTTP/1.1 431"), "{over}");
}

/// The rendering escapes a label value that would otherwise end the label.
#[test]
fn prometheus_label_values_are_escaped() {
    let snapshot = netget::state::metrics::InstanceSnapshot {
        owner: AccessLogOwner::Server(1),
        protocol: "we\"ird\\name\nx".to_string(),
        live_connections: 0,
        bytes_received: 0,
        bytes_sent: 0,
        activity: Default::default(),
        metrics: Default::default(),
    };
    let text = netget::state::metrics::render_prometheus(&[snapshot], 0);
    assert!(
        text.contains("protocol=\"we\\\"ird\\\\name\\nx\""),
        "{text}"
    );
}

// ---------------------------------------------------------------------------------------
// Counters and the connect hint through MCP
// ---------------------------------------------------------------------------------------

#[cfg(feature = "mcp-stdio")]
mod mcp {
    use super::*;
    use clap::Parser;
    use netget::cli::Args;
    use netget::mcp_stdio::tools::NetGetMcpService;
    use netget::settings::Settings;
    use rmcp::model::{CallToolRequestParams, CallToolResult};
    use rmcp::{serve_client, RoleClient, ServiceExt};

    type Client = rmcp::service::RunningService<RoleClient, ()>;

    async fn connect(argv: &[&str]) -> (Client, AppState) {
        let args = Args::parse_from(argv);
        let service = NetGetMcpService::new(&args, Settings::default())
            .await
            .expect("service creation");
        let app_state = service.app_state();
        let (server_io, client_io) = tokio::io::duplex(256 * 1024);
        tokio::spawn(async move {
            if let Ok(server) = service.serve(server_io).await {
                let _ = server.waiting().await;
            }
        });
        (
            serve_client((), client_io).await.expect("client handshake"),
            app_state,
        )
    }

    async fn call(client: &Client, name: &'static str, args: serde_json::Value) -> String {
        let mut params = CallToolRequestParams::new(name);
        params.arguments = args.as_object().cloned();
        let result: CallToolResult = client.call_tool(params).await.expect("call tool");
        let text: String = result
            .content
            .iter()
            .filter_map(|c| c.as_text().map(|t| t.text.as_str()))
            .collect();
        assert_ne!(result.is_error, Some(true), "{name} failed: {text}");
        text
    }

    fn number_after(text: &str, marker: &str) -> u64 {
        let idx = text
            .find(marker)
            .unwrap_or_else(|| panic!("{marker:?} not in: {text}"));
        text[idx + marker.len()..]
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect::<String>()
            .parse()
            .unwrap()
    }

    /// A model-free TCP server answered by a static rule: `start_server` says how to reach
    /// it, and after one peer sends two lines, `server_status` and `get_metrics` count one
    /// connection, two static-rule hits, no model call and two answer times.
    #[tokio::test]
    async fn a_static_rule_server_counts_its_connection_hits_and_latency() {
        let (client, state) = connect(&["netget"]).await;
        let started = call(
            &client,
            "start_server",
            serde_json::json!({
                "protocol": "tcp",
                "port": 0,
                "event_handlers": [{"event_pattern": "*", "handler": {"type": "static",
                    "actions": [{"type": "send_tcp_data", "data": "pong\n"}]}}]
            }),
        )
        .await;
        let server_id = number_after(&started, "Server #") as u32;
        let port = number_after(&started, "listening on 127.0.0.1:");
        assert!(
            started.contains(&format!("Connect with: `nc 127.0.0.1 {port}`")),
            "{started}"
        );

        let mut peer = tokio::net::TcpStream::connect(("127.0.0.1", port as u16))
            .await
            .unwrap();
        let owner = AccessLogOwner::Server(server_id);
        for (n, line) in ["ping one\n", "ping two\n"].iter().enumerate() {
            peer.write_all(line.as_bytes()).await.unwrap();
            let want = n as u64 + 1;
            let state = state.clone();
            wait_until("the static rule to answer", move || {
                let state = state.clone();
                async move { state.metrics.get(owner).event_latency.count >= want }
            })
            .await;
        }

        let m = state.metrics.get(owner);
        assert_eq!(m.connections, 1, "{m:?}");
        assert_eq!(m.rule_hits.get("static"), Some(&2), "{m:?}");
        assert_eq!(m.model_calls, 0, "{m:?}");
        assert!(m.failures.is_empty(), "{m:?}");

        let status = call(
            &client,
            "server_status",
            serde_json::json!({"server_id": server_id}),
        )
        .await;
        assert!(
            status.contains(&format!("- **Connect with**: `nc 127.0.0.1 {port}`")),
            "{status}"
        );
        assert!(status.contains("### Metrics"), "{status}");
        assert!(status.contains("- **Connections accepted**: 1"), "{status}");
        assert!(
            status.contains("- **Answered by rules**: static 2"),
            "{status}"
        );

        let metrics = call(
            &client,
            "get_metrics",
            serde_json::json!({"server_id": server_id}),
        )
        .await;
        let labels = format!("kind=\"server\",id=\"{server_id}\",protocol=\"TCP\"");
        for line in [
            format!("netget_connections_total{{{labels}}} 1"),
            format!("netget_rule_hits_total{{{labels},handler=\"static\"}} 2"),
            format!("netget_model_calls_total{{{labels}}} 0"),
            format!("netget_event_duration_seconds_count{{{labels}}} 2"),
            format!("netget_events_total{{{labels},answered_by=\"rule\"}} 2"),
        ] {
            assert!(metrics.contains(&line), "{line} missing:\n{metrics}");
        }
        client.cancel().await.expect("shutdown");
    }

    /// With the model unreachable, an event the model must answer is one model call that
    /// failed and one failed event, counted under the category the peer was told
    /// (`unavailable`, not `overloaded`).
    #[tokio::test]
    async fn a_failed_model_call_is_counted_by_the_category_the_peer_was_told() {
        let (client, state) = connect(&[
            "netget",
            "--ollama-url",
            "http://127.0.0.1:1",
            "--model",
            "absent-model",
        ])
        .await;
        let started = call(
            &client,
            "start_server",
            serde_json::json!({"protocol": "tcp", "port": 0, "instruction": "echo"}),
        )
        .await;
        let server_id = number_after(&started, "Server #") as u32;
        let port = number_after(&started, "listening on 127.0.0.1:");
        let mut peer = tokio::net::TcpStream::connect(("127.0.0.1", port as u16))
            .await
            .unwrap();
        peer.write_all(b"hello\n").await.unwrap();
        let owner = AccessLogOwner::Server(server_id);
        {
            let state = state.clone();
            wait_until("the failed event", move || {
                let state = state.clone();
                async move { !state.metrics.get(owner).failures.is_empty() }
            })
            .await;
        }
        let m = state.metrics.get(owner);
        assert_eq!(m.failures.get("unavailable"), Some(&1), "{m:?}");
        assert_eq!(m.failures.get("overloaded"), None, "{m:?}");
        assert_eq!(m.model_calls, 1, "{m:?}");
        assert_eq!(m.model_call_failures, 1, "{m:?}");
        assert!(m.rule_hits.is_empty(), "{m:?}");
        client.cancel().await.expect("shutdown");
    }
}

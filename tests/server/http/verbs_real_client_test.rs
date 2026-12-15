//! Every verb this server implements, driven by `curl` (libcurl, C) and Python's `http.client`
//! (the standard library's own parser), with Wireshark's HTTP dissector reading every byte of
//! the cleartext sessions.
//!
//! `real_client_test.rs` shows both clients read a GET; this file is the rest of the surface the
//! server claims, each item driven by both clients unless the client cannot express it:
//!
//! | Verb / feature | curl | http.client |
//! |---|---|---|
//! | GET with a query, two requests on one kept-alive connection | ✓ | ✓ |
//! | HEAD (a `Content-Length` and no body, on a connection that is then reused) | ✓ | ✓ |
//! | POST with a body the answer depends on | ✓ | ✓ |
//! | POST with a `chunked` request body | ✓ | — |
//! | PUT answered `204` with no body, DELETE | ✓ | ✓ |
//! | `404` read as a status, not a page | ✓ | ✓ |
//! | TLS (`tls_enabled`, the generated certificate) | ✓ | ✓ |
//! | `Upgrade: h2c` — the upgrade request answered as HTTP/2 stream 1 | ✓ | — |
//!
//! Every cleartext session crosses `recording_relay` and is replayed into the pcap oracle with
//! `require_named("http")`: a `Content-Length` that disagrees with the body, a HEAD answered
//! with a body, or a header block a dissector cannot read is an Expert Info at Warn, which is
//! what the oracle fails on. The h2c session is checked by curl, which reports the HTTP version
//! it completed the request over.
//!
//! No model: a Python script handler answers every event. Both clients are required; a missing
//! one fails the test with the install line.

use std::time::Duration;

use netget::cli::management::ServerForm;
use netget::state::app_state::AppState;
use serde_json::{json, Value};
use tokio::process::Command;
use tokio::sync::mpsc;

use crate::helpers::recording_relay::{recorded, replay, tcp_relay};

const HANDLER: &str = r#"import json, sys
i = json.load(sys.stdin)
t = i["event_type_id"]
e = i["event"]
if t == "http_request":
    m, p = e["method"], e["path"]
    if p == "/missing":
        a = [{"type": "send_http_response", "status": 404, "body": "no such thing"}]
    elif m == "POST":
        a = [{"type": "send_http_response", "status": 201,
              "headers": {"content-type": "text/plain"}, "body": e["body"].upper()}]
    elif m == "PUT":
        a = [{"type": "send_http_response", "status": 204}]
    elif m == "DELETE":
        a = [{"type": "send_http_response", "status": 200, "body": "deleted " + p}]
    else:
        q = e.get("query_string")
        a = [{"type": "send_http_response", "status": 200,
              "headers": {"content-type": "text/plain"},
              "body": "hello " + p + ("?" + q if q else "")}]
elif t == "http2_request":
    a = [{"type": "send_http2_response", "status": 200, "body": "h2c-ok"}]
else:
    a = []
print(json.dumps({"actions": a}))"#;

fn require(program: &str, install: &str) {
    let found = std::process::Command::new("sh")
        .arg("-c")
        .arg(format!("command -v {program}"))
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    assert!(
        found,
        "{program} is not installed: this test drives the HTTP server with clients that are \
         not reqwest. {install}"
    );
}

async fn start(state: &AppState, startup_params: Option<Value>) -> u16 {
    let (tx, _rx) = mpsc::unbounded_channel();
    let id = ServerForm {
        protocol: "http".to_string(),
        port: Some(0),
        host: Some("127.0.0.1".to_string()),
        instruction: Some(String::new()),
        startup_params,
        event_handlers: Some(vec![json!({
            "event_pattern": "*",
            "handler": {"type": "script", "language": "python", "code": HANDLER}
        })]),
        ..Default::default()
    }
    .create(state, tx)
    .await
    .expect("create http server");
    for _ in 0..300 {
        if let Some(addr) = state.get_server(id).await.and_then(|s| s.local_addr) {
            return addr.port();
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    panic!("the HTTP server never bound a port");
}

async fn new_state() -> AppState {
    let state = AppState::new_with_options(false, "http://127.0.0.1:1".to_string());
    state
        .set_llm_client(netget::llm::OllamaClient::new(
            "http://127.0.0.1:1".to_string(),
        ))
        .await;
    state
}

/// Run a shell command line and return (exit code, stdout, stderr).
async fn sh(line: &str) -> (i32, String, String) {
    let out = tokio::time::timeout(
        Duration::from_secs(60),
        Command::new("sh")
            .arg("-c")
            .arg(line)
            .kill_on_drop(true)
            .output(),
    )
    .await
    .unwrap_or_else(|_| panic!("`{line}` did not finish in 60s"))
    .expect("run the client");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

async fn curl_ok(line: &str) -> String {
    let (code, out, err) = sh(line).await;
    assert_eq!(code, 0, "`{line}` failed:\n{out}\n{err}");
    out
}

/// The scenario for Python: one `HTTPConnection`, so every request after the first is on the
/// kept-alive connection the first opened. Prints one JSON object per response.
const PYTHON: &str = r#"
import http.client, json, ssl, sys
port, tls = int(sys.argv[1]), sys.argv[2] == "tls"
if tls:
    c = http.client.HTTPSConnection("127.0.0.1", port, timeout=30,
                                    context=ssl._create_unverified_context())
else:
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
out = []
for method, path, body in [("GET", "/hello?a=1", None), ("HEAD", "/hello", None),
                           ("POST", "/echo", "from python"), ("PUT", "/item", "x"),
                           ("DELETE", "/item", None), ("GET", "/missing", None),
                           ("GET", "/again", None)]:
    c.request(method, path, body=body)
    r = c.getresponse()
    out.append({"method": method, "status": r.status, "reason": r.reason,
                "length": r.getheader("Content-Length"), "body": r.read().decode()})
print(json.dumps(out))
"#;

async fn python(port: u16, tls: bool) -> Vec<Value> {
    let out = tokio::time::timeout(
        Duration::from_secs(60),
        Command::new("python3")
            .arg("-c")
            .arg(PYTHON)
            .arg(port.to_string())
            .arg(if tls { "tls" } else { "plain" })
            .kill_on_drop(true)
            .output(),
    )
    .await
    .expect("python finishes")
    .expect("run python3");
    assert!(
        out.status.success(),
        "python http.client failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("python prints its results as JSON")
}

fn assert_python_results(results: &[Value], scheme: &str) {
    let want = [
        ("GET", 200, "hello /hello?a=1"),
        ("HEAD", 200, ""),
        ("POST", 201, "FROM PYTHON"),
        ("PUT", 204, ""),
        ("DELETE", 200, "deleted /item"),
        ("GET", 404, "no such thing"),
        ("GET", 200, "hello /again"),
    ];
    assert_eq!(results.len(), want.len(), "{scheme}: {results:#?}");
    for (got, (method, status, body)) in results.iter().zip(want) {
        assert_eq!(got["method"], method);
        assert_eq!(got["status"], status, "{scheme} {method}: {got}");
        assert_eq!(got["body"], body, "{scheme} {method}: {got}");
        assert!(
            got["reason"].as_str().is_some_and(|r| !r.is_empty()),
            "{scheme} {method}: no reason phrase: {got}"
        );
    }
    // HEAD carries the length of the body a GET would have had, and no body: the connection
    // was reused for five more requests afterwards, which a stray body would have broken.
    assert_eq!(
        results[1]["length"], "12",
        "{scheme}: HEAD's Content-Length is the GET body's"
    );
}

#[tokio::test]
async fn curl_and_python_drive_every_verb_and_the_oracle_reads_every_session() {
    require(
        "curl",
        "curl ships with macOS; on Debian/Ubuntu install `curl`.",
    );
    require(
        "python3",
        "python3's standard library provides http.client.",
    );
    let state = new_state().await;
    let port = start(&state, None).await;
    let (relay, streams) = tcp_relay(format!("127.0.0.1:{port}").parse().unwrap()).await;
    let r = relay.port();

    // Two requests in one invocation: curl keeps the connection and reuses it.
    let out = curl_ok(&format!(
        "curl -sS --max-time 20 http://127.0.0.1:{r}/hello 'http://127.0.0.1:{r}/hello?x=1'"
    ))
    .await;
    assert_eq!(out, "hello /hellohello /hello?x=1");
    assert_eq!(
        recorded(&streams).len(),
        1,
        "curl's two requests crossed one kept-alive connection"
    );

    let out = curl_ok(&format!(
        "curl -sS --max-time 20 -I http://127.0.0.1:{r}/hello"
    ))
    .await;
    assert!(out.starts_with("HTTP/1.1 200"), "HEAD: {out}");
    assert!(
        out.to_ascii_lowercase().contains("content-length: 12"),
        "HEAD: {out}"
    );

    let out = curl_ok(&format!(
        "curl -sS --max-time 20 --data-binary abc -w '|%{{http_code}}' http://127.0.0.1:{r}/echo"
    ))
    .await;
    assert_eq!(out, "ABC|201");

    let out = curl_ok(&format!(
        "printf chunky | curl -sS --max-time 20 -H 'Transfer-Encoding: chunked' \
         --data-binary @- -w '|%{{http_code}}' http://127.0.0.1:{r}/echo"
    ))
    .await;
    assert_eq!(
        out, "CHUNKY|201",
        "a chunked request body reached the handler whole"
    );

    let out = curl_ok(&format!(
        "curl -sS --max-time 20 -X PUT -d x -w '%{{http_code}}' http://127.0.0.1:{r}/item"
    ))
    .await;
    assert_eq!(out, "204");
    let out = curl_ok(&format!(
        "curl -sS --max-time 20 -X DELETE http://127.0.0.1:{r}/item"
    ))
    .await;
    assert_eq!(out, "deleted /item");

    let (code, _, _) = sh(&format!(
        "curl -sS --fail --max-time 20 http://127.0.0.1:{r}/missing"
    ))
    .await;
    assert_eq!(code, 22, "curl --fail reads the 404 from the status line");

    let curl_sessions = recorded(&streams).len();
    let results = python(r, false).await;
    assert_python_results(&results, "http");
    assert_eq!(
        recorded(&streams).len(),
        curl_sessions + 1,
        "python's seven requests crossed one kept-alive connection"
    );

    // The h2c upgrade, straight to the server: the upgrade request is stream 1 and is answered
    // over HTTP/2.
    let out = curl_ok(&format!(
        "curl -sS --max-time 20 --http2 -w '|%{{http_version}}' http://127.0.0.1:{port}/h2c"
    ))
    .await;
    assert_eq!(
        out, "h2c-ok|2",
        "curl --http2 over http:// upgrades and must get its request answered as stream 1"
    );

    // Every cleartext session, read by Wireshark's HTTP dissector.
    let sessions = recorded(&streams);
    assert!(sessions.len() >= 8, "{} sessions recorded", sessions.len());
    for session in &sessions {
        replay(
            crate::helpers::pcap_oracle::PcapOracle::tcp("http").require_named("http"),
            session,
        )
        .assert_clean();
    }
}

#[tokio::test]
async fn curl_and_python_complete_requests_over_tls() {
    require(
        "curl",
        "curl ships with macOS; on Debian/Ubuntu install `curl`.",
    );
    require(
        "python3",
        "python3's standard library provides http.client and ssl.",
    );
    let state = new_state().await;
    let port = start(&state, Some(json!({"tls_enabled": true}))).await;

    // `-k`: the certificate is the one the server generated for itself.
    let out = curl_ok(&format!(
        "curl -sS -k --max-time 20 https://127.0.0.1:{port}/hello"
    ))
    .await;
    assert_eq!(out, "hello /hello");
    let out = curl_ok(&format!(
        "curl -sS -k --max-time 20 --data-binary tls -w '|%{{http_code}}' \
         https://127.0.0.1:{port}/echo"
    ))
    .await;
    assert_eq!(out, "TLS|201");

    let results = python(port, true).await;
    assert_python_results(&results, "https");
}

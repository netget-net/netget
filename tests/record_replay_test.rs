//! Record a real server and replay it: an `upstream` rule makes a NetGet server a recording
//! proxy in front of a real server of the same protocol, `export_rules` turns what the real
//! server said into static rules, and a NetGet server with those rules answers the same
//! requests the same way with the real server gone and no model.
//!
//! The real servers are third-party: `redis-server` and Python's `http.server`. Both are
//! required; the tests fail rather than skip without them.
//!
//! Every zero model calls here is preceded on the same mock by a control that makes a call.
//!
//! Run with:
//!   cargo test --no-default-features --features mcp-stdio,mcp-http,sqlite,terminal-snapshot \
//!     --test inprocess -- record_replay_test:: --test-threads=8

use crate::helpers;

use std::collections::BTreeMap;
use std::time::Duration;

use helpers::mock_builder::MockLlmBuilder;
use helpers::mock_ollama::MockOllamaServer;
use helpers::real_server::{InstallHint, RealServer};
use netget::cli::management::ServerForm;
use netget::client::redis::resp::{encode_command, read_reply, Reply};
use netget::events::handler::{EventHandler, HandlerOwner};
use netget::llm::rule_export::{self, Fallback};
use netget::state::app_state::AppState;
use netget::state::{AccessLogOwner, ServerId};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::sync::mpsc;

const REDIS_SERVER: InstallHint = InstallHint {
    brew: "valkey",
    apt: "redis-server",
};

const PYTHON: InstallHint = InstallHint {
    brew: "python",
    apt: "python3",
};

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

async fn state_for(mock: &MockOllamaServer) -> AppState {
    let state = AppState::new_with_options(false, mock.base_url());
    state
        .set_llm_client(netget::llm::OllamaClient::new(mock.base_url()))
        .await;
    state
}

async fn start(
    state: &AppState,
    form: ServerForm,
) -> (
    ServerId,
    std::net::SocketAddr,
    mpsc::UnboundedReceiver<String>,
) {
    let (tx, rx) = mpsc::unbounded_channel();
    let id = form.create(state, tx).await.expect("server starts");
    for _ in 0..300 {
        if let Some(addr) = state.get_server(id).await.and_then(|s| s.local_addr) {
            return (id, addr, rx);
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("server #{} never bound", id.as_u32());
}

fn form(protocol: &str, handlers: Vec<Value>) -> ServerForm {
    ServerForm {
        protocol: protocol.into(),
        port: Some(0),
        // No instruction: nothing here should need the model unless a test says so.
        instruction: Some(String::new()),
        event_handlers: Some(handlers),
        ..Default::default()
    }
}

fn upstream_rule(address: &str) -> Value {
    json!({"event_pattern": "*", "handler": {"type": "upstream", "address": address}})
}

async fn answered_by(state: &AppState, id: ServerId) -> Vec<String> {
    let mut entries = state
        .list_access_logs_for(Some(AccessLogOwner::Server(id.as_u32())), None)
        .await;
    entries.reverse();
    entries
        .into_iter()
        .map(|e| e.answered_by.unwrap_or_else(|| "-".to_string()))
        .collect()
}

/// A port nothing listens on.
fn closed_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

/// One Redis command on its own connection; the parsed reply.
async fn redis(addr: &str, args: &[&str]) -> Reply {
    let stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
    let (read, mut write) = tokio::io::split(stream);
    let args: Vec<Vec<u8>> = args.iter().map(|a| a.as_bytes().to_vec()).collect();
    write.write_all(&encode_command(&args)).await.unwrap();
    let mut reader = BufReader::new(read);
    tokio::time::timeout(Duration::from_secs(30), read_reply(&mut reader))
        .await
        .expect("a reply within 30s")
        .expect("a RESP reply")
        .expect("not EOF")
}

/// One HTTP/1.1 request on its own connection: (status, headers by lowercase name, body).
async fn http(addr: &str, method: &str, path: &str) -> (u16, BTreeMap<String, String>, String) {
    let mut stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nUser-Agent: record-replay-test/1\r\n\
         Accept: */*\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await.expect("write");
    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(30), stream.read_to_end(&mut raw))
        .await
        .expect("HTTP response within 30s")
        .expect("read");
    let text = String::from_utf8_lossy(&raw).to_string();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let mut lines = head.lines();
    let status = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("no status line in {text:?}"));
    let headers = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    (status, headers, body.to_string())
}

async fn redis_server() -> RealServer {
    RealServer::builder("redis-server", REDIS_SERVER)
        .args([
            "--port",
            "{port}",
            "--bind",
            "127.0.0.1",
            "--save",
            "",
            "--appendonly",
            "no",
            "--dir",
            "{dir}",
        ])
        .ready_when_log_matches("Ready to accept connections")
        .start()
        .await
        .expect("redis-server starts (install it: the test does not skip without it)")
}

async fn python_http_server() -> RealServer {
    RealServer::builder("python3", PYTHON)
        .args([
            "-m",
            "http.server",
            "{port}",
            "--bind",
            "127.0.0.1",
            "--directory",
            "{dir}",
        ])
        .config_file("hello.txt", "hello from python's http.server\n")
        .config_file("data.json", "{\"items\": [1, 2, 3]}")
        .start()
        .await
        .expect("python3 -m http.server starts")
}

// ---------------------------------------------------------------------------
// Redis
// ---------------------------------------------------------------------------

/// The commands recorded and replayed. The real server starts empty, so each one's answer is
/// fixed by the ones before it — and recorded once each, so every answer is a function of
/// its command.
const REDIS_SESSION: &[&[&str]] = &[
    &["PING"],
    &["SET", "greeting", "hello world"],
    &["GET", "greeting"],
    &["GET", "missing"],
    &["EXISTS", "greeting"],
    &["RPUSH", "list", "a", "b", "c"],
    &["LRANGE", "list", "0", "-1"],
    &["MGET", "greeting", "missing"],
    &["GET"],
];

/// Record a real `redis-server` through a NetGet proxy, export the recording, and replay it
/// with the real server stopped: every reply is the real server's, typed as it typed it, and
/// no model is asked. A command nothing recorded is refused with the protocol's own error;
/// with the model as the fallback instead, the same command reaches the model (the control).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn redis_server_recorded_through_an_upstream_rule_replays_without_it() {
    let mock = MockOllamaServer::start(
        MockLlmBuilder::new()
            .on_event("redis_command")
            .respond_with_actions(json!([{"type": "redis_error", "message": "ERR from the model"}]))
            .expect_calls(1)
            .and()
            .build(),
    )
    .await
    .unwrap();
    let state = state_for(&mock).await;
    let real = redis_server().await;

    let (proxy, proxy_addr, _log) =
        start(&state, form("redis", vec![upstream_rule(&real.addr())])).await;
    let proxy_addr = proxy_addr.to_string();
    let mut recorded = Vec::new();
    for command in REDIS_SESSION {
        recorded.push(redis(&proxy_addr, command).await);
    }
    // The proxy passed the real server's answers on, types and all.
    assert_eq!(recorded[0].reply_type, "simple_string");
    assert_eq!(recorded[0].value, json!("PONG"));
    assert_eq!(recorded[2].reply_type, "bulk_string");
    assert_eq!(recorded[2].value, json!("hello world"));
    assert_eq!(recorded[3].value, Value::Null);
    assert_eq!(recorded[4].value, json!(1));
    assert_eq!(recorded[6].value, json!(["a", "b", "c"]));
    assert_eq!(recorded[7].value, json!(["hello world", null]));
    assert_eq!(recorded[8].reply_type, "error");
    assert!(
        recorded[8].response.contains("wrong number of arguments"),
        "the real server's own error text: {:?}",
        recorded[8]
    );
    // The real server holds what the proxy sent it.
    assert_eq!(
        redis(&real.addr(), &["GET", "greeting"]).await.value,
        json!("hello world")
    );

    // A command whose meaning is the connection's state is refused, not forwarded.
    let select = redis(&proxy_addr, &["SELECT", "1"]).await;
    assert_eq!(select.reply_type, "error", "{select:?}");
    let by = answered_by(&state, proxy).await;
    assert_eq!(
        &by[..REDIS_SESSION.len()],
        vec!["upstream"; REDIS_SESSION.len()].as_slice(),
        "every forwarded command is recorded as the real server's answer: {by:?}"
    );
    assert_ne!(
        by.last().map(String::as_str),
        Some("upstream"),
        "SELECT: {by:?}"
    );

    let export = rule_export::export_rules(
        &state,
        AccessLogOwner::Server(proxy.as_u32()),
        Fallback::Fail,
    )
    .await
    .expect("export");
    assert_eq!(
        export.derived.from_upstream,
        REDIS_SESSION.len(),
        "{:#?}",
        export.derived
    );
    assert_eq!(
        export.derived.rules.len(),
        REDIS_SESSION.len(),
        "{:#?}",
        export.derived
    );
    assert_eq!(export.dropped_upstream_rules, 1);
    assert!(
        !Value::Array(export.event_handlers.clone())
            .to_string()
            .contains("\"upstream\""),
        "a replay never forwards: {:#}",
        Value::Array(export.event_handlers.clone())
    );
    let _ = state.remove_server(proxy).await;
    drop(real);

    let (replay, replay_addr, _log) =
        start(&state, form("redis", export.event_handlers.clone())).await;
    let replay_addr = replay_addr.to_string();
    for (command, expected) in REDIS_SESSION.iter().zip(&recorded) {
        assert_eq!(&redis(&replay_addr, command).await, expected, "{command:?}");
    }
    let unrecorded = redis(&replay_addr, &["GET", "never-recorded"]).await;
    assert_eq!(
        unrecorded.reply_type, "error",
        "fails closed: {unrecorded:?}"
    );
    assert_ne!(unrecorded.response, "(error) ERR from the model");
    assert_eq!(mock.call_count().await, 0, "the replay asks no model");
    let by = answered_by(&state, replay).await;
    assert!(
        by[..REDIS_SESSION.len()].iter().all(|b| b == "rule"),
        "{by:?}"
    );
    assert_eq!(by.last().map(String::as_str), Some("fault"), "{by:?}");
    let _ = state.remove_server(replay).await;

    // CONTROL: the same table with the model as the fallback sends the unrecorded command to
    // it, so the zero above is the fallback's doing, not an unreachable mock.
    let mut table: Vec<Value> = export.derived.rules.clone();
    table.retain(|rule| rule["event_pattern"] != "*");
    let (control, control_addr, _log) = start(
        &state,
        ServerForm {
            instruction: Some("Answer Redis commands.".into()),
            ..form("redis", table)
        },
    )
    .await;
    let control_addr = control_addr.to_string();
    assert_eq!(
        redis(&control_addr, &["GET", "greeting"]).await,
        recorded[2]
    );
    let from_model = redis(&control_addr, &["GET", "never-recorded"]).await;
    assert_eq!(from_model.response, "(error) ERR from the model");
    assert_eq!(mock.call_count().await, 1);
    let _ = state.remove_server(control).await;
    mock.verify_calls().await.unwrap();
}

// ---------------------------------------------------------------------------
// HTTP
// ---------------------------------------------------------------------------

/// Record Python's `http.server` through a NetGet proxy and replay it: status, body and
/// `Content-Type` as the real server sent them, the real server's `Date` not frozen into the
/// recording, and a path nothing recorded refused with the protocol's own 5xx.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn http_server_recorded_through_an_upstream_rule_replays_without_it() {
    let mock = MockOllamaServer::start(MockLlmBuilder::new().build())
        .await
        .unwrap();
    let state = state_for(&mock).await;
    let real = python_http_server().await;
    let paths = ["/hello.txt", "/data.json", "/missing.txt"];

    let mut direct = Vec::new();
    for path in paths {
        direct.push(http(&real.addr(), "GET", path).await);
    }
    assert_eq!(direct[0].0, 200);
    assert_eq!(direct[2].0, 404, "{:?}", direct[2]);

    let (proxy, proxy_addr, _log) =
        start(&state, form("http", vec![upstream_rule(&real.addr())])).await;
    let proxy_addr = proxy_addr.to_string();
    for (path, expected) in paths.iter().zip(&direct) {
        let (status, headers, body) = http(&proxy_addr, "GET", path).await;
        assert_eq!((status, &body), (expected.0, &expected.2), "{path}");
        assert_eq!(
            headers.get("content-type"),
            expected.1.get("content-type"),
            "{path}"
        );
        assert_eq!(headers.get("server"), expected.1.get("server"), "{path}");
    }
    assert_eq!(answered_by(&state, proxy).await, vec!["upstream"; 3]);

    let export = rule_export::export_rules(
        &state,
        AccessLogOwner::Server(proxy.as_u32()),
        Fallback::Fail,
    )
    .await
    .expect("export");
    assert_eq!(export.derived.rules.len(), 3, "{:#?}", export.derived);
    for rule in &export.derived.rules {
        let headers = rule["handler"]["actions"][0]["headers"]
            .as_object()
            .unwrap();
        assert!(
            !headers.keys().any(|k| k.eq_ignore_ascii_case("date")
                || k.eq_ignore_ascii_case("content-length")),
            "per-exchange headers are not recorded: {rule:#}"
        );
    }
    let _ = state.remove_server(proxy).await;
    drop(real);

    let (replay, replay_addr, _log) =
        start(&state, form("http", export.event_handlers.clone())).await;
    let replay_addr = replay_addr.to_string();
    for (path, expected) in paths.iter().zip(&direct) {
        let (status, headers, body) = http(&replay_addr, "GET", path).await;
        assert_eq!((status, &body), (expected.0, &expected.2), "{path}");
        assert_eq!(
            headers.get("content-type"),
            expected.1.get("content-type"),
            "{path}"
        );
        assert_eq!(
            headers.get("last-modified"),
            expected.1.get("last-modified"),
            "{path}"
        );
    }
    let (status, _, _) = http(&replay_addr, "GET", "/never-recorded").await;
    assert!(
        status >= 500,
        "an unrecorded path fails closed, got {status}"
    );
    assert_eq!(mock.call_count().await, 0, "no model anywhere");
    let _ = state.remove_server(replay).await;
}

/// An upstream nobody answers on is an outage, not an answer: the peer gets the protocol's
/// fail-closed reply, the log says `decision=fail_closed_upstream`, and nothing is recorded as
/// the real server's answer, so nothing of it can be exported.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unreachable_upstream_fails_closed_and_records_nothing() {
    let mock = MockOllamaServer::start(MockLlmBuilder::new().build())
        .await
        .unwrap();
    let state = state_for(&mock).await;
    let dead = format!("127.0.0.1:{}", closed_port());
    let (id, addr, _log) = start(&state, form("http", vec![upstream_rule(&dead)])).await;
    let (status, _, body) = http(&addr.to_string(), "GET", "/").await;
    assert!(status >= 500, "got {status} {body:?}");
    assert!(
        !body.contains("127.0.0.1"),
        "the peer gets a category, not the error: {body:?}"
    );
    let by = answered_by(&state, id).await;
    assert_eq!(by.len(), 1);
    assert_ne!(by[0], "upstream");
    let export =
        rule_export::export_rules(&state, AccessLogOwner::Server(id.as_u32()), Fallback::Fail)
            .await
            .unwrap();
    assert_eq!(export.derived.recorded_answers, 0);
    assert!(export.derived.rules.is_empty());
    assert_eq!(
        mock.call_count().await,
        0,
        "an outage is not handed to the model"
    );
    let _ = state.remove_server(id).await;
}

/// An upstream rule is accepted only where it can forward: a server whose protocol translates
/// the real server's answers, naming an event it forwards. Anywhere else it is refused when
/// the rules are parsed, naming the reason.
#[test]
fn upstream_rules_are_refused_where_they_cannot_forward() {
    let rule = |pattern: &str, address: &str| {
        vec![json!({"event_pattern": pattern, "handler": {"type": "upstream", "address": address}})]
    };
    let parse = |rules: Vec<Value>, owner: HandlerOwner<'_>| {
        EventHandler::parse_event_handlers_for(rules, owner)
            .map(|_| ())
            .map_err(|e| e.to_string())
    };

    assert_eq!(
        parse(rule("*", "127.0.0.1:6379"), HandlerOwner::Server("redis")),
        Ok(())
    );
    assert_eq!(
        parse(
            rule("http_request", "127.0.0.1:80"),
            HandlerOwner::Server("http")
        ),
        Ok(())
    );
    assert_eq!(
        parse(
            rule("*", "http://127.0.0.1:8080"),
            HandlerOwner::Server("http")
        ),
        Ok(())
    );

    let tcp = parse(rule("*", "127.0.0.1:7"), HandlerOwner::Server("tcp")).unwrap_err();
    assert!(tcp.contains("cannot record a real server"), "{tcp}");
    assert!(tcp.contains("redis"), "names the servers that can: {tcp}");
    let event = parse(
        rule("redis_subscribe", "127.0.0.1:6379"),
        HandlerOwner::Server("redis"),
    )
    .unwrap_err();
    assert!(event.contains("forwards only redis_command"), "{event}");
    let client = parse(rule("*", "127.0.0.1:6379"), HandlerOwner::Client("redis")).unwrap_err();
    assert!(client.contains("client"), "{client}");
    let address = parse(rule("*", "localhost"), HandlerOwner::Server("redis")).unwrap_err();
    assert!(address.contains("host:port"), "{address}");
    let timeout = parse(
        vec![json!({"event_pattern": "*",
                    "handler": {"type": "upstream", "address": "127.0.0.1:1", "timeout_secs": 0}})],
        HandlerOwner::Server("redis"),
    )
    .unwrap_err();
    assert!(timeout.contains("timeout_secs"), "{timeout}");
    let unknown = parse(
        vec![json!({"event_pattern": "*",
                    "handler": {"type": "upstream", "address": "127.0.0.1:1", "url": "x"}})],
        HandlerOwner::Server("redis"),
    )
    .unwrap_err();
    assert!(unknown.contains("'url'"), "{unknown}");
}

/// The translation is exact or refused: a reply type no action carries exactly is an error,
/// never an approximation.
#[test]
fn redis_replies_translate_exactly_or_not_at_all() {
    use netget::server::redis::upstream::reply_action;
    assert_eq!(
        reply_action("simple_string", &json!("OK")).unwrap(),
        json!({"type": "redis_simple_string", "value": "OK"})
    );
    assert_eq!(
        reply_action("array", &json!(["a", 1, null])).unwrap(),
        json!({"type": "redis_array", "values": ["a", 1, null]})
    );
    assert!(reply_action("array", &json!([["nested"]])).is_err());
    assert!(reply_action("bulk_string", &json!("caf\u{FFFD}")).is_err());
    assert!(reply_action("map", &json!({"a": 1})).is_err());
    assert!(reply_action("double", &json!(1.5)).is_err());
}

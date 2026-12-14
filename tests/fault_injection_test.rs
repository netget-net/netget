//! Fault injection on event-handler rules (`src/faults/`): a rule's `faults` make an instance
//! misbehave on purpose, whoever answers the event.
//!
//! Every server here is started in-process through `ServerForm` and driven over a real
//! loopback socket, and what is asserted is what the **peer** reads: how long the answer took,
//! which status came back, how many bytes arrived before the connection ended and how it
//! ended. Nothing here sleeps: where time is the thing under test (a delay, a slow drip) the
//! test measures how long the peer waited.
//!
//! Run with:
//!   ./cargo-isolated.sh test --test inprocess -- fault_injection_test:: --test-threads=32

use crate::helpers;

use std::time::{Duration, Instant};

use helpers::mock_builder::MockLlmBuilder;
use helpers::mock_ollama::MockOllamaServer;
use netget::cli::management::{ClientForm, ServerForm};
use netget::events::handler::{EventHandler, HandlerOwner};
use netget::faults::{FaultSet, Outcome};
use netget::state::app_state::{AccessLogEntry, AppState};
use netget::state::{AccessLogOwner, ServerId};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;

/// Long enough for a loaded machine, short enough that a hang is a failure and not a stall.
const PATIENCE: Duration = Duration::from_secs(30);

/// A running server and what the test needs to poke it.
struct Fixture {
    state: AppState,
    id: ServerId,
    port: u16,
    /// The status stream the server narrates to, as the dashboard reads it.
    status: mpsc::UnboundedReceiver<String>,
}

impl Fixture {
    /// The server's access log, oldest first.
    async fn access_log(&self) -> Vec<AccessLogEntry> {
        let mut entries = self
            .state
            .list_access_logs_for(Some(AccessLogOwner::Server(self.id.as_u32())), None)
            .await;
        entries.reverse();
        entries
    }

    /// Wait until the access log holds `count` entries, and return them.
    async fn access_log_of(&self, count: usize) -> Vec<AccessLogEntry> {
        let deadline = Instant::now() + PATIENCE;
        loop {
            let entries = self.access_log().await;
            if entries.len() >= count {
                return entries;
            }
            assert!(
                Instant::now() < deadline,
                "the access log never reached {count} entries: {entries:?}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// Wait for a status line containing `needle`.
    async fn status_line(&mut self, needle: &str) -> String {
        let mut seen = Vec::new();
        loop {
            match tokio::time::timeout(PATIENCE, self.status.recv()).await {
                Ok(Some(line)) if line.contains(needle) => return line,
                Ok(Some(line)) => seen.push(line),
                _ => panic!("no status line containing {needle:?}; saw {seen:#?}"),
            }
        }
    }
}

async fn wait_for_port(state: &AppState, id: ServerId) -> u16 {
    let deadline = Instant::now() + PATIENCE;
    loop {
        if let Some(addr) = state.get_server(id).await.and_then(|s| s.local_addr) {
            return addr.port();
        }
        assert!(Instant::now() < deadline, "server never bound a port");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Start a server of `protocol` whose every answer comes from `handlers`: the empty
/// instruction keeps the model out of it, so an event no rule answers fails loudly.
async fn serve(protocol: &str, handlers: Value) -> Fixture {
    serve_with(AppState::new(), protocol, String::new(), handlers).await
}

async fn serve_with(
    state: AppState,
    protocol: &str,
    instruction: String,
    handlers: Value,
) -> Fixture {
    let (tx, status) = mpsc::unbounded_channel();
    let id = ServerForm {
        protocol: protocol.to_string(),
        port: Some(0),
        instruction: Some(instruction),
        event_handlers: Some(handlers.as_array().expect("an array of rules").clone()),
        ..Default::default()
    }
    .create(&state, tx)
    .await
    .unwrap_or_else(|e| panic!("create the {protocol} server: {e:#}"));
    let port = wait_for_port(&state, id).await;
    Fixture {
        state,
        id,
        port,
        status,
    }
}

/// One rule: `pattern` answered by a static action list, with `faults` when given.
fn static_rule(pattern: &str, actions: Value, faults: Option<Value>) -> Value {
    let mut rule = json!({
        "event_pattern": pattern,
        "handler": {"type": "static", "actions": actions},
    });
    if let Some(faults) = faults {
        rule["faults"] = faults;
    }
    rule
}

fn tcp_reply(text: &str) -> Value {
    json!([{"type": "send_tcp_data", "data": text, "encoding": "utf8"}])
}

async fn connect(port: u16) -> TcpStream {
    tokio::time::timeout(PATIENCE, TcpStream::connect(("127.0.0.1", port)))
        .await
        .expect("connect in time")
        .expect("connect")
}

/// What a peer got back: the bytes it read before the connection ended, and how it ended.
#[derive(Debug)]
struct Heard {
    bytes: Vec<u8>,
    /// `None` for a clean end of stream.
    error: Option<std::io::ErrorKind>,
    /// From sending the request to the end of the connection.
    took: Duration,
}

impl Heard {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.bytes).to_string()
    }
}

/// Send `request` on a new connection and read until the server ends it.
async fn exchange_to_end(port: u16, request: &[u8]) -> Heard {
    let mut stream = connect(port).await;
    let started = Instant::now();
    stream.write_all(request).await.expect("send the request");
    let mut bytes = Vec::new();
    let mut buf = [0u8; 4096];
    let error = loop {
        match tokio::time::timeout(PATIENCE, stream.read(&mut buf)).await {
            Ok(Ok(0)) => break None,
            Ok(Ok(n)) => bytes.extend_from_slice(&buf[..n]),
            Ok(Err(e)) => break Some(e.kind()),
            Err(_) => panic!(
                "the server neither answered nor closed within {PATIENCE:?}; read {:?}",
                String::from_utf8_lossy(&bytes)
            ),
        }
    };
    Heard {
        bytes,
        error,
        took: started.elapsed(),
    }
}

/// Send `request` on a new connection and read exactly `want` bytes of the answer.
async fn exchange_exact(port: u16, request: &[u8], want: usize) -> Heard {
    let mut stream = connect(port).await;
    let started = Instant::now();
    stream.write_all(request).await.expect("send the request");
    let mut bytes = vec![0u8; want];
    tokio::time::timeout(PATIENCE, stream.read_exact(&mut bytes))
        .await
        .expect("the answer in time")
        .expect("the whole answer");
    Heard {
        bytes,
        error: None,
        took: started.elapsed(),
    }
}

const HTTP_GET: &[u8] = b"GET /thing HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n";

fn http_ok_rule(faults: Option<Value>) -> Value {
    static_rule(
        "http_request",
        json!([{"type": "send_http_response", "status": 200, "body": "fine"}]),
        faults,
    )
}

/// The status code of an HTTP/1.1 response.
fn http_status(heard: &Heard) -> u16 {
    heard
        .text()
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .unwrap_or_else(|| panic!("not an HTTP response: {heard:?}"))
}

/// The statuses an HTTP server with `faults` on its one rule gives `count` requests in a row.
async fn http_statuses(faults: Value, count: usize) -> Vec<u16> {
    let server = serve("http", json!([http_ok_rule(Some(faults))])).await;
    let mut statuses = Vec::new();
    for _ in 0..count {
        statuses.push(http_status(&exchange_to_end(server.port, HTTP_GET).await));
    }
    statuses
}

/// Which of `count` decisions fire for a rule carrying `faults`, from the decision itself.
fn fire_pattern(faults: Value, count: usize) -> Vec<bool> {
    let set = FaultSet::parse(&faults).expect("valid faults");
    (0..count).map(|_| set.decide("rule").is_some()).collect()
}

fn fired(entry: &AccessLogEntry) -> Vec<String> {
    entry
        .fault
        .as_ref()
        .and_then(|fault| fault["fired"].as_array())
        .map(|kinds| {
            kinds
                .iter()
                .filter_map(|kind| kind.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Delay
// ---------------------------------------------------------------------------

/// `delay_ms` holds a static rule's answer: the peer waits at least that long, and the same
/// server answers the request before it — which the schedule leaves alone — well inside it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_delay_holds_the_answer_and_the_control_is_fast() {
    const DELAY: Duration = Duration::from_millis(1500);
    let mut server = serve(
        "tcp",
        json!([static_rule(
            "tcp_data_received",
            tcp_reply("pong"),
            Some(json!({"delay_ms": DELAY.as_millis() as u64, "after_n": 1})),
        )]),
    )
    .await;

    let control = exchange_exact(server.port, b"ping", 4).await;
    assert_eq!(control.text(), "pong");
    assert!(
        control.took < DELAY,
        "the un-faulted answer took {:?}, as long as the delay",
        control.took
    );

    let delayed = exchange_exact(server.port, b"ping", 4).await;
    assert_eq!(delayed.text(), "pong");
    assert!(
        delayed.took >= DELAY,
        "the answer arrived after {:?}, sooner than the {DELAY:?} delay",
        delayed.took
    );

    // The access log says which event was held, and by how much; the answer is still the rule's.
    let log = server.access_log_of(2).await;
    assert_eq!(log[0].fault, None, "{:?}", log[0]);
    assert_eq!(fired(&log[1]), ["delay"]);
    let fault = log[1].fault.as_ref().unwrap();
    assert_eq!(fault["delay_ms"], 1500);
    assert_eq!(fault["match_count"], 2);
    assert_eq!(fault["rule"], "tcp_data_received");
    assert_eq!(log[1].answered_by.as_deref(), Some("rule"));
    assert_eq!(log[1].response[0]["type"], "send_tcp_data");

    // And the operator's stream carries the tagged line.
    let line = server.status_line("decision=fault_delay").await;
    assert!(line.contains("tcp_data_received"), "{line}");
    assert!(line.contains("1500ms"), "{line}");
}

/// The delay applies when the model answers too: an `llm` rule's reply is the model's, late.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_delay_applies_to_an_answer_the_model_gives() {
    const DELAY: Duration = Duration::from_millis(1000);
    let mock = MockOllamaServer::start(
        MockLlmBuilder::new()
            .on_any()
            .respond_with_actions(tcp_reply("from-the-model"))
            .expect_calls(1)
            .build(),
    )
    .await
    .expect("mock ollama");
    let state = AppState::new_with_options(false, mock.base_url());
    state
        .set_llm_client(netget::llm::OllamaClient::new(mock.base_url()))
        .await;
    let server = serve_with(
        state,
        "tcp",
        "Answer whatever arrives.".to_string(),
        json!([{
            "event_pattern": "tcp_data_received",
            "handler": {"type": "llm", "instruction": "Answer it."},
            "faults": {"delay_ms": DELAY.as_millis() as u64},
        }]),
    )
    .await;

    let heard = exchange_exact(server.port, b"ping", "from-the-model".len()).await;
    assert_eq!(heard.text(), "from-the-model");
    assert!(
        heard.took >= DELAY,
        "the model's answer arrived after {:?}, sooner than the {DELAY:?} delay",
        heard.took
    );
    assert_eq!(mock.call_count().await, 1, "the model answered, once");
    mock.verify_calls()
        .await
        .expect("the model was asked exactly once");

    let log = server.access_log_of(1).await;
    assert_eq!(log[0].answered_by.as_deref(), Some("model"));
    assert_eq!(fired(&log[0]), ["delay"]);
}

/// `delay_ms_range` draws each delay from the range, and a seed makes the draws repeat.
#[test]
fn a_delay_range_is_drawn_inside_the_range_and_repeats_with_its_seed() {
    let draw = |seed: u64| -> Vec<u64> {
        let set = FaultSet::parse(&json!({"delay_ms_range": [100, 2000], "seed": seed})).unwrap();
        (0..32)
            .map(|_| set.decide("rule").unwrap().delay.unwrap().as_millis() as u64)
            .collect()
    };
    let first = draw(42);
    assert!(
        first.iter().all(|ms| (100..=2000).contains(ms)),
        "{first:?}"
    );
    assert!(
        first.iter().any(|ms| *ms != first[0]),
        "every draw was the same: {first:?}"
    );
    assert_eq!(first, draw(42), "the same seed draws the same delays");
    assert_ne!(first, draw(43), "another seed draws others");
}

// ---------------------------------------------------------------------------
// Probability and seed
// ---------------------------------------------------------------------------

/// The same seed fires on the same requests in two separate runs, a different seed on others,
/// and the requests it fires on are the ones the seeded generator names.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_seeded_probability_fires_on_the_same_requests_every_run() {
    const REQUESTS: usize = 24;
    let faults = |seed: u64| json!({"fail": true, "probability": 0.5, "seed": seed});
    let failed = |statuses: &[u16]| -> Vec<bool> {
        statuses
            .iter()
            .map(|status| match status {
                503 => true,
                200 => false,
                other => panic!("an unexpected status {other} in {statuses:?}"),
            })
            .collect()
    };

    let first = failed(&http_statuses(faults(7), REQUESTS).await);
    let second = failed(&http_statuses(faults(7), REQUESTS).await);
    let other = failed(&http_statuses(faults(8), REQUESTS).await);

    assert_eq!(first, second, "one seed, two runs, one pattern");
    assert_ne!(first, other, "a different seed gives a different pattern");
    assert!(
        first.contains(&true) && first.contains(&false),
        "at probability 0.5 some requests fail and some do not: {first:?}"
    );
    assert_eq!(
        first,
        fire_pattern(faults(7), REQUESTS),
        "the server fired on exactly the requests the seeded generator names"
    );
}

/// Probability 0 never fires and probability 1 always does.
#[test]
fn probability_zero_never_fires_and_one_always_does() {
    assert_eq!(
        fire_pattern(json!({"drop": true, "probability": 0, "seed": 1}), 50),
        vec![false; 50]
    );
    assert_eq!(
        fire_pattern(json!({"drop": true, "probability": 1, "seed": 1}), 50),
        vec![true; 50]
    );
}

// ---------------------------------------------------------------------------
// Schedules
// ---------------------------------------------------------------------------

/// `every_nth`, `after_n` and `first_n` fire on a schedule, counted per rule from 1; together
/// they must all hold, which is how "the 3rd request only" is said.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_schedule_kinds_fire_on_the_requests_they_name() {
    assert_eq!(
        http_statuses(json!({"fail": true, "every_nth": 3}), 7).await,
        [200, 200, 503, 200, 200, 503, 200]
    );
    assert_eq!(
        http_statuses(json!({"fail": true, "after_n": 4}), 6).await,
        [200, 200, 200, 200, 503, 503]
    );
    assert_eq!(
        http_statuses(json!({"fail": true, "first_n": 2}), 5).await,
        [503, 503, 200, 200, 200]
    );
    assert_eq!(
        http_statuses(json!({"fail": true, "after_n": 2, "first_n": 3}), 5).await,
        [200, 200, 503, 200, 200]
    );
}

/// Several blocks on one rule keep separate schedules: here every 2nd request fails and every
/// 3rd is dropped, and the 6th — where both fire — takes the first block's outcome.
#[test]
fn blocks_of_one_rule_schedule_independently() {
    let set = FaultSet::parse(&json!([
        {"fail": true, "every_nth": 2},
        {"drop": true, "every_nth": 3},
    ]))
    .unwrap();
    let outcomes: Vec<Option<&str>> = (0..6)
        .map(|_| {
            set.decide("rule").map(|fault| match fault.outcome {
                Some(Outcome::Fail(_)) => "fail",
                Some(Outcome::Drop) => "drop",
                None => "none",
            })
        })
        .collect();
    assert_eq!(
        outcomes,
        [
            None,
            Some("fail"),
            Some("drop"),
            Some("fail"),
            None,
            Some("fail")
        ]
    );
}

// ---------------------------------------------------------------------------
// fail and drop
// ---------------------------------------------------------------------------

/// `fail` is the protocol's own fail-closed reply. On HTTP that is `503` with `Retry-After`
/// for the overloaded category (the default) and `500` for `"unavailable"` — and it is not
/// `drop`, which answers with nothing and so gets what HTTP gives a handler with no response.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fail_takes_the_http_fail_closed_path_and_drop_does_not() {
    let server = serve(
        "http",
        json!([http_ok_rule(Some(json!([
            {"fail": true, "after_n": 1, "first_n": 2},
            {"fail": "unavailable", "after_n": 2, "first_n": 3},
            {"drop": true, "after_n": 3},
        ])))]),
    )
    .await;

    let control = exchange_to_end(server.port, HTTP_GET).await;
    assert_eq!(http_status(&control), 200);
    assert!(control.text().ends_with("fine"), "{control:?}");

    let overloaded = exchange_to_end(server.port, HTTP_GET).await;
    assert_eq!(http_status(&overloaded), 503, "{overloaded:?}");
    assert!(
        overloaded
            .text()
            .to_ascii_lowercase()
            .contains("retry-after:"),
        "the overloaded reply tells the client to come back: {overloaded:?}"
    );
    assert!(!overloaded.text().contains("fine"), "{overloaded:?}");

    let unavailable = exchange_to_end(server.port, HTTP_GET).await;
    assert_eq!(http_status(&unavailable), 500, "{unavailable:?}");
    // The peer gets a category, never the injected error's text.
    assert!(!unavailable.text().contains("injected"), "{unavailable:?}");

    let dropped = exchange_to_end(server.port, HTTP_GET).await;
    assert_eq!(http_status(&dropped), 500, "{dropped:?}");
    assert!(
        !dropped.text().to_ascii_lowercase().contains("retry-after:"),
        "a drop is not an overload: {dropped:?}"
    );
    assert!(!dropped.text().contains("fine"), "{dropped:?}");

    // The access log tells the four apart: who answered, and which fault fired.
    let log = server.access_log_of(4).await;
    assert_eq!(log[0].answered_by.as_deref(), Some("rule"));
    assert_eq!(log[0].fault, None);
    for (entry, kind, category) in [
        (&log[1], "fail", json!("overloaded")),
        (&log[2], "fail", json!("unavailable")),
        (&log[3], "drop", Value::Null),
    ] {
        assert_eq!(entry.answered_by.as_deref(), Some("fault"), "{entry:?}");
        assert_eq!(fired(entry), [kind], "{entry:?}");
        assert!(entry.response.is_empty(), "nothing answered it: {entry:?}");
        assert_eq!(entry.fault.as_ref().unwrap()["fail"], category, "{entry:?}");
    }
}

/// A DNS query whose rule fails is answered SERVFAIL — the server's own answer to a model
/// outage — with the query's id; the query before it is answered by the rule.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fail_makes_dns_answer_servfail() {
    let server = serve(
        "dns",
        json!([static_rule(
            "dns_query",
            json!([{
                "type": "send_dns_a_response",
                "query_id": "{{event.query_id}}",
                "domain": "{{event.domain}}",
                "ip": "192.0.2.7",
                "ttl": 60,
            }]),
            Some(json!({"fail": true, "after_n": 1})),
        )]),
    )
    .await;

    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.connect(("127.0.0.1", server.port)).await.unwrap();
    let ask = |id: u16| {
        let mut query = Vec::new();
        query.extend_from_slice(&id.to_be_bytes());
        // Recursion desired; one question, no other records.
        query.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
        for label in ["example", "com"] {
            query.push(label.len() as u8);
            query.extend_from_slice(label.as_bytes());
        }
        // Root label, type A, class IN.
        query.extend_from_slice(&[0, 0, 1, 0, 1]);
        query
    };
    let mut answer = [0u8; 512];

    socket.send(&ask(0x1111)).await.unwrap();
    let n = tokio::time::timeout(PATIENCE, socket.recv(&mut answer))
        .await
        .expect("an answer to the first query")
        .unwrap();
    assert!(n >= 12);
    assert_eq!(&answer[..2], &0x1111u16.to_be_bytes());
    assert_eq!(answer[3] & 0x0f, 0, "NOERROR for the un-faulted query");
    assert_eq!(u16::from_be_bytes([answer[6], answer[7]]), 1, "one answer");

    socket.send(&ask(0x2222)).await.unwrap();
    let n = tokio::time::timeout(PATIENCE, socket.recv(&mut answer))
        .await
        .expect("an answer to the failed query: fail-closed is not silence")
        .unwrap();
    assert!(n >= 12);
    assert_eq!(&answer[..2], &0x2222u16.to_be_bytes());
    assert_eq!(answer[3] & 0x0f, 2, "SERVFAIL");
    assert_eq!(u16::from_be_bytes([answer[6], answer[7]]), 0, "no answer");

    let log = server.access_log_of(2).await;
    assert_eq!(fired(&log[1]), ["fail"]);
    assert_eq!(log[1].answered_by.as_deref(), Some("fault"));
}

/// On a stream protocol `drop` is silence and the connection lives on: the first message gets
/// no reply at all, and the second, on the same connection, is answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn drop_answers_with_nothing_and_keeps_the_connection() {
    let server = serve(
        "tcp",
        json!([static_rule(
            "tcp_data_received",
            tcp_reply("pong"),
            Some(json!({"drop": true, "first_n": 1})),
        )]),
    )
    .await;

    let mut stream = connect(server.port).await;
    stream.write_all(b"one").await.unwrap();
    // The first message is fully handled — and recorded — before the second is sent, so the
    // two cannot arrive as one read.
    let log = server.access_log_of(1).await;
    assert_eq!(fired(&log[0]), ["drop"]);
    assert_eq!(log[0].answered_by.as_deref(), Some("fault"));
    assert!(log[0].response.is_empty(), "{:?}", log[0]);

    stream.write_all(b"two").await.unwrap();
    let mut reply = [0u8; 4];
    tokio::time::timeout(PATIENCE, stream.read_exact(&mut reply))
        .await
        .expect("the second message is answered")
        .unwrap();
    assert_eq!(
        &reply, b"pong",
        "exactly one reply: the first message got none"
    );
    let log = server.access_log_of(2).await;
    assert_eq!(log[1].answered_by.as_deref(), Some("rule"));
    assert_eq!(log[1].fault, None);
}

// ---------------------------------------------------------------------------
// Transport faults, from the peer's side
// ---------------------------------------------------------------------------

const TWENTY: &str = "0123456789ABCDEFGHIJ";

/// `truncate_bytes` lets exactly that many bytes of the reply out and then closes; the
/// request before it, which the schedule leaves alone, gets the whole reply.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn truncate_bytes_cuts_a_tcp_reply_and_closes() {
    let server = serve(
        "tcp",
        json!([static_rule(
            "tcp_data_received",
            tcp_reply(TWENTY),
            Some(json!({"truncate_bytes": 7, "after_n": 1})),
        )]),
    )
    .await;

    let whole = exchange_exact(server.port, b"ping", TWENTY.len()).await;
    assert_eq!(whole.text(), TWENTY);

    let cut = exchange_to_end(server.port, b"ping").await;
    assert_eq!(cut.text(), "0123456", "seven bytes, then the end: {cut:?}");
    assert_eq!(cut.error, None, "closed with a FIN, not a reset: {cut:?}");

    let log = server.access_log_of(2).await;
    assert_eq!(fired(&log[1]), ["truncate"]);
    assert_eq!(log[1].fault.as_ref().unwrap()["truncate_bytes"], 7);
    // The rule still answered; the fault shaped what reached the peer.
    assert_eq!(log[1].answered_by.as_deref(), Some("rule"));

    // The server let go of the connection it cut: its reader was parked on a socket that is
    // gone, and is woken to run the ordinary close path rather than left until an idle deadline.
    let deadline = Instant::now() + PATIENCE;
    loop {
        let live = server
            .state
            .get_server(server.id)
            .await
            .expect("the server")
            .connections
            .values()
            .filter(|c| matches!(c.status, netget::state::server::ConnectionStatus::Active))
            .count();
        if live == 0 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "{live} connection(s) still listed as live after the cut"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// `reset` alone resets the connection instead of answering: the peer reads no byte of a
/// reply and its read fails with a connection reset, not an orderly end of stream.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reset_resets_the_connection_instead_of_answering() {
    let mut server = serve(
        "tcp",
        json!([static_rule(
            "tcp_data_received",
            tcp_reply(TWENTY),
            Some(json!({"reset": true})),
        )]),
    )
    .await;

    let heard = exchange_to_end(server.port, b"ping").await;
    assert!(heard.bytes.is_empty(), "no reply: {heard:?}");
    assert_eq!(
        heard.error,
        Some(std::io::ErrorKind::ConnectionReset),
        "an RST, not a FIN: {heard:?}"
    );

    let log = server.access_log_of(1).await;
    assert_eq!(fired(&log[0]), ["reset"]);
    assert_eq!(log[0].answered_by.as_deref(), Some("fault"));
    assert!(
        log[0].response.is_empty(),
        "the handler was not run: {:?}",
        log[0]
    );
    server.status_line("decision=fault_reset").await;
}

/// A connection reset mid-response: part of an HTTP response, then an RST.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_http_response_is_cut_mid_way_and_the_connection_reset() {
    let body = "A".repeat(200);
    let rule = |faults: Value| {
        json!([static_rule(
            "http_request",
            json!([{"type": "send_http_response", "status": 200, "body": body}]),
            Some(faults),
        )])
    };

    // Cut with a FIN: exactly the first 40 bytes of the response arrive.
    let server = serve("http", rule(json!({"truncate_bytes": 40}))).await;
    let cut = exchange_to_end(server.port, HTTP_GET).await;
    assert_eq!(cut.bytes.len(), 40, "{cut:?}");
    assert!(cut.text().starts_with("HTTP/1.1 200 OK\r\n"), "{cut:?}");
    assert_eq!(cut.error, None, "{cut:?}");

    // Cut with an RST: the read fails, having delivered no more than the 40 bytes. (An RST
    // may discard what the peer had not read yet, so fewer is correct too.)
    let server = serve("http", rule(json!({"truncate_bytes": 40, "reset": true}))).await;
    let reset = exchange_to_end(server.port, HTTP_GET).await;
    assert_eq!(
        reset.error,
        Some(std::io::ErrorKind::ConnectionReset),
        "{reset:?}"
    );
    assert!(reset.bytes.len() <= 40, "{reset:?}");
    assert!(
        "HTTP/1.1 200 OK\r\n".starts_with(&reset.text())
            || reset.text().starts_with("HTTP/1.1 200 OK\r\n"),
        "{reset:?}"
    );
    let log = server.access_log_of(1).await;
    assert_eq!(fired(&log[0]), ["truncate", "reset"]);

    // Reset before any byte: the request is not answered at all.
    let server = serve("http", rule(json!({"reset": true}))).await;
    let refused = exchange_to_end(server.port, HTTP_GET).await;
    assert!(refused.bytes.is_empty(), "{refused:?}");
    assert_eq!(
        refused.error,
        Some(std::io::ErrorKind::ConnectionReset),
        "{refused:?}"
    );
}

/// `slow_drip` paces the reply: every byte arrives, no faster than the rate allows, and the
/// un-faulted reply before it arrives well inside that time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slow_drip_paces_the_reply() {
    // 300 bytes at 200 bytes a second: ten bytes every 50 ms, 1.45 s before the last chunk.
    const AT_LEAST: Duration = Duration::from_millis(1300);
    let reply = "x".repeat(300);
    let server = serve(
        "tcp",
        json!([static_rule(
            "tcp_data_received",
            tcp_reply(&reply),
            Some(json!({"slow_drip": 200, "after_n": 1})),
        )]),
    )
    .await;

    let fast = exchange_exact(server.port, b"ping", reply.len()).await;
    assert_eq!(fast.text(), reply);
    assert!(
        fast.took < AT_LEAST,
        "the un-faulted reply took {:?}",
        fast.took
    );

    let slow = exchange_exact(server.port, b"ping", reply.len()).await;
    assert_eq!(slow.text(), reply, "every byte arrives, in order");
    assert!(
        slow.took >= AT_LEAST,
        "300 bytes at 200 B/s arrived in {:?}",
        slow.took
    );
    let log = server.access_log_of(2).await;
    assert_eq!(fired(&log[1]), ["slow_drip"]);
}

/// The seam is the same wrapper on Redis and Telnet: each cuts its own reply at the byte asked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn redis_and_telnet_replies_are_cut_too() {
    const GET: &[u8] = b"*2\r\n$3\r\nGET\r\n$1\r\nk\r\n";
    let redis = serve(
        "redis",
        json!([static_rule(
            "redis_command",
            json!([{"type": "redis_simple_string", "value": "OK"}]),
            Some(json!({"truncate_bytes": 2, "after_n": 1})),
        )]),
    )
    .await;
    assert_eq!(exchange_exact(redis.port, GET, 5).await.text(), "+OK\r\n");
    let cut = exchange_to_end(redis.port, GET).await;
    assert_eq!(cut.text(), "+O", "{cut:?}");
    assert_eq!(cut.error, None, "{cut:?}");

    let telnet = serve(
        "telnet",
        json!([
            // Answered with nothing, so opening the connection asks nobody anything.
            static_rule("telnet_connection_opened", json!([]), None),
            static_rule(
                "telnet_message_received",
                json!([{"type": "send_telnet_line", "line": "hello there"}]),
                Some(json!({"truncate_bytes": 5})),
            ),
        ]),
    )
    .await;
    let cut = exchange_to_end(telnet.port, b"hi\r\n").await;
    assert!(
        cut.text().ends_with("hello"),
        "five bytes of the line: {cut:?}"
    );
    assert!(!cut.text().contains("hello "), "{cut:?}");
    assert_eq!(cut.error, None, "{cut:?}");
}

// ---------------------------------------------------------------------------
// Refusal and validation, when the rules are parsed
// ---------------------------------------------------------------------------

fn parse(owner: Option<HandlerOwner<'_>>, faults: Value) -> Result<(), String> {
    let (pattern, actions) = match owner {
        Some(HandlerOwner::Server("dns")) => ("dns_query", json!([])),
        _ => ("tcp_data_received", json!([])),
    };
    let rules = vec![static_rule(pattern, actions, Some(faults))];
    match owner {
        Some(owner) => EventHandler::parse_event_handlers_for(rules, owner),
        None => EventHandler::parse_event_handlers(rules),
    }
    .map(|_| ())
    .map_err(|e| format!("{e:#}"))
}

/// A transport fault is accepted only where the protocol can honour it, and the refusal names
/// the key, the protocol and the protocols that can.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_transport_fault_is_refused_where_it_cannot_be_honoured() {
    for protocol in ["tcp", "telnet", "http", "redis"] {
        for faults in [
            json!({"reset": true}),
            json!({"truncate_bytes": 9}),
            json!({"slow_drip": 50}),
        ] {
            let pattern = match protocol {
                "tcp" => "tcp_data_received",
                "telnet" => "telnet_message_received",
                "http" => "http_request",
                _ => "redis_command",
            };
            EventHandler::parse_event_handlers_for(
                vec![static_rule(pattern, json!([]), Some(faults.clone()))],
                HandlerOwner::Server(protocol),
            )
            .unwrap_or_else(|e| panic!("{protocol} honours {faults}: {e:#}"));
        }
    }

    // DNS answers over UDP on a path no shared code sees: refused, naming all three.
    let error = parse(Some(HandlerOwner::Server("dns")), json!({"reset": true})).unwrap_err();
    assert!(error.contains("'reset'"), "{error}");
    assert!(error.contains("dns"), "{error}");
    for supported in ["tcp", "telnet", "http", "redis"] {
        assert!(error.contains(supported), "names {supported}: {error}");
    }
    let error = parse(
        Some(HandlerOwner::Server("dns")),
        json!({"truncate_bytes": 4}),
    )
    .unwrap_err();
    assert!(error.contains("'truncate_bytes'"), "{error}");
    let error = parse(Some(HandlerOwner::Server("dns")), json!({"slow_drip": 4})).unwrap_err();
    assert!(error.contains("'slow_drip'"), "{error}");
    // In an array, too.
    let error = parse(
        Some(HandlerOwner::Server("dns")),
        json!([{"delay_ms": 5}, {"reset": true}]),
    )
    .unwrap_err();
    assert!(error.contains("'reset'"), "{error}");

    // No client has the seam, and handlers parsed for no protocol cannot claim one.
    let error = parse(Some(HandlerOwner::Client("tcp")), json!({"reset": true})).unwrap_err();
    assert!(
        error.contains("'reset'") && error.contains("client"),
        "{error}"
    );
    let error = parse(None, json!({"truncate_bytes": 1})).unwrap_err();
    assert!(error.contains("'truncate_bytes'"), "{error}");

    // The protocol-independent faults are accepted everywhere.
    for owner in [
        Some(HandlerOwner::Server("dns")),
        Some(HandlerOwner::Client("tcp")),
        None,
    ] {
        parse(owner, json!({"delay_ms": 5, "fail": true, "every_nth": 2})).unwrap();
    }

    // And the refusal is what starting a server reports: nothing is left half-registered.
    let state = AppState::new();
    let (tx, _status) = mpsc::unbounded_channel();
    let error = ServerForm {
        protocol: "dns".to_string(),
        port: Some(0),
        instruction: Some(String::new()),
        event_handlers: Some(vec![static_rule(
            "dns_query",
            json!([]),
            Some(json!({"reset": true})),
        )]),
        ..Default::default()
    }
    .create(&state, tx)
    .await
    .expect_err("a dns server cannot reset a connection");
    assert!(format!("{error:#}").contains("'reset'"), "{error:#}");
    assert!(state.get_all_server_ids().await.is_empty());
}

/// Unknown keys, values out of range and combinations that cannot mean anything are errors
/// that name the key.
#[test]
fn invalid_faults_are_refused_naming_the_key() {
    let tcp = || Some(HandlerOwner::Server("tcp"));
    for (faults, names) in [
        (json!({"dely_ms": 5}), "unknown fault key 'dely_ms'"),
        (json!({"delay_ms": -1}), "'delay_ms'"),
        (json!({"delay_ms": 600_001}), "'delay_ms'"),
        (json!({"delay_ms": "soon"}), "'delay_ms'"),
        (
            json!({"delay_ms": 1, "delay_ms_range": [1, 2]}),
            "'delay_ms_range'",
        ),
        (json!({"delay_ms_range": [5, 1]}), "'delay_ms_range'"),
        (json!({"delay_ms_range": [5]}), "'delay_ms_range'"),
        (json!({"drop": true, "probability": 1.5}), "'probability'"),
        (json!({"drop": true, "probability": -0.1}), "'probability'"),
        (
            json!({"drop": true, "probability": "often"}),
            "'probability'",
        ),
        (json!({"drop": "yes"}), "'drop'"),
        (json!({"drop": true, "fail": true}), "'drop' and 'fail'"),
        (json!({"fail": "sometimes"}), "'fail'"),
        (json!({"drop": true, "every_nth": 0}), "'every_nth'"),
        (json!({"drop": true, "first_n": 0}), "'first_n'"),
        (json!({"drop": true, "after_n": -3}), "'after_n'"),
        (
            json!({"drop": true, "after_n": 3, "first_n": 2}),
            "never fires",
        ),
        (json!({"drop": true, "seed": 1}), "'seed'"),
        (
            json!({"drop": true, "probability": 0.5, "seed": "abc"}),
            "'seed'",
        ),
        (json!({"probability": 0.5}), "injects nothing"),
        (json!({}), "injects nothing"),
        (json!([]), "'faults' holds 0 blocks"),
        (json!([{"drop": true}, 7]), "block 2"),
        (json!("slow"), "'faults' must be"),
        (json!({"slow_drip": 0}), "'slow_drip'"),
        (json!({"reset": true, "slow_drip": 10}), "'slow_drip'"),
        (json!({"truncate_bytes": -1}), "'truncate_bytes'"),
        (
            json!({"truncate_bytes": 5, "fail": true}),
            "'truncate_bytes'",
        ),
        (json!({"reset": 1}), "'reset'"),
    ] {
        let error = parse(tcp(), faults.clone()).expect_err(&format!("{faults} must be refused"));
        assert!(
            error.contains(names),
            "{faults}: expected {names:?} in: {error}"
        );
        assert!(error.contains("faults"), "{faults}: says where: {error}");
    }
    let nine: Vec<Value> = (0..9).map(|_| json!({"drop": true})).collect();
    let error = parse(tcp(), json!(nine)).unwrap_err();
    assert!(error.contains("'faults' holds 9 blocks"), "{error}");

    // A misspelt `faults` beside the handler is refused like any unknown rule key.
    let mut rule = static_rule("tcp_data_received", json!([]), None);
    rule["fault"] = json!({"drop": true});
    let error = EventHandler::parse_event_handlers(vec![rule]).unwrap_err();
    assert!(
        format!("{error:#}").contains("Unknown key 'fault'"),
        "{error:#}"
    );
}

/// A rule's faults survive being written out and read back — which is how the dashboard and
/// `update_server` re-apply a rule table — and the rule row says it has them.
#[test]
fn faults_round_trip_and_mark_the_rule_row() {
    let faults = json!([
        {"delay_ms": 3000, "probability": 0.1, "seed": 7},
        {"truncate_bytes": 20, "reset": true, "every_nth": 3},
    ]);
    let config = EventHandler::parse_event_handlers_for(
        vec![
            static_rule("tcp_data_received", tcp_reply("x"), Some(faults.clone())),
            static_rule("*", json!([]), None),
        ],
        HandlerOwner::Server("tcp"),
    )
    .unwrap();

    let written = serde_json::to_value(&config.handlers).unwrap();
    assert_eq!(written[0]["faults"], faults);
    assert!(written[1].get("faults").is_none(), "{written}");
    let again = EventHandler::parse_event_handlers_for(
        written.as_array().unwrap().clone(),
        HandlerOwner::Server("tcp"),
    )
    .unwrap();
    assert_eq!(again.handlers[0].faults.as_ref().unwrap().blocks().len(), 2);
    // The typed form reads it back as well, and refuses what the parser refuses.
    let typed: netget::scripting::EventHandler =
        serde_json::from_value(written[0].clone()).unwrap();
    assert!(typed.faults.is_some());
    let mut broken = written[0].clone();
    broken["faults"] = json!({"dely_ms": 1});
    assert!(serde_json::from_value::<netget::scripting::EventHandler>(broken).is_err());

    assert_eq!(
        config.handlers[0].fault_marker().as_deref(),
        Some("⚡ delay 3000ms p=0.1; truncate 20B reset every 3")
    );
    assert_eq!(config.handlers[1].fault_marker(), None);
}

// ---------------------------------------------------------------------------
// Clients
// ---------------------------------------------------------------------------

/// A client's rules take the protocol-independent faults: here the first reply is held, the
/// second event is dropped and the third is answered at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_rule_delays_and_drops() {
    const DELAY: Duration = Duration::from_millis(1000);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let state = AppState::new();
    let (tx, _status) = mpsc::unbounded_channel();
    let id = ClientForm {
        protocol: "tcp".to_string(),
        remote_addr: Some(addr.to_string()),
        instruction: Some("Answer each message with pong.".to_string()),
        event_handlers: Some(vec![
            static_rule("tcp_connected", json!([]), None),
            static_rule(
                "tcp_data_received",
                json!([{"type": "send_tcp_data", "data": "pong"}]),
                Some(json!([
                    {"delay_ms": DELAY.as_millis() as u64, "first_n": 1},
                    {"drop": true, "after_n": 1, "first_n": 2},
                ])),
            ),
        ]),
        ..Default::default()
    }
    .create(
        &state,
        netget::llm::OllamaClient::new("http://127.0.0.1:1".to_string()),
        tx,
    )
    .await
    .expect("create the tcp client");

    let (mut peer, _) = tokio::time::timeout(PATIENCE, listener.accept())
        .await
        .expect("the client connects")
        .unwrap();
    let log_of = |count: usize| {
        let state = state.clone();
        async move {
            let deadline = Instant::now() + PATIENCE;
            loop {
                let mut entries: Vec<AccessLogEntry> = state
                    .list_access_logs_for(Some(AccessLogOwner::Client(id.as_u32())), None)
                    .await
                    .into_iter()
                    .filter(|entry| entry.event_type == "tcp_data_received")
                    .collect();
                entries.reverse();
                if entries.len() >= count {
                    return entries;
                }
                assert!(Instant::now() < deadline, "client log stuck at {entries:?}");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    };
    let mut pong = [0u8; 4];

    // First message: answered, no sooner than the delay.
    let started = Instant::now();
    peer.write_all(b"one").await.unwrap();
    tokio::time::timeout(PATIENCE, peer.read_exact(&mut pong))
        .await
        .expect("the first reply")
        .unwrap();
    assert_eq!(&pong, b"pong");
    assert!(started.elapsed() >= DELAY, "held {:?}", started.elapsed());

    // Second message: dropped. Its log entry says so, and nothing is sent for it.
    peer.write_all(b"two").await.unwrap();
    let log = log_of(2).await;
    assert_eq!(fired(&log[0]), ["delay"]);
    assert_eq!(log[0].answered_by.as_deref(), Some("rule"));
    assert_eq!(fired(&log[1]), ["drop"]);
    assert_eq!(log[1].answered_by.as_deref(), Some("fault"));
    assert!(log[1].response.is_empty(), "{:?}", log[1]);

    // Third message: answered, and it is the only thing on the wire since the first reply.
    peer.write_all(b"three").await.unwrap();
    tokio::time::timeout(PATIENCE, peer.read_exact(&mut pong))
        .await
        .expect("the third reply")
        .unwrap();
    assert_eq!(&pong, b"pong");
    let log = log_of(3).await;
    assert_eq!(log[2].fault, None);
    assert_eq!(log[2].answered_by.as_deref(), Some("rule"));
}

// ---------------------------------------------------------------------------
// The declaration is a claim about the code
// ---------------------------------------------------------------------------

/// Whether any Rust source under `dir` has `needle` outside a line comment.
fn source_mentions(dir: &std::path::Path, needle: &str) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    entries.flatten().any(|entry| {
        let path = entry.path();
        if path.is_dir() {
            return source_mentions(&path, needle);
        }
        path.extension().is_some_and(|ext| ext == "rs")
            && std::fs::read_to_string(&path).is_ok_and(|source| {
                source
                    .lines()
                    .any(|line| !line.trim_start().starts_with("//") && line.contains(needle))
            })
    })
}

/// A server that declares `.transport_faults()` attaches a fault slot to its connections, and
/// one that attaches a slot declares it. Read from source, so it holds for every protocol in
/// the tree; the registry half says which servers this build believes can honour one.
#[test]
fn transport_fault_declarations_match_the_code() {
    let servers = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/server");
    let mut declaring = Vec::new();
    for entry in std::fs::read_dir(&servers).unwrap().flatten() {
        let dir = entry.path();
        if !dir.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        let declares = source_mentions(&dir, ".transport_faults()");
        let attaches = source_mentions(&dir, ".with_fault_slot(");
        assert_eq!(
            declares, attaches,
            "src/server/{name}: `.transport_faults()` in metadata() and `.with_fault_slot(…)` \
             on the connection's CapturedStream go together (declares: {declares}, attaches: \
             {attaches})"
        );
        if declares {
            declaring.push(name);
        }
    }
    declaring.sort();
    assert_eq!(declaring, ["http", "redis", "tcp", "telnet"]);
    assert_eq!(
        netget::events::handler::transport_fault_protocols(),
        ["http", "redis", "tcp", "telnet"],
        "the registry agrees with the source"
    );
}

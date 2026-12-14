//! Turning an instruction into a script: the model writes a script handler from what an HTTP
//! server answered under its instruction, NetGet runs it on every recorded exchange, and only
//! a script that agrees with all of them is installed.
//!
//! The model is a mock: it answers the HTTP requests from a fixed function of the path, and
//! the synthesis prompt with a script (right or wrong) given here. The scripts really run, so
//! `python3` is required; the tests fail rather than skip without it.
//!
//! Run with:
//!   cargo test --no-default-features --features mcp-stdio,mcp-http,sqlite,terminal-snapshot \
//!     --test inprocess -- script_synthesis_test:: --test-threads=8

use crate::helpers;

use std::time::Duration;

use helpers::mock_builder::MockLlmBuilder;
use helpers::mock_ollama::MockOllamaServer;
use netget::cli::management::ServerForm;
use netget::llm::script_synthesis::{self, PROMPT_HEADING};
use netget::scripting::ScriptLanguage;
use netget::state::app_state::AppState;
use netget::state::{AccessLogOwner, ServerId};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const INSTRUCTION: &str = "Greet people: GET /hello/<name> answers 200 text/plain \
                           'Hello, <name>!'; every other path is 404 text/plain 'not found'.";

/// What the mock model answers each request with — the behaviour the script must reproduce.
fn model_answer(event: &Value) -> Value {
    let path = event["path"].as_str().unwrap_or("");
    match path.strip_prefix("/hello/") {
        Some(name) => json!([{"type": "send_http_response", "status": 200,
            "headers": {"Content-Type": "text/plain"}, "body": format!("Hello, {name}!")}]),
        None => json!([{"type": "send_http_response", "status": 404,
            "headers": {"Content-Type": "text/plain"}, "body": "not found"}]),
    }
}

/// A script that implements the instruction.
const RIGHT_SCRIPT: &str = "```python
import json, sys
d = json.load(sys.stdin)
p = d['event']['path']
if p.startswith('/hello/'):
    a = {'type': 'send_http_response', 'status': 200,
         'headers': {'Content-Type': 'text/plain'}, 'body': 'Hello, ' + p[len('/hello/'):] + '!'}
else:
    a = {'type': 'send_http_response', 'status': 404,
         'headers': {'Content-Type': 'text/plain'}, 'body': 'not found'}
print(json.dumps({'actions': [a]}))
```";

/// A script that gets the greetings wrong (no exclamation mark) and the 404s right.
const WRONG_SCRIPT: &str = "Here is the script:

```python
import json, sys
d = json.load(sys.stdin)
p = d['event']['path']
if p.startswith('/hello/'):
    a = {'type': 'send_http_response', 'status': 200,
         'headers': {'Content-Type': 'text/plain'}, 'body': 'Hello, ' + p[len('/hello/'):]}
else:
    a = {'type': 'send_http_response', 'status': 404,
         'headers': {'Content-Type': 'text/plain'}, 'body': 'not found'}
print(json.dumps({'actions': [a]}))
```";

const PATHS: &[&str] = &["/hello/ada", "/hello/bob", "/nope", "/hello/cy", "/other"];

/// The mock: a repair prompt gets `repair`, a first synthesis prompt gets `first`, and HTTP
/// requests get [`model_answer`]. Synthesis rules first: first match wins.
fn mock(first: &str, repair: &str) -> helpers::mock_config::MockLlmConfig {
    MockLlmBuilder::new()
        .on_prompt_containing("Your previous script")
        .respond_with_raw(repair)
        .expect_at_least(0)
        .and()
        .on_prompt_containing(PROMPT_HEADING)
        .respond_with_raw(first)
        .expect_at_least(1)
        .and()
        .on_event("http_request")
        .respond_with_actions_from_event(model_answer)
        .expect_at_least(1)
        .and()
        .build()
}

async fn state_for(mock: &MockOllamaServer) -> AppState {
    let state = AppState::new_with_options(false, mock.base_url());
    state
        .set_llm_client(netget::llm::OllamaClient::new(mock.base_url()))
        .await;
    state.set_ollama_model(Some("mock-model".into())).await;
    state
}

async fn start(state: &AppState) -> (ServerId, std::net::SocketAddr) {
    let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
    let id = ServerForm {
        protocol: "http".into(),
        port: Some(0),
        instruction: Some(INSTRUCTION.into()),
        ..Default::default()
    }
    .create(state, tx)
    .await
    .expect("server starts");
    for _ in 0..300 {
        if let Some(addr) = state.get_server(id).await.and_then(|s| s.local_addr) {
            return (id, addr);
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("server never bound");
}

async fn get(addr: std::net::SocketAddr, path: &str) -> (u16, String) {
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let request =
        format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nAccept: */*\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(30), stream.read_to_end(&mut raw))
        .await
        .expect("an answer within 30s")
        .unwrap();
    let text = String::from_utf8_lossy(&raw).to_string();
    let status = text
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("no status line in {text:?}"));
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    (status, body)
}

async fn record(addr: std::net::SocketAddr) {
    for path in PATHS {
        get(addr, path).await;
    }
}

async fn last_answered_by(state: &AppState, id: ServerId) -> Option<String> {
    state
        .list_access_logs_for(Some(AccessLogOwner::Server(id.as_u32())), None)
        .await
        .first()
        .and_then(|e| e.answered_by.clone())
}

/// A script that reproduces every recorded answer is installable; installed, it answers a
/// request nothing recorded the way the instruction says, with no model call.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_script_that_reproduces_every_answer_is_installed_and_answers_without_the_model() {
    let mock = MockOllamaServer::start(mock(RIGHT_SCRIPT, RIGHT_SCRIPT))
        .await
        .unwrap();
    let state = state_for(&mock).await;
    let (id, addr) = start(&state).await;
    record(addr).await;
    assert_eq!(
        mock.call_count().await,
        PATHS.len(),
        "CONTROL: recording asks the model"
    );

    let llm = state.get_llm_client().await.unwrap();
    let report =
        script_synthesis::synthesize_script(&state, &llm, id.as_u32(), ScriptLanguage::Python, 2)
            .await
            .expect("synthesis");
    let text = script_synthesis::describe_synthesis(&report);
    assert!(report.installable, "{text}");
    assert_eq!(report.attempts.len(), 1, "{text}");
    assert_eq!(
        (report.agreement.agreed, report.agreement.validated),
        (5, 5),
        "{text}"
    );
    assert_eq!(report.samples, 5);
    assert!(text.contains("Agreement: 5 of 5 (100%)"), "{text}");
    assert_eq!(report.event_handlers.len(), 1, "one rule for http_request");
    assert_eq!(report.event_handlers[0]["handler"]["type"], "script");
    assert_eq!(
        mock.call_count().await,
        PATHS.len() + 1,
        "one model call wrote the script"
    );

    script_synthesis::apply_synthesis(&state, &report)
        .await
        .expect("installed");
    assert_eq!(
        get(addr, "/hello/zed").await,
        (200, "Hello, zed!".to_string())
    );
    assert_eq!(
        get(addr, "/elsewhere").await,
        (404, "not found".to_string())
    );
    assert_eq!(
        mock.call_count().await,
        PATHS.len() + 1,
        "after the script is installed: ZERO model calls"
    );
    assert_eq!(last_answered_by(&state, id).await.as_deref(), Some("rule"));
    let _ = state.remove_server(id).await;
}

/// A script that disagrees is never installed (fail closed): with one attempt the report says
/// how far it got and applying it is refused; with two, the repair prompt carries the
/// disagreements and the corrected script is checked like the first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_disagreeing_script_is_not_installed_and_a_repaired_one_is() {
    let mock = MockOllamaServer::start(mock(WRONG_SCRIPT, RIGHT_SCRIPT))
        .await
        .unwrap();
    let state = state_for(&mock).await;
    let (id, addr) = start(&state).await;
    record(addr).await;
    let llm = state.get_llm_client().await.unwrap();

    let once =
        script_synthesis::synthesize_script(&state, &llm, id.as_u32(), ScriptLanguage::Python, 1)
            .await
            .expect("synthesis runs");
    let text = script_synthesis::describe_synthesis(&once);
    assert!(!once.installable, "{text}");
    assert_eq!(
        (once.agreement.agreed, once.agreement.validated),
        (2, 5),
        "the 404s agree: {text}"
    );
    assert!(once.event_handlers.is_empty(), "nothing to install: {text}");
    assert!(text.contains("NOT installed"), "{text}");
    assert_eq!(once.disagreements.len(), 3, "{text}");
    assert_eq!(
        once.disagreements[0].got.as_ref().unwrap()[0]["body"],
        "Hello, ada"
    );
    let refused = script_synthesis::apply_synthesis(&state, &once)
        .await
        .unwrap_err();
    assert!(refused.to_string().contains("2 of 5"), "{refused}");
    assert!(
        state
            .get_server(id)
            .await
            .unwrap()
            .event_handler_config
            .is_none(),
        "the server is untouched"
    );

    let twice =
        script_synthesis::synthesize_script(&state, &llm, id.as_u32(), ScriptLanguage::Python, 2)
            .await
            .expect("synthesis runs");
    let text = script_synthesis::describe_synthesis(&twice);
    assert_eq!(twice.attempts.len(), 2, "{text}");
    assert_eq!(twice.attempts[0].agreement.agreed, 2, "{text}");
    assert!(twice.installable, "the repaired script agrees: {text}");
    let _ = state.remove_server(id).await;
    mock.verify_calls().await.unwrap();
}

/// The same through MCP: `synthesize_script` with `apply` and `save_to` installs and saves an
/// agreeing script; a server with nothing recorded is refused with the reason.
#[cfg(feature = "mcp-stdio")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn synthesize_script_over_mcp_installs_and_saves_an_agreeing_script() {
    use clap::Parser;
    use rmcp::model::CallToolRequestParams;
    use rmcp::{serve_client, ServiceExt};

    let mock = MockOllamaServer::start(mock(RIGHT_SCRIPT, RIGHT_SCRIPT))
        .await
        .unwrap();
    let args = netget::cli::Args::parse_from(["netget", "--ollama-url", &mock.base_url()]);
    let service = netget::mcp_stdio::tools::NetGetMcpService::new(
        &args,
        netget::settings::Settings::default(),
    )
    .await
    .expect("service");
    let state = service.app_state();
    let (server_io, client_io) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move {
        if let Ok(server) = service.serve(server_io).await {
            let _ = server.waiting().await;
        }
    });
    let client = serve_client((), client_io).await.expect("handshake");
    let call = |name: &'static str, args: Value| {
        let mut params = CallToolRequestParams::new(name);
        params.arguments = args.as_object().cloned();
        let client = &client;
        async move {
            let result = client.call_tool(params).await.expect("call tool");
            let text: String = result
                .content
                .iter()
                .filter_map(|c| c.as_text().map(|t| t.text.clone()))
                .collect();
            (result.is_error == Some(true), text)
        }
    };

    let (failed, text) = call(
        "start_server",
        json!({"protocol": "http", "port": 0, "instruction": INSTRUCTION}),
    )
    .await;
    assert!(!failed, "{text}");
    let id = ServerId::new(
        text.split("Server #")
            .nth(1)
            .and_then(|rest| rest.split_whitespace().next())
            .and_then(|n| {
                n.trim_end_matches(|c: char| !c.is_ascii_digit())
                    .parse()
                    .ok()
            })
            .unwrap_or_else(|| panic!("no server id in {text}")),
    );
    let (failed, text) = call("synthesize_script", json!({"server_id": id.as_u32()})).await;
    assert!(failed, "nothing recorded yet must be refused: {text}");
    assert!(text.contains("no recorded model answers"), "{text}");

    let mut addr = None;
    for _ in 0..300 {
        addr = state.get_server(id).await.and_then(|s| s.local_addr);
        if addr.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let addr = addr.expect("bound");
    record(addr).await;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("greeter.netget");
    let (failed, text) = call(
        "synthesize_script",
        json!({"server_id": id.as_u32(), "apply": true, "save_to": path.to_str().unwrap()}),
    )
    .await;
    assert!(!failed, "{text}");
    assert!(text.contains("Agreement: 5 of 5"), "{text}");
    assert!(text.contains("Applied:"), "{text}");
    let saved = std::fs::read_to_string(&path).expect("save_to wrote the file");
    assert!(saved.contains("\"script\""), "{saved}");
    let calls = mock.call_count().await;
    assert_eq!(
        get(addr, "/hello/mcp").await,
        (200, "Hello, mcp!".to_string())
    );
    assert_eq!(
        mock.call_count().await,
        calls,
        "the installed script answers"
    );
    let _ = state.remove_server(id).await;
}

/// The script is taken from the first fenced block, or the whole answer when there is none.
#[test]
fn the_script_is_read_from_the_first_fenced_block() {
    use script_synthesis::extract_code;
    assert_eq!(
        extract_code("prose\n```python\nprint(1)\n```\nmore ```x```").as_deref(),
        Some("print(1)")
    );
    assert_eq!(extract_code("print(2)\n").as_deref(), Some("print(2)"));
    assert_eq!(extract_code("```\n\n```"), None);
    assert!(script_synthesis::parse_language(Some("go")).is_err());
    assert!(script_synthesis::parse_attempts(Some(5)).is_err());
}

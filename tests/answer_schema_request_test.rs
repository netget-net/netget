//! A schema-constrained answer, from the wire: what NetGet sends a model's endpoint, and what
//! it does when the endpoint refuses it.
//!
//! `netget::llm::answer_schema` builds, from the actions an event offers, the JSON Schema of
//! the answer. These tests read it where it lands:
//!
//! - an Ollama endpoint receives it as `format`, and exactly today's request without it — no
//!   `format` key at all — when the setting is off, for the process or for one instance;
//! - an OpenAI-compatible endpoint receives it as a `json_schema` response format;
//! - an endpoint that answers 400 to a request carrying a schema is sent the same request
//!   without it, the event is answered, the endpoint is not offered a schema again, and one
//!   WARN line says so;
//! - a client's events and its restart check carry one too, read from the bridge request,
//!   which carries the same schema an HTTP endpoint is sent.
//!
//! Every absence is asserted beside a presence on the same harness.
//!
//! Run with:
//!   ./cargo-isolated.sh test --no-default-features --features mcp-stdio,mcp-http,sqlite \
//!     --test inprocess -- answer_schema_request_test:: --test-threads=8

use crate::helpers;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use helpers::mock_builder::MockLlmBuilder;
use helpers::mock_ollama::MockOllamaServer;
use netget::cli::management::{self, ClientForm, ServerForm};
use netget::client::restart_check::{RESTART_CHECK_EVENT, SKIP_REPEAT};
use netget::llm::answer_schema::{answer_schema, AnswerShape};
use netget::llm::rate_limiter::RateLimiterConfig;
use netget::llm::{
    get_network_event_common_actions, BridgeReply, BridgeRequest, ConversationHandler, LlmBridge,
    OllamaClient, RateLimiter, RequestSource,
};
use netget::state::app_state::{AppState, WebSearchMode};
use netget::state::ServerId;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

// ---------------------------------------------------------------------------
// Ollama: a server event
// ---------------------------------------------------------------------------

fn http_mock() -> helpers::mock_config::MockLlmConfig {
    MockLlmBuilder::new()
        .on_event("http_request")
        .respond_with_actions(json!([{"type": "send_http_response", "status": 200,
            "headers": {"Content-Type": "text/plain"}, "body": "ok"}]))
        .expect_at_least(1)
        .build()
}

/// A state whose model is the mock, with schema-constrained answers `on` for the process, and
/// the client's own status lines.
async fn state_for(
    mock: &MockOllamaServer,
    on: bool,
) -> (AppState, mpsc::UnboundedReceiver<String>) {
    let (tx, rx) = mpsc::unbounded_channel();
    let state = AppState::new_with_options(false, mock.base_url());
    state.set_ollama_model(Some("mock-model".to_string())).await;
    state
        .set_llm_client(
            OllamaClient::new(mock.base_url())
                .with_answer_schema(on)
                .with_status_tx(tx),
        )
        .await;
    (state, rx)
}

/// Start an HTTP server; its id, its address, and its status stream (what its model client
/// narrates: the server is given a client carrying this channel, not the state's).
async fn start_http(
    state: &AppState,
    answer_schema: Option<bool>,
) -> (
    ServerId,
    std::net::SocketAddr,
    mpsc::UnboundedReceiver<String>,
) {
    let (tx, rx) = mpsc::unbounded_channel();
    let id = ServerForm {
        protocol: "http".to_string(),
        port: Some(0),
        instruction: Some("Answer every request with ok.".to_string()),
        answer_schema,
        ..Default::default()
    }
    .create(state, tx)
    .await
    .expect("http server starts");
    for _ in 0..300 {
        if let Some(addr) = state.get_server(id).await.and_then(|s| s.local_addr) {
            return (id, addr, rx);
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("server #{} never bound", id.as_u32());
}

/// One GET on its own connection; the status code.
async fn get(addr: std::net::SocketAddr, path: &str) -> u16 {
    let mut stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
    let request = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await.expect("write");
    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(30), stream.read_to_end(&mut raw))
        .await
        .expect("an HTTP response within 30s")
        .expect("read");
    String::from_utf8_lossy(&raw)
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("no status line in {:?}", String::from_utf8_lossy(&raw)))
}

/// The `format` of every `/api/generate` request the mock received, in order (`None` where
/// the request carried no `format` key).
fn formats(mock: &MockOllamaServer) -> Vec<Option<Value>> {
    mock.recorded_request_fields()
        .into_iter()
        .filter(|(endpoint, _)| endpoint == "/api/generate")
        .map(|(_, fields)| fields.get("format").cloned())
        .collect()
}

/// The action names a schema's `actions` array admits.
fn offered_names(schema: &Value) -> Vec<String> {
    let items = &schema["properties"]["actions"]["items"];
    let branches = match items.get("anyOf").and_then(Value::as_array) {
        Some(branches) => branches.clone(),
        None => vec![items.clone()],
    };
    branches
        .iter()
        .filter_map(|b| {
            b["properties"]["type"]["const"]
                .as_str()
                .map(str::to_string)
        })
        .collect()
}

fn drain(rx: &mut mpsc::UnboundedReceiver<String>) -> Vec<String> {
    let mut lines = Vec::new();
    while let Ok(line) = rx.try_recv() {
        lines.push(line);
    }
    lines
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_server_event_sends_ollama_the_schema_of_its_offer_and_nothing_when_off() {
    // On for the process: the request carries the schema of the HTTP event's offer.
    let mock = MockOllamaServer::start(http_mock()).await.expect("mock");
    let (state, _lines) = state_for(&mock, true).await;
    let (id, addr, _status) = start_http(&state, None).await;
    assert_eq!(get(addr, "/").await, 200);
    let sent = formats(&mock);
    assert_eq!(sent.len(), 1, "one event, one request: {sent:?}");
    let schema = sent[0].clone().expect("the request carries `format`");
    assert_eq!(schema["type"], "object");
    assert_eq!(schema["required"], json!(["actions"]));
    let names = offered_names(&schema);
    assert!(
        names.iter().any(|n| n == "send_http_response") && names.iter().any(|n| n == "set_memory"),
        "the event's own answer and the note-keeping actions beside it: {names:?}"
    );
    assert!(
        !names
            .iter()
            .any(|n| n == "open_server" || n == "notify_operator"),
        "only what this event offers: {names:?}"
    );
    let send = schema["properties"]["actions"]["items"]["anyOf"]
        .as_array()
        .and_then(|b| {
            b.iter()
                .find(|b| b["properties"]["type"]["const"] == "send_http_response")
        })
        .cloned()
        .expect("a send_http_response branch");
    assert_eq!(send["additionalProperties"], true);
    assert_eq!(send["required"][0], "type");

    // The instance turns it off for itself, in place: the next request carries no `format`.
    let (tx, _rx) = mpsc::unbounded_channel();
    management::update_server(
        &state,
        id,
        ServerForm {
            answer_schema: Some(false),
            ..Default::default()
        },
        tx,
    )
    .await
    .expect("update applies");
    assert_eq!(get(addr, "/again").await, 200);
    let sent = formats(&mock);
    assert_eq!(sent.len(), 2, "{sent:?}");
    assert_eq!(
        sent[1], None,
        "off for the instance: no `format` key at all"
    );
    mock.verify_calls().await.expect("mock expectations");

    // Off for the process: nothing is sent — and an instance may turn it on for itself.
    let mock = MockOllamaServer::start(http_mock()).await.expect("mock");
    let (state, _lines) = state_for(&mock, false).await;
    let (_plain, plain_addr, _plain_status) = start_http(&state, None).await;
    let (_own, own_addr, _own_status) = start_http(&state, Some(true)).await;
    assert_eq!(get(plain_addr, "/").await, 200);
    assert_eq!(
        formats(&mock),
        vec![None],
        "off: the request is today's request"
    );
    for (_, fields) in mock.recorded_request_fields() {
        let mut keys: Vec<&String> = fields.as_object().expect("fields").keys().collect();
        keys.sort();
        assert_eq!(
            keys,
            ["options", "stream"],
            "nothing but what was always sent"
        );
    }
    assert_eq!(get(own_addr, "/").await, 200);
    let sent = formats(&mock);
    assert!(
        sent.len() == 2 && sent[1].as_ref().is_some_and(Value::is_object),
        "on for the instance alone: {sent:?}"
    );
    mock.verify_calls().await.expect("mock expectations");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_endpoint_that_refuses_the_schema_is_asked_without_it_and_not_offered_one_again() {
    let mock = MockOllamaServer::start(http_mock()).await.expect("mock");
    mock.refuse_answer_schema();
    let (state, _client_lines) = state_for(&mock, true).await;
    let (_id, addr, mut lines) = start_http(&state, None).await;

    // The first event: refused with the schema, answered without it.
    assert_eq!(get(addr, "/one").await, 200, "the event is still answered");
    let sent = formats(&mock);
    assert_eq!(
        sent.len(),
        2,
        "the refused request and its repeat: {sent:?}"
    );
    assert!(sent[0].as_ref().is_some_and(Value::is_object), "{sent:?}");
    assert_eq!(sent[1], None, "the repeat is the request without `format`");

    // Every later event: one request, and no schema in it.
    assert_eq!(get(addr, "/two").await, 200);
    assert_eq!(get(addr, "/three").await, 200);
    let sent = formats(&mock);
    assert_eq!(
        sent.len(),
        4,
        "the endpoint is asked once per event from here on: {sent:?}"
    );
    assert!(sent[2].is_none() && sent[3].is_none(), "{sent:?}");

    // Said once, as a warning naming the endpoint, and never as a backend failure.
    let lines = drain(&mut lines);
    let warned: Vec<&String> = lines
        .iter()
        .filter(|l| l.contains("does not accept an answer schema"))
        .collect();
    assert_eq!(warned.len(), 1, "one WARN line: {lines:?}");
    assert!(
        warned[0].starts_with("[WARN]") && warned[0].contains(&mock.base_url()),
        "{warned:?}"
    );
    assert!(
        !lines.iter().any(|l| l.contains("LLM backend failure")),
        "a refused schema that was recovered from is not a backend failure: {lines:?}"
    );
    mock.verify_calls().await.expect("mock expectations");
}

// ---------------------------------------------------------------------------
// An OpenAI-compatible endpoint
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct OpenAiMock {
    bodies: Arc<Mutex<Vec<Value>>>,
    refuses_schema: bool,
}

/// A `/v1/chat/completions` endpoint that records every request body and answers with one
/// `append_to_log` action; with `refuses_schema`, a `json_schema` response format is answered
/// 400 the way a server without structured outputs answers it.
async fn spawn_openai_mock(refuses_schema: bool) -> (String, Arc<Mutex<Vec<Value>>>) {
    use axum::{extract::State, response::IntoResponse, routing::post, Json, Router};
    async fn reply(
        State(mock): State<OpenAiMock>,
        Json(request): Json<Value>,
    ) -> axum::response::Response {
        let wants_schema = request["response_format"]["type"] == "json_schema";
        mock.bodies.lock().unwrap().push(request);
        if mock.refuses_schema && wants_schema {
            return (
                axum::http::StatusCode::BAD_REQUEST,
                Json(json!({"error": {"message":
                    "response_format.type 'json_schema' is not supported by this model"}})),
            )
                .into_response();
        }
        let answer = json!({"actions": [{"type": "append_to_log", "output_name": "notes",
            "content": "seen"}]})
        .to_string();
        Json(json!({
            "choices": [{"message": {"content": answer}}],
            "usage": {"prompt_tokens": 5, "completion_tokens": 7, "total_tokens": 12},
        }))
        .into_response()
    }
    let bodies: Arc<Mutex<Vec<Value>>> = Default::default();
    let app = Router::new()
        .route("/v1/chat/completions", post(reply))
        .with_state(OpenAiMock {
            bodies: bodies.clone(),
            refuses_schema,
        });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let url = format!("http://{}", listener.local_addr().expect("addr"));
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (url, bodies)
}

/// One network-style conversation against `client`, offering the common network actions.
async fn ask(client: &OllamaClient, shape: Option<AnswerShape>) -> Vec<Value> {
    let mut conversation = ConversationHandler::new(
        "You are a test.".to_string(),
        Arc::new(client.clone()),
        "test-model".to_string(),
        RateLimiter::new(RateLimiterConfig::default()),
        RequestSource::Network,
    )
    .with_answer_schema(shape);
    conversation.add_user_message("Event: something happened".to_string());
    conversation
        .generate_with_tools_and_retry(None, WebSearchMode::Off, get_network_event_common_actions())
        .await
        .expect("the round trip succeeds")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_openai_endpoint_is_sent_a_json_schema_response_format() {
    let (url, bodies) = spawn_openai_mock(false).await;
    let client = OllamaClient::new_openai(&url, "test-key");

    // Control: a conversation that is not schema-constrained sends no response format.
    assert_eq!(ask(&client, None).await.len(), 1);
    assert!(
        bodies.lock().unwrap()[0].get("response_format").is_none(),
        "unconstrained: today's request"
    );

    assert_eq!(ask(&client, Some(AnswerShape::Actions)).await.len(), 1);
    let body = bodies.lock().unwrap()[1].clone();
    let expected = answer_schema(&get_network_event_common_actions(), AnswerShape::Actions)
        .expect("a schema for the common actions");
    assert_eq!(
        body["response_format"],
        json!({"type": "json_schema",
               "json_schema": {"name": "netget_answer", "schema": expected}}),
        "the schema of the offer, as a json_schema response format"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_openai_endpoint_that_refuses_json_schema_is_asked_without_it_once() {
    let (url, bodies) = spawn_openai_mock(true).await;
    let (tx, mut rx) = mpsc::unbounded_channel();
    let client = OllamaClient::new_openai(&url, "test-key").with_status_tx(tx);

    for _ in 0..3 {
        assert_eq!(ask(&client, Some(AnswerShape::Actions)).await.len(), 1);
    }
    let with_schema: Vec<bool> = bodies
        .lock()
        .unwrap()
        .iter()
        .map(|b| b.get("response_format").is_some())
        .collect();
    assert_eq!(
        with_schema,
        [true, false, false, false],
        "refused once, repeated without it, and never offered again"
    );
    let warned = drain(&mut rx)
        .into_iter()
        .filter(|l| l.contains("does not accept an answer schema"))
        .count();
    assert_eq!(warned, 1, "one WARN line");
}

// ---------------------------------------------------------------------------
// A client's events and its restart check, read from the bridge
// ---------------------------------------------------------------------------

async fn next_request(rx: &mut mpsc::UnboundedReceiver<BridgeRequest>) -> BridgeRequest {
    tokio::time::timeout(Duration::from_secs(30), rx.recv())
        .await
        .expect("a request reaches the bridge")
        .expect("the bridge delivers it")
}

fn event_of(req: &BridgeRequest) -> String {
    req.messages
        .iter()
        .flat_map(|m| m.content.lines())
        .find_map(|l| l.strip_prefix("Event: "))
        .unwrap_or("")
        .trim()
        .to_string()
}

fn answer(req: BridgeRequest, actions: Value) {
    req.reply
        .send(Ok(BridgeReply {
            content: Some(json!({ "actions": actions }).to_string()),
            ..Default::default()
        }))
        .expect("the client is waiting");
}

/// Accept one connection and answer every line with `+PONG`.
async fn pong_server(listener: tokio::net::TcpListener) {
    let Ok((mut socket, _)) = listener.accept().await else {
        return;
    };
    let mut chunk = [0u8; 1024];
    loop {
        match socket.read(&mut chunk).await {
            Ok(0) | Err(_) => return,
            Ok(_) => {
                if socket.write_all(b"+PONG\r\n").await.is_err() {
                    return;
                }
            }
        }
    }
}

/// What one bridge request offered and the schema it carried.
struct Seen {
    offered: Vec<String>,
    schema: Option<Value>,
}

impl Seen {
    fn of(req: &BridgeRequest) -> Self {
        Self {
            offered: req
                .actions
                .iter()
                .filter_map(|a| a["name"].as_str().map(str::to_string))
                .collect(),
            schema: req.answer_schema.clone(),
        }
    }
}

/// Start a redis client whose model is the test, answer its connect event with a PING, and
/// return what the reply to that PING provokes when the model answers it by sending PING
/// again: the event's own request, then the restart check.
async fn client_requests(process_wide: bool, own: Option<bool>) -> (Seen, Seen) {
    let (bridge, mut rx) = LlmBridge::new();
    bridge.set_models(vec!["page-model".to_string()]);
    let state = AppState::new_with_options(false, "browser://model".to_string());
    state.set_ollama_model(Some("page-model".to_string())).await;
    let llm =
        OllamaClient::new_bridge(bridge, Duration::from_secs(30)).with_answer_schema(process_wide);
    state.set_llm_client(llm.clone()).await;

    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind");
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(pong_server(listener));

    let ping = json!([{"type": "execute_redis_command", "command": "PING"}]);
    let (tx, _status_rx) = mpsc::unbounded_channel();
    // The redis client answers its connect event inside `connect()`: create beside the bridge.
    let create = tokio::spawn({
        let state = state.clone();
        async move {
            ClientForm {
                protocol: "redis".to_string(),
                remote_addr: Some(format!("127.0.0.1:{port}")),
                instruction: Some("Send PING once.".to_string()),
                batching: Some(false),
                ..Default::default()
            }
            .create(&state, llm, tx)
            .await
        }
    });
    let connect = next_request(&mut rx).await;
    assert_eq!(event_of(&connect), "redis_connected");
    // The client's own setting, set while its connect event is still unanswered: the reply to
    // that answer can reach the model before `create` returns.
    let listed: Vec<_> = state.get_all_clients().await.iter().map(|c| c.id).collect();
    assert_eq!(listed.len(), 1, "one client: {listed:?}");
    if own.is_some() {
        state.set_client_answer_schema(listed[0], own).await;
    }
    answer(connect, ping.clone());
    let client_id = create
        .await
        .expect("joins")
        .expect("the redis client starts");
    assert_eq!(client_id, listed[0]);

    let reply = next_request(&mut rx).await;
    assert_eq!(event_of(&reply), "redis_response_received");
    let reply_seen = Seen::of(&reply);
    answer(reply, ping);
    let check = next_request(&mut rx).await;
    assert_eq!(event_of(&check), RESTART_CHECK_EVENT);
    let check_seen = Seen::of(&check);
    answer(check, json!([{"type": SKIP_REPEAT}]));
    // The refused restart is asked about once more; answer it with nothing and stop.
    let again = next_request(&mut rx).await;
    answer(again, json!([]));
    let _ = state.remove_client(client_id).await;
    (reply_seen, check_seen)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_event_and_its_restart_check_carry_the_schema_of_their_offers() {
    // Control: off, and neither request carries one.
    let (reply, check) = client_requests(false, None).await;
    assert!(reply.schema.is_none() && check.schema.is_none());

    for (process_wide, own) in [(true, None), (false, Some(true))] {
        let (reply, check) = client_requests(process_wide, own).await;

        // The event: one branch per action the request offers, in the order it offers them.
        let schema = reply.schema.expect("the client event carries a schema");
        assert_eq!(offered_names(&schema), reply.offered);
        assert!(
            reply.offered.iter().any(|n| n == "execute_redis_command"),
            "{:?}",
            reply.offered
        );
        assert!(schema["properties"]["actions"].get("minItems").is_none());

        // The restart check: its two answers, and exactly one of them.
        let schema = check.schema.expect("the restart check carries a schema");
        assert_eq!(offered_names(&schema), ["skip_repeat", "send_again"]);
        assert_eq!(check.offered, ["skip_repeat", "send_again"]);
        assert_eq!(schema["properties"]["actions"]["minItems"], 1);
        assert_eq!(schema["properties"]["actions"]["maxItems"], 1);
    }

    // On for the process, off for this client.
    let (reply, check) = client_requests(true, Some(false)).await;
    assert!(reply.schema.is_none() && check.schema.is_none());
}

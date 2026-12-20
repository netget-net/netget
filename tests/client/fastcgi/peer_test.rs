//! NetGet's FastCGI client against flup 1.0.3 — an independent WSGI FastCGI server, unchanged:
//! A static handler sends a GET with params and a header. A mocked model then sends a POST whose header depends on
//! the CGI application's echo of the GET. Also checks a 200 000-byte answer, FCGI_STDERR, 404,
//! a redirect, GET_VALUES, and a slow request the client aborts after its timeout. Fails if
//! the peer is missing.
use crate::helpers::fastcgi::{logs, peer_script, python, state};
use crate::helpers::mock_builder::MockLlmBuilder;
use crate::helpers::mock_ollama::MockOllamaServer;
use netget::cli::management::ClientForm;
use netget::client::fastcgi::MAX_FOLLOWUP_DEPTH;
use netget::state::app_state::answered_by;
use netget::state::{client_handles::ClientSendOutcome, AccessLogOwner, AppState};
use serde_json::{json, Value};
use std::time::Duration;
use tokio::io::AsyncBufReadExt;
use tokio::process::Child;
use tokio::sync::mpsc;

async fn start_flup() -> (Child, u16) {
    let mut child = tokio::process::Command::new(python())
        .arg(peer_script())
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut lines = tokio::io::BufReader::new(child.stdout.take().unwrap()).lines();
    let first: Value = serde_json::from_str(
        &tokio::time::timeout(Duration::from_secs(30), lines.next_line())
            .await
            .expect("flup did not start")
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    (child, first["port"].as_u64().unwrap().try_into().unwrap())
}

#[tokio::test(flavor = "multi_thread")]
async fn client_sends_requests_to_flup() {
    let (mut child, port) = start_flup().await;
    let mock = MockOllamaServer::start(
        MockLlmBuilder::new()
            .on_event("fastcgi_response")
            .and_event_data_contains("body", "\"method\": \"GET\"")
            .and_event_data_contains("body", "/echo?x=1")
            .respond_with_actions_from_event(|event| {
                let echo: Value = serde_json::from_str(event["body"].as_str().unwrap()).unwrap();
                let custom = echo["custom"]
                    .as_str()
                    .expect("the model sees flup's custom field");
                json!([{
                    "type": "fastcgi_request", "method": "POST", "path": "/echo",
                    "headers": {"Content-Type": "text/plain", "X-Test": format!("echoed-{custom}")},
                    "body": "b".repeat(100_000)
                }])
            })
            .expect_calls(1)
            .and()
            .on_event("fastcgi_response")
            .respond_with_actions(json!([]))
            .expect_calls(6)
            .and()
            .build(),
    )
    .await
    .expect("start the FastCGI mock model");
    let llm_url = mock.base_url();
    let state = AppState::new_with_options(false, llm_url.clone());
    state.set_ollama_model(Some("fixture-model".into())).await;
    let (tx, _status_rx) = mpsc::unbounded_channel();
    let cid = ClientForm {
        protocol: "fastcgi".into(),
        remote_addr: Some(format!("127.0.0.1:{port}")),
        instruction: Some("Use the application's GET echo to choose a header for the POST.".into()),
        startup_params: Some(json!({"document_root": "/srv/app", "request_timeout_secs": 1})),
        event_handlers: Some(vec![
            json!({"event_pattern": "fastcgi_connected", "handler": {"type": "static", "actions": [{
                "type": "fastcgi_request", "path": "/echo", "query": "x=1",
                "headers": {"X-Test": "flup"}, "params": {"NETGET_CUSTOM": "yes"}
            }]}}),
            json!({"event_pattern": "fastcgi_values", "handler": {"type": "static", "actions": []}}),
        ]),
        ..Default::default()
    }
    .create(
        &state,
        netget::llm::OllamaClient::new(&llm_url),
        tx,
    )
    .await
    .unwrap();
    let owner = AccessLogOwner::Client(cid.as_u32());
    let opening = logs(&state, owner, "fastcgi_response", 1).await;
    let get = &opening[0];
    assert_eq!(
        (
            get.request["status"].as_u64(),
            get.request["headers"]["x-flup"].as_str()
        ),
        (Some(200), Some("yes"))
    );
    let echo: Value = serde_json::from_str(get.request["body"].as_str().unwrap()).unwrap();
    assert_eq!(
        echo,
        json!({"method": "GET", "uri": "/echo?x=1", "query": "x=1", "script_filename": "/srv/app/echo", "content_type": null, "x_test": "flup", "custom": "yes", "body_length": 0, "body_head": ""})
    );
    assert_eq!(get.answered_by.as_deref(), Some(answered_by::MODEL));
    assert_eq!(get.response.len(), 1);
    assert_eq!(get.response[0]["type"], "fastcgi_request");
    assert_eq!(get.response[0]["method"], "POST");
    assert_eq!(get.response[0]["headers"]["X-Test"], "echoed-yes");

    // The peer must see the actual POST the model proposed, not just the opening GET.
    let handled = tokio::time::timeout(
        Duration::from_secs(15),
        logs(&state, owner, "fastcgi_response", 2),
    )
    .await
    .expect("flup never echoed the POST produced by the model");
    let echo: Value = serde_json::from_str(handled[1].request["body"].as_str().unwrap()).unwrap();
    assert_eq!(
        (
            echo["method"].as_str(),
            echo["body_length"].as_u64(),
            echo["content_type"].as_str(),
            echo["x_test"].as_str()
        ),
        (
            Some("POST"),
            Some(100_000),
            Some("text/plain"),
            Some("echoed-yes")
        )
    );
    assert_eq!(echo["body_head"], "b".repeat(32));

    for a in [
        json!({"type":"fastcgi_request","path":"/big"}),
        json!({"type":"fastcgi_request","path":"/stderr"}),
        json!({"type":"fastcgi_request","path":"/missing"}),
        json!({"type":"fastcgi_request","path":"/redirect"}),
        json!({"type":"fastcgi_get_values"}),
        json!({"type":"fastcgi_request","path":"/slow"}),
    ] {
        assert!(matches!(
            state
                .send_to_client(cid, a, Duration::from_secs(20))
                .await
                .unwrap(),
            ClientSendOutcome::Sent { .. }
        ));
    }
    let rows = logs(&state, owner, "fastcgi_response", 7).await;
    let r: Vec<&Value> = rows.iter().map(|r| &r.request).collect();
    assert_eq!(r[2]["body"].as_str().unwrap().len(), 200_000);
    assert_eq!(
        (r[3]["body"].as_str(), r[3]["stderr"].as_str()),
        (Some("logged"), Some("flup stderr line\n"))
    );
    assert_eq!(
        (r[4]["status"].as_u64(), r[4]["body"].as_str()),
        (Some(404), Some("no such page"))
    );
    assert_eq!(
        (
            r[5]["status"].as_u64(),
            r[5]["headers"]["location"].as_str()
        ),
        (Some(302), Some("/elsewhere"))
    );
    assert_eq!(r[6]["aborted"], true, "{}", r[6]);
    assert_eq!(
        (r[6]["status"].as_u64(), r[6]["body"].as_str()),
        (Some(200), Some("slow done"))
    );
    assert_eq!(r[6]["protocol_status"], "request_complete");
    // flup answers FCGI_GET_VALUES_RESULT (not UNKNOWN_TYPE), so the management record was
    // understood; under Python 3 it compares each decoded name (bytes) with its str-keyed
    // capability table, so the result is always empty. The pair test covers populated values.
    let values = logs(&state, owner, "fastcgi_values", 1).await;
    assert_eq!(values[0].request, json!({"values": {}}));
    mock.wait_for_expectations(30).await;
    mock.verify_calls().await.unwrap();
    state.remove_client(cid).await;
    drop(child.stdin.take());
    let _ = tokio::time::timeout(Duration::from_secs(10), child.wait()).await;
}

const FOLLOW_ECHO_STEP: &str = r#"
import json, sys
from urllib.parse import parse_qs

event = json.load(sys.stdin)['event']
actions = []
if event.get('status') == 200 and event['headers'].get('x-flup') == 'yes':
    echo = json.loads(event['body'])
    query = parse_qs(echo['query'])
    if 'chain' in query and int(query['step'][0]) <= TEST_LAST_STEP:
        chain = query['chain'][0]
        step = int(query['step'][0]) + 1
        actions = [{
            'type': 'fastcgi_request',
            'path': '/echo',
            'query': f'chain={chain}&step={step}',
        }]
print(json.dumps({'actions': actions}))
"#;

async fn wait_for_decision(status: &mut mpsc::UnboundedReceiver<String>, decision: &str) {
    tokio::time::timeout(Duration::from_secs(15), async {
        while let Some(line) = status.recv().await {
            if line.contains(decision) {
                return;
            }
        }
        panic!("status channel closed before reporting {decision}");
    })
    .await
    .unwrap_or_else(|_| panic!("FastCGI never reported {decision}"));
}

#[tokio::test(flavor = "multi_thread")]
async fn flup_followups_stop_at_the_depth_limit_for_connected_and_injected_roots() {
    let (mut child, port) = start_flup().await;
    let state = state();
    let (tx, mut status) = mpsc::unbounded_channel();
    let code = FOLLOW_ECHO_STEP.replace("TEST_LAST_STEP", &MAX_FOLLOWUP_DEPTH.to_string());
    let cid = ClientForm {
        protocol: "fastcgi".into(),
        remote_addr: Some(format!("127.0.0.1:{port}")),
        instruction: Some(String::new()),
        event_handlers: Some(vec![
            json!({"event_pattern": "fastcgi_connected", "handler": {"type": "static", "actions": [{
                "type": "fastcgi_request", "path": "/echo", "query": "chain=connected&step=0"
            }]}}),
            json!({"event_pattern": "fastcgi_response", "handler": {
                "type": "script", "language": "python", "code": code
            }}),
        ]),
        ..Default::default()
    }
    .create(
        &state,
        netget::llm::OllamaClient::new("http://127.0.0.1:1"),
        tx,
    )
    .await
    .unwrap();

    wait_for_decision(&mut status, "decision=followup_depth").await;
    for (query, expect_limit) in [("chain=injected&step=0", true), ("after=limit", false)] {
        let outcome = state
            .send_to_client(
                cid,
                json!({"type": "fastcgi_request", "path": "/echo", "query": query}),
                Duration::from_secs(15),
            )
            .await
            .unwrap();
        assert!(
            matches!(outcome, ClientSendOutcome::Sent { .. }),
            "{outcome:?}"
        );
        if expect_limit {
            wait_for_decision(&mut status, "decision=followup_depth").await;
        }
    }

    let per_chain = MAX_FOLLOWUP_DEPTH + 1;
    let rows = logs(
        &state,
        AccessLogOwner::Client(cid.as_u32()),
        "fastcgi_response",
        2 * per_chain + 1,
    )
    .await;
    let echoed: Vec<Value> = rows
        .iter()
        .map(|row| serde_json::from_str(row.request["body"].as_str().unwrap()).unwrap())
        .collect();
    let expected: Vec<String> = ["connected", "injected"]
        .into_iter()
        .flat_map(|chain| {
            (0..=MAX_FOLLOWUP_DEPTH).map(move |step| format!("chain={chain}&step={step}"))
        })
        .chain(std::iter::once("after=limit".to_string()))
        .collect();
    assert_eq!(
        echoed
            .iter()
            .map(|reply| reply["query"].as_str().unwrap())
            .collect::<Vec<_>>(),
        expected,
        "flup must see exactly the permitted requests and the later operator control"
    );
    for (last, chain) in [
        (per_chain - 1, "connected"),
        (2 * per_chain - 1, "injected"),
    ] {
        assert_eq!(
            rows[last].response[0]["query"],
            format!("chain={chain}&step={per_chain}"),
            "even the terminal reply reached its handler, which proposed one more request"
        );
    }
    state.remove_client(cid).await;
    drop(child.stdin.take());
    let _ = tokio::time::timeout(Duration::from_secs(10), child.wait()).await;
}

#[tokio::test]
async fn flup_action_queue_refuses_excess_and_keeps_serving_operator_requests() {
    // The dispatcher submits the batch without yielding on this single-threaded runtime.
    // The 17th action therefore reaches a full 16-action queue before the session can drain it.
    let (mut child, port) = start_flup().await;
    let state = state();
    let (tx, mut status) = mpsc::unbounded_channel();
    let requests = (0..17)
        .map(|n| json!({"type": "fastcgi_request", "path": "/echo", "query": format!("batch={n}")}))
        .collect::<Vec<_>>();
    let cid = ClientForm {
        protocol: "fastcgi".into(),
        remote_addr: Some(format!("127.0.0.1:{port}")),
        instruction: Some(String::new()),
        event_handlers: Some(vec![
            json!({"event_pattern": "fastcgi_connected", "handler": {
                "type": "static", "actions": requests
            }}),
            json!({"event_pattern": "fastcgi_response", "handler": {
                "type": "static", "actions": []
            }}),
        ]),
        ..Default::default()
    }
    .create(
        &state,
        netget::llm::OllamaClient::new("http://127.0.0.1:1"),
        tx,
    )
    .await
    .unwrap();
    wait_for_decision(&mut status, "decision=followup_queue_full").await;
    let owner = AccessLogOwner::Client(cid.as_u32());
    assert_eq!(logs(&state, owner, "fastcgi_response", 16).await.len(), 16);

    let outcome = state
        .send_to_client(
            cid,
            json!({"type": "fastcgi_request", "path": "/echo", "query": "operator=ready"}),
            Duration::from_secs(15),
        )
        .await
        .unwrap();
    assert!(
        matches!(outcome, ClientSendOutcome::Sent { .. }),
        "{outcome:?}"
    );
    let rows = logs(&state, owner, "fastcgi_response", 17).await;
    let observed: Vec<String> = rows
        .iter()
        .map(|row| {
            let echo: Value = serde_json::from_str(row.request["body"].as_str().unwrap()).unwrap();
            echo["query"].as_str().unwrap().to_string()
        })
        .collect();
    let expected: Vec<String> = (0..16)
        .map(|n| format!("batch={n}"))
        .chain(std::iter::once("operator=ready".to_string()))
        .collect();
    assert_eq!(observed, expected);

    state.remove_client(cid).await;
    drop(child.stdin.take());
    let _ = tokio::time::timeout(Duration::from_secs(10), child.wait()).await;
}

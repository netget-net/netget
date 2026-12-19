//! NetGet's FastCGI client against flup 1.0.3 — an independent WSGI FastCGI server, unchanged:
//! A handler sends a GET with params and a header, then sends a POST whose header depends on
//! the CGI application's echo of the GET. Also checks a 200 000-byte answer, FCGI_STDERR, 404,
//! a redirect, GET_VALUES, and a slow request the client aborts after its timeout. Fails if
//! the peer is missing.
use crate::helpers::fastcgi::{logs, peer_script, python, state};
use netget::cli::management::ClientForm;
use netget::state::{client_handles::ClientSendOutcome, AccessLogOwner};
use serde_json::{json, Value};
use std::time::Duration;
use tokio::io::AsyncBufReadExt;
use tokio::sync::mpsc;

const POST_AFTER_ECHO: &str = r#"
import json, sys

event = json.load(sys.stdin)['event']
actions = []
if event.get('status') == 200 and event['headers'].get('x-flup') == 'yes':
    echo = json.loads(event['body'])
    if echo['method'] == 'GET':
        actions = [{
            'type': 'fastcgi_request',
            'method': 'POST',
            'path': '/echo',
            'headers': {'Content-Type': 'text/plain', 'X-Test': 'echoed-' + echo['custom']},
            'body': 'b' * 100_000,
        }]
print(json.dumps({'actions': actions}))
"#;

#[tokio::test(flavor = "multi_thread")]
async fn client_sends_requests_to_flup() {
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
    let port = first["port"].as_u64().unwrap();
    let state = state();
    let (tx, _status_rx) = mpsc::unbounded_channel();
    let cid = ClientForm {
        protocol: "fastcgi".into(),
        remote_addr: Some(format!("127.0.0.1:{port}")),
        instruction: Some(String::new()),
        startup_params: Some(json!({"document_root": "/srv/app", "request_timeout_secs": 1})),
        event_handlers: Some(vec![
            json!({"event_pattern": "fastcgi_connected", "handler": {"type": "static", "actions": [{
                "type": "fastcgi_request", "path": "/echo", "query": "x=1",
                "headers": {"X-Test": "flup"}, "params": {"NETGET_CUSTOM": "yes"}
            }]}}),
            json!({"event_pattern": "fastcgi_response", "handler": {
                "type": "script", "language": "python", "code": POST_AFTER_ECHO
            }}),
            json!({"event_pattern": "fastcgi_values", "handler": {"type": "static", "actions": []}}),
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
    let owner = AccessLogOwner::Client(cid.as_u32());
    let handled = logs(&state, owner, "fastcgi_response", 2).await;
    assert_eq!(
        (
            handled[0].request["status"].as_u64(),
            handled[0].request["headers"]["x-flup"].as_str()
        ),
        (Some(200), Some("yes"))
    );
    let echo: Value = serde_json::from_str(handled[0].request["body"].as_str().unwrap()).unwrap();
    assert_eq!(
        echo,
        json!({"method": "GET", "uri": "/echo?x=1", "query": "x=1", "script_filename": "/srv/app/echo", "content_type": null, "x_test": "flup", "custom": "yes", "body_length": 0, "body_head": ""})
    );
    // The CGI application reports what it parsed from FastCGI, including the POST header
    // that the handler built using the first response.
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
    state.remove_client(cid).await;
    drop(child.stdin.take());
    let _ = tokio::time::timeout(Duration::from_secs(10), child.wait()).await;
}

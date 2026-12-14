//! The DevTools client against NetGet's own endpoint, which shows that the pair agrees and
//! nothing more: attach, navigate (a load, a refusal), evaluate (a value, a throw), a raw
//! method on the page and on the browser, refusals before the wire, and a lost target.
use netget::{
    cli::management::{ClientForm, ServerForm},
    state::{
        app_state::AppState, client_handles::ClientSendOutcome, AccessLogOwner, ClientId, ServerId,
    },
};
use serde_json::{json, Value};
use std::time::Duration;
use tokio::sync::mpsc;

pub async fn client(
    remote: String,
    params: Option<Value>,
    handlers: Vec<Value>,
) -> Result<(AppState, ClientId), String> {
    let state = AppState::new_with_options(false, "http://127.0.0.1:1".into());
    let (tx, _) = mpsc::unbounded_channel();
    let id = ClientForm {
        protocol: "chrome-devtools".into(),
        remote_addr: Some(remote),
        instruction: Some("Drive the browser".into()),
        startup_params: params,
        event_handlers: Some(handlers),
        ..Default::default()
    }
    .create(
        &state,
        netget::llm::OllamaClient::new("http://127.0.0.1:1"),
        tx,
    )
    .await
    .map_err(|e| format!("{e:#}"))?;
    let ready = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            if state.has_client_handle(id).await {
                return Ok(());
            }
            let status = format!("{:?}", state.get_client(id).await.map(|c| c.status));
            if status.contains("Error") {
                return Err(status);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .map_err(|_| "client never connected".to_string())?;
    ready.map(|()| (state, id))
}

pub fn quiet() -> Vec<Value> {
    vec![json!({"event_pattern":"*","handler":{"type":"static","actions":[]}})]
}

pub async fn events(state: &AppState, id: ClientId, kind: &str) -> Vec<Value> {
    state
        .list_access_logs_for(Some(AccessLogOwner::Client(id.as_u32())), None)
        .await
        .into_iter()
        // The log lists newest first; these helpers give arrival order.
        .rev()
        .filter(|entry| entry.event_type == kind)
        .map(|entry| entry.request)
        .collect()
}

pub async fn wait_events(state: &AppState, id: ClientId, kind: &str, count: usize) -> Vec<Value> {
    tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            let found = events(state, id, kind).await;
            if found.len() >= count {
                break found;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("the client never raised {count} {kind} event(s)"))
}

pub async fn inject(state: &AppState, id: ClientId, action: Value) -> ClientSendOutcome {
    state
        .send_to_client(id, action, Duration::from_secs(60))
        .await
        .expect("injected action")
}

async fn netget_browser(handlers: Vec<Value>) -> (AppState, ServerId, u16) {
    let server = AppState::new_with_options(false, "http://127.0.0.1:1".into());
    let (tx, _) = mpsc::unbounded_channel();
    let sid = ServerForm {
        protocol: "chrome-devtools".into(),
        port: Some(0),
        host: Some("127.0.0.1".into()),
        instruction: Some("a browser".into()),
        startup_params: Some(json!({"product": "Chrome/157.0.8103.79"})),
        event_handlers: Some(handlers),
        ..Default::default()
    }
    .create(&server, tx)
    .await
    .unwrap();
    let port = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Some(a) = server.get_server(sid).await.and_then(|s| s.local_addr) {
                break a.port();
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    (server, sid, port)
}

#[tokio::test]
async fn netget_pair_navigates_evaluates_and_calls() {
    let rule = |event: &str, matching: Value, actions: Value| {
        let mut rule =
            json!({"event_pattern": event, "handler": {"type": "static", "actions": actions}});
        if !matching.is_null() {
            rule["match"] = matching;
        }
        rule
    };
    let (server, sid, port) = netget_browser(vec![
        rule(
            "cdp_navigate",
            json!({"url": "https://down.test/"}),
            json!([{"type":"cdp_navigation_failed","error":"net::ERR_CONNECTION_REFUSED"}]),
        ),
        rule(
            "cdp_navigate",
            Value::Null,
            json!([{"type":"cdp_navigation","status":200,"title":"Pair"}]),
        ),
        rule(
            "cdp_evaluate",
            json!({"expression": "location.href"}),
            json!([{"type":"cdp_evaluate_result","value":"about:blank"}]),
        ),
        rule(
            "cdp_evaluate",
            json!({"expression": "document.title"}),
            json!([{"type":"cdp_evaluate_result","value":"Pair"}]),
        ),
        rule(
            "cdp_evaluate",
            json!({"expression": "throw 1"}),
            json!([{"type":"cdp_exception","message":"Uncaught 1"}]),
        ),
        rule(
            "cdp_evaluate",
            Value::Null,
            json!([{"type":"cdp_evaluate_result","value":{"n":[1,2,3]}}]),
        ),
        rule(
            "cdp_method",
            Value::Null,
            json!([{"type":"cdp_result","result":{"entries":[]}}]),
        ),
    ])
    .await;
    let (state, id) = client(format!("127.0.0.1:{port}"), None, quiet())
        .await
        .unwrap();
    let connected = wait_events(&state, id, "cdp_connected", 1).await;
    assert_eq!(connected[0]["product"], "Chrome/157.0.8103.79");
    assert_eq!(connected[0]["protocol_version"], "1.3");
    assert_eq!(connected[0]["url"], "about:blank");

    inject(
        &state,
        id,
        json!({"type":"cdp_navigate","url":"https://pair.test/"}),
    )
    .await;
    inject(
        &state,
        id,
        json!({"type":"cdp_navigate","url":"https://down.test/"}),
    )
    .await;
    let navigated = wait_events(&state, id, "cdp_navigated", 2).await;
    assert_eq!(
        navigated[0],
        json!({"url":"https://pair.test/","ok":true,"title":"Pair"})
    );
    assert_eq!(
        navigated[1],
        json!({"url":"https://down.test/","ok":false,"error":"net::ERR_CONNECTION_REFUSED"})
    );

    inject(
        &state,
        id,
        json!({"type":"cdp_evaluate","expression":"({n: [1, 2, 3]})"}),
    )
    .await;
    inject(
        &state,
        id,
        json!({"type":"cdp_evaluate","expression":"throw 1"}),
    )
    .await;
    let evaluated = wait_events(&state, id, "cdp_evaluated", 2).await;
    assert_eq!(
        evaluated[0],
        json!({"expression":"({n: [1, 2, 3]})","value":{"n":[1,2,3]}})
    );
    assert_eq!(
        evaluated[1],
        json!({"expression":"throw 1","exception":"Uncaught 1"})
    );

    inject(
        &state,
        id,
        json!({"type":"cdp_call","method":"Page.getNavigationHistory"}),
    )
    .await;
    inject(
        &state,
        id,
        json!({"type":"cdp_call","method":"Browser.getVersion","browser":true}),
    )
    .await;
    inject(
        &state,
        id,
        json!({"type":"cdp_call","method":"Audits.getEncodedResponse","params":{"requestId":"1"}}),
    )
    .await;
    let calls = wait_events(&state, id, "cdp_call_result", 3).await;
    assert_eq!(
        calls[0]["result"]["entries"][0]["url"],
        "https://pair.test/"
    );
    assert_eq!(calls[1]["result"]["product"], "Chrome/157.0.8103.79");
    assert_eq!(
        calls[2],
        json!({"method":"Audits.getEncodedResponse","result":{"entries":[]}})
    );
    let asked: Vec<Value> = server
        .list_access_logs(None)
        .await
        .into_iter()
        .filter(|e| e.event_type == "cdp_method")
        .map(|e| e.request)
        .collect();
    assert_eq!(asked[0]["method"], "Audits.getEncodedResponse");
    assert_eq!(asked[0]["params"], json!({"requestId":"1"}));

    for bad in [
        json!({"type":"cdp_navigate","url":""}),
        json!({"type":"cdp_evaluate"}),
        json!({"type":"cdp_call","method":"no dot"}),
        json!({"type":"cdp_call","method":"Page.navigate","params":[1]}),
        json!({"type":"cdp_screenshot"}),
    ] {
        let refused = inject(&state, id, bad.clone()).await;
        assert!(
            matches!(refused, ClientSendOutcome::Rejected { .. }),
            "{bad}: {refused:?}"
        );
    }
    let quit = inject(&state, id, json!({"type":"disconnect"})).await;
    assert!(matches!(quit, ClientSendOutcome::Disconnected), "{quit:?}");
    state.remove_client(id).await;
    server.remove_server(sid).await;
}

#[tokio::test]
async fn a_browser_that_is_not_there_fails_the_connect() {
    let error = client("127.0.0.1:1".into(), None, quiet())
        .await
        .err()
        .expect("refused");
    assert!(!error.is_empty());
    // An HTTP server that is not a browser.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        while let Ok((mut socket, _)) = listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = socket.read(&mut buf).await;
            let _ = socket
                .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                .await;
        }
    });
    let error = client(format!("127.0.0.1:{port}"), None, quiet())
        .await
        .err()
        .expect("refused");
    assert!(error.contains("404"), "{error}");
    let error = client(
        "127.0.0.1:1".into(),
        Some(json!({"load_timeout_secs": 0})),
        quiet(),
    )
    .await
    .err()
    .expect("refused");
    assert!(error.contains("load_timeout_secs"), "{error}");
}

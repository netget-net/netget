//! The JetDirect client against NetGet's own JetDirect server and against a hand-written
//! printer: the handler asks the status, prints a PJL job with job status on in answer, and
//! disconnects on the END; injected actions are sent or refused; and the bound on a printer
//! message without a form feed admits its limit and ends the session one byte over.
use netget::{
    cli::management::{ClientForm, ServerForm},
    server::jetdirect::wire::{FF, MAX_MESSAGE_BYTES, UEL},
    state::{
        app_state::AppState, client_handles::ClientSendOutcome, AccessLogOwner, ClientId,
        ClientStatus, ServerId,
    },
};
use serde_json::{json, Value};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::mpsc,
};

pub fn rule(pattern: &str, actions: Value) -> Value {
    json!({"event_pattern": pattern, "handler": {"type": "static", "actions": actions}})
}

pub async fn try_start(
    state: &AppState,
    remote: String,
    handlers: Vec<Value>,
) -> Result<ClientId, String> {
    let llm = netget::llm::OllamaClient::new("http://127.0.0.1:1");
    let (tx, mut rx) = mpsc::unbounded_channel::<String>();
    tokio::spawn(async move { while rx.recv().await.is_some() {} });
    let id = ClientForm {
        protocol: "jetdirect".into(),
        remote_addr: Some(remote),
        instruction: Some(String::new()),
        event_handlers: Some(handlers),
        ..Default::default()
    }
    .create(state, llm, tx)
    .await
    .map_err(|e| format!("{e:#}"))?;
    tokio::time::timeout(Duration::from_secs(10), async {
        while !state.has_client_handle(id).await {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .map_err(|_| "the client never registered its command channel".to_string())?;
    Ok(id)
}

pub fn new_state() -> AppState {
    AppState::new_with_options(false, "http://127.0.0.1:1".into())
}

/// Rows of one event type for `owner`, in arrival order, once there are `count`.
pub async fn wait_rows(
    state: &AppState,
    owner: AccessLogOwner,
    kind: &str,
    count: usize,
) -> Vec<Value> {
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let rows: Vec<Value> = state
                .list_access_logs_for(Some(owner.clone()), None)
                .await
                .into_iter()
                .rev()
                .filter(|e| e.event_type == kind)
                .map(|e| e.request)
                .collect();
            if rows.len() >= count {
                break rows;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for {count} {kind} events"))
}

pub async fn wait_status(state: &AppState, id: ClientId, done: impl Fn(&ClientStatus) -> bool) {
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            if let Some(status) = state.get_client(id).await.map(|c| c.status) {
                if done(&status) {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the client reached the expected status");
}

/// NetGet's JetDirect server on `state`, answering from static handlers.
async fn printer(state: &AppState) -> (ServerId, String) {
    let (tx, mut rx) = mpsc::unbounded_channel::<String>();
    tokio::spawn(async move { while rx.recv().await.is_some() {} });
    let id = ServerForm {
        protocol: "jetdirect".into(),
        port: Some(0),
        host: Some("127.0.0.1".into()),
        instruction: Some(String::new()),
        event_handlers: Some(vec![
            rule(
                "jetdirect_status_query",
                json!([{"type":"jetdirect_status","code":10001,"display":"Ready","online":true}]),
            ),
            rule(
                "jetdirect_job_received",
                json!([{"type":"jetdirect_job_done","pages":2}]),
            ),
        ]),
        ..Default::default()
    }
    .create(state, tx)
    .await
    .unwrap();
    let port = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Some(addr) = state.get_server(id).await.and_then(|s| s.local_addr) {
                break addr.port();
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    (id, format!("127.0.0.1:{port}"))
}

#[tokio::test]
async fn status_then_a_job_with_status_then_disconnect_on_the_end() {
    let state = new_state();
    let (server, remote) = printer(&state).await;
    let client = try_start(
        &state,
        remote,
        vec![
            rule(
                "jetdirect_connected",
                json!([{"type":"jetdirect_pjl_query","command":"INFO","argument":"STATUS"}]),
            ),
            json!({"event_pattern":"jetdirect_pjl_message","handler":{"type":"script","language":"python","code":concat!(
                "import json,sys\n",
                "e=json.load(sys.stdin)['event']\n",
                "a=[]\n",
                "if e['command']=='INFO STATUS' and e['fields'].get('ONLINE')=='TRUE':\n",
                "    a=[{'type':'jetdirect_print','document':'one\\ftwo\\f','job_name':'memo','job_status':True}]\n",
                "elif e['command']=='USTATUS JOB' and 'PAGES' in e['fields']:\n",
                "    a=[{'type':'disconnect'}]\n",
                "print(json.dumps({'actions':a}))\n"
            )}}),
            rule("jetdirect_job_sent", json!([])),
        ],
    )
    .await
    .unwrap();
    wait_status(&state, client, |s| matches!(s, ClientStatus::Disconnected)).await;
    let owner = AccessLogOwner::Client(client.as_u32());
    let messages = wait_rows(&state, owner.clone(), "jetdirect_pjl_message", 3).await;
    assert_eq!(messages[0]["command"], "INFO STATUS");
    assert_eq!(messages[0]["fields"]["CODE"], "10001");
    assert_eq!(messages[0]["fields"]["DISPLAY"], "Ready");
    assert_eq!(messages[1]["command"], "USTATUS JOB");
    assert_eq!(messages[1]["lines"][0], "START");
    assert_eq!(messages[2]["fields"]["PAGES"], "2");
    assert_eq!(messages[2]["fields"]["NAME"], "memo");
    let sent = wait_rows(&state, owner, "jetdirect_job_sent", 1).await;
    assert_eq!(sent[0]["wrapped"], true);
    assert_eq!(sent[0]["job_name"], "memo");
    // What the server saw: the document alone, its two pages, with status asked for.
    let jobs = wait_rows(
        &state,
        AccessLogOwner::Server(server.as_u32()),
        "jetdirect_job_received",
        1,
    )
    .await;
    assert_eq!(jobs[0]["name"], "memo");
    assert_eq!(jobs[0]["size"], 8);
    assert_eq!(jobs[0]["form_feeds"], 2);
    assert_eq!(jobs[0]["job_status_requested"], true);
    state.remove_client(client).await;
}

#[tokio::test]
async fn injected_actions_are_sent_or_refused() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let device = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut got = Vec::new();
        stream.read_to_end(&mut got).await.unwrap();
        got
    });
    let state = new_state();
    let client = try_start(&state, addr.to_string(), vec![rule("*", json!([]))])
        .await
        .unwrap();
    for bad in [
        json!({"type":"jetdirect_pjl_query","command":"RESET","argument":""}),
        json!({"type":"jetdirect_pjl_query","command":"INFO","argument":"ID\r\n@PJL RESET"}),
        json!({"type":"jetdirect_print","document":"zz","encoding":"hex"}),
        json!({"type":"jetdirect_print","document":"x","job_name":"a\"b"}),
    ] {
        let refused = state
            .send_to_client(client, bad.clone(), Duration::from_secs(5))
            .await
            .unwrap();
        assert!(
            matches!(refused, ClientSendOutcome::Rejected { .. }),
            "{bad}: {refused:?}"
        );
    }
    for good in [
        json!({"type":"jetdirect_pjl_query","command":"inquire","argument":"COPIES"}),
        json!({"type":"jetdirect_print","document":"1b45","encoding":"hex"}),
    ] {
        let sent = state
            .send_to_client(client, good.clone(), Duration::from_secs(5))
            .await
            .unwrap();
        assert!(
            matches!(sent, ClientSendOutcome::Sent { .. }),
            "{good}: {sent:?}"
        );
    }
    let closed = state
        .send_to_client(client, json!({"type":"disconnect"}), Duration::from_secs(5))
        .await
        .unwrap();
    assert!(
        matches!(closed, ClientSendOutcome::Disconnected),
        "{closed:?}"
    );
    let got = tokio::time::timeout(Duration::from_secs(20), device)
        .await
        .unwrap()
        .unwrap();
    let mut want = UEL.to_vec();
    want.extend_from_slice(b"@PJL\r\n@PJL INQUIRE COPIES\r\n");
    want.extend_from_slice(UEL);
    want.extend_from_slice(b"\x1bE");
    assert_eq!(
        String::from_utf8_lossy(&got),
        String::from_utf8_lossy(&want)
    );
    state.remove_client(client).await;
}

#[tokio::test]
async fn a_message_bound_admits_its_limit_and_ends_the_session_one_byte_over() {
    for (unterminated, ends) in [(MAX_MESSAGE_BYTES, false), (MAX_MESSAGE_BYTES + 1, true)] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let device = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut bytes = b"@PJL INFO CONFIG\r\n".to_vec();
            bytes.resize(unterminated, b'a');
            stream.write_all(&bytes).await.unwrap();
            stream.write_all(&[FF]).await.ok();
            let mut sink = [0u8; 64];
            let _ = stream.read(&mut sink).await;
        });
        let state = new_state();
        let client = try_start(&state, addr.to_string(), vec![rule("*", json!([]))])
            .await
            .unwrap();
        let owner = AccessLogOwner::Client(client.as_u32());
        if ends {
            wait_status(&state, client, |s| matches!(s, ClientStatus::Error(_))).await;
            assert!(wait_rows(&state, owner, "jetdirect_pjl_message", 0)
                .await
                .is_empty());
        } else {
            let message = wait_rows(&state, owner, "jetdirect_pjl_message", 1).await;
            assert_eq!(message[0]["command"], "INFO CONFIG");
            assert!(matches!(
                state.get_client(client).await.unwrap().status,
                ClientStatus::Connected
            ));
        }
        state.remove_client(client).await;
        device.abort();
    }
}

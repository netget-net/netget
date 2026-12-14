//! The ISO 8583 acquirer against a hand-written host: the model's first message goes out with a
//! trace number filled in, the host's response comes back as an event matched to it with the
//! card number masked, a host-initiated echo test is raised and answered, injected actions are
//! sent or refused, and an over-long or undecodable reply ends the session.
use netget::{
    cli::management::ClientForm,
    server::iso8583::codec::{self, BitmapEncoding, LengthHeader, Message},
    server::iso8583::Framing,
    state::{
        app_state::AppState, client_handles::ClientSendOutcome, AccessLogOwner, ClientId,
        ClientStatus,
    },
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::time::Duration;
use tokio::{io::AsyncWriteExt, net::TcpListener, sync::mpsc};

pub const PAN: &str = "4111111111111111";

pub fn framing() -> Framing {
    Framing {
        header: LengthHeader::TwoByteBinary,
        bitmap: BitmapEncoding::Hex,
        max: codec::DEFAULT_MAX_MESSAGE_BYTES,
    }
}

pub fn message(mti: &str, fields: &[(usize, &str)]) -> Message {
    Message {
        mti: mti.into(),
        fields: fields
            .iter()
            .map(|(n, v)| (*n, v.to_string()))
            .collect::<BTreeMap<_, _>>(),
    }
}

pub fn framed(message: &Message) -> Vec<u8> {
    codec::frame(
        &codec::encode(message, BitmapEncoding::Hex).unwrap(),
        LengthHeader::TwoByteBinary,
    )
    .unwrap()
}

pub async fn start(remote: String, handlers: Vec<Value>, params: Value) -> (AppState, ClientId) {
    let state = AppState::new_with_options(false, "http://127.0.0.1:1".into());
    let llm = netget::llm::OllamaClient::new("http://127.0.0.1:1");
    let (tx, mut rx) = mpsc::unbounded_channel::<String>();
    tokio::spawn(async move { while rx.recv().await.is_some() {} });
    let id = ClientForm {
        protocol: "iso8583".into(),
        remote_addr: Some(remote),
        instruction: Some(String::new()),
        event_handlers: Some(handlers),
        startup_params: Some(params),
        ..Default::default()
    }
    .create(&state, llm, tx)
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        while !state.has_client_handle(id).await {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    (state, id)
}

/// The events of one type the client raised, in arrival order, once there are `count`.
pub async fn wait_events(state: &AppState, id: ClientId, kind: &str, count: usize) -> Vec<Value> {
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let rows: Vec<Value> = state
                .list_access_logs_for(Some(AccessLogOwner::Client(id.as_u32())), None)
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

fn rule(pattern: &str, actions: Value) -> Value {
    json!({"event_pattern": pattern, "handler": {"type": "static", "actions": actions}})
}

#[tokio::test]
async fn a_purchase_its_response_a_host_echo_and_injected_actions() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (answered_tx, echo_answered) = tokio::sync::oneshot::channel::<()>();
    let host = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        // The model's purchase, with the trace number the client filled in.
        let request = netget::server::iso8583::read_message(&mut stream, framing())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(request.mti, "0200");
        assert_eq!(request.fields[&2], PAN);
        assert_eq!(request.fields[&11], "000001");
        let reply = message(
            "0210",
            &[(2, PAN), (11, "000001"), (38, "XYZ789"), (39, "00")],
        );
        stream.write_all(&framed(&reply)).await.unwrap();
        // The host's own echo test; the model answers it with an 0810.
        let echo = message("0800", &[(11, "900001"), (70, "301")]);
        stream.write_all(&framed(&echo)).await.unwrap();
        let answer = netget::server::iso8583::read_message(&mut stream, framing())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(answer.mti, "0810");
        assert_eq!(answer.fields[&39], "00");
        answered_tx.send(()).unwrap();
        // An injected reversal, its trace number given.
        let reversal = netget::server::iso8583::read_message(&mut stream, framing())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reversal.mti, "0400");
        assert_eq!(reversal.fields[&11], "000077");
        // Then the client disconnects.
        let end = netget::server::iso8583::read_message(&mut stream, framing())
            .await
            .unwrap();
        assert!(end.is_none());
    });
    let (state, id) = start(
        addr.to_string(),
        vec![
            rule(
                "iso8583_connected",
                json!([{"type":"iso8583_send","mti":"0200","fields":{"2":PAN,"3":"000000","4":"000000001000"}}]),
            ),
            json!({"event_pattern":"iso8583_message","handler":{"type":"script","language":"python","code":concat!(
                "import json,sys\n",
                "e=json.load(sys.stdin)['event']\n",
                "a=[{'type':'iso8583_send','mti':'0810','fields':{'11':e['stan'],'39':'00','70':'301'}}] if e['mti']=='0800' else []\n",
                "print(json.dumps({'actions':a}))\n"
            )}}),
        ],
        json!({}),
    )
    .await;
    let messages = wait_events(&state, id, "iso8583_message", 2).await;
    assert_eq!(messages[0]["mti"], "0210");
    assert_eq!(messages[0]["answers"], true);
    assert_eq!(messages[0]["fields"]["39"], "00");
    assert_eq!(messages[0]["fields"]["2"], "411111******1111");
    assert_eq!(messages[0]["pan_last4"], "1111");
    assert_eq!(messages[1]["mti"], "0800");
    assert_eq!(messages[1]["answers"], false);
    let all = serde_json::to_string(&messages).unwrap();
    assert!(!all.contains(PAN), "the full card number reached an event");
    // Inject only once the host has read the model's echo answer, so it reads them in order.
    echo_answered.await.unwrap();
    // A malformed injected action is refused and nothing is sent.
    let refused = state
        .send_to_client(
            id,
            json!({"type":"iso8583_send","mti":"0400","fields":{"4":"ten euros"}}),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert!(
        matches!(refused, ClientSendOutcome::Rejected { .. }),
        "{refused:?}"
    );
    let sent = state
        .send_to_client(
            id,
            json!({"type":"iso8583_send","mti":"0400","fields":{"4":"000000001000","11":"000077"}}),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert!(matches!(sent, ClientSendOutcome::Sent { .. }), "{sent:?}");
    state
        .send_to_client(id, json!({"type":"disconnect"}), Duration::from_secs(5))
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(20), host)
        .await
        .unwrap()
        .unwrap();
    state.remove_client(id).await;
}

#[tokio::test]
async fn an_over_long_or_undecodable_reply_ends_the_session() {
    for reply in [
        // Announces one byte more than max_message_bytes (128 here).
        {
            let mut b = 129u16.to_be_bytes().to_vec();
            b.extend_from_slice(&[b'0'; 129]);
            b
        },
        // A numeric element holding letters.
        {
            let body = b"02103000000000000000ABCDEF000000000100";
            let mut b = (body.len() as u16).to_be_bytes().to_vec();
            b.extend_from_slice(body);
            b
        },
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let host = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(&reply).await.unwrap();
            // Hold the connection until the client gives up on it.
            let mut sink = [0u8; 64];
            let _ = tokio::io::AsyncReadExt::read(&mut stream, &mut sink).await;
        });
        let (state, id) = start(
            addr.to_string(),
            vec![rule("*", json!([]))],
            json!({"max_message_bytes": 128}),
        )
        .await;
        wait_status(&state, id, |s| matches!(s, ClientStatus::Error(_))).await;
        assert!(wait_events(&state, id, "iso8583_message", 0)
            .await
            .is_empty());
        state.remove_client(id).await;
        host.abort();
    }
    // The bound itself is read: 128 bytes announced and sent is a message.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let host = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        // MTI 4 + bitmap 16 + 11 (6) + 48 (LLL 3 + 99) = 128.
        let at_bound = message("0800", &[(11, "000001"), (48, &"y".repeat(99))]);
        let bytes = framed(&at_bound);
        assert_eq!(bytes.len(), 130);
        stream.write_all(&bytes).await.unwrap();
        let mut sink = [0u8; 64];
        let _ = tokio::io::AsyncReadExt::read(&mut stream, &mut sink).await;
    });
    let (state, id) = start(
        addr.to_string(),
        vec![rule("*", json!([]))],
        json!({"max_message_bytes": 128}),
    )
    .await;
    let messages = wait_events(&state, id, "iso8583_message", 1).await;
    assert_eq!(messages[0]["fields"]["48"].as_str().unwrap().len(), 99);
    state.remove_client(id).await;
    host.abort();
}

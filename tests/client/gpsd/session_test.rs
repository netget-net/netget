//! The gpsd client against a hand-written gpsd: the banner, the model's watch, the report budget
//! (two raised, the rest counted and told with the next raised one), the model watching again
//! in answer to an object, injected commands sent or refused, the line bound on both sides, and
//! a peer that is not gpsd refused at connect.
use netget::{
    cli::management::ClientForm,
    client::gpsd::MAX_LINE_BYTES,
    state::{
        app_state::AppState, client_handles::ClientSendOutcome, AccessLogOwner, ClientId,
        ClientStatus,
    },
};
use serde_json::{json, Value};
use std::time::Duration;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::mpsc,
};

pub const BANNER: &str =
    "{\"class\":\"VERSION\",\"release\":\"3.25\",\"rev\":\"3.25\",\"proto_major\":3,\"proto_minor\":15}\r\n";
pub const WATCH_JSON: &str = "?WATCH={\"enable\":true,\"json\":true,\"nmea\":false};";

pub fn tpv(n: u32) -> String {
    format!("{{\"class\":\"TPV\",\"device\":\"/dev/ttyUSB0\",\"mode\":3,\"lat\":48.{n},\"lon\":11.5}}\r\n")
}

pub async fn try_start(
    remote: String,
    handlers: Vec<Value>,
    params: Value,
) -> Result<(AppState, ClientId), String> {
    let state = AppState::new_with_options(false, "http://127.0.0.1:1".into());
    let llm = netget::llm::OllamaClient::new("http://127.0.0.1:1");
    let (tx, mut rx) = mpsc::unbounded_channel::<String>();
    tokio::spawn(async move { while rx.recv().await.is_some() {} });
    let id = ClientForm {
        protocol: "gpsd".into(),
        remote_addr: Some(remote),
        instruction: Some(String::new()),
        event_handlers: Some(handlers),
        startup_params: Some(params),
        ..Default::default()
    }
    .create(&state, llm, tx)
    .await
    .map_err(|e| format!("{e:#}"))?;
    tokio::time::timeout(Duration::from_secs(10), async {
        while !state.has_client_handle(id).await {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .map_err(|_| "the client never registered its command channel".to_string())?;
    Ok((state, id))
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

/// One command line from the client, without its newline; `None` once it closes.
pub async fn command(reader: &mut BufReader<TcpStream>) -> Option<String> {
    let mut line = String::new();
    let n = tokio::time::timeout(Duration::from_secs(20), reader.read_line(&mut line))
        .await
        .expect("the client's next command")
        .unwrap();
    (n > 0).then(|| line.trim_end().to_string())
}

fn rule(pattern: &str, actions: Value) -> Value {
    json!({"event_pattern": pattern, "handler": {"type": "static", "actions": actions}})
}

#[tokio::test]
async fn a_watch_its_budgeted_reports_a_second_watch_and_injected_commands() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stream_done_tx, stream_done) = tokio::sync::oneshot::channel::<()>();
    let gpsd = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut stream = BufReader::new(stream);
        stream.get_mut().write_all(BANNER.as_bytes()).await.unwrap();
        // The model's watch, in answer to gpsd_connected.
        assert_eq!(command(&mut stream).await.unwrap(), WATCH_JSON);
        let mut out = String::from(
            "{\"class\":\"DEVICES\",\"devices\":[{\"class\":\"DEVICE\",\"path\":\"/dev/ttyUSB0\"}]}\r\n\
             {\"class\":\"WATCH\",\"enable\":true,\"json\":true}\r\n",
        );
        for n in 1..=4 {
            out.push_str(&tpv(n));
        }
        out.push_str("{\"class\":\"SKY\",\"satellites\":[]}\r\n");
        // Raw NMEA counts as a report too, and an empty line is nothing at all.
        out.push_str("$GPZDA,123519.00,14,12,2026,00,00*6D\r\n\r\n");
        // An answer after the stream: every report before it has been read and counted.
        out.push_str("{\"class\":\"ERROR\",\"message\":\"Unrecognized request 'X'\"}\r\n");
        stream.get_mut().write_all(out.as_bytes()).await.unwrap();
        // The model watches again in answer to the ERROR; the budget starts over.
        assert_eq!(command(&mut stream).await.unwrap(), WATCH_JSON);
        let again = format!("{{\"class\":\"WATCH\",\"enable\":true}}\r\n{}", tpv(9));
        stream.get_mut().write_all(again.as_bytes()).await.unwrap();
        stream_done_tx.send(()).unwrap();
        // Injected: a poll, then disconnect.
        assert_eq!(command(&mut stream).await.unwrap(), "?POLL;");
        assert_eq!(command(&mut stream).await, None);
    });
    let (state, id) = try_start(
        addr.to_string(),
        vec![
            rule("gpsd_connected", json!([{"type": "gpsd_watch"}])),
            json!({"event_pattern":"gpsd_response","handler":{"type":"script","language":"python","code":concat!(
                "import json,sys\n",
                "e=json.load(sys.stdin)['event']\n",
                "a=[{'type':'gpsd_watch','json':True}] if e['class']=='ERROR' else []\n",
                "print(json.dumps({'actions':a}))\n"
            )}}),
            rule("gpsd_report", json!([])),
        ],
        json!({"report_events": 2}),
    )
    .await
    .unwrap();
    let connected = wait_events(&state, id, "gpsd_connected", 1).await;
    assert_eq!(connected[0]["version"]["release"], "3.25");
    stream_done.await.unwrap();
    let reports = wait_events(&state, id, "gpsd_report", 3).await;
    assert_eq!(reports.len(), 3, "{reports:?}");
    assert_eq!(reports[0]["object"]["lat"], 48.1);
    assert_eq!(reports[0]["suppressed"], 0);
    assert_eq!(reports[1]["object"]["lat"], 48.2);
    // TPV 3 and 4, the SKY and the NMEA sentence were counted, and said with the next report.
    assert_eq!(reports[2]["object"]["lat"], 48.9);
    assert_eq!(reports[2]["suppressed"], 4);
    let responses: Vec<Value> = wait_events(&state, id, "gpsd_response", 4)
        .await
        .into_iter()
        .map(|e| e["class"].clone())
        .collect();
    assert_eq!(
        responses,
        vec![
            json!("DEVICES"),
            json!("WATCH"),
            json!("ERROR"),
            json!("WATCH")
        ]
    );
    // Injected commands: refused when malformed, sent otherwise.
    for bad in [
        json!({"type": "gpsd_watch", "json": "yes"}),
        json!({"type": "gpsd_watch", "json": false, "nmea": false}),
        json!({"type": "gpsd_track"}),
    ] {
        let refused = state
            .send_to_client(id, bad.clone(), Duration::from_secs(5))
            .await
            .unwrap();
        assert!(
            matches!(refused, ClientSendOutcome::Rejected { .. }),
            "{bad}: {refused:?}"
        );
    }
    let sent = state
        .send_to_client(id, json!({"type": "gpsd_poll"}), Duration::from_secs(5))
        .await
        .unwrap();
    assert!(matches!(sent, ClientSendOutcome::Sent { .. }), "{sent:?}");
    let closed = state
        .send_to_client(id, json!({"type": "disconnect"}), Duration::from_secs(5))
        .await
        .unwrap();
    assert!(
        matches!(closed, ClientSendOutcome::Disconnected),
        "{closed:?}"
    );
    tokio::time::timeout(Duration::from_secs(20), gpsd)
        .await
        .unwrap()
        .unwrap();
    state.remove_client(id).await;
}

/// A TPV line exactly `total` bytes long, CR LF included.
fn padded(total: usize) -> String {
    let head = "{\"class\":\"TPV\",\"mode\":1,\"device\":\"";
    let tail = "\"}\r\n";
    format!(
        "{head}{}{tail}",
        "d".repeat(total - head.len() - tail.len())
    )
}

#[tokio::test]
async fn the_line_bound_admits_its_limit_and_ends_the_session_one_byte_over() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (more_tx, more) = tokio::sync::oneshot::channel::<()>();
    let gpsd = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        stream.write_all(BANNER.as_bytes()).await.unwrap();
        stream
            .write_all(padded(MAX_LINE_BYTES).as_bytes())
            .await
            .unwrap();
        more.await.unwrap();
        stream
            .write_all(padded(MAX_LINE_BYTES + 1).as_bytes())
            .await
            .unwrap();
        let mut sink = [0u8; 64];
        let _ = tokio::io::AsyncReadExt::read(&mut stream, &mut sink).await;
    });
    let (state, id) = try_start(addr.to_string(), vec![rule("*", json!([]))], json!({}))
        .await
        .unwrap();
    let at_bound = wait_events(&state, id, "gpsd_report", 1).await;
    assert_eq!(at_bound[0]["class"], "TPV");
    assert!(matches!(
        state.get_client(id).await.unwrap().status,
        ClientStatus::Connected
    ));
    more_tx.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            if let Some(ClientStatus::Error(e)) = state.get_client(id).await.map(|c| c.status) {
                break assert!(e.contains("over"), "{e}");
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the over-long line ends the session");
    assert_eq!(wait_events(&state, id, "gpsd_report", 1).await.len(), 1);
    state.remove_client(id).await;
    gpsd.abort();
}

#[tokio::test]
async fn a_peer_that_is_not_gpsd_is_refused_and_startup_parameters_are_checked() {
    for first in [
        "HTTP/1.1 400 Bad Request\r\n",
        "{\"class\":\"TPV\",\"mode\":1}\r\n",
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let peer = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(first.as_bytes()).await.unwrap();
            let mut sink = [0u8; 64];
            let _ = tokio::io::AsyncReadExt::read(&mut stream, &mut sink).await;
        });
        let error = try_start(addr.to_string(), vec![], json!({}))
            .await
            .err()
            .expect("refused");
        assert!(
            error.contains("JSON") || error.contains("VERSION"),
            "{error}"
        );
        peer.abort();
    }
    let error = try_start("127.0.0.1:1".into(), vec![], json!({"report_events": 101}))
        .await
        .err()
        .expect("refused");
    assert!(error.contains("report_events"), "{error}");
}

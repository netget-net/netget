//! The Icecast client against a hand-written server (its own heads, not the client's parser):
//! a source's PUT head, auth and paced data with its started and ended events; a listen that
//! strips ICY metadata and reports titles; a metadata update's encoding; the status page; a
//! refused source; the body and head bounds on both sides; the password in no event or log.
use netget::{
    cli::management::ClientForm,
    state::{app_state::AppState, AccessLogOwner, ClientId},
};
use serde_json::{json, Value};
use std::time::Duration;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::mpsc,
};

pub async fn client(
    remote: String,
    handlers: Vec<Value>,
    params: Option<Value>,
) -> (AppState, ClientId) {
    let state = AppState::new_with_options(false, "http://127.0.0.1:1".into());
    let llm = netget::llm::OllamaClient::new("http://127.0.0.1:1");
    let (tx, _) = mpsc::unbounded_channel();
    let id = ClientForm {
        protocol: "icecast".into(),
        remote_addr: Some(remote),
        instruction: Some("Run the station".into()),
        event_handlers: Some(handlers),
        startup_params: params,
        ..Default::default()
    }
    .create(&state, llm, tx)
    .await
    .expect("start the Icecast client");
    tokio::time::timeout(Duration::from_secs(10), async {
        while !state.has_client_handle(id).await {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the client registered its command channel");
    (state, id)
}

pub async fn log(state: &AppState, id: ClientId) -> Vec<Value> {
    state
        .list_access_logs_for(Some(AccessLogOwner::Client(id.as_u32())), None)
        .await
        .into_iter()
        .rev()
        .map(|e| serde_json::to_value(e).unwrap())
        .collect()
}

/// Wait for the first event of `kind` and return its data.
pub async fn event(state: &AppState, id: ClientId, kind: &str) -> Value {
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            if let Some(e) = log(state, id)
                .await
                .into_iter()
                .find(|e| e["event_type"] == kind)
            {
                return e["request"].clone();
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("no {kind} event"))
}

/// Handlers that answer nothing: the test drives the client with `send_to_client`.
pub fn quiet() -> Vec<Value> {
    vec![json!({"event_pattern":"*","handler":{"type":"static","actions":[]}})]
}

async fn read_head(reader: &mut BufReader<TcpStream>) -> Vec<String> {
    let mut lines = Vec::new();
    loop {
        let mut line = String::new();
        tokio::time::timeout(Duration::from_secs(20), reader.read_line(&mut line))
            .await
            .expect("a request head")
            .unwrap();
        let line = line.trim_end().to_string();
        if line.is_empty() {
            return lines;
        }
        lines.push(line);
    }
}

/// A server that answers each connection with `answer(head)` (raw bytes) and reports the
/// heads it saw and any body bytes a source sent.
async fn fixture<F>(answer: F) -> (String, mpsc::UnboundedReceiver<(Vec<String>, Vec<u8>)>)
where
    F: Fn(&[String]) -> Vec<u8> + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let (tx, rx) = mpsc::unbounded_channel();
    let answer = std::sync::Arc::new(answer);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let tx = tx.clone();
            let answer = answer.clone();
            tokio::spawn(async move {
                let mut reader = BufReader::new(stream);
                let head = read_head(&mut reader).await;
                if head.is_empty() {
                    // The client's startup probe: it connects and closes.
                    return;
                }
                let _ = reader.get_mut().write_all(&answer(&head)).await;
                let mut body = Vec::new();
                if head[0].starts_with("PUT") {
                    let _ = tokio::time::timeout(
                        Duration::from_secs(20),
                        reader.read_to_end(&mut body),
                    )
                    .await;
                }
                let _ = tx.send((head, body));
            });
        }
    });
    (addr, rx)
}

async fn send(state: &AppState, id: ClientId, action: Value) -> String {
    format!(
        "{:?}",
        state
            .send_to_client(id, action, Duration::from_secs(10))
            .await
            .unwrap()
    )
}

#[tokio::test]
async fn a_source_streams_its_data_at_its_pace() {
    let (addr, mut seen) = fixture(|head| {
        if head[0].starts_with("PUT /private") {
            b"HTTP/1.0 403 Mount reserved\r\n\r\n".to_vec()
        } else {
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.0 200 OK\r\n\r\n".to_vec()
        }
    })
    .await;
    let (state, id) = client(addr, quiet(), Some(json!({"source_password": "hackme"}))).await;
    let sent = send(&state, id, json!({"type":"icecast_source","mount":"/live.mp3","data":"00112233","encoding":"hex","name":"NetGet FM","genre":"Jazz","loop_secs":1,"bytes_per_sec":1000})).await;
    assert!(sent.contains("Executed"), "{sent}");
    let started = event(&state, id, "icecast_source_started").await;
    assert_eq!(
        started,
        json!({"mount":"/live.mp3","status":200,"reason":"OK"})
    );
    let (head, body) = seen.recv().await.unwrap();
    assert_eq!(head[0], "PUT /live.mp3 HTTP/1.1");
    for line in [
        "Authorization: Basic c291cmNlOmhhY2ttZQ==",
        "Content-Type: audio/mpeg",
        "Expect: 100-continue",
        "ice-name: NetGet FM",
        "ice-genre: Jazz",
    ] {
        assert!(
            head.iter().any(|h| h == line),
            "{line} missing from {head:?}"
        );
    }
    // Four bytes, paced 100 a tick, looped for a second.
    assert!(body.len() >= 32 && body.len() % 4 == 0, "{}", body.len());
    assert!(body.chunks(4).all(|c| c == [0x00, 0x11, 0x22, 0x33]));
    let ended = event(&state, id, "icecast_source_ended").await;
    assert_eq!(ended["ended"], "done");
    assert_eq!(ended["bytes_sent"], body.len());
    // A refusal is reported with the server's own status.
    send(
        &state,
        id,
        json!({"type":"icecast_source","mount":"/private","data":"x"}),
    )
    .await;
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let refused = log(&state, id).await.into_iter().any(|e| {
                e["event_type"] == "icecast_source_started" && e["request"]["status"] == 403
            });
            if refused {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the refusal was reported");
    let text = serde_json::to_string(&log(&state, id).await).unwrap();
    assert!(
        !text.contains("hackme") && !text.contains("c291cmNlOmhhY2ttZQ"),
        "{text}"
    );
    // Bad actions are refused before anything is sent.
    for bad in [
        json!({"type":"icecast_source","mount":"live","data":"x"}),
        json!({"type":"icecast_source","mount":"/live","data":"zz","encoding":"hex"}),
        json!({"type":"icecast_source","mount":"/live","data":"x","loop_secs":601}),
        json!({"type":"icecast_listen","mount":"/live","max_bytes":16777217}),
    ] {
        assert!(
            send(&state, id, bad.clone()).await.contains("Rejected"),
            "{bad}"
        );
    }
}

#[tokio::test]
async fn a_listen_strips_icy_metadata_and_reports_titles() {
    let (addr, _seen) = fixture(|head| {
        assert!(head.iter().any(|h| h == "Icy-MetaData: 1"), "{head:?}");
        let mut out = b"HTTP/1.0 200 OK\r\nContent-Type: audio/mpeg\r\nicy-name: Fixture FM\r\nicy-metaint: 8\r\n\r\n".to_vec();
        for (i, title) in ["One", "One", "Two"].iter().enumerate() {
            out.extend(vec![i as u8 + 1; 8]);
            let text = format!("StreamTitle='{title}';");
            let units = text.len().div_ceil(16);
            out.push(units as u8);
            let mut block = text.into_bytes();
            block.resize(units * 16, 0);
            out.extend(block);
        }
        out.extend(vec![9; 8]);
        out
    })
    .await;
    let (state, id) = client(addr, quiet(), None).await;
    send(
        &state,
        id,
        json!({"type":"icecast_listen","mount":"/live.mp3"}),
    )
    .await;
    let heard = event(&state, id, "icecast_listened").await;
    assert_eq!(heard["status"], 200);
    assert_eq!(heard["icy"]["icy-name"], "Fixture FM");
    assert_eq!(heard["titles"], json!(["One", "Two"]));
    assert_eq!(heard["audio_bytes"], 32);
    assert_eq!(heard["first_bytes_hex"], "01010101010101010202020202020202");
}

#[tokio::test]
async fn a_status_body_at_its_bound_is_read_and_one_byte_more_is_not() {
    for (size, read) in [(1024 * 1024, true), (1024 * 1024 + 1, false)] {
        let (addr, _seen) = fixture(move |_| {
            let mut out = format!("HTTP/1.0 200 OK\r\nContent-Length: {size}\r\n\r\n").into_bytes();
            out.extend(vec![b' '; size]);
            out
        })
        .await;
        let (state, id) = client(addr, quiet(), None).await;
        send(&state, id, json!({"type":"icecast_status"})).await;
        // A status read raises its event; the oversized one raises none, then a second
        // request proves the session is still answering.
        send(
            &state,
            id,
            json!({"type":"icecast_listen","mount":"/after","max_secs":1}),
        )
        .await;
        event(&state, id, "icecast_listened").await;
        let statuses = log(&state, id)
            .await
            .into_iter()
            .filter(|e| e["event_type"] == "icecast_status_read")
            .count();
        assert_eq!(statuses == 1, read, "body of {size} bytes");
    }
}

#[tokio::test]
async fn metadata_status_and_body_bounds() {
    let (addr, mut seen) = fixture(|head| {
        if head[0].starts_with("GET /admin") {
            let body = "<?xml version=\"1.0\"?>\n<iceresponse><message>Metadata update successful</message></iceresponse>";
            format!("HTTP/1.0 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len()).into_bytes()
        } else if head[0].starts_with("GET /status") {
            let body = r#"{"icestats":{"source":{"title":"Song","listeners":2}}}"#;
            format!("HTTP/1.0 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len()).into_bytes()
        } else {
            b"HTTP/1.0 404 Not Found\r\n\r\n".to_vec()
        }
    })
    .await;
    let (state, id) = client(addr, quiet(), Some(json!({"source_password": "hackme"}))).await;
    send(&state, id, json!({"type":"icecast_update_metadata","mount":"/live.mp3","song":"Miles Davis - So What & more"})).await;
    let answer = event(&state, id, "icecast_admin_answered").await;
    assert_eq!(answer["message"], "Metadata update successful");
    let (head, _) = seen.recv().await.unwrap();
    assert_eq!(
        head[0],
        "GET /admin/metadata?mode=updinfo&mount=%2Flive.mp3&song=Miles%20Davis%20-%20So%20What%20%26%20more HTTP/1.0"
    );
    assert!(head.iter().any(|h| h.starts_with("Authorization: Basic ")));
    send(&state, id, json!({"type":"icecast_status"})).await;
    let stats = event(&state, id, "icecast_status_read").await;
    assert_eq!(stats["icestats"]["source"]["listeners"], 2);
    // The status request carries no credentials.
    let (head, _) = seen.recv().await.unwrap();
    assert!(!head.iter().any(|h| h.starts_with("Authorization")));
}

#[tokio::test]
async fn the_client_refuses_an_unreachable_server() {
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = probe.local_addr().unwrap().to_string();
    drop(probe);
    let state = AppState::new_with_options(false, "http://127.0.0.1:1".into());
    let (tx, _) = mpsc::unbounded_channel();
    let result = ClientForm {
        protocol: "icecast".into(),
        remote_addr: Some(addr),
        instruction: Some("x".into()),
        event_handlers: Some(quiet()),
        ..Default::default()
    }
    .create(
        &state,
        netget::llm::OllamaClient::new("http://127.0.0.1:1"),
        tx,
    )
    .await;
    let failed = match result {
        Err(_) => true,
        Ok(id) => tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if let Some(c) = state.get_client(id).await {
                    if format!("{:?}", c.status).contains("Error") {
                        return true;
                    }
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap_or(false),
    };
    assert!(failed, "the client connected to nothing");
}

/// A handler that answers every status page with another status read is stopped after
/// `MAX_FOLLOWUP_DEPTH` requests, and says so in the log.
#[tokio::test]
async fn a_handler_chain_stops_at_its_depth_bound() {
    use netget::client::icecast::MAX_FOLLOWUP_DEPTH;
    let (addr, mut seen) = fixture(|_| {
        let body = r#"{"icestats":{}}"#;
        format!(
            "HTTP/1.0 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    })
    .await;
    let state = AppState::new_with_options(false, "http://127.0.0.1:1".into());
    let (tx, mut status) = mpsc::unbounded_channel();
    ClientForm {
        protocol: "icecast".into(),
        remote_addr: Some(addr),
        instruction: Some("Read the status forever".into()),
        event_handlers: Some(vec![json!({
            "event_pattern": "*",
            "handler": {"type": "static", "actions": [{"type": "icecast_status"}]}
        })]),
        ..Default::default()
    }
    .create(
        &state,
        netget::llm::OllamaClient::new("http://127.0.0.1:1"),
        tx,
    )
    .await
    .expect("start the Icecast client");
    for n in 0..MAX_FOLLOWUP_DEPTH {
        tokio::time::timeout(Duration::from_secs(20), seen.recv())
            .await
            .unwrap_or_else(|_| panic!("only {n} status reads"))
            .unwrap();
    }
    tokio::time::timeout(Duration::from_secs(20), async {
        while let Some(line) = status.recv().await {
            if line.contains("decision=followup_depth") {
                return;
            }
        }
        panic!("the status channel closed");
    })
    .await
    .expect("the chain was never stopped");
    assert!(seen.try_recv().is_err(), "a status read past the bound");
}

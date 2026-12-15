//! The MPD client against a hand-written server fixture (its own framing, not the client's
//! parser): the greeting check, the password startup parameter, quoting, fragmented and
//! binary responses, ACK parsing, command chains through handlers, idle and noidle from
//! outside, passwords kept out of every event and log, and the response bounds on both sides.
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

pub async fn try_client(
    remote: String,
    handlers: Vec<Value>,
    params: Option<Value>,
) -> Result<(AppState, ClientId), String> {
    let state = AppState::new_with_options(false, "http://127.0.0.1:1".into());
    let llm = netget::llm::OllamaClient::new("http://127.0.0.1:1");
    let (tx, _) = mpsc::unbounded_channel();
    let id = ClientForm {
        protocol: "mpd".into(),
        remote_addr: Some(remote),
        instruction: Some("Control the player".into()),
        event_handlers: Some(handlers),
        startup_params: params,
        ..Default::default()
    }
    .create(&state, llm, tx)
    .await
    .map_err(|e| format!("{e:#}"))?;
    Ok((state, id))
}

pub async fn client(
    remote: String,
    handlers: Vec<Value>,
    params: Option<Value>,
) -> (AppState, ClientId) {
    let (state, id) = try_client(remote, handlers, params)
        .await
        .expect("start the MPD client");
    tokio::time::timeout(Duration::from_secs(10), async {
        while !state.has_client_handle(id).await {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the client registered its command channel");
    (state, id)
}

/// Every access-log entry of the client, oldest first.
pub async fn log(state: &AppState, id: ClientId) -> Vec<Value> {
    state
        .list_access_logs_for(Some(AccessLogOwner::Client(id.as_u32())), None)
        .await
        .into_iter()
        .rev()
        .map(|e| serde_json::to_value(e).unwrap())
        .collect()
}

/// The data of each `mpd_response` event, oldest first.
pub async fn responses(state: &AppState, id: ClientId) -> Vec<Value> {
    log(state, id)
        .await
        .into_iter()
        .filter(|e| e["event_type"] == "mpd_response")
        .map(|e| e["request"].clone())
        .collect()
}

/// Wait until `count` responses have arrived, and return them.
pub async fn wait_responses(state: &AppState, id: ClientId, count: usize) -> Vec<Value> {
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let seen = responses(state, id).await;
            if seen.len() >= count {
                return seen;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("fewer than {count} responses arrived"))
}

async fn line(reader: &mut BufReader<TcpStream>) -> String {
    let mut s = String::new();
    tokio::time::timeout(Duration::from_secs(20), reader.read_line(&mut s))
        .await
        .expect("a request line")
        .unwrap();
    s
}

/// The handler: a chain of commands, each decided by the response before it.
fn chain() -> Vec<Value> {
    vec![
        json!({"event_pattern":"*","handler":{"type":"script","language":"python","code":r#"import json,sys
i=json.load(sys.stdin); t=i['event_type_id']; e=i['event']
if t=='mpd_connected': a=[{'type':'mpd_command','command':'status'}] if e['authenticated'] else []
elif e['command']=='status':
    vol=[f['value'] for f in e['fields'] if f['key']=='volume'][0]
    a=[{'type':'mpd_command','command':'add','argv':['vol '+vol+' "quoted" \\ dir']}]
elif e['command']=='add': a=[{'type':'mpd_command','command':'albumart','argv':['x',0]}]
else: a=[]
print(json.dumps({'actions':a}))"#}}),
    ]
}

#[tokio::test]
async fn a_chain_of_commands_and_their_responses() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let fixture = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut r = BufReader::new(stream);
        r.get_mut().write_all(b"OK MPD 0.23.5\n").await.unwrap();
        // The startup password goes first, before any handler runs.
        assert_eq!(line(&mut r).await, "password \"hunter2\"\n");
        r.get_mut().write_all(b"OK\n").await.unwrap();
        assert_eq!(line(&mut r).await, "status\n");
        for part in ["volume: 4", "2\nstate: pl", "ay\nOK\n"] {
            r.get_mut().write_all(part.as_bytes()).await.unwrap();
            r.get_mut().flush().await.unwrap();
        }
        // The client quotes the argument and escapes what needs it.
        assert_eq!(
            line(&mut r).await,
            "add \"vol 42 \\\"quoted\\\" \\\\ dir\"\n"
        );
        r.get_mut()
            .write_all(b"ACK [50@0] {add} No such directory\n")
            .await
            .unwrap();
        assert_eq!(line(&mut r).await, "albumart \"x\" \"0\"\n");
        r.get_mut()
            .write_all(b"size: 3\nbinary: 3\n\x00\x01\n\nOK\n")
            .await
            .unwrap();
        assert_eq!(line(&mut r).await, "password \"hunter3\"\n");
        r.get_mut().write_all(b"OK\n").await.unwrap();
        // idle waits with no deadline until noidle arrives from outside.
        assert_eq!(line(&mut r).await, "idle\n");
        assert_eq!(line(&mut r).await, "noidle\n");
        r.get_mut().write_all(b"OK\n").await.unwrap();
        assert_eq!(line(&mut r).await, "close\n");
    });
    let (state, id) = client(
        addr.to_string(),
        chain(),
        Some(json!({"password": "hunter2"})),
    )
    .await;
    wait_responses(&state, id, 3).await;
    // A model-chosen password command is shown redacted.
    let sent = state
        .send_to_client(
            id,
            json!({"type":"mpd_command","command":"password","argv":["hunter3"]}),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert!(format!("{sent:?}").contains("Sent"), "{sent:?}");
    let seen = wait_responses(&state, id, 4).await;
    assert_eq!(
        seen[0]["fields"],
        json!([{"key":"volume","value":"42"},{"key":"state","value":"play"}])
    );
    assert_eq!(seen[1]["error"]["code"], 50);
    assert_eq!(seen[1]["error"]["code_name"], "no_exist");
    assert_eq!(seen[1]["error"]["message"], "No such directory");
    assert_eq!(seen[2]["binary_hex"], "00010a");
    assert_eq!(seen[3]["argv"], json!(["<redacted>"]));
    // An injected idle; commands are refused while it waits; then noidle.
    let idle = state
        .send_to_client(
            id,
            json!({"type":"mpd_command","command":"idle"}),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert!(format!("{idle:?}").contains("Sent"), "{idle:?}");
    let busy = state
        .send_to_client(
            id,
            json!({"type":"mpd_command","command":"status"}),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert!(
        format!("{busy:?}").contains("send noidle first"),
        "{busy:?}"
    );
    let noidle = state
        .send_to_client(
            id,
            json!({"type":"mpd_command","command":"noidle"}),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert!(format!("{noidle:?}").contains("Sent"), "{noidle:?}");
    let seen = wait_responses(&state, id, 5).await;
    assert_eq!(seen[4]["command"], "idle");
    // The client's own words are not the model's to send.
    let refused = state
        .send_to_client(
            id,
            json!({"type":"mpd_command","command":"command_list_begin"}),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert!(format!("{refused:?}").contains("Rejected"), "{refused:?}");
    let closed = state
        .send_to_client(id, json!({"type":"disconnect"}), Duration::from_secs(5))
        .await
        .unwrap();
    assert!(format!("{closed:?}").contains("Disconnected"), "{closed:?}");
    tokio::time::timeout(Duration::from_secs(10), fixture)
        .await
        .unwrap()
        .unwrap();
    let text = serde_json::to_string(&log(&state, id).await).unwrap();
    assert!(
        !text.contains("hunter2") && !text.contains("hunter3"),
        "a password reached the log: {text}"
    );
}

/// A server that greets, reads one command and answers it with `body`.
async fn answering(body: Vec<u8>) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut r = BufReader::new(stream);
        r.get_mut().write_all(b"OK MPD 0.24.0\n").await.unwrap();
        line(&mut r).await;
        let _ = r.get_mut().write_all(&body).await;
        let mut rest = String::new();
        let _ = tokio::time::timeout(Duration::from_secs(20), r.read_line(&mut rest)).await;
    });
    (addr, task)
}

fn one_status() -> Vec<Value> {
    vec![
        json!({"event_pattern":"mpd_connected","handler":{"type":"static","actions":[{"type":"mpd_command","command":"status"}]}}),
        json!({"event_pattern":"mpd_response","handler":{"type":"static","actions":[]}}),
    ]
}

async fn ended_in_error(state: &AppState, id: ClientId) -> String {
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            if let Some(c) = state.get_client(id).await {
                let status = format!("{:?}", c.status);
                if status.contains("Error") {
                    return status;
                }
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the client did not fail")
}

#[tokio::test]
async fn response_line_and_binary_bounds() {
    // The longest line (64 KiB with its newline) is read whole.
    let value = "v".repeat(65536 - "name: ".len() - 1);
    let (addr, _task) = answering(format!("name: {value}\nOK\n").into_bytes()).await;
    let (state, id) = client(addr, one_status(), None).await;
    let seen = wait_responses(&state, id, 1).await;
    assert_eq!(
        seen[0]["fields"][0]["value"].as_str().unwrap().len(),
        value.len()
    );
    // One byte more ends the connection.
    let (addr, _task) = answering(format!("name: {value}v\nOK\n").into_bytes()).await;
    let (state, id) = client(addr, one_status(), None).await;
    assert!(ended_in_error(&state, id).await.contains("exceeds"));
    // A 1 MiB binary chunk is read; one byte more is refused before it is read.
    let mut body = b"binary: 1048576\n".to_vec();
    body.extend(vec![7u8; 1048576]);
    body.extend_from_slice(b"\nOK\n");
    let (addr, _task) = answering(body).await;
    let (state, id) = client(addr, one_status(), None).await;
    let seen = wait_responses(&state, id, 1).await;
    assert_eq!(seen[0]["binary_hex"].as_str().unwrap().len(), 2 * 1048576);
    let (addr, _task) = answering(b"binary: 1048577\n".to_vec()).await;
    let (state, id) = client(addr, one_status(), None).await;
    assert!(ended_in_error(&state, id).await.contains("exceeds"));
}

#[tokio::test]
async fn a_server_that_is_not_mpd_is_refused() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        stream.write_all(b"220 smtp ready\r\n").await.unwrap();
        // Held open until the client hangs up.
        let _ = stream.read_to_end(&mut Vec::new()).await;
    });
    let error = match try_client(addr, one_status(), None).await {
        Err(e) => e,
        Ok((state, id)) => ended_in_error(&state, id).await,
    };
    assert!(error.contains("not an MPD greeting"), "{error}");
}

#[tokio::test]
async fn a_refused_password_fails_the_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut r = BufReader::new(stream);
        r.get_mut().write_all(b"OK MPD 0.24.0\n").await.unwrap();
        line(&mut r).await;
        r.get_mut()
            .write_all(b"ACK [3@0] {password} incorrect password\n")
            .await
            .unwrap();
        let _ = r.read_to_end(&mut Vec::new()).await;
    });
    let error = match try_client(addr, one_status(), Some(json!({"password": "letmein"}))).await {
        Err(e) => e,
        Ok((state, id)) => ended_in_error(&state, id).await,
    };
    assert!(
        error.contains("refused the password: incorrect password"),
        "{error}"
    );
    assert!(!error.contains("letmein"), "{error}");
}

/// A server that greets, reports every line it receives and answers `idle` with a change.
async fn counting() -> (String, mpsc::UnboundedReceiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut reader = BufReader::new(stream);
        reader
            .get_mut()
            .write_all(b"OK MPD 0.24.0\n")
            .await
            .unwrap();
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                return;
            }
            let reply: &[u8] = if line == "idle\n" {
                b"changed: player\nOK\n"
            } else {
                b"volume: 1\nOK\n"
            };
            let _ = tx.send(line);
            if reader.get_mut().write_all(reply).await.is_err() {
                return;
            }
        }
    });
    (addr, rx)
}

/// A handler that answers every response with another command is stopped after
/// `MAX_FOLLOWUP_DEPTH` commands and says so in the log; one that answers every response with
/// `idle` is not, because each idle response is a change on the server, not a follow-up.
#[tokio::test]
async fn a_handler_chain_stops_at_its_depth_bound_and_idle_starts_a_new_one() {
    use netget::client::mpd::MAX_FOLLOWUP_DEPTH;
    for command in ["status", "idle"] {
        let (addr, mut seen) = counting().await;
        let state = AppState::new_with_options(false, "http://127.0.0.1:1".into());
        let (tx, mut status) = mpsc::unbounded_channel();
        let id = ClientForm {
            protocol: "mpd".into(),
            remote_addr: Some(addr),
            instruction: Some("Keep asking".into()),
            event_handlers: Some(vec![json!({
                "event_pattern": "*",
                "handler": {"type": "static", "actions": [{"type": "mpd_command", "command": command}]}
            })]),
            ..Default::default()
        }
        .create(&state, netget::llm::OllamaClient::new("http://127.0.0.1:1"), tx)
        .await
        .expect("start the MPD client");
        let wanted = if command == "idle" {
            3 * MAX_FOLLOWUP_DEPTH
        } else {
            MAX_FOLLOWUP_DEPTH
        };
        for n in 0..wanted {
            let line = tokio::time::timeout(Duration::from_secs(20), seen.recv())
                .await
                .unwrap_or_else(|_| panic!("only {n} {command} lines"))
                .unwrap();
            assert_eq!(line, format!("{command}\n"));
        }
        if command == "status" {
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
            assert!(seen.try_recv().is_err(), "a command past the bound");
        }
        state.cleanup_client_tasks(id).await;
    }
}

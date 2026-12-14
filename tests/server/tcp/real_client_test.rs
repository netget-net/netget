//! Two netcat implementations hold real sessions with the raw TCP server: the system's
//! OpenBSD-derived `nc` and Nmap's `ncat` (its own code, on its own `nsock` I/O library).
//!
//! # What a "third-party client" can mean for raw TCP
//!
//! There is no protocol above the transport here, so no client can check our framing: the
//! byte stream *is* the protocol, and both ends reach it through their kernel. What a client
//! does bring is its own discipline over that stream — how it splits writes, when it
//! half-closes, whether it reads to EOF — and that is exactly where this server has had to be
//! right. A netcat sends what it reads from stdin, half-closes when stdin ends, and keeps
//! reading until the server closes: the `printf … | nc host port` pipeline every operator
//! types. Against that shape the server dropped every read queued behind an answer in flight
//! the moment the FIN arrived, so a two-line request got one reply. A client written in this
//! test with tokio would have had to be told to half-close to find it.
//!
//! Each client holds three sessions against a model-free server (a Python script handler
//! answers every event, so no LLM is involved):
//!
//! 1. two lines, written together — the server upper-cases what it reads;
//! 2. two lines a moment apart, the first answered slowly, then stdin ends — the second line
//!    is queued behind the first answer when the FIN arrives, and both must be answered before
//!    the server closes;
//! 3. four bytes that are not text — answered byte-for-byte through the `hex` encoding.
//!
//! A live capture on the loopback interface judges every segment the server sent with
//! Wireshark's TCP analysis: a reset instead of a close, a segment after the FIN or a stalled
//! window is an Expert Info at Warn, which nothing that only reads the bytes would notice.
//!
//! Both clients are required: a missing one fails the test with the install line. `tshark`
//! and permission to capture on loopback are required too.

use std::time::Duration;

use netget::cli::management::ServerForm;
use netget::state::app_state::AppState;
use netget::state::server::ConnectionStatus;
use netget::state::ServerId;
use std::process::Stdio;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tokio::sync::mpsc;

use crate::helpers::live_capture::LiveCapture;

/// Upper-cases text, echoes binary exactly, and answers a line starting `SLOW` after a pause
/// long enough for the next line to queue behind it.
const HANDLER: &str = r#"import json, sys, time
i = json.load(sys.stdin)
e = i["event"]
if i["event_type_id"] == "tcp_data_received":
    if e["encoding"] == "hex":
        a = [{"type": "send_tcp_data", "data": e["data"], "encoding": "hex"}]
    else:
        if e["data"].startswith("SLOW"):
            time.sleep(1.0)
        a = [{"type": "send_tcp_data", "data": e["data"].upper(), "encoding": "utf8"}]
else:
    a = []
print(json.dumps({"actions": a}))"#;

/// Fail — never skip — when a client is missing.
fn require(program: &str, install: &str) {
    let found = std::process::Command::new("sh")
        .arg("-c")
        .arg(format!("command -v {program}"))
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    assert!(
        found,
        "{program} is not installed: these tests put a client that is not NetGet's own and not \
         tokio on the raw TCP server. {install}"
    );
}

async fn start_server(state: &AppState) -> (ServerId, u16) {
    let (tx, _rx) = mpsc::unbounded_channel();
    let id = ServerForm {
        protocol: "tcp".to_string(),
        port: Some(0),
        host: Some("127.0.0.1".to_string()),
        // An empty instruction really is model-free; `None` is replaced by a default one.
        instruction: Some(String::new()),
        event_handlers: Some(vec![serde_json::json!({
            "event_pattern": "tcp_data_received",
            "handler": {"type": "script", "language": "python", "code": HANDLER}
        })]),
        ..Default::default()
    }
    .create(state, tx)
    .await
    .expect("create tcp server");
    for _ in 0..300 {
        if let Some(addr) = state.get_server(id).await.and_then(|s| s.local_addr) {
            return (id, addr.port());
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    panic!("the TCP server never bound a port");
}

/// Feed `client` (already given its arguments) each write in turn, each after its pause, then
/// end its stdin — which is when a netcat half-closes — and return what it printed.
async fn session(mut client: Command, writes: &[(Duration, &[u8])]) -> Vec<u8> {
    let shown = format!("{:?}", client.as_std());
    let mut child = client
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap_or_else(|e| panic!("start {shown}: {e}"));
    let mut stdin = child.stdin.take().expect("stdin");
    for (pause, bytes) in writes {
        tokio::time::sleep(*pause).await;
        stdin.write_all(bytes).await.expect("feed the client");
    }
    drop(stdin);
    let out = tokio::time::timeout(Duration::from_secs(30), child.wait_with_output())
        .await
        .unwrap_or_else(|_| {
            panic!(
                "{shown} did not finish in 30s: the server never closed the connection after \
                 answering a peer that had half-closed"
            )
        })
        .expect("run the client");
    assert!(
        out.status.success(),
        "{shown} failed: {}\n{}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

async fn sessions_with(name: &str, client: impl Fn(u16) -> Command) {
    let state = AppState::new_with_options(false, "http://127.0.0.1:1".to_string());
    state
        .set_llm_client(netget::llm::OllamaClient::new(
            "http://127.0.0.1:1".to_string(),
        ))
        .await;
    let (id, port) = start_server(&state).await;
    let mut capture =
        LiveCapture::start_filtered(LiveCapture::loopback(), Some(&format!("tcp port {port}")));

    // 1. Two lines in one write.
    let out = session(client(port), &[(Duration::ZERO, &b"hello\nworld\n"[..])]).await;
    assert_eq!(
        String::from_utf8_lossy(&out),
        "HELLO\nWORLD\n",
        "{name}: the server did not answer what it read"
    );

    // 2. The second line arrives while the first is being answered, then the FIN. Both are
    // answered, in order, and then the server closes — or `session` times out.
    let out = session(
        client(port),
        &[
            (Duration::ZERO, &b"SLOW one\n"[..]),
            (Duration::from_millis(300), &b"two\n"[..]),
        ],
    )
    .await;
    assert_eq!(
        String::from_utf8_lossy(&out),
        "SLOW ONE\nTWO\n",
        "{name}: the line queued behind the answer in flight when the peer half-closed was \
         dropped"
    );

    // 3. Bytes that are not text come back exactly.
    let out = session(
        client(port),
        &[(Duration::ZERO, &[0x00u8, 0x01, 0xfe, 0xff][..])],
    )
    .await;
    assert_eq!(
        out,
        vec![0x00, 0x01, 0xfe, 0xff],
        "{name}: binary bytes did not round-trip"
    );

    // Every connection ended as a close the server made, not as a row left open.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let server = state.get_server(id).await.expect("server");
        let open = server
            .connections
            .values()
            .filter(|c| c.status != ConnectionStatus::Closed)
            .count();
        if open == 0 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "{open} connection(s) still open in the server's state after every client exited"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Give the capture's writer a moment to flush the last FIN/ACK it saw.
    tokio::time::sleep(Duration::from_millis(500)).await;
    capture.stop();
    let judged = capture.assert_clean_from_port("tcp", port);
    println!("{name}: tshark judged {judged} segments from the server: clean");
}

#[tokio::test]
async fn openbsd_netcat_holds_real_sessions() {
    require(
        "nc",
        "macOS ships it; on Debian/Ubuntu install `netcat-openbsd`.",
    );
    sessions_with("nc", |port| {
        let mut nc = Command::new("nc");
        // macOS's nc half-closes when stdin ends; Debian's netcat-openbsd does so only with
        // `-N`, which macOS's does not accept.
        if cfg!(target_os = "linux") {
            nc.arg("-N");
        }
        nc.arg("127.0.0.1").arg(port.to_string());
        nc
    })
    .await;
}

#[tokio::test]
async fn nmap_ncat_holds_real_sessions() {
    require(
        "ncat",
        "`brew install nmap`, or the `ncat` package on Debian/Ubuntu.",
    );
    sessions_with("ncat", |port| {
        let mut ncat = Command::new("ncat");
        ncat.arg("127.0.0.1").arg(port.to_string());
        ncat
    })
    .await;
}

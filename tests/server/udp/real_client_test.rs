//! Two netcat implementations exchange datagrams with the raw UDP server: the system's
//! OpenBSD-derived `nc -u` and Nmap's `ncat -u` (its own code, on its own `nsock` library).
//!
//! # What a "third-party client" can mean for raw UDP
//!
//! Nothing above the datagram is a protocol here, so no client can check our framing; both
//! ends reach UDP through their kernel. What a netcat does that a socket in this test would not
//! is choose its own source address and port, send what it read from stdin as datagrams of its
//! own sizing, and print whatever comes back to the address it sent from — so the server must
//! answer the peer's real address, from the port the peer sent to, with exactly the bytes the
//! answer named. Each client holds two exchanges with a model-free server (a Python script
//! handler answers every event):
//!
//! 1. a line of text — answered upper-cased, through the `text` encoding;
//! 2. four bytes that are not text — answered byte-for-byte through the `hex` encoding.
//!
//! A live capture on the loopback interface judges every datagram the server sent with
//! Wireshark's UDP dissector (length and checksum fields agree with the payload). Both clients,
//! `tshark` and permission to capture on loopback are required: a missing one fails the test.

use std::time::Duration;

use netget::cli::management::ServerForm;
use netget::state::app_state::AppState;
use std::process::Stdio;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tokio::sync::mpsc;

use crate::helpers::live_capture::LiveCapture;

const HANDLER: &str = r#"import json, sys
i = json.load(sys.stdin)
e = i["event"]
if i["event_type_id"] == "udp_datagram_received":
    if e["data_encoding"] == "hex":
        a = [{"type": "send_udp_response", "data": e["data_preview"], "encoding": "hex"}]
    else:
        a = [{"type": "send_udp_response", "data": e["data_preview"].upper(), "encoding": "text"}]
else:
    a = []
print(json.dumps({"actions": a}))"#;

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
         tokio on the raw UDP server. {install}"
    );
}

async fn start_server(state: &AppState) -> u16 {
    let (tx, _rx) = mpsc::unbounded_channel();
    let id = ServerForm {
        protocol: "udp".to_string(),
        port: Some(0),
        host: Some("127.0.0.1".to_string()),
        instruction: Some(String::new()),
        event_handlers: Some(vec![serde_json::json!({
            "event_pattern": "udp_datagram_received",
            "handler": {"type": "script", "language": "python", "code": HANDLER}
        })]),
        ..Default::default()
    }
    .create(state, tx)
    .await
    .expect("create udp server");
    for _ in 0..300 {
        if let Some(addr) = state.get_server(id).await.and_then(|s| s.local_addr) {
            return addr.port();
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    panic!("the UDP server never bound a port");
}

/// Send `payload` with `client` (already given its arguments) by writing it to the client's
/// stdin, hold stdin open for `hold` so the reply can arrive before the client exits, and return
/// what it printed.
async fn exchange(mut client: Command, payload: &[u8], hold: Duration) -> Vec<u8> {
    let shown = format!("{:?}", client.as_std());
    let mut child = client
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap_or_else(|e| panic!("start {shown}: {e}"));
    let mut stdin = child.stdin.take().expect("stdin");
    stdin.write_all(payload).await.expect("feed the client");
    tokio::time::sleep(hold).await;
    drop(stdin);
    let out = tokio::time::timeout(Duration::from_secs(30), child.wait_with_output())
        .await
        .unwrap_or_else(|_| panic!("{shown} did not finish in 30s"))
        .expect("run the client");
    assert!(
        out.status.success(),
        "{shown} failed: {}\n{}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

async fn exchanges_with(name: &str, hold: Duration, client: impl Fn(u16) -> Command) {
    let state = AppState::new_with_options(false, "http://127.0.0.1:1".to_string());
    state
        .set_llm_client(netget::llm::OllamaClient::new(
            "http://127.0.0.1:1".to_string(),
        ))
        .await;
    let port = start_server(&state).await;
    let mut capture =
        LiveCapture::start_filtered(LiveCapture::loopback(), Some(&format!("udp port {port}")));

    let out = exchange(client(port), b"hello udp\n", hold).await;
    assert_eq!(
        String::from_utf8_lossy(&out),
        "HELLO UDP\n",
        "{name} did not get the answer back at the address it sent from"
    );
    let out = exchange(client(port), &[0x00, 0x01, 0xfe, 0xff], hold).await;
    assert_eq!(
        out,
        vec![0x00, 0x01, 0xfe, 0xff],
        "{name}: binary bytes did not round-trip"
    );

    tokio::time::sleep(Duration::from_millis(500)).await;
    capture.stop();
    let judged = capture.assert_clean_from_port("udp", port);
    assert!(
        judged >= 2,
        "tshark saw {judged} datagram(s) from the server; two were answered"
    );
}

#[tokio::test]
async fn openbsd_netcat_exchanges_datagrams() {
    require(
        "nc",
        "macOS ships it; on Debian/Ubuntu install `netcat-openbsd`.",
    );
    // `-w 3`: wait three seconds after stdin ends for the reply, then exit.
    exchanges_with("nc", Duration::ZERO, |port| {
        let mut nc = Command::new("nc");
        nc.args(["-u", "-w", "3", "127.0.0.1"])
            .arg(port.to_string());
        nc
    })
    .await;
}

#[tokio::test]
async fn nmap_ncat_exchanges_datagrams() {
    require(
        "ncat",
        "`brew install nmap`, or the `ncat` package on Debian/Ubuntu.",
    );
    // ncat exits when stdin ends, so stdin is held open for the reply to arrive.
    exchanges_with("ncat", Duration::from_secs(3), |port| {
        let mut ncat = Command::new("ncat");
        ncat.args(["-u", "127.0.0.1"]).arg(port.to_string());
        ncat
    })
    .await;
}

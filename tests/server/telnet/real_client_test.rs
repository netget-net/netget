//! Two independent telnet clients against NetGet's telnet server: GNU inetutils `telnet` and
//! PuTTY's `plink -telnet`. Neither shares a line with the server, which uses no telnet library
//! at all (`src/server/telnet/wire.rs` is its whole codec).
//!
//! Each client completes the session the server implements, end to end:
//!
//! * it opens with **option negotiation** — inetutils is forced into telnet mode with the `-`
//!   port prefix and offers nine options, plink offers seven of its own — which the server
//!   strips and does not answer, so both stay in line mode;
//! * it receives the **greeting** written for `telnet_connection_opened` before it types;
//! * it sends two **lines**, and the handler's answers quote back exactly what each line
//!   carried, so the stripping is asserted, not just survived;
//! * `quit` is answered with a line and **`close_connection`**, and the client exits on its own
//!   when the server hangs up.
//!
//! Every byte both clients exchanged crosses a recording relay and is read by Wireshark's
//! `telnet` dissector (the pcap oracle), negotiation included.
//!
//! Both clients hard-fail when absent. No model: the LLM endpoint is a dead port, the greeting is
//! a static rule and the lines are answered by a script. Loopback only.

use std::process::Stdio;
use std::time::{Duration, Instant};

use crate::helpers::real_server::{find_binary, missing_binary, InstallHint};
use netget::cli::management::ServerForm;
use netget::state::app_state::AppState;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

const INETUTILS: InstallHint = InstallHint {
    brew: "inetutils",
    apt: "inetutils-telnet",
};
const PUTTY: InstallHint = InstallHint {
    brew: "putty",
    apt: "putty-tools",
};

const GREETING: &str = "NetGet telnet ready";

async fn start_server() -> (AppState, u16) {
    let state = AppState::new_with_options(false, "http://127.0.0.1:1".to_string());
    state
        .set_llm_client(netget::llm::OllamaClient::new(
            "http://127.0.0.1:1".to_string(),
        ))
        .await;
    let script = r#"import json, sys
data = json.load(sys.stdin)
m = str(data["event"].get("message", ""))
if m == "quit":
    actions = [{"type": "send_telnet_line", "line": "bye"}, {"type": "close_connection"}]
else:
    actions = [{"type": "send_telnet_line", "line": "echo:[" + m + "]"}]
print(json.dumps({"actions": actions}))"#;
    let (tx, _rx) = mpsc::unbounded_channel();
    let server_id = ServerForm {
        protocol: "telnet".to_string(),
        port: Some(0),
        instruction: Some(String::new()),
        event_handlers: Some(vec![
            serde_json::json!({
                "event_pattern": "telnet_connection_opened",
                "handler": {"type": "static", "actions": [
                    {"type": "send_telnet_message", "message": format!("{GREETING}\r\n")}
                ]}
            }),
            serde_json::json!({
                "event_pattern": "telnet_message_received",
                "handler": {"type": "script", "language": "python", "code": script}
            }),
        ]),
        ..Default::default()
    }
    .create(&state, tx)
    .await
    .expect("create telnet server");
    for _ in 0..300 {
        if let Some(s) = state.get_server(server_id).await {
            if let Some(addr) = s.local_addr {
                return (state, addr.port());
            }
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    panic!("Telnet server never bound a port");
}

/// Read the child's stdout until `needle` appears; panics with what was seen after 20s.
async fn expect_output(out: &mut tokio::process::ChildStdout, seen: &mut Vec<u8>, needle: &str) {
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut buf = [0u8; 1024];
    while !String::from_utf8_lossy(seen).contains(needle) {
        let left = deadline.saturating_duration_since(Instant::now());
        match tokio::time::timeout(left, out.read(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => seen.extend_from_slice(&buf[..n]),
            _ => panic!(
                "the client never printed {needle:?}; it printed {:?}",
                String::from_utf8_lossy(seen)
            ),
        }
    }
}

/// One full session through `binary`, which must already point at the relay. Returns what the
/// client printed on stdout and stderr together.
///
/// `prints_last_line` is false for plink, which drops data that arrives in the same read as
/// the server's FIN: measured against a plain Python listener, plink printed a final line sent
/// one second before the close and lost the same line sent immediately before it. NetGet writes
/// `bye` and then closes, as telnetd does, so for plink the `bye` is asserted from the relay's
/// recording instead (`check_recording`).
async fn drive(
    mut command: tokio::process::Command,
    binary: &str,
    hint: InstallHint,
    prints_last_line: bool,
) -> String {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap_or_else(|e| panic!("{}", missing_binary(binary, hint, e)));
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = child.stdout.take().unwrap();
    let mut seen = Vec::new();

    expect_output(&mut stdout, &mut seen, GREETING).await;
    stdin.write_all(b"hello world\n").await.unwrap();
    expect_output(&mut stdout, &mut seen, "echo:[hello world]").await;
    stdin.write_all(b"second line, 2+2=4\n").await.unwrap();
    expect_output(&mut stdout, &mut seen, "echo:[second line, 2+2=4]").await;
    stdin.write_all(b"quit\n").await.unwrap();
    if prints_last_line {
        expect_output(&mut stdout, &mut seen, "bye").await;
    }

    // The server hung up; the client must notice and exit on its own, stdin still open.
    let status = tokio::time::timeout(Duration::from_secs(20), child.wait())
        .await
        .unwrap_or_else(|_| {
            panic!(
                "{binary} did not exit after the server closed the connection; it printed {:?}",
                String::from_utf8_lossy(&seen)
            )
        })
        .expect("wait");
    let mut rest = Vec::new();
    let _ = stdout.read_to_end(&mut rest).await;
    seen.extend_from_slice(&rest);
    if let Some(mut stderr) = child.stderr.take() {
        let mut err = Vec::new();
        let _ = stderr.read_to_end(&mut err).await;
        seen.extend_from_slice(&err);
    }
    drop(stdin);
    println!(
        "--- {binary} exited {status} ---\n{}",
        String::from_utf8_lossy(&seen)
    );
    String::from_utf8_lossy(&seen).into_owned()
}

/// Both directions of one session, checked by Wireshark's telnet dissector, and the claims about
/// negotiation read from the recording rather than assumed.
fn check_recording(
    streams: &std::sync::Arc<std::sync::Mutex<Vec<crate::helpers::recording_relay::Recording>>>,
    client: &str,
) {
    let sessions = crate::helpers::recording_relay::recorded(streams);
    assert_eq!(
        sessions.len(),
        1,
        "{client}: expected one session through the relay"
    );
    let chunks = &sessions[0];
    let sent: Vec<u8> = chunks
        .iter()
        .filter(|c| c.0)
        .flat_map(|c| c.1.clone())
        .collect();
    let received: Vec<u8> = chunks
        .iter()
        .filter(|c| !c.0)
        .flat_map(|c| c.1.clone())
        .collect();
    assert!(
        received.ends_with(b"bye\r\n"),
        "{client}: the server's last bytes before closing were not the `bye` line"
    );
    assert!(
        sent.windows(2)
            .any(|w| w[0] == 0xFF && (0xFB..=0xFE).contains(&w[1])),
        "{client} sent no option negotiation, so this session did not test stripping it"
    );
    assert!(
        !received.contains(&0xFF),
        "the server sent an IAC byte; it does not negotiate"
    );
    crate::helpers::recording_relay::replay(
        crate::helpers::pcap_oracle::PcapOracle::tcp("telnet"),
        chunks,
    )
    .assert_clean();
}

#[tokio::test]
async fn inetutils_telnet_completes_a_negotiated_session() {
    find_binary("telnet")
        .unwrap_or_else(|| panic!("{}", missing_binary("telnet", INETUTILS, "not on PATH")));
    let (_state, port) = start_server().await;
    let (relay, streams) =
        crate::helpers::recording_relay::tcp_relay(format!("127.0.0.1:{port}").parse().unwrap())
            .await;

    let mut command = tokio::process::Command::new("telnet");
    // `--` ends the options; `-PORT` is BSD telnet's "negotiate even on a non-telnet port".
    command.args(["--", "127.0.0.1", &format!("-{}", relay.port())]);
    let printed = drive(command, "telnet", INETUTILS, true).await;
    assert!(
        printed.contains("Connection closed by foreign host"),
        "inetutils telnet did not report the server's close: {printed:?}"
    );
    check_recording(&streams, "inetutils telnet");
}

#[tokio::test]
async fn putty_plink_completes_a_negotiated_session() {
    find_binary("plink")
        .unwrap_or_else(|| panic!("{}", missing_binary("plink", PUTTY, "not on PATH")));
    let (_state, port) = start_server().await;
    let (relay, streams) =
        crate::helpers::recording_relay::tcp_relay(format!("127.0.0.1:{port}").parse().unwrap())
            .await;

    let mut command = tokio::process::Command::new("plink");
    command.args([
        "-telnet",
        "-batch",
        "-P",
        &relay.port().to_string(),
        "127.0.0.1",
    ]);
    drive(command, "plink", PUTTY, false).await;
    check_recording(&streams, "plink");
}

//! pymumble (azlux and contributors; its own TLS socket, its own `Mumble.proto` compiled by
//! Google's protobuf 3.12.2 runtime) against NetGet's Mumble server, failing rather than
//! skipping when absent: a login through ServerSync, the channel tree and the user's own state
//! as pymumble records them, a move into a channel confirmed by the server, a channel message
//! and a private message each answered by the handler; and a refused login seen as pymumble's
//! own ConnectionRejectedError. pymumble shares no code with NetGet, whose framing is prost.
//!
//! Install: `python3.11 tests/server/mumble/install_peers.py ROOT` prints `NETGET_MUMBLE_PYTHON`.
//! pymumble 1.6.1 calls `ssl.wrap_socket`, which Python 3.12 removed: the venv must be 3.11 or
//! older. It also loads libopus at import (`libopus0` on Debian, `opus` on Homebrew).
use super::wire_test::{events, rule, start, team, wait_log};
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

fn python() -> String {
    std::env::var("NETGET_MUMBLE_PYTHON").expect(
        "NETGET_MUMBLE_PYTHON must name the Python from tests/server/mumble/install_peers.py \
         (pymumble 1.6.1 on Python 3.11 or older); this evidence never skips",
    )
}

async fn peer(addr: SocketAddr, args: &[&str]) -> Value {
    let script = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/server/mumble/peer.py");
    let port = addr.port().to_string();
    let out = tokio::time::timeout(
        Duration::from_secs(120),
        tokio::process::Command::new(python())
            .arg(script)
            .arg("127.0.0.1")
            .arg(&port)
            .args(args)
            // cargo sets this for test binaries on macOS, and a set value replaces the search
            // path Homebrew's Python would use to find libopus for pymumble's opuslib.
            .env_remove("DYLD_FALLBACK_LIBRARY_PATH")
            .kill_on_drop(true)
            .output(),
    )
    .await
    .expect("pymumble did not finish")
    .expect("run pymumble");
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(
        out.status.success(),
        "pymumble failed:\n{stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let last = stdout.lines().last().unwrap_or_default();
    serde_json::from_str(last).unwrap_or_else(|e| panic!("{e}: {stdout}"))
}

#[tokio::test]
async fn pymumble_logs_in_moves_and_chats() {
    let s = start(team(), json!({"channels": ["Engineering"]})).await;
    let result = peer(
        s.addr,
        &[
            "alice",
            "hunter2-secret",
            "chat",
            "Engineering",
            "When is the stand-up?",
            "psst",
        ],
    )
    .await;
    assert_eq!(result["connected"], true, "{result}");
    assert_eq!(result["myself"], json!({"session": 1, "name": "alice"}));
    assert_eq!(result["channels"], json!(["Engineering", "Root"]));
    assert_eq!(result["max_message_length"], 5000);
    assert_eq!(result["moved_to"], "Engineering");
    let received = result["received"].as_array().expect("two answers");
    assert_eq!(
        received[0],
        json!({"message": "len=21 When is the stand-up? in Engineering", "channel_id": [1], "session": []})
    );
    assert_eq!(
        received[1],
        json!({"message": "len=4 psst in private", "channel_id": [], "session": [1]})
    );

    let login = events(&s.state, s.id, "mumble_authenticate", 1).await;
    assert_eq!(login[0]["username"], "alice");
    assert_eq!(login[0]["has_password"], true);
    assert!(
        !login[0]["client_release"].as_str().unwrap().is_empty(),
        "pymumble sends its Version first: {}",
        login[0]
    );
    let texts = events(&s.state, s.id, "mumble_text_message", 2).await;
    assert_eq!(texts[0]["channel"], "Engineering");
    assert_eq!(texts[0]["private"], false);
    assert_eq!(texts[1]["private"], true);
    assert!(!s.logs.lock().unwrap().iter().any(|l| l.contains("hunter2")));
}

#[tokio::test]
async fn pymumble_sees_a_refused_login_as_rejected() {
    let s = start(
        vec![rule(
            "mumble_authenticate",
            json!([{"type":"mumble_reject","reason":"Team members only","kind":"wrong_password"}]),
        )],
        json!({}),
    )
    .await;
    let result = peer(s.addr, &["mallory", "guess", "login"]).await;
    assert_eq!(result["connected"], false, "{result}");
    let error = &result["errors"][0];
    assert_eq!(error["type"], "ConnectionRejectedError", "{result}");
    assert!(
        error["message"]
            .as_str()
            .unwrap()
            .contains("Team members only"),
        "{result}"
    );
    // The operator's line; the decision tag itself is a DEBUG line, which reaches the log file
    // but not the status channel.
    wait_log(&s.logs, "refused mallory: Team members only").await;
}

//! Two independent MPD clients against NetGet's MPD server, each failing rather than skipping
//! when absent. Neither shares code with the server or with each other:
//!
//! | client | library | verbs |
//! |---|---|---|
//! | `mpc` 0.35 | libmpdclient (C) | password, clear, add, play, status/currentsong, volume (setvol), random, playlist (playlistinfo), pause, idle |
//! | python-mpd2 3.1.1 | its own Python parser | password (refused and accepted), clear, add, addid, play, status, currentsong, playlistinfo, command_list_ok_begin, an ACK, albumart (binary), idle answered by a pushed change |
//!
//! mpc: `brew install mpc` / `apt-get install mpc`. python-mpd2:
//! `python3 tests/server/mpd/install_peers.py <root>`, which prints `NETGET_MPD_PYTHON`.
use super::wire_test::{events, handlers, start};
use serde_json::{json, Value};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, BufReader};

async fn mpc(port: u16, host: &str, args: &[&str]) -> String {
    let out = tokio::time::timeout(
        Duration::from_secs(60),
        tokio::process::Command::new("mpc")
            .args(["--host", host, "--port", &port.to_string()])
            .args(args)
            .kill_on_drop(true)
            .output(),
    )
    .await
    .expect("mpc did not finish")
    .unwrap_or_else(|e| {
        panic!("mpc is required for this test (brew install mpc / apt-get install mpc): {e}")
    });
    let text =
        String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "mpc {args:?} failed:\n{text}");
    text
}

#[tokio::test]
async fn mpc_controls_the_player() {
    let (state, id, addr) = start(handlers(), json!({})).await;
    let port = addr.port();
    let host = "s3cret@127.0.0.1";
    mpc(port, host, &["clear"]).await;
    mpc(port, host, &["add", "jazz/so_what.flac"]).await;
    mpc(port, host, &["add", "jazz/blue_in_green.flac"]).await;
    let played = mpc(port, host, &["play"]).await;
    assert!(
        played.contains("So What") && played.contains("[playing]"),
        "{played}"
    );
    let volume = mpc(port, host, &["volume", "70"]).await;
    assert!(volume.contains("volume: 70%"), "{volume}");
    let random = mpc(port, host, &["random", "on"]).await;
    assert!(random.contains("random: on"), "{random}");
    let playlist = mpc(port, host, &["playlist"]).await;
    assert_eq!(playlist.trim(), "So What\nBlue in Green", "{playlist}");
    let paused = mpc(port, host, &["pause"]).await;
    assert!(paused.contains("[paused]"), "{paused}");
    // A wrong password is refused with MPD's own error, which mpc prints.
    let wrong = tokio::process::Command::new("mpc")
        .args([
            "--host",
            "wrong@127.0.0.1",
            "--port",
            &port.to_string(),
            "status",
        ])
        .output()
        .await
        .unwrap();
    assert!(!wrong.status.success());
    assert!(
        String::from_utf8_lossy(&wrong.stderr).contains("incorrect password"),
        "{wrong:?}"
    );
    // mpc idle waits until NetGet pushes a change to that connection.
    let idle = tokio::process::Command::new("mpc")
        .args([
            "--host",
            host,
            "--port",
            &port.to_string(),
            "idle",
            "player",
        ])
        .stdout(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let pushed = push_when_idling(&state, id, json!(["player"])).await;
    assert!(pushed.contains("Sent"), "{pushed}");
    let out = tokio::time::timeout(Duration::from_secs(20), idle.wait_with_output())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "player");
    let commands: Vec<Value> = events(&state, id, "mpd_command")
        .await
        .into_iter()
        .map(|e| e["command"].clone())
        .collect();
    println!("mpc sent: {commands:?}");
    for verb in [
        "password",
        "clear",
        "add",
        "play",
        "setvol",
        "random",
        "playlistinfo",
        "pause",
        "status",
    ] {
        assert!(
            commands.contains(&json!(verb)),
            "mpc never sent {verb}: {commands:?}"
        );
    }
}

/// Wait until some connection idles, then push `subsystems` to it.
async fn push_when_idling(
    state: &netget::state::app_state::AppState,
    id: netget::state::ServerId,
    subsystems: Value,
) -> String {
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let connections: Vec<u32> = state
                .get_server(id)
                .await
                .map(|s| s.connections.keys().map(|c| c.as_u32()).collect())
                .unwrap_or_default();
            for connection in connections {
                if !state.has_peer_handle(id, connection).await {
                    continue;
                }
                let outcome = state
                    .send_to_peer(
                        id,
                        connection,
                        json!({"type":"mpd_idle_changed","subsystems":subsystems}),
                        Duration::from_secs(5),
                    )
                    .await;
                if let Ok(outcome) = outcome {
                    let text = format!("{outcome:?}");
                    if text.contains("Sent") {
                        return text;
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("no connection went idle")
}

#[tokio::test]
async fn python_mpd2_drives_the_player() {
    let python = std::env::var("NETGET_MPD_PYTHON").unwrap_or_else(|_| {
        panic!("python-mpd2 is required: run python3 tests/server/mpd/install_peers.py <root> and export NETGET_MPD_PYTHON")
    });
    let (state, id, addr) = start(handlers(), json!({})).await;
    let script = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/server/mpd/python_mpd2_client.py"
    );
    let mut child = tokio::process::Command::new(&python)
        .args([script, &addr.port().to_string()])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap_or_else(|e| panic!("cannot run {python}: {e}"));
    let mut stdout = BufReader::new(child.stdout.take().unwrap()).lines();
    let first = tokio::time::timeout(Duration::from_secs(60), stdout.next_line())
        .await
        .expect("python-mpd2 never reached idle")
        .unwrap();
    if first.as_deref() != Some("IDLING") {
        let mut stderr = String::new();
        let _ =
            tokio::io::AsyncReadExt::read_to_string(child.stderr.as_mut().unwrap(), &mut stderr)
                .await;
        panic!("python-mpd2 stopped before idle: {first:?}\n{stderr}");
    }
    let pushed = push_when_idling(&state, id, json!(["mixer", "player"])).await;
    assert!(pushed.contains("Sent"), "{pushed}");
    let line = tokio::time::timeout(Duration::from_secs(30), stdout.next_line())
        .await
        .expect("python-mpd2 did not finish")
        .unwrap()
        .unwrap_or_default();
    let status = child.wait().await.unwrap();
    let mut stderr = String::new();
    tokio::io::AsyncReadExt::read_to_string(child.stderr.as_mut().unwrap(), &mut stderr)
        .await
        .unwrap();
    assert!(status.success(), "python-mpd2 failed: {stderr}");
    let out: Value = serde_json::from_str(&line).unwrap_or_else(|e| panic!("{e}: {line}"));
    println!("python-mpd2 read: {out}");
    assert_eq!(out["version"], "0.24.0");
    assert!(
        out["wrong_password"]
            .as_str()
            .unwrap()
            .contains("incorrect password"),
        "{out}"
    );
    assert_eq!(out["addid"], "2");
    assert_eq!(out["status"]["state"], "play");
    assert_eq!(out["status"]["playlistlength"], "2");
    let current = &out["current"];
    assert_eq!(
        current.get("title").or(current.get("Title")),
        Some(&json!("Blue in Green")),
        "{out}"
    );
    assert_eq!(out["queue"][1]["file"], "jazz/so_what.flac");
    assert_eq!(out["list"][2]["volume"], "30");
    assert_eq!(out["list"][2]["random"], "1");
    assert!(
        out["missing"]
            .as_str()
            .unwrap()
            .contains("No such directory"),
        "{out}"
    );
    assert_eq!(out["albumart"], json!({"binary": "89504e47"}));
    // The idle filter is mixer: only that change reaches the client.
    assert_eq!(out["idle"], json!(["mixer"]));
}

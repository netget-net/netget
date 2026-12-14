//! pychromecast 14.1.1 against NetGet's Cast receiver, failing rather than skipping when it is
//! absent. pychromecast is independent of the server: its own socket client over Python's
//! `ssl` and Google's protobuf runtime for `CastMessage`, where the server frames by hand.
//!
//! | verb | namespace | what the test checks |
//! |---|---|---|
//! | TLS, CONNECT, PING/PONG | connection, heartbeat | the session comes up and stays up |
//! | GET_STATUS → RECEIVER_STATUS | receiver | pychromecast reads volume 0.5 and no app |
//! | SET_VOLUME | receiver | its status shows 0.3, and the handler saw level 0.3 |
//! | LAUNCH CC1AD845, CONNECT to `web-1` | receiver, connection | its app id becomes the Default Media Receiver |
//! | LOAD → MEDIA_STATUS PLAYING | media | its media status shows the URL and title it sent |
//! | PAUSE → MEDIA_STATUS PAUSED | media | its player state follows |
//! | STOP | receiver | its app id clears |
//!
//! `python3 tests/server/chromecast/install_peers.py <root>` prints `NETGET_CHROMECAST_PYTHON`.
use super::wire_test::{events, handlers, start};
use serde_json::{json, Value};
use std::time::Duration;

#[tokio::test]
async fn pychromecast_runs_a_cast_session() {
    let python = std::env::var("NETGET_CHROMECAST_PYTHON").unwrap_or_else(|_| {
        panic!("pychromecast is required: run python3 tests/server/chromecast/install_peers.py <root> and export NETGET_CHROMECAST_PYTHON")
    });
    let (state, id, addr) = start(handlers(), json!({})).await;
    let script = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/server/chromecast/pychromecast_sender.py"
    );
    let out = tokio::time::timeout(
        Duration::from_secs(120),
        tokio::process::Command::new(&python)
            .args([script, "127.0.0.1", &addr.port().to_string()])
            .kill_on_drop(true)
            .output(),
    )
    .await
    .expect("pychromecast finished within 120s")
    .unwrap_or_else(|e| panic!("cannot run {python}: {e}"));
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "pychromecast failed:\n{stdout}\n{stderr}"
    );
    let seen: Value = serde_json::from_str(stdout.lines().last().unwrap_or_default())
        .unwrap_or_else(|_| panic!("no JSON from pychromecast:\n{stdout}\n{stderr}"));
    assert_eq!(
        seen,
        json!({
            "volume_before": 0.5,
            "app_before": null,
            "volume_after": 0.3,
            "app_playing": "CC1AD845",
            "title": "NetGet Song",
            "content_id": "http://127.0.0.1:9/song.mp3",
            "state_playing": "PLAYING",
            "state_paused": "PAUSED",
            "app_after": null
        })
    );
    // The server's side: every verb reached the handler with what pychromecast sent.
    let events = events(&state, id).await;
    let kinds: Vec<&str> = events.iter().filter_map(|e| e["type"].as_str()).collect();
    for verb in [
        "GET_STATUS",
        "SET_VOLUME",
        "LAUNCH",
        "LOAD",
        "PAUSE",
        "STOP",
    ] {
        assert!(
            kinds.contains(&verb),
            "{verb} never reached the handler: {kinds:?}"
        );
    }
    let volume = events.iter().find(|e| e["type"] == "SET_VOLUME").unwrap();
    assert_eq!(volume["payload"]["volume"]["level"], 0.3);
    let load = events.iter().find(|e| e["type"] == "LOAD").unwrap();
    assert_eq!(load["destination_id"], "web-1");
    assert_eq!(load["payload"]["media"]["contentType"], "audio/mpeg");
}

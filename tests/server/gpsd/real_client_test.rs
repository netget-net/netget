//! Two independent gpsd client libraries against NetGet's gpsd, each failing rather than
//! skipping when absent: gpsd-py3 (Martijn Braam: the VERSION banner, `?WATCH` without JSON,
//! DEVICES, two `?POLL;` answered with POLL/TPV/SKY) and gpsdclient (Thomas Feldmann: the
//! banner, `?WATCH` with JSON, the repeating TPV and SKY stream). They share no code with each
//! other or with NetGet, and each parses the objects with its own reader.
//!
//! Install: `python3 tests/server/gpsd/install_peers.py ROOT` prints `NETGET_GPSD_PYTHON`.
use super::wire_test::{events, munich, start};
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

fn python() -> String {
    std::env::var("NETGET_GPSD_PYTHON").expect(
        "NETGET_GPSD_PYTHON must name the Python from tests/server/gpsd/install_peers.py \
         (gpsd-py3 0.3.0 and gpsdclient 1.3.2); this evidence never skips",
    )
}

async fn peer(args: &[&str], addr: SocketAddr) -> Value {
    let script = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/server/gpsd/peer.py");
    let port = addr.port().to_string();
    let mut all = vec![args[0], "127.0.0.1", port.as_str()];
    all.extend_from_slice(&args[1..]);
    let out = tokio::time::timeout(
        Duration::from_secs(90),
        tokio::process::Command::new(python())
            .arg(script)
            .args(&all)
            .kill_on_drop(true)
            .output(),
    )
    .await
    .unwrap_or_else(|_| panic!("{} did not finish", args[0]))
    .unwrap_or_else(|e| panic!("run {}: {e}", args[0]));
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(
        out.status.success(),
        "{} failed:\n{stdout}\n{}",
        args[0],
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_str(stdout.trim()).unwrap_or_else(|e| panic!("{e}: {stdout}"))
}

#[tokio::test]
async fn gpsd_py3_polls_the_fix_twice() {
    let (state, id, addr) = start(munich(), json!({"device_path": "/dev/ttyACM0"})).await;
    let result = peer(&["gpsd-py3"], addr).await;
    assert_eq!(result["device"]["path"], "/dev/ttyACM0");
    assert_eq!(result["device"]["driver"], "NMEA0183");
    let polls = result["polls"].as_array().unwrap();
    assert_eq!(polls.len(), 2);
    for poll in polls {
        assert_eq!(poll["mode"], 3);
        assert_eq!(poll["lat"], 48.1173);
        assert_eq!(poll["lon"], 11.516666667);
        assert_eq!(poll["alt"], 545.4);
        assert_eq!(poll["track"], 84.4);
        assert_eq!(poll["hspeed"], 11.524);
        assert_eq!(poll["sats"], 4);
        assert_eq!(poll["sats_valid"], 1);
        assert!(
            poll["time"]
                .as_str()
                .unwrap()
                .starts_with("2026-12-14T12:35:19"),
            "{poll}"
        );
    }
    // Each poll asked the handler; the watch without JSON asked nothing.
    assert_eq!(events(&state, id, "gpsd_poll").await.len(), 2);
    assert!(events(&state, id, "gpsd_watch").await.is_empty());
}

#[tokio::test]
async fn gpsdclient_streams_repeating_reports() {
    let (state, id, addr) = start(munich(), json!({"report_interval_secs": 1})).await;
    let result = peer(&["gpsdclient", "3"], addr).await;
    let tpvs = result["tpv"].as_array().unwrap();
    assert!(tpvs.len() >= 3, "{result}");
    for tpv in tpvs {
        assert_eq!(tpv["mode"], 3);
        assert_eq!(tpv["lat"], 48.1173);
        assert_eq!(tpv["lon"], 11.516666667);
        assert_eq!(tpv["device"], "/dev/ttyUSB0");
        assert!(
            tpv["time"]
                .as_str()
                .unwrap()
                .starts_with("2026-12-14T12:35:19"),
            "gpsdclient converted the time: {tpv}"
        );
    }
    let sky = &result["sky"][0];
    assert_eq!(sky["nSat"], 4);
    assert_eq!(sky["satellites"][2]["PRN"], 12);
    // One watch, one handler answer: the repeats cost no model call.
    let watches = events(&state, id, "gpsd_watch").await;
    assert_eq!(watches.len(), 1);
    assert_eq!(watches[0]["json"], true);
    assert!(events(&state, id, "gpsd_poll").await.is_empty());
}

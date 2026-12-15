//! Record a real server and replay it from the command line: `--server http` with an
//! `upstream` rule in front of Python's `http.server`, `--export-rules` writing the recording
//! when the run ends, and `--load` of that file answering the same requests with the real
//! server stopped and no model (`--ollama-url` points at a closed port).
//!
//! `python3` is required; the test fails rather than skips without it.
//!
//! Run with:
//!   cargo test --no-default-features --features mcp-stdio,mcp-http,sqlite,terminal-snapshot \
//!     --test cli -- record_replay_cli_test:: --test-threads=8

use crate::helpers::child_guard;
use crate::helpers::real_server::{InstallHint, RealServer};

use std::io::{Read, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const PYTHON: InstallHint = InstallHint {
    brew: "python",
    apt: "python3",
};

fn spawn(dir: &Path, args: &[&str]) -> Child {
    let child = Command::new(env!("CARGO_BIN_EXE_netget"))
        .args(args)
        .args(["--ollama-url", "http://127.0.0.1:1", "--log-level", "error"])
        .current_dir(dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn netget");
    child_guard::tie_child(child.id());
    child
}

/// The address of the run's one server, once `--ready-file` appears.
fn ready_address(child: &mut Child, ready: &Path) -> String {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if let Ok(text) = std::fs::read_to_string(ready) {
            let report: serde_json::Value = serde_json::from_str(&text).expect("ready JSON");
            return report["servers"][0]["address"]
                .as_str()
                .unwrap()
                .to_string();
        }
        if let Some(status) = child.try_wait().unwrap() {
            panic!(
                "netget exited {status} before it was ready: {}",
                output(child)
            );
        }
        assert!(Instant::now() < deadline, "netget never became ready");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn output(child: &mut Child) -> String {
    let mut out = String::new();
    if let Some(mut stdout) = child.stdout.take() {
        let _ = stdout.read_to_string(&mut out);
    }
    if let Some(mut stderr) = child.stderr.take() {
        let _ = stderr.read_to_string(&mut out);
    }
    out
}

/// Wait for the child to exit on its own; its status and everything it printed.
fn finished(mut child: Child) -> (std::process::ExitStatus, String) {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return (status, output(&mut child));
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            panic!("netget did not exit: {}", output(&mut child));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// One GET on its own connection: (status, body).
fn get(addr: &str, path: &str) -> (u16, String) {
    let mut stream = std::net::TcpStream::connect(addr).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: {addr}\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).expect("read");
    let text = String::from_utf8_lossy(&raw).to_string();
    let status = text
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("no status line in {text:?}"));
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    (status, body)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_real_http_server_recorded_with_export_rules_replays_with_load() {
    let real = RealServer::builder("python3", PYTHON)
        .args([
            "-m",
            "http.server",
            "{port}",
            "--bind",
            "127.0.0.1",
            "--directory",
            "{dir}",
        ])
        .config_file("hello.txt", "recorded from the real server\n")
        .start()
        .await
        .expect("python3 -m http.server starts");
    let upstream = real.addr();
    let direct_hello = get(&upstream, "/hello.txt");
    let direct_missing = get(&upstream, "/missing.txt");
    assert_eq!(direct_hello.0, 200);
    assert_eq!(direct_missing.0, 404);

    let dir = tempfile::tempdir().unwrap();
    let ready = dir.path().join("ready.json");
    let recording = dir.path().join("recorded.netget");
    let handlers = serde_json::json!([
        {"event_pattern": "*", "handler": {"type": "upstream", "address": upstream}}
    ])
    .to_string();
    let mut recorder = spawn(
        dir.path(),
        &[
            "--server",
            "http",
            "--port",
            "0",
            "--server-handlers",
            &handlers,
            "--exit-after-events",
            "2",
            "--export-rules",
            recording.to_str().unwrap(),
            "--export-fallback",
            "fail",
            "--ready-file",
            ready.to_str().unwrap(),
        ],
    );
    let addr = ready_address(&mut recorder, &ready);
    assert_eq!(
        get(&addr, "/hello.txt"),
        direct_hello,
        "the proxy passes the real answer on"
    );
    assert_eq!(get(&addr, "/missing.txt"), direct_missing);
    let (status, out) = finished(recorder);
    assert!(status.success(), "{out}");
    assert!(
        out.contains("2 recorded answer(s) (2 from a real server"),
        "{out}"
    );
    let saved = std::fs::read_to_string(&recording).expect("--export-rules wrote the file");
    assert!(
        !saved.contains("\"upstream\""),
        "the replay never forwards: {saved}"
    );
    drop(real);

    let replay_ready = dir.path().join("replay-ready.json");
    let mut replayer = spawn(
        dir.path(),
        &[
            "--load",
            recording.to_str().unwrap(),
            "--exit-after-events",
            "3",
            "--ready-file",
            replay_ready.to_str().unwrap(),
        ],
    );
    let addr = ready_address(&mut replayer, &replay_ready);
    assert_eq!(
        get(&addr, "/hello.txt"),
        direct_hello,
        "replayed with the real server gone"
    );
    assert_eq!(get(&addr, "/missing.txt"), direct_missing);
    let (unrecorded, _) = get(&addr, "/never-recorded");
    assert!(
        unrecorded >= 500,
        "an unrecorded path fails closed, got {unrecorded}"
    );
    let (status, out) = finished(replayer);
    assert!(status.success(), "the replay needed no model: {out}");
}

/// With nothing recorded there is no rule to write: the run fails and leaves no file.
#[test]
fn export_rules_with_nothing_recorded_writes_nothing_and_fails() {
    let dir = tempfile::tempdir().unwrap();
    let recording = dir.path().join("empty.netget");
    let handlers = serde_json::json!([
        {"event_pattern": "*", "handler": {"type": "static", "actions": [
            {"type": "send_http_response", "status": 200, "body": "static"}]}}
    ])
    .to_string();
    let child = spawn(
        dir.path(),
        &[
            "--server",
            "http",
            "--port",
            "0",
            "--server-handlers",
            &handlers,
            "--run-for",
            "1",
            "--export-rules",
            recording.to_str().unwrap(),
        ],
    );
    let (status, out) = finished(child);
    assert!(!status.success(), "{out}");
    assert!(out.contains("no rule could be derived"), "{out}");
    assert!(!recording.exists());
}

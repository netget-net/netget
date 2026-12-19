//! Non-interactive runs end when they should: `--run-for`, `--exit-after-events`, every server
//! served, a `--load`ed client kept alive until it disconnects, and a failed start reported as
//! a failure.
//!
//! Drives the real binary (`CARGO_BIN_EXE_netget`) with `--load` files, because every one of
//! these is about when the *process* exits and with what status. No model: every server and
//! client here is answered by a static handler, and `--ollama-url` points at a closed port so
//! an accidental model call would fail loudly rather than reach a real backend.
//!
//! Each child runs in its own temp directory (netget writes `netget.log` into its working
//! directory) and is tied to this test binary's life by `child_guard`.
//!
//! Run with:
//!   ./cargo-isolated.sh test --no-default-features \
//!       --test cli -- non_interactive_run_limits_test:: --test-threads=100

use crate::helpers::child_guard;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// A spawned netget with its stdout lines streamed to a channel.
struct Netget {
    child: Child,
    lines: mpsc::Receiver<String>,
    seen: Vec<String>,
    _dir: PathBuf,
}

impl Netget {
    fn spawn(name: &str, actions: serde_json::Value, extra: &[&str]) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "netget-run-limits-{}-{}-{}",
            name,
            std::process::id(),
            rand_suffix()
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let file = dir.join("run.netget");
        std::fs::write(&file, serde_json::json!({ "actions": actions }).to_string())
            .expect("write load file");

        let mut args = vec![
            "--load".to_string(),
            file.to_string_lossy().to_string(),
            "--ollama-url".to_string(),
            "http://127.0.0.1:1".to_string(),
            "--log-level".to_string(),
            "error".to_string(),
        ];
        args.extend(extra.iter().map(|s| s.to_string()));

        let mut child = Command::new(env!("CARGO_BIN_EXE_netget"))
            .args(&args)
            .current_dir(&dir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn netget");
        child_guard::tie_child(child.id());

        let stdout = child.stdout.take().expect("stdout");
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        Self {
            child,
            lines: rx,
            seen: Vec::new(),
            _dir: dir,
        }
    }

    /// Wait for a stdout line containing `needle`; returns it.
    fn wait_line(&mut self, needle: &str, within: Duration) -> String {
        if let Some(line) = self.seen.iter().find(|l| l.contains(needle)) {
            return line.clone();
        }
        let deadline = Instant::now() + within;
        while let Some(left) = deadline.checked_duration_since(Instant::now()) {
            match self.lines.recv_timeout(left) {
                Ok(line) => {
                    self.seen.push(line.clone());
                    if line.contains(needle) {
                        return line;
                    }
                }
                Err(_) => break,
            }
        }
        panic!(
            "no stdout line containing {needle:?} within {within:?}; saw:\n{}",
            self.seen.join("\n")
        );
    }

    /// Every stdout line so far containing `needle`, draining what has arrived.
    fn lines_containing(&mut self, needle: &str) -> Vec<String> {
        while let Ok(line) = self.lines.try_recv() {
            self.seen.push(line);
        }
        self.seen
            .iter()
            .filter(|l| l.contains(needle))
            .cloned()
            .collect()
    }

    fn exited(&mut self) -> Option<ExitStatus> {
        self.child.try_wait().expect("try_wait")
    }

    /// Wait for the process to exit; panics (and kills it) if it does not within `within`.
    fn wait_exit(&mut self, within: Duration) -> ExitStatus {
        let deadline = Instant::now() + within;
        loop {
            if let Some(status) = self.exited() {
                child_guard::untie_child(self.child.id());
                return status;
            }
            if Instant::now() >= deadline {
                let _ = self.child.kill();
                let _ = self.child.wait();
                child_guard::untie_child(self.child.id());
                panic!(
                    "netget did not exit within {within:?}; stdout:\n{}",
                    self.seen.join("\n")
                );
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    }

    fn stderr(&mut self) -> String {
        let mut err = String::new();
        if let Some(mut stderr) = self.child.stderr.take() {
            let _ = stderr.read_to_string(&mut err);
        }
        err
    }

    /// Assert the process is still running throughout `window`.
    fn assert_alive_for(&mut self, window: Duration, why: &str) {
        let deadline = Instant::now() + window;
        while Instant::now() < deadline {
            if let Some(status) = self.exited() {
                panic!(
                    "netget exited ({status}) but {why}; stdout:\n{}",
                    self.seen.join("\n")
                );
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    }
}

impl Drop for Netget {
    fn drop(&mut self) {
        if self.exited().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
        child_guard::untie_child(self.child.id());
    }
}

fn rand_suffix() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    N.fetch_add(1, Ordering::Relaxed)
}

fn port_in(line: &str) -> u16 {
    line.rsplit(':')
        .next()
        .and_then(|p| {
            p.trim_end_matches('.')
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .collect::<String>()
                .parse()
                .ok()
        })
        .unwrap_or_else(|| panic!("no port in {line:?}"))
}

/// A TCP echo server answered by a static handler — no model.
fn echo_server() -> serde_json::Value {
    serde_json::json!({
        "type": "open_server",
        "protocol": "tcp",
        "port": 0,
        "instruction": "echo",
        "event_handlers": [{
            "event_pattern": "tcp_data_received",
            "handler": {"type": "static", "actions": [
                {"type": "send_tcp_data", "data": "{{event.data}}"}
            ]}
        }]
    })
}

fn exchange(port: u16, line: &[u8]) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("timeout");
    stream.write_all(line).expect("write");
    let mut buf = vec![0u8; line.len()];
    stream.read_exact(&mut buf).expect("echo arrives");
    assert_eq!(buf, line, "the echo handler answered");
}

#[test]
fn run_for_exits_zero_when_the_duration_elapses() {
    let began = Instant::now();
    let mut netget = Netget::spawn(
        "run-for",
        serde_json::json!([echo_server()]),
        &["--run-for", "2"],
    );
    netget.wait_line("is running on 127.0.0.1:", Duration::from_secs(20));
    let running = Instant::now();
    // RunLimits begins inside the non-interactive runner, after process launch, argument
    // parsing, logging and settings loading. Charging those unrelated startup costs to its
    // two-second scheduling allowance made a healthy run fail at 4.06s under suite load.
    // Once the server is running, at most the requested two seconds remain. Keep the same
    // two-second scheduling allowance, and measure teardown separately so a slow shutdown
    // cannot hide in a generous process-start timeout.
    netget.wait_line("--run-for 2s elapsed", Duration::from_secs(4));
    let deadline = Instant::now();
    let status = netget.wait_exit(Duration::from_secs(2));
    let exited = Instant::now();
    eprintln!(
        "run-for phases: launch/startup={:?}, running-to-deadline={:?}, shutdown={:?}, total={:?}",
        running.duration_since(began),
        deadline.duration_since(running),
        exited.duration_since(deadline),
        exited.duration_since(began),
    );
    assert!(status.success(), "exit status {status}");
    assert!(
        exited.duration_since(began) >= Duration::from_secs(2),
        "--run-for 2 must not end the run early"
    );
}

#[test]
fn restored_global_task_keeps_cli_alive_and_reaches_the_task_ticker() {
    let mut netget = Netget::spawn(
        "global-task-only",
        serde_json::json!([{
            "type": "restore_session",
            "session": {
                "version": 2,
                "resources": [],
                "global_tasks": [{
                    "task_id": "restored-global-fixture",
                    "recurring": false,
                    "delay_secs": 1,
                    "instruction": "model availability failure is expected in this fixture"
                }]
            }
        }]),
        &["--run-for", "3"],
    );
    netget.wait_line("Configuration loaded successfully", Duration::from_secs(20));
    netget.assert_alive_for(
        Duration::from_millis(200),
        "a future global task keeps the run alive",
    );
    // The fixture endpoint is 127.0.0.1:1. Observing dispatch proves the ticker
    // runs; model availability can fail without contacting an actual model.
    netget.wait_line(
        "[TASK] Executing task 'restored-global-fixture'",
        Duration::from_secs(10),
    );
    assert!(netget.wait_exit(Duration::from_secs(10)).success());
}

/// Two servers, `--exit-after-events 2`: both are reported and served, the first exchange does
/// not end the run, the second (on the other server) does.
#[test]
fn exit_after_events_counts_events_across_every_server() {
    let mut netget = Netget::spawn(
        "events",
        serde_json::json!([echo_server(), echo_server()]),
        &["--exit-after-events", "2"],
    );
    netget.wait_line("Waiting for connections", Duration::from_secs(20));
    let running = netget.lines_containing("is running on 127.0.0.1:");
    assert_eq!(
        running.len(),
        2,
        "every server is reported, not only the first: {:?}",
        netget.seen
    );
    let first = port_in(&running[0]);
    let second = port_in(&running[1]);
    assert_ne!(first, second);

    exchange(second, b"one\n");
    netget.assert_alive_for(
        Duration::from_millis(600),
        "one handled event must not satisfy --exit-after-events 2",
    );
    exchange(first, b"two\n");
    let status = netget.wait_exit(Duration::from_secs(10));
    assert!(status.success(), "exit status {status}");
    assert!(
        !netget.lines_containing("--exit-after-events 2").is_empty(),
        "the run says why it stopped: {:?}",
        netget.seen
    );
}

/// A `--load`ed client keeps the process alive while it is connected, and the process exits
/// once the client disconnects.
#[test]
fn loaded_client_runs_until_it_disconnects() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let mut netget = Netget::spawn(
        "client",
        serde_json::json!([{
            "type": "open_client",
            "protocol": "tcp",
            "remote_addr": format!("127.0.0.1:{port}"),
            "instruction": "say nothing",
            "event_handlers": [
                {"event_pattern": "*", "handler": {"type": "static", "actions": []}}
            ]
        }]),
        &[],
    );
    listener.set_nonblocking(false).expect("blocking listener");
    let (peer, _) = listener.accept().expect("the client connects");
    netget.wait_line("Configuration loaded successfully", Duration::from_secs(20));
    netget.assert_alive_for(
        Duration::from_secs(1),
        "a loaded client that is still connected must keep the run alive",
    );

    drop(peer);
    let status = netget.wait_exit(Duration::from_secs(10));
    assert!(status.success(), "exit status {status}");
}

/// A server that cannot start makes the run fail rather than report success.
#[test]
fn a_server_that_fails_to_start_exits_non_zero() {
    let taken = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = taken.local_addr().expect("addr").port();
    let mut netget = Netget::spawn(
        "fail",
        serde_json::json!([{
            "type": "open_server", "protocol": "tcp", "port": port, "instruction": "echo"
        }]),
        &["--run-for", "30"],
    );
    let status = netget.wait_exit(Duration::from_secs(20));
    let stderr = netget.stderr();
    assert!(
        !status.success(),
        "a failed start must exit non-zero; stdout: {:?} stderr: {stderr}",
        netget.seen
    );
    assert!(
        stderr.contains("failed to start"),
        "the failure is reported: {stderr}"
    );
    drop(taken);
}

/// Wait for `--ready-file` to hold a report written by this child, returning it. Anything else
/// at the path — absent, or a stale report from another process — keeps the wait going.
fn wait_ready_report(
    netget: &mut Netget,
    path: &std::path::Path,
    within: Duration,
) -> serde_json::Value {
    let deadline = Instant::now() + within;
    loop {
        if let Ok(text) = std::fs::read_to_string(path) {
            let report: serde_json::Value = serde_json::from_str(&text)
                .unwrap_or_else(|e| panic!("the ready file is complete JSON ({e}): {text}"));
            if report["pid"].as_u64() == Some(u64::from(netget.child.id())) {
                return report;
            }
        }
        if let Some(status) = netget.exited() {
            panic!(
                "netget exited ({status}) without writing {}; stderr: {}",
                path.display(),
                netget.stderr()
            );
        }
        assert!(
            Instant::now() < deadline,
            "no ready file at {} within {within:?}",
            path.display()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn ready_path(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "netget-ready-{name}-{}-{}.json",
        std::process::id(),
        rand_suffix()
    ))
}

/// `--ready-file` names every server with the port it actually bound, and each one is already
/// accepting when the file appears. A stale report at the path is removed first, so the file
/// existing means *this* run is ready.
#[test]
fn ready_file_reports_every_bound_server_once_listening() {
    let ready = ready_path("servers");
    std::fs::write(&ready, r#"{"version":1,"pid":1,"servers":[],"clients":[]}"#)
        .expect("stale report");
    let ready_arg = ready.to_string_lossy().to_string();
    let mut legacy_params = echo_server();
    let legacy_params = legacy_params.as_object_mut().expect("server action object");
    legacy_params.remove("type");
    let protocol = legacy_params.remove("protocol").expect("protocol");
    legacy_params.insert("base_stack".into(), protocol);
    let mut netget = Netget::spawn(
        "ready",
        serde_json::json!([
            echo_server(),
            {"type": "open_server", "args": legacy_params},
            {"type": "show_message", "message": "legacy operator note"}
        ]),
        &["--ready-file", &ready_arg, "--run-for", "60"],
    );
    let report = wait_ready_report(&mut netget, &ready, Duration::from_secs(20));
    netget.wait_line("legacy operator note", Duration::from_secs(2));
    assert_eq!(report["version"], 1, "{report}");
    let servers = report["servers"].as_array().expect("servers array");
    assert_eq!(servers.len(), 2, "both servers are reported: {report}");
    let mut ports = Vec::new();
    for server in servers {
        assert_eq!(server["protocol"], "TCP", "{report}");
        assert_eq!(server["host"], "127.0.0.1", "{report}");
        let port = server["port"].as_u64().expect("a bound port") as u16;
        assert_ne!(port, 0, "the bound port, not the requested 0: {report}");
        assert_eq!(
            server["address"],
            format!("127.0.0.1:{port}"),
            "address agrees with host and port: {report}"
        );
        ports.push(port);
    }
    assert_ne!(ports[0], ports[1], "{report}");
    assert_eq!(report["clients"], serde_json::json!([]), "{report}");
    // No wait between reading the report and connecting: ready means listening.
    exchange(ports[0], b"first\n");
    exchange(ports[1], b"second\n");
    drop(netget);
    let _ = std::fs::remove_file(&ready);
}

#[test]
fn headless_run_reaps_idle_datagrams_and_keeps_idle_tcp_connections() {
    let dir = tempfile::tempdir().expect("ready-file directory");
    let ready = dir.path().join("ready.json");
    let udp = serde_json::json!({
        "type": "open_server",
        "protocol": "UDP",
        "port": 0,
        "event_handlers": [{
            "event_pattern": "udp_datagram_received",
            "handler": {"type": "static", "actions": [
                {"type": "send_udp_response", "data": "PONG"}
            ]}
        }]
    });
    let mut netget = Netget::spawn(
        "reap-connections",
        serde_json::json!([echo_server(), udp]),
        &[
            "--ready-file",
            ready.to_str().unwrap(),
            "--metrics-port",
            "0",
            "--run-for",
            "45",
        ],
    );
    let report = wait_ready_report(&mut netget, &ready, Duration::from_secs(20));
    let server = |name| {
        report["servers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|server| server["protocol"] == name)
            .unwrap()
    };
    let mut tcp = TcpStream::connect(server("TCP")["address"].as_str().unwrap()).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    udp.connect(server("UDP")["address"].as_str().unwrap())
        .unwrap();
    udp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    udp.send(b"ping").unwrap();
    let mut reply = [0; 4];
    assert_eq!(udp.recv(&mut reply).unwrap(), 4);
    assert_eq!(&reply, b"PONG");

    let metrics = report["metrics_address"].as_str().unwrap();
    let connections = |name| {
        let mut stream = TcpStream::connect(metrics).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        stream
            .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut body = String::new();
        stream.read_to_string(&mut body).unwrap();
        let id = server(name)["id"].as_u64().unwrap();
        let label = format!("netget_live_connections{{kind=\"server\",id=\"{id}\",");
        body.lines()
            .find(|line| line.starts_with(&label))
            .unwrap_or_else(|| panic!("missing {label} in {body}"))
            .rsplit_once(' ')
            .unwrap()
            .1
            .parse::<u64>()
            .unwrap()
    };
    assert_eq!(connections("UDP"), 1, "received datagram is tracked");
    let deadline = Instant::now() + Duration::from_secs(20);
    while connections("UDP") != 0 {
        assert!(Instant::now() < deadline, "stale datagram was never reaped");
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(connections("TCP"), 1, "idle stream remains tracked");
    tcp.write_all(b"still here\n").unwrap();
    let mut echoed = [0; 11];
    tcp.read_exact(&mut echoed).unwrap();
    assert_eq!(&echoed, b"still here\n");
}

/// A run with only clients reports them, connected, once they are.
#[test]
fn ready_file_reports_a_loaded_client() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let ready = ready_path("client");
    let ready_arg = ready.to_string_lossy().to_string();
    let mut netget = Netget::spawn(
        "ready-client",
        serde_json::json!([{
            "type": "open_client",
            "protocol": "tcp",
            "remote_addr": format!("127.0.0.1:{port}"),
            "instruction": "say nothing",
            "event_handlers": [
                {"event_pattern": "*", "handler": {"type": "static", "actions": []}}
            ]
        }]),
        &["--ready-file", &ready_arg, "--run-for", "60"],
    );
    let (_peer, _) = listener.accept().expect("the client connects");
    let report = wait_ready_report(&mut netget, &ready, Duration::from_secs(20));
    assert_eq!(report["servers"], serde_json::json!([]), "{report}");
    let clients = report["clients"].as_array().expect("clients array");
    assert_eq!(clients.len(), 1, "{report}");
    assert_eq!(clients[0]["remote_addr"], format!("127.0.0.1:{port}"));
    assert_eq!(clients[0]["status"], "Connected", "{report}");
    drop(netget);
    let _ = std::fs::remove_file(&ready);
}

/// A run that fails to start never writes the file, so a fixture waiting on it sees the exit
/// rather than a report of servers that are not there.
#[test]
fn ready_file_is_not_written_when_a_server_fails_to_start() {
    let taken = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = taken.local_addr().expect("addr").port();
    let ready = ready_path("fail");
    let ready_arg = ready.to_string_lossy().to_string();
    let mut netget = Netget::spawn(
        "ready-fail",
        serde_json::json!([echo_server(), {
            "type": "open_server", "protocol": "tcp", "port": port, "instruction": "echo"
        }]),
        &["--ready-file", &ready_arg, "--run-for", "30"],
    );
    let status = netget.wait_exit(Duration::from_secs(20));
    assert!(!status.success(), "a failed start exits non-zero");
    assert!(
        !ready.exists(),
        "no readiness report for a run that did not start"
    );
    drop(taken);
}

#[test]
fn invalid_load_actions_are_reported_before_startup() {
    for (invalid_action, expected) in [
        (
            serde_json::json!({"type": "open_server", "port": 0}),
            "missing field `protocol`",
        ),
        (
            serde_json::json!({"type": "close_all_servers"}),
            "close_all_servers\") is unsupported",
        ),
        (
            serde_json::json!({"type": "restore_session", "session": []}),
            "restore_session) requires a session object",
        ),
    ] {
        let dir = tempfile::tempdir().expect("temp dir");
        let ready = dir.path().join("ready.json");
        let access_log = dir.path().join("events.jsonl");
        let mut netget = Netget::spawn(
            "invalid-action",
            serde_json::json!([echo_server(), invalid_action]),
            &[
                "--ready-file",
                ready.to_str().expect("ready path"),
                "--access-log-file",
                access_log.to_str().expect("access log path"),
                "--run-for",
                "1",
            ],
        );
        let status = netget.wait_exit(Duration::from_secs(20));
        let stderr = netget.stderr();
        assert!(!status.success(), "invalid action must fail: {stderr}");
        assert!(stderr.contains("action #2"), "{stderr}");
        assert!(
            stderr.contains(expected),
            "expected {expected:?} in {stderr}"
        );
        assert!(!ready.exists(), "no readiness report on an invalid load");
        assert!(!access_log.exists(), "observability starts after preflight");
    }
}

/// Modes that never write the file refuse the flag instead of leaving a fixture waiting.
#[test]
fn ready_file_is_refused_where_it_would_never_be_written() {
    let ready = ready_path("mcp");
    let output = Command::new(env!("CARGO_BIN_EXE_netget"))
        .args(["--mcp", "--ready-file"])
        .arg(&ready)
        .current_dir(std::env::temp_dir())
        .stdin(Stdio::null())
        .output()
        .expect("run netget");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("--ready-file applies to a non-interactive run"),
        "says why: {stderr}"
    );
}

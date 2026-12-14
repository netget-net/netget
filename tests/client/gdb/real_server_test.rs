//! NetGet's GDB remote client against a real stub debugging a real process: Apple's
//! `debugserver` on macOS (it ships with the Xcode command-line tools, inside
//! LLDB.framework) and GNU `gdbserver` on Linux. Neither shares code with NetGet. The test
//! fails, never skips, without the stub or without a C compiler.
//!
//! The program computes `marker(gate_value)` and writes the result to a file. The
//! handlers' answers are what change that result: at the first stop they read `gate_value`
//! (41), overwrite it with 57 and break on `marker`; at the breakpoint they read the argument
//! register (57, so the memory write took effect in the process), overwrite it with 99 and
//! continue. The file the process wrote - not anything the client reports - must say 100.
//!
//! Verified on macOS/arm64 against debugserver. The Linux branch is written from gdbserver's
//! documentation and has not been run.
use super::session_test::{client, events, wait_events};
use serde_json::{json, Value};
use std::{
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

const PROGRAM: &str = r#"#include <stdio.h>

volatile int gate_value = 41;

__attribute__((noinline)) int marker(int x) { return x + 1; }

int main(int argc, char **argv) {
    int v = marker(gate_value);
    if (argc > 1) {
        FILE *f = fopen(argv[1], "w");
        if (f) {
            fprintf(f, "v=%d\n", v);
            fclose(f);
        }
    }
    printf("v=%d\n", v);
    fflush(stdout);
    return 7;
}
"#;

async fn output(mut command: tokio::process::Command, what: &str) -> String {
    let out = tokio::time::timeout(Duration::from_secs(120), command.output())
        .await
        .unwrap_or_else(|_| panic!("{what} did not finish"))
        .unwrap_or_else(|e| panic!("{what} is required for this test: {e}"));
    assert!(
        out.status.success(),
        "{what} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Compile the program without address randomisation where the linker decides that, and
/// return the addresses of `marker` and `gate_value`.
async fn build(dir: &Path) -> (PathBuf, u64, u64) {
    let source = dir.join("inferior.c");
    let binary = dir.join("inferior");
    std::fs::write(&source, PROGRAM).unwrap();
    let mut cc = tokio::process::Command::new("cc");
    cc.args(["-g", "-O0", "-o"]).arg(&binary).arg(&source);
    if cfg!(target_os = "linux") {
        cc.args(["-no-pie", "-fno-pie"]);
    }
    output(cc, "cc (a C compiler)").await;
    let mut nm = tokio::process::Command::new("nm");
    nm.arg(&binary);
    let symbols = output(nm, "nm").await;
    let address = |name: &str| {
        symbols
            .lines()
            .find_map(|line| {
                let mut fields = line.split_whitespace();
                let (value, _, symbol) = (fields.next()?, fields.next()?, fields.next()?);
                (symbol.trim_start_matches('_') == name)
                    .then(|| u64::from_str_radix(value, 16).ok())
                    .flatten()
            })
            .unwrap_or_else(|| panic!("nm lists no {name}:\n{symbols}"))
    };
    (binary.clone(), address("marker"), address("gate_value"))
}

/// The stub for this platform, started on `port` with the program and its argument.
fn stub_command(port: u16, binary: &Path, result: &Path) -> tokio::process::Command {
    let listen = format!("127.0.0.1:{port}");
    if cfg!(target_os = "macos") {
        let found = std::env::var_os("NETGET_DEBUGSERVER").map(PathBuf::from).or_else(|| {
            [
                "/Library/Developer/CommandLineTools/Library/PrivateFrameworks/LLDB.framework/Versions/A/Resources/debugserver",
                "/Applications/Xcode.app/Contents/SharedFrameworks/LLDB.framework/Versions/A/Resources/debugserver",
            ]
            .into_iter()
            .map(PathBuf::from)
            .find(|path| path.exists())
        });
        let debugserver = found.expect(
            "debugserver is required for this test: install the Xcode command-line tools (xcode-select --install) or set NETGET_DEBUGSERVER",
        );
        let mut command = tokio::process::Command::new(debugserver);
        // Without this the image is loaded at a random slide and nm's addresses are not its.
        command.arg("--disable-aslr").arg(listen);
        command.arg(binary).arg(result);
        command
    } else {
        // gdbserver disables address randomisation itself; --once ends it with the session.
        let mut command = tokio::process::Command::new("gdbserver");
        command.arg("--once").arg(listen).arg(binary).arg(result);
        command
    }
}

#[tokio::test]
async fn netget_changes_what_a_real_process_computes() {
    let dir = tempfile::tempdir().unwrap();
    let (binary, marker, gate) = build(dir.path()).await;
    let result = dir.path().join("result.txt");
    let port = {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        probe.local_addr().unwrap().port()
    };
    let mut stub = stub_command(port, &binary, &result)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap_or_else(|e| panic!("the debug stub is required for this test (macOS: Xcode command-line tools; Linux: apt-get install gdbserver): {e}"));

    let (argument, width) = if cfg!(target_arch = "aarch64") {
        ("x0", 4)
    } else {
        ("rdi", 1)
    };
    let gate_hex = format!("0x{gate:x}");
    let marker_hex = format!("0x{marker:x}");
    let rule = |event: &str, matching: Value, actions: Value| {
        let mut rule =
            json!({"event_pattern": event, "handler": {"type": "static", "actions": actions}});
        if !matching.is_null() {
            rule["match"] = matching;
        }
        rule
    };
    let handlers = vec![
        rule(
            "gdb_connected",
            Value::Null,
            json!([
                {"type":"gdb_read_memory","address":gate_hex,"length":4},
                {"type":"gdb_write_memory","address":gate_hex,"data":"39000000"},
                {"type":"gdb_read_memory","address":gate_hex,"length":4},
                {"type":"gdb_insert_breakpoint","address":marker_hex,"size":width},
                {"type":"gdb_continue"}
            ]),
        ),
        // The program's end needs no answer...
        rule("gdb_stopped", json!({"reason":"exited"}), json!([])),
        // ...and any other stop is the breakpoint in marker().
        rule(
            "gdb_stopped",
            Value::Null,
            json!([
                {"type":"gdb_read_registers","names":["pc",argument]},
                {"type":"gdb_write_register","name":argument,"value":"0x63"},
                {"type":"gdb_read_registers","names":[argument]},
                {"type":"gdb_remove_breakpoint","address":marker_hex,"size":width},
                {"type":"gdb_continue"}
            ]),
        ),
        rule("*", Value::Null, json!([])),
    ];
    // The stub listens once it has launched the program, and serves one connection: retry
    // the client's own connect until it is there, instead of probing or sleeping.
    let last_error = std::sync::Mutex::new(String::new());
    let (state, id) = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            match client(format!("127.0.0.1:{port}"), handlers.clone()).await {
                Ok(connected) => break connected,
                Err(error) if error.contains("Connection refused") => {
                    *last_error.lock().unwrap() = error;
                    if let Ok(Some(status)) = stub.try_wait() {
                        panic!("the debug stub exited before listening: {status}");
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                Err(error) => panic!("the client could not attach: {error}"),
            }
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "the client never reached the debug stub; last error: {}",
            last_error.lock().unwrap()
        )
    });

    let stops = wait_events(&state, id, "gdb_stopped", 2).await;
    assert_eq!(stops[1]["reason"], "exited", "{}", stops[1]);
    assert_eq!(stops[1]["exit_code"], 7);
    if cfg!(target_os = "macos") {
        // debugserver forwards the program's output in O packets; gdbserver prints it itself.
        assert!(
            stops[1]["output"].as_str().unwrap().contains("v=100"),
            "{}",
            stops[1]
        );
    }
    assert_ne!(
        stops[0]["reason"], "exited",
        "the first stop is the breakpoint: {}",
        stops[0]
    );
    assert_eq!(stops[0]["signal"], 5, "SIGTRAP");

    // What the process did, from its own side: 57 came from the memory write, 99 from the
    // register write, and it ran on because the breakpoint was removed and it was resumed.
    let written = std::fs::read_to_string(&result).expect("the program wrote its result");
    assert_eq!(written.trim(), "v=100");

    // What the stub told the client.
    let connected = events(&state, id, "gdb_connected").await;
    assert!(
        connected[0]["register_names"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n == argument),
        "the stub's target description names {argument}: {}",
        connected[0]["register_names"]
    );
    let memory = events(&state, id, "gdb_memory").await;
    assert_eq!(
        memory[0],
        json!({"address": gate_hex, "length": 4, "data": "29000000"}),
        "41 before the write"
    );
    assert_eq!(
        memory[1]["data"], "39000000",
        "57 read back from the process"
    );
    let registers = events(&state, id, "gdb_registers").await;
    assert_eq!(
        registers[0]["registers"]["pc"],
        marker_hex.as_str(),
        "stopped at marker()"
    );
    assert_eq!(
        registers[0]["registers"][argument], "0x39",
        "marker(57): the memory write reached the process"
    );
    assert_eq!(
        registers[1]["registers"][argument], "0x63",
        "the register write read back"
    );
    let results = events(&state, id, "gdb_result").await;
    assert_eq!(
        results
            .iter()
            .map(|r| (r["request"].as_str().unwrap(), r["ok"].as_bool().unwrap()))
            .collect::<Vec<_>>(),
        [
            ("gdb_write_memory", true),
            ("gdb_insert_breakpoint", true),
            ("gdb_write_register", true),
            ("gdb_remove_breakpoint", true),
        ]
    );
    state.remove_client(id).await;
    let _ = stub.kill().await;
}

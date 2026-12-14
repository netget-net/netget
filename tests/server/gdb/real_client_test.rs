//! Two independent debuggers against NetGet's GDB remote stub, each failing rather than
//! skipping when absent: GNU gdb (`target remote`) and LLDB (`gdb-remote`). They share no code
//! with each other or with the stub. Each attaches, reads registers (given, unavailable, and a
//! second thread's), reads memory, sets a breakpoint, continues to it, single-steps, writes a
//! register and memory, runs a monitor command and continues to the program's exit - on both
//! register layouts. What each put on the wire is printed as the events the stub raised.
//!
//! gdb: `brew install gdb` / `apt-get install gdb`. lldb: Xcode's command-line tools /
//! `apt-get install lldb`.
use super::wire_test::{events, handlers, start};
use netget::state::{app_state::AppState, AccessLogOwner, ServerId};
use serde_json::json;
use std::{collections::BTreeMap, time::Duration};

async fn run(program: &str, args: Vec<String>, install: &str) -> String {
    let mut command = match program {
        "gdb" => tokio::process::Command::new("gdb"),
        _ => tokio::process::Command::new("lldb"),
    };
    let out = tokio::time::timeout(
        Duration::from_secs(180),
        command.args(&args).kill_on_drop(true).output(),
    )
    .await
    .unwrap_or_else(|_| panic!("{program} did not finish its session"))
    .unwrap_or_else(|e| panic!("{program} is required for this test ({install}): {e}"));
    let text =
        String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{program} failed:\n{text}");
    text
}

/// Print how many events of each type the debugger caused, and check what its writes carried.
async fn check_events(state: &AppState, id: ServerId, debugger: &str, first: &str) {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for entry in state
        .list_access_logs_for(Some(AccessLogOwner::Server(id.as_u32())), None)
        .await
    {
        *counts.entry(entry.event_type).or_default() += 1;
    }
    println!("{debugger} caused: {counts:?}");
    for kind in [
        "gdb_stop_query",
        "gdb_read_registers",
        "gdb_write_registers",
        "gdb_read_memory",
        "gdb_write_memory",
        "gdb_breakpoint",
        "gdb_resume",
        "gdb_monitor_command",
    ] {
        assert!(
            counts.contains_key(kind),
            "{debugger} never caused {kind}: {counts:?}"
        );
    }
    let writes = events(state, id, "gdb_write_registers").await;
    assert!(
        writes.iter().any(|w| w["registers"][first] == "0x5"),
        "{debugger} wrote 5 to {first}: {writes:?}"
    );
    let writes = events(state, id, "gdb_write_memory").await;
    assert!(
        writes.iter().any(|w| w["address"] == "0x7ffe0000"
            && w["data"].as_str().is_some_and(|d| d.starts_with("41"))),
        "{debugger} wrote 'A' to the stack page: {writes:?}"
    );
    let breakpoints = events(state, id, "gdb_breakpoint").await;
    assert!(
        breakpoints.contains(&json!({"operation":"insert","kind":"software","address":"0x401010","size": if first == "x0" { 4 } else { 1 }})),
        "{debugger} inserted the breakpoint: {breakpoints:?}"
    );
    let resumes = events(state, id, "gdb_resume").await;
    assert!(resumes.iter().any(|r| r["action"] == "step"), "{resumes:?}");
    assert!(
        resumes.iter().filter(|r| r["action"] == "continue").count() >= 2,
        "{resumes:?}"
    );
    let monitors = events(state, id, "gdb_monitor_command").await;
    assert_eq!(monitors, vec![json!({"command":"reset halt"})]);
    let reads = events(state, id, "gdb_read_registers").await;
    assert!(
        reads.iter().any(|r| r["thread"] == 2),
        "{debugger} read thread 2: {reads:?}"
    );
}

#[tokio::test]
async fn gnu_gdb_debugs_the_stub_on_both_layouts() {
    for (architecture, first, second, stepped) in [
        ("x86_64", "rax", "rbx", "0x0000000000401011"),
        ("aarch64", "x0", "x1", "0x0000000000401014"),
    ] {
        let (state, id, addr) = start(
            handlers(architecture),
            json!({"architecture": architecture}),
        )
        .await;
        let mut args = vec!["-nx".to_string(), "-batch".to_string()];
        for command in [
            "set confirm off".to_string(),
            "set pagination off".to_string(),
            format!("target remote {addr}"),
            "info registers pc".to_string(),
            format!("info registers {first} {second}"),
            "x/4xb 0x401000".to_string(),
            "x/s 0x7ffe0000".to_string(),
            "break *0x401010".to_string(),
            "continue".to_string(),
            "info threads".to_string(),
            "thread 2".to_string(),
            format!("info registers {first}"),
            "thread 1".to_string(),
            "stepi".to_string(),
            format!("set var ${first} = 5"),
            "set {char}0x7ffe0000 = 65".to_string(),
            "monitor reset halt".to_string(),
            "delete".to_string(),
            "continue".to_string(),
        ] {
            args.push("-ex".into());
            args.push(command);
        }
        let out = run("gdb", args, "brew install gdb, or apt-get install gdb").await;
        for wanted in [
            "0x0000000000401000 in ?? ()".to_string(),
            "pc             0x401000".to_string(),
            format!("{first:<15}0x2a"),
            format!("{second:<15}<unavailable>"),
            "0x401000:\t0x90\t0x90\t0x90\t0x90".to_string(),
            "0x7ffe0000:\t\"hello\"".to_string(),
            "Breakpoint 1 at 0x401010".to_string(),
            "hit Breakpoint 1, 0x0000000000401010 in ?? ()".to_string(),
            "* 1    Thread 1".to_string(),
            "  2    Thread 2".to_string(),
            format!("{first:<15}0x2b"),
            format!("{stepped} in ?? ()"),
            "ran: reset halt".to_string(),
            "exited with code 07".to_string(),
        ] {
            assert!(
                out.contains(&wanted),
                "gdb ({architecture}) output lacks {wanted:?}:\n{out}"
            );
        }
        check_events(&state, id, "gdb", first).await;
        state.remove_server(id).await;
    }
}

#[tokio::test]
async fn lldb_debugs_the_stub_on_both_layouts() {
    for (architecture, first, pc) in [("x86_64", "rax", "rip"), ("aarch64", "x0", "pc")] {
        let (state, id, addr) = start(
            handlers(architecture),
            json!({"architecture": architecture}),
        )
        .await;
        let mut args = vec!["--no-lldbinit".to_string(), "--batch".to_string()];
        for command in [
            format!("gdb-remote {addr}"),
            format!("register read pc {first}"),
            "memory read --size 1 --count 4 0x401000".to_string(),
            "breakpoint set --address 0x401010".to_string(),
            "continue".to_string(),
            "thread list".to_string(),
            "thread select 2".to_string(),
            format!("register read {first}"),
            "thread select 1".to_string(),
            "thread step-inst".to_string(),
            format!("register write {first} 5"),
            "memory write 0x7ffe0000 0x41".to_string(),
            "process plugin packet monitor reset halt".to_string(),
            "breakpoint delete -f".to_string(),
            "continue".to_string(),
        ] {
            args.push("-o".into());
            args.push(command);
        }
        let out = run(
            "lldb",
            args,
            "Xcode command-line tools, or apt-get install lldb",
        )
        .await;
        for wanted in [
            format!("{pc} = 0x0000000000401000"),
            format!("{first} = 0x000000000000002a"),
            "0x00401000: 90 90 90 90".to_string(),
            "Breakpoint 1: address = 0x0000000000401010".to_string(),
            "stop reason = breakpoint 1.1".to_string(),
            "tid = 0x0001, 0x0000000000401010".to_string(),
            "tid = 0x0002".to_string(),
            format!("{first} = 0x000000000000002b"),
            "stop reason = instruction step into".to_string(),
            "ran: reset halt".to_string(),
            "exited with status = 7".to_string(),
        ] {
            assert!(
                out.contains(&wanted),
                "lldb ({architecture}) output lacks {wanted:?}:\n{out}"
            );
        }
        check_events(&state, id, "lldb", first).await;
        state.remove_server(id).await;
    }
}

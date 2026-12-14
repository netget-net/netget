//! Two independent adb hosts against NetGet's ADB device, each failing rather than skipping
//! when absent:
//!
//! - Android's own `adb` (platform-tools), through a private adb server on its own port and
//!   with its own HOME, so the user's adb server and keys are never touched. It authenticates
//!   with a key it generates itself, runs shell (v2) and exec-out commands, lists, pulls and
//!   pushes. `brew install android-platform-tools`, or `apt-get install adb`.
//! - The Python adb-shell library 0.4.4, which speaks protocol version 0x01000000 and so has
//!   every payload checksummed, signs with a key from `authorized_keys`, and does the same.
//!   `install_peers.py` installs it and prints NETGET_ADB_PYTHON.
//!
//! Each prints the events its messages raised, so what a host actually sent is visible.
use super::wire_test::{events, handlers, start};
use netget::state::{app_state::AppState, AccessLogOwner, ServerId};
use serde_json::{json, Value};
use std::{collections::BTreeMap, path::Path, time::Duration};

async fn run(mut command: tokio::process::Command, what: &str) -> (bool, String) {
    let out = tokio::time::timeout(
        Duration::from_secs(120),
        command.kill_on_drop(true).output(),
    )
    .await
    .unwrap_or_else(|_| panic!("{what} did not finish"))
    .unwrap_or_else(|e| panic!("{what} is required for this test: {e}"));
    let text =
        String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
    (out.status.success(), text)
}

async fn print_events(state: &AppState, id: ServerId, host: &str) {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for entry in state
        .list_access_logs_for(Some(AccessLogOwner::Server(id.as_u32())), None)
        .await
    {
        *counts.entry(entry.event_type).or_default() += 1;
    }
    println!("{host} caused: {counts:?}");
}

/// Android's adb, with a private server port and HOME under `home`.
fn adb(home: &Path, port: u16, args: &[&str]) -> tokio::process::Command {
    let mut command = tokio::process::Command::new("adb");
    command
        .env("HOME", home)
        .env("ANDROID_USER_HOME", home.join(".android"))
        .env("ADB_VENDOR_KEYS", home.join("no-vendor-keys"))
        .args(["-P", &port.to_string()])
        .args(args);
    command
}

#[tokio::test]
async fn android_adb_connects_runs_commands_and_moves_files() {
    let home = tempfile::tempdir().unwrap();
    let server_port = {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        probe.local_addr().unwrap().port()
    };
    // The private adb server outlives every adb command; end it even when an assertion fails.
    struct KillServer(std::path::PathBuf, u16);
    impl Drop for KillServer {
        fn drop(&mut self) {
            let _ = std::process::Command::new("adb")
                .env("HOME", &self.0)
                .env("ANDROID_USER_HOME", self.0.join(".android"))
                .args(["-P", &self.1.to_string(), "kill-server"])
                .output();
        }
    }
    let _kill = KillServer(home.path().to_path_buf(), server_port);
    let (state, id, addr) = start(handlers(), json!({"auth":"handler"})).await;
    let serial = addr.to_string();
    let run_adb = |args: Vec<String>| {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        adb(home.path(), server_port, &args)
    };
    let s = |args: &[&str]| {
        let mut all = vec!["-s".to_string(), serial.clone()];
        all.extend(args.iter().map(|a| a.to_string()));
        all
    };

    // adb signs the device's token with the key it generates in the private HOME, is asked
    // again (the device knows no keys), and presents the public key for the handler to judge.
    // While that is pending `connect` says "failed to authenticate", exactly as it does with a
    // phone showing its "Allow USB debugging?" prompt, so the state is read from the device list.
    let (ok, out) = run(
        run_adb(vec!["connect".into(), serial.clone()]),
        "adb (brew install android-platform-tools, or apt-get install adb)",
    )
    .await;
    assert!(ok && out.contains(&serial), "{out}");
    let (ok, out) = run(run_adb(s(&["wait-for-device"])), "adb wait-for-device").await;
    assert!(ok, "{out}");
    let (ok, out) = run(run_adb(vec!["devices".into(), "-l".into()]), "adb devices").await;
    assert!(ok, "{out}");
    assert!(
        out.lines().any(|l| l.starts_with(&serial)
            && l.contains("device product:shiba model:Pixel_8 device:shiba")),
        "{out}"
    );
    let (ok, out) = run(run_adb(s(&["shell", "echo", "hi"])), "adb shell").await;
    assert!(ok, "{out}");
    assert_eq!(out, "hi\n");
    // The v2 shell protocol carries stderr and the exit status: adb exits with it.
    let mut fail = run_adb(s(&["shell", "fail"]));
    let output = tokio::time::timeout(Duration::from_secs(60), fail.output())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(3),
        "adb shell exits with the command's status"
    );
    assert_eq!(output.stderr, b"boom\n");
    let (ok, out) = run(run_adb(s(&["exec-out", "uname -a"])), "adb exec-out").await;
    assert!(ok, "{out}");
    assert_eq!(out, "exec: uname -a\n");
    let (ok, out) = run(run_adb(s(&["ls", "/sdcard"])), "adb ls").await;
    assert!(ok, "{out}");
    assert!(
        out.contains("000081a4 00000016 6553f100 hello.txt"),
        "{out}"
    );
    assert!(out.contains("000041ed 00000000 00000000 Download"), "{out}");

    let work = tempfile::tempdir().unwrap();
    let pulled = work.path().join("pulled.txt");
    let (ok, out) = run(
        run_adb(s(&["pull", "/sdcard/hello.txt", &pulled.to_string_lossy()])),
        "adb pull",
    )
    .await;
    assert!(ok, "{out}");
    assert_eq!(
        std::fs::read_to_string(&pulled).unwrap(),
        "hello from the device\n"
    );
    let large = work.path().join("large.txt");
    let (ok, out) = run(
        run_adb(s(&["pull", "/sdcard/large.txt", &large.to_string_lossy()])),
        "adb pull",
    )
    .await;
    assert!(ok, "{out}");
    assert_eq!(std::fs::metadata(&large).unwrap().len(), 300_000);
    let (ok, out) = run(
        run_adb(s(&[
            "pull",
            "/sdcard/none.txt",
            &work.path().join("x").to_string_lossy(),
        ])),
        "adb pull",
    )
    .await;
    assert!(!ok && out.contains("does not exist"), "{out}");

    let local = work.path().join("local.txt");
    std::fs::write(&local, "pushed by adb\n".repeat(10_000)).unwrap();
    let (ok, out) = run(
        run_adb(s(&[
            "push",
            &local.to_string_lossy(),
            "/sdcard/from-adb.txt",
        ])),
        "adb push",
    )
    .await;
    assert!(ok, "{out}");
    assert!(out.contains("1 file pushed"), "{out}");
    let (ok, out) = run(
        run_adb(s(&[
            "push",
            &local.to_string_lossy(),
            "/system/from-adb.txt",
        ])),
        "adb push",
    )
    .await;
    assert!(!ok && out.contains("Permission denied"), "{out}");
    let pushes = events(&state, id, "adb_push").await;
    let pushed = pushes
        .iter()
        .find(|p| p["path"] == "/sdcard/from-adb.txt")
        .expect("the push reached the handler");
    assert_eq!(pushed["size"], 140_000);
    assert_eq!(
        pushed["data"].as_str().unwrap(),
        "pushed by adb\n".repeat(10_000)
    );

    let connects = events(&state, id, "adb_connect").await;
    assert_eq!(
        connects[0]["auth"], "public_key",
        "adb presented its own key"
    );
    assert!(
        connects[0]["key_comment"].as_str().unwrap().contains('@'),
        "user@host: {}",
        connects[0]
    );
    assert_eq!(connects[0]["key_fingerprint"].as_str().unwrap().len(), 47);
    assert!(
        connects[0]["host_banner"]
            .as_str()
            .unwrap()
            .starts_with("host::features="),
        "{}",
        connects[0]
    );
    print_events(&state, id, "adb").await;

    let _ = run(
        run_adb(vec!["disconnect".into(), serial.clone()]),
        "adb disconnect",
    )
    .await;
    let _ = run(run_adb(vec!["kill-server".into()]), "adb kill-server").await;
    state.remove_server(id).await;
}

#[tokio::test]
async fn adb_shell_library_with_an_authorized_key_and_checksums() {
    let python = std::env::var_os("NETGET_ADB_PYTHON").unwrap_or_else(|| {
        panic!("NETGET_ADB_PYTHON is required: run tests/server/adb/install_peers.py <root> and export what it prints")
    });
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/server/adb/adb_shell_peer.py");
    let work = tempfile::tempdir().unwrap();
    let key = work.path().join("adbkey");
    let mut keygen = tokio::process::Command::new(&python);
    keygen.arg("-I").arg(&script).arg("keygen").arg(&key);
    let (ok, out) = run(keygen, "adb-shell keygen").await;
    assert!(ok, "{out}");
    let public = std::fs::read_to_string(work.path().join("adbkey.pub")).unwrap();

    // Only this key gets in, verified in Rust; the handler is asked only to name the device.
    let (state, id, addr) = start(
        handlers(),
        json!({"auth":"keys","authorized_keys":[public.trim()]}),
    )
    .await;
    let mut session = tokio::process::Command::new(&python);
    session
        .arg("-I")
        .arg(&script)
        .arg("session")
        .arg(addr.port().to_string())
        .arg(work.path())
        .arg(&key);
    let (ok, out) = run(session, "adb-shell").await;
    assert!(ok, "{out}");
    let result: Value = serde_json::from_str(out.trim().lines().last().unwrap_or_default())
        .unwrap_or_else(|e| panic!("{e}: {out}"));
    assert_eq!(result["connected"], true, "{result}");
    assert_eq!(result["echo"], "hi\n");
    assert_eq!(
        result["fail"], "boom\n",
        "a legacy shell: stderr is part of the text"
    );
    assert_eq!(result["exec"], "exec: uname -a\n");
    assert_eq!(result["big"], 600_000);
    assert_eq!(
        result["list"],
        json!([
            ["Download", 0o040755, 0, 0],
            ["hello.txt", 0o100644, 22, 1_700_000_000]
        ])
    );
    assert_eq!(result["stat"], json!([0o100644, 22, 1_700_000_000]));
    assert_eq!(result["stat_missing"], json!([0, 0, 0]));
    assert_eq!(result["pulled"], "hello from the device\n");
    assert_eq!(result["blob"], "deadbeef00ff");
    assert_eq!(result["large"], 300_000);
    assert!(
        result["denied"]
            .as_str()
            .is_some_and(|e| e.contains("Permission denied")),
        "{result}"
    );
    assert!(result["missing"].as_str().is_some(), "{result}");
    let connects = events(&state, id, "adb_connect").await;
    assert_eq!(connects[0]["auth"], "authorized_key");
    let pushes = events(&state, id, "adb_push").await;
    let pushed = pushes
        .iter()
        .find(|p| p["path"] == "/sdcard/from-python.txt")
        .expect("pushed");
    assert_eq!(pushed["permissions"], "600");
    assert_eq!(pushed["mtime"], 1_700_000_042);
    assert_eq!(pushed["size"], 10_000);
    print_events(&state, id, "adb-shell").await;
    state.remove_server(id).await;

    // A key the device does not list is refused, without the handler being asked.
    let (state, id, addr) = start(
        handlers(),
        json!({"auth":"keys","authorized_keys":[super::wire_test::other_public_key()]}),
    )
    .await;
    let mut session = tokio::process::Command::new(&python);
    session
        .arg("-I")
        .arg(&script)
        .arg("session")
        .arg(addr.port().to_string())
        .arg(work.path())
        .arg(&key);
    let (_, out) = run(session, "adb-shell").await;
    let refused: Value = serde_json::from_str(out.trim().lines().last().unwrap_or_default())
        .unwrap_or_else(|e| panic!("{e}: {out}"));
    assert_eq!(refused["connected"], false, "{refused}");
    assert!(events(&state, id, "adb_connect").await.is_empty());
    state.remove_server(id).await;
}

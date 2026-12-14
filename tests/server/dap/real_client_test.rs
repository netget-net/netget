//! Two independent debug clients against NetGet's debug adapter, failing rather than skipping
//! when absent:
//!
//! * **nvim-dap 0.10** (Lua, in headless Neovim 0.12) through `nvim_dap_client.lua`: its own
//!   session code — initialize, launch, the breakpoint it keeps in its breakpoint store, the
//!   threads and stack it fetches by itself at a stop, `step_over`, `continue`, `terminate`.
//! * **Microsoft's @vscode/debugadapter-testsupport `DebugClient`** on Node, the client VS
//!   Code's own debug adapters are tested with (`node_modules/@vscode/debugadapter-testsupport`
//!   over @vscode/debugprotocol), through `js/client.cjs`: its `hitBreakpoint` sequence and
//!   stop-location assertion, then the stack, variables and their children, evaluation and a
//!   refused one, an unsupported request, a step, `assertOutput`, exit and termination.
//!
//! Both run the debuggee `DAP_SCRIPT` invents (in `wire_test.rs`).
//! `tests/server/dap/install_peers.py <root>` installs both and prints the variables below.
use super::wire_test::{handler_events, handlers, start};
use serde_json::{json, Value};
use std::{path::PathBuf, time::Duration};

fn env_path(var: &str) -> PathBuf {
    std::env::var_os(var).map(PathBuf::from).unwrap_or_else(|| {
        panic!("{var} is required: run `python3 tests/server/dap/install_peers.py <root>` and export what it prints")
    })
}

fn here(file: &str) -> String {
    format!("{}/tests/server/dap/{file}", env!("CARGO_MANIFEST_DIR"))
}

/// The JSON object a peer script printed as its last line.
fn report(program: &str, output: std::process::Output) -> Value {
    let text = String::from_utf8_lossy(&output.stdout).to_string();
    let out: Value = serde_json::from_str(text.trim().lines().last().unwrap_or_default())
        .unwrap_or_else(|e| {
            panic!(
                "{program}: {e}: {text}{}",
                String::from_utf8_lossy(&output.stderr)
            )
        });
    assert!(
        out.get("failed").is_none(),
        "{program} reported a failure: {out}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    out
}

#[tokio::test]
async fn nvim_dap_client() {
    let (state, id, addr) = start(handlers(), json!({})).await;
    let dir = tempfile::tempdir().unwrap();
    let program = dir.path().join("main.py");
    std::fs::write(
        &program,
        "def add(a, b):\n    total = a + b\n    return total\n\nprint(add(2, 40))\n",
    )
    .unwrap();
    let nvim = env_path("NETGET_DAP_NVIM");
    let plugin = env_path("NETGET_DAP_NVIM_DAP");
    let script = here("nvim_dap_client.lua");
    let output = tokio::time::timeout(
        Duration::from_secs(120),
        tokio::process::Command::new(&nvim)
            .args(["--headless", "--clean", "-l", script.as_str()])
            .arg(addr.port().to_string())
            .arg(&program)
            .arg("launch")
            .arg(&plugin)
            .stdin(std::process::Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .expect("nvim deadline")
    .unwrap_or_else(|e| panic!("start {}: {e}", nvim.display()));
    let out = report("nvim-dap", output);

    // nvim-dap's breakpoint store says the breakpoint on line 3 was verified.
    assert_eq!(
        out["breakpoints"],
        json!([{"line": 3, "verified": true}]),
        "{out}"
    );
    assert_eq!(out["stops"][0]["reason"], "breakpoint", "{out}");
    assert_eq!(
        out["stops"][0]["hitBreakpointIds"].as_array().map(Vec::len),
        Some(1),
        "{out}"
    );
    assert_eq!(
        out["threads"],
        json!([{"id": 1, "name": "MainThread"}]),
        "{out}"
    );
    let frame = &out["frames"][0];
    assert_eq!(
        (frame["name"].clone(), frame["line"].clone()),
        (json!("add"), json!(3)),
        "{out}"
    );
    // The frame's source is the file nvim-dap set the breakpoint in.
    assert!(
        frame["source"]["path"]
            .as_str()
            .unwrap()
            .ends_with("/main.py"),
        "{out}"
    );
    assert_eq!(out["scopes"][0]["name"], "Locals", "{out}");
    assert_eq!(
        out["variables"][0],
        json!({"name":"a","value":"2","type":"int","variablesReference":0})
    );
    assert_eq!(out["evaluate"]["result"], "42", "{out}");
    assert_eq!(out["stops"][1]["reason"], "step", "{out}");
    assert_eq!(out["after_step"]["line"], 4, "{out}");
    assert_eq!(out["terminated"], true, "{out}");
    assert_eq!(out["exit_code"], 0, "{out}");
    let events: Vec<&str> = out["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e.as_str().unwrap())
        .collect();
    assert!(events.starts_with(&["initialized"]), "{events:?}");
    assert!(events.ends_with(&["exited", "terminated"]), "{events:?}");
    assert!(
        out["output"]
            .as_array()
            .unwrap()
            .iter()
            .any(|o| o == "sum is 42\n"),
        "{out}"
    );
    // nvim-dap launched the file it was given, and the handler was told so.
    let launches = handler_events(&state, id, "dap_launch").await;
    assert!(
        launches.len() == 1 && launches[0].contains("main.py"),
        "{launches:?}"
    );
    state.remove_server(id).await;
}

#[tokio::test]
async fn vscode_debugadapter_testsupport_client() {
    let (state, id, addr) = start(handlers(), json!({})).await;
    let modules = env_path("NETGET_DAP_NODE_MODULES");
    let library = "node_modules/@vscode/debugadapter-testsupport";
    assert!(
        modules.join("@vscode/debugadapter-testsupport").is_dir(),
        "{} has no {library}: run tests/server/dap/install_peers.py",
        modules.display()
    );
    let program = "/work/main.py";
    let output = tokio::time::timeout(
        Duration::from_secs(120),
        tokio::process::Command::new("node")
            .arg(here("js/client.cjs"))
            .arg(addr.port().to_string())
            .arg(program)
            .env("NODE_PATH", &modules)
            .stdin(std::process::Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .expect("node deadline")
    .expect("start node (Node.js 18 or newer is required)");
    let out = report("DebugClient", output);

    assert_eq!(out["threads"], json!([{"id": 1, "name": "MainThread"}]));
    assert_eq!(out["total_frames"], 2);
    assert_eq!(
        out["frames"][0],
        json!({"id":1,"name":"add","line":3,"column":1,"source":{"path":program,"name":"main.py"}})
    );
    assert_eq!(
        out["scopes"][1],
        json!({"name":"Globals","variablesReference":200,"expensive":true})
    );
    assert_eq!(out["variables"][1]["variablesReference"], 101);
    assert_eq!(
        out["children"],
        json!([{"name":"0","value":"1","type":"int","variablesReference":0},
               {"name":"1","value":"2","type":"int","variablesReference":0}])
    );
    assert_eq!(
        out["evaluate"],
        json!({"result":"42","type":"int","variablesReference":0})
    );
    // The library rejects a failed response with the error's text.
    assert!(
        out["refused"].as_str().unwrap().contains("NameError: boom"),
        "{out}"
    );
    assert!(
        out["unsupported"]
            .as_str()
            .unwrap()
            .contains("unsupported command"),
        "{out}"
    );
    assert_eq!(out["step_stop"]["reason"], "step");
    assert_eq!(out["after_step"]["line"], 4);
    assert_eq!(out["exit_code"], 0);
    assert_eq!(out["disconnected"], true, "{out}");
    let events: Vec<&str> = out["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e.as_str().unwrap())
        .collect();
    assert_eq!(
        events,
        [
            "initialized",
            "output:launching /work/main.py\n",
            "stopped",
            "stopped",
            "output:sum is 42\n",
            "exited",
            "terminated"
        ]
    );
    let evaluated = handler_events(&state, id, "dap_evaluate").await;
    assert_eq!(evaluated.len(), 2, "{evaluated:?}");
    state.remove_server(id).await;
}

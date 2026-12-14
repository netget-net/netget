//! NetGet's DAP client against debugpy 1.8 (`debugpy --listen`): Microsoft's Python debug
//! adapter, debugging a real Python process. It fails rather than skips when debugpy is
//! absent.
//!
//! Three things are asserted from debugpy's side rather than NetGet's: what it **answered**
//! about the live process (the frame the breakpoint stopped in, the locals' values, an
//! expression evaluated in that frame), what it **received** (its adapter log records each
//! request it handles, `handling #N request "<command>" from Client[1]`), and what the
//! **program** did (its own stdout, read from the debuggee's output).
//!
//! `python3 tests/server/dap/install_peers.py <root>` installs it and prints
//! NETGET_DAP_DEBUGPY. debugpy serves one debugging session, so each test starts its own.
use super::session_test::{client, client_with, request, wait_event, wait_status};
use crate::helpers::real_server::{InstallHint, RealServer};
use netget::state::{client_handles::ClientSendOutcome, ClientStatus};
use serde_json::json;
use std::time::Duration;

const PROGRAM: &str =
    "def add(a, b):\n    total = a + b\n    return total\n\n\nprint(\"sum is\", add(2, 40))\n";

async fn debugpy() -> RealServer {
    let debugpy = std::env::var("NETGET_DAP_DEBUGPY").expect(
        "NETGET_DAP_DEBUGPY is required: run `python3 tests/server/dap/install_peers.py <root>` and export what it prints",
    );
    RealServer::builder(
        &debugpy,
        InstallHint {
            brew: "python3 -m pip install debugpy",
            apt: "python3-debugpy",
        },
    )
    .config_file("target.py", PROGRAM)
    .args([
        "--listen",
        "127.0.0.1:{port}",
        "--wait-for-client",
        "--log-to",
        "{dir}/logs",
        "--log-to-stderr",
        "{dir}/target.py",
    ])
    // A probe connect would be the one debugging session it serves.
    .without_tcp_readiness()
    .ready_when_log_matches("Adapter is accepting incoming client connections")
    .startup_timeout(Duration::from_secs(60))
    .start()
    .await
    .expect("start debugpy --listen")
}

/// Whether debugpy's adapter log records handling `command` from the client.
async fn debugpy_handled(server: &RealServer, command: &str) -> bool {
    let needle = format!("request \"{command}\" from Client[1]");
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    loop {
        let logged = std::fs::read_dir(server.dir().join("logs"))
            .into_iter()
            .flatten()
            .flatten()
            .filter(|f| {
                f.file_name()
                    .to_string_lossy()
                    .starts_with("debugpy.adapter")
            })
            .any(|f| {
                std::fs::read_to_string(f.path())
                    .unwrap_or_default()
                    .contains(&needle)
            });
        if logged {
            return true;
        }
        if std::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn a_session_against_debugpy() {
    let server = debugpy().await;
    let target = server.dir().join("target.py").to_string_lossy().to_string();
    let (state, id) = client(server.addr(), json!({"adapter_id": "debugpy"})).await;
    let connected = wait_event(&state, id, &["dap_connected"]).await.to_string();
    for feature in [
        "configuration_done_request",
        "conditional_breakpoints",
        "evaluate_for_hovers",
    ] {
        assert!(
            connected.contains(&format!("\"{feature}\"")),
            "{feature}: {connected}"
        );
    }

    // debugpy answers attach only once configuration is done, so the attach is in flight
    // while the breakpoint is set.
    let configure = async {
        wait_event(&state, id, &["dap_session", r#""state":"initialized""#]).await;
        let set = request(
            &state,
            id,
            json!({"command":"set_breakpoints","source_path":target,"lines":[3]}),
        )
        .await;
        let done = request(&state, id, json!({"command":"configuration_done"})).await;
        (set, done)
    };
    let (attach, (set, done)) = tokio::join!(
        request(
            &state,
            id,
            json!({"command":"attach","options":{"justMyCode":true}})
        ),
        configure
    );
    assert_eq!(
        (attach["ok"].clone(), done["ok"].clone()),
        (json!(true), json!(true)),
        "{attach} {done}"
    );
    assert_eq!(set["breakpoints"][0]["verified"], true, "{set}");
    assert_eq!(set["breakpoints"][0]["line"], 3, "{set}");

    let stopped = wait_event(&state, id, &["dap_stopped", r#""reason":"breakpoint""#])
        .await
        .to_string();
    assert!(stopped.contains(r#""thread_id":1"#), "{stopped}");

    let threads = request(&state, id, json!({"command":"threads"})).await;
    assert_eq!(threads["threads"][0]["name"], "MainThread", "{threads}");
    let thread = threads["threads"][0]["id"].as_i64().unwrap();
    let trace = request(
        &state,
        id,
        json!({"command":"stack_trace","thread_id":thread}),
    )
    .await;
    let frame = &trace["frames"][0];
    assert_eq!(
        (frame["name"].clone(), frame["line"].clone()),
        (json!("add"), json!(3)),
        "{trace}"
    );
    assert_eq!(frame["source_path"], target.as_str(), "{trace}");
    let scopes = request(
        &state,
        id,
        json!({"command":"scopes","frame_id":frame["id"]}),
    )
    .await;
    assert_eq!(scopes["scopes"][0]["name"], "Locals", "{scopes}");
    let locals = request(
        &state,
        id,
        json!({"command":"variables","variables_reference":scopes["scopes"][0]["variables_reference"]}),
    )
    .await;
    let values: Vec<(String, String)> = locals["variables"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| {
            (
                v["name"].as_str().unwrap().to_string(),
                v["value"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    for wanted in [("a", "2"), ("b", "40"), ("total", "42")] {
        assert!(
            values.contains(&(wanted.0.to_string(), wanted.1.to_string())),
            "{wanted:?} in {values:?}"
        );
    }
    let product = request(
        &state,
        id,
        json!({"command":"evaluate","expression":"a * b","frame_id":frame["id"]}),
    )
    .await;
    assert_eq!(
        (product["result"].clone(), product["value_type"].clone()),
        (json!("80"), json!("int")),
        "{product}"
    );
    let error = request(
        &state,
        id,
        json!({"command":"evaluate","expression":"no_such_name","frame_id":frame["id"]}),
    )
    .await;
    assert_eq!(error["ok"], false, "{error}");
    assert!(
        error["message"].as_str().unwrap().contains("no_such_name"),
        "{error}"
    );

    let cont = request(&state, id, json!({"command":"continue","thread_id":thread})).await;
    assert_eq!(cont["ok"], true, "{cont}");
    wait_event(&state, id, &["dap_session", r#""state":"terminated""#]).await;
    server
        .wait_for_log("sum is 42", Duration::from_secs(20))
        .await
        .expect("the program ran to its end");

    for command in [
        "initialize",
        "attach",
        "setBreakpoints",
        "configurationDone",
        "threads",
        "stackTrace",
        "scopes",
        "variables",
        "evaluate",
        "continue",
    ] {
        assert!(
            debugpy_handled(&server, command).await,
            "debugpy never logged {command}"
        );
    }
    // debugpy may close its end once the session has terminated; either way the client ends
    // Disconnected, not in error.
    if state.has_client_handle(id).await {
        match state
            .send_to_client(id, json!({"type":"disconnect"}), Duration::from_secs(30))
            .await
        {
            Ok(ClientSendOutcome::Disconnected) | Err(_) => {}
            Ok(other) => panic!("disconnect: {other:?}"),
        }
    }
    wait_status(&state, id, ClientStatus::Disconnected).await;
    state.remove_client(id).await;
}

#[tokio::test]
async fn the_handlers_actions_reach_debugpy() {
    let server = debugpy().await;
    let target = server.dir().join("target.py").to_string_lossy().to_string();
    // The handler alone drives it, on the path the model's answers take: attach on connect,
    // configure once initialized, at the stop ask for the stack, evaluate in the innermost
    // frame an expression built from its name, continue, disconnect at the end.
    let script = format!(
        r#"import json,sys
i=json.load(sys.stdin); t=i['event_type_id']; e=i['event']
if t=='dap_connected': a=[{{'type':'dap_request','command':'attach','options':{{'justMyCode':True}}}}]
elif t=='dap_session' and e['state']=='initialized': a=[{{'type':'dap_request','command':'set_breakpoints','source_path':{target:?},'lines':[3]}},{{'type':'dap_request','command':'configuration_done'}}]
elif t=='dap_stopped': a=[{{'type':'dap_request','command':'stack_trace','thread_id':e['thread_id']}}]
elif t=='dap_response' and e['command']=='stack_trace': a=[{{'type':'dap_request','command':'evaluate','frame_id':e['frames'][0]['id'],'expression':"print('evaluated in', '"+e['frames'][0]['name']+"', total)"}}]
elif t=='dap_response' and e['command']=='evaluate': a=[{{'type':'dap_request','command':'continue','thread_id':1}}]
elif t=='dap_session' and e['state']=='terminated': a=[{{'type':'disconnect'}}]
else: a=[]
print(json.dumps({{'actions':a}}))"#
    );
    let (state, id) = client_with(
        server.addr(),
        vec![json!({"event_pattern":"*","handler":{"type":"script","language":"python","code":script}})],
        json!({"adapter_id": "debugpy"}),
    )
    .await;
    wait_status(&state, id, ClientStatus::Disconnected).await;
    // The evaluation ran inside the stopped frame of the real process: the program printed
    // the frame's name, which only the stack trace supplied, and its local `total`.
    server
        .wait_for_log("evaluated in add 42", Duration::from_secs(20))
        .await
        .expect("the handler's evaluation ran in the debuggee");
    server
        .wait_for_log("sum is 42", Duration::from_secs(20))
        .await
        .expect("the program ran to its end");
    for command in [
        "attach",
        "setBreakpoints",
        "configurationDone",
        "stackTrace",
        "evaluate",
        "continue",
    ] {
        assert!(
            debugpy_handled(&server, command).await,
            "debugpy never logged {command}"
        );
    }
    state.remove_client(id).await;
}

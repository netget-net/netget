//! NetGet's LSP client against python-lsp-server 1.15 (`pylsp --tcp`, Jedi and pyflakes): a
//! language server nobody here wrote, with its own JSON-RPC layer (python-lsp-jsonrpc) and
//! its own analysis. It fails rather than skips when pylsp is absent.
//!
//! Two things are asserted from pylsp's side, not NetGet's:
//!
//! * what it **answered** — hovers out of the docstring the client sent, a definition at the
//!   line the function is on, pyflakes' diagnostics for the names in that text;
//! * what it **received** — pylsp logs every request and notification it handles at `-vv`,
//!   so the test reads the method and position out of the server's own log.
//!
//! `python3 tests/server/lsp/install_peers.py <root>` installs it and prints NETGET_LSP_PYLSP.
//! pylsp serves one connection and then exits, so each test starts its own.
use super::session_test::{client, client_with, request, send, wait_event, wait_status};
use crate::helpers::real_server::{InstallHint, RealServer};
use netget::state::{client_handles::ClientSendOutcome, ClientStatus};
use serde_json::json;
use std::time::Duration;

const URI: &str = "file:///netget-lsp-test/example.py";
const TEXT: &str = "import os\n\ndef greet(name):\n    \"\"\"Say hello to NAME.\"\"\"\n    return \"hello \" + name\n\nprint(greet(\"x\"))\nprint(undefined_thing)\n";

async fn pylsp() -> RealServer {
    let pylsp = std::env::var("NETGET_LSP_PYLSP").expect(
        "NETGET_LSP_PYLSP is required: run `python3 tests/server/lsp/install_peers.py <root>` and export what it prints",
    );
    RealServer::builder(
        &pylsp,
        InstallHint {
            brew: "python-lsp-server",
            apt: "python3-pylsp",
        },
    )
    .args(["--tcp", "--host", "127.0.0.1", "--port", "{port}", "-vv"])
    // A connect to probe readiness would be the one connection pylsp serves.
    .without_tcp_readiness()
    .ready_when_log_matches("Serving PythonLSPServer on")
    .startup_timeout(Duration::from_secs(60))
    .start()
    .await
    .expect("start pylsp --tcp")
}

/// Whether pylsp logged handling a message whose line contains every needle.
async fn pylsp_handled(server: &RealServer, needles: &[&str]) -> bool {
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    loop {
        if server
            .log()
            .lines()
            .any(|line| line.contains("from client") && needles.iter().all(|n| line.contains(n)))
        {
            return true;
        }
        if std::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn every_request_kind_against_pylsp() {
    let server = pylsp().await;
    let (state, id) = client(server.addr()).await;

    let connected = wait_event(&state, id, &["lsp_connected"]).await.to_string();
    assert!(
        connected.contains(r#""server_name":"pylsp""#),
        "{connected}"
    );
    assert!(
        connected.contains(r#""server_version":"1.15.0""#),
        "{connected}"
    );
    for feature in [
        "hover",
        "completion",
        "definition",
        "references",
        "document_symbol",
        "formatting",
        "code_action",
        "rename",
    ] {
        assert!(
            connected.contains(&format!("\"{feature}\"")),
            "{feature}: {connected}"
        );
    }
    assert!(
        pylsp_handled(
            &server,
            &[
                "Handling request",
                "'method': 'initialize'",
                "'name': 'netget'"
            ]
        )
        .await,
        "pylsp logged our initialize:\n{}",
        server.log()
    );
    assert!(
        pylsp_handled(
            &server,
            &["Handling notification", "'method': 'initialized'"]
        )
        .await
    );

    // pyflakes' diagnostics for the text the client sent.
    let opened = send(
        &state,
        id,
        json!({"type":"lsp_open_document","uri":URI,"language_id":"python","text":TEXT}),
    )
    .await;
    assert!(
        matches!(opened, ClientSendOutcome::Sent { .. }),
        "{opened:?}"
    );
    let diagnostics = wait_event(&state, id, &["lsp_diagnostics", "undefined_thing"])
        .await
        .to_string();
    for field in [
        r#""version":1"#,
        r#""total":2"#,
        r#""message":"'os' imported but unused""#,
        r#""severity":"warning""#,
        r#""message":"undefined name 'undefined_thing'""#,
        r#""severity":"error""#,
        r#""source":"pyflakes""#,
        r#""line":7"#,
        r#""character":6"#,
    ] {
        assert!(diagnostics.contains(field), "{field}: {diagnostics}");
    }

    let at = |request: &str, line: u32, character: u32| json!({"request": request, "uri": URI, "line": line, "character": character});
    // Jedi's hover is the signature and the docstring out of the text we opened.
    let hover = request(&state, id, at("hover", 6, 8)).await;
    assert_eq!(
        (hover["ok"].clone(), hover["found"].clone()),
        (json!(true), json!(true)),
        "{hover}"
    );
    let contents = hover["contents"].as_str().unwrap();
    assert!(
        contents.contains("greet(name)") && contents.contains("Say hello to NAME."),
        "{hover}"
    );
    assert!(
        pylsp_handled(
            &server,
            &[
                "Handling request",
                "'method': 'textDocument/hover'",
                "'line': 6",
                "'character': 8"
            ]
        )
        .await,
        "pylsp logged the hover at 6:8:\n{}",
        server.log()
    );

    let completion = request(&state, id, at("completion", 6, 9)).await;
    assert_eq!(
        completion["items"][0],
        json!({"label":"greet(name)","kind":"function","detail":"","insert_text":"greet"}),
        "{completion}"
    );
    let definition = request(&state, id, at("definition", 6, 8)).await;
    assert_eq!(
        definition["locations"],
        json!([{"uri":URI,"line":2,"character":4,"end_line":2,"end_character":9}]),
        "{definition}"
    );
    let references = request(&state, id, at("references", 6, 8)).await;
    assert_eq!(references["total"], 2, "{references}");
    assert_eq!(references["locations"][1]["line"], 6, "{references}");

    let symbols = request(&state, id, json!({"request":"document_symbol","uri":URI})).await;
    let greet = symbols["symbols"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "greet")
        .unwrap_or_else(|| panic!("no greet symbol: {symbols}"));
    assert_eq!(
        (greet["kind"].clone(), greet["line"].clone()),
        (json!("function"), json!(2)),
        "{symbols}"
    );

    // pylsp answers a rename with documentChanges; the event's edits name the document.
    let mut rename = at("rename", 2, 5);
    rename["new_name"] = json!("salute");
    let rename = request(&state, id, rename).await;
    assert_eq!(rename["ok"], true, "{rename}");
    assert_eq!(rename["edits"][0]["uri"], URI, "{rename}");
    let renamed = rename["edits"][0]["new_text"].as_str().unwrap();
    assert!(
        renamed.contains("def salute(name):") && renamed.contains("print(salute(\"x\"))"),
        "{rename}"
    );
    assert!(
        pylsp_handled(
            &server,
            &["'method': 'textDocument/rename'", "'newName': 'salute'"]
        )
        .await
    );

    let actions = request(
        &state,
        id,
        json!({"request":"code_action","uri":URI,"line":7,"character":6,"end_character":21}),
    )
    .await;
    assert_eq!(
        (actions["ok"].clone(), actions["total"].clone()),
        (json!(true), json!(0)),
        "{actions}"
    );
    let formatting = request(&state, id, json!({"request":"formatting","uri":URI})).await;
    assert_eq!(formatting["ok"], true, "{formatting}");
    assert!(
        pylsp_handled(
            &server,
            &["'method': 'textDocument/formatting'", "'tabSize': 4"]
        )
        .await
    );

    // A change under the next version: the undefined name is gone, and pyflakes agrees.
    let fixed = TEXT.replace("print(undefined_thing)\n", "");
    send(
        &state,
        id,
        json!({"type":"lsp_change_document","uri":URI,"text":fixed}),
    )
    .await;
    let cleared = wait_event(&state, id, &["lsp_diagnostics", r#""version":2"#])
        .await
        .to_string();
    assert!(
        cleared.contains(r#""total":1"#) && !cleared.contains("undefined_thing"),
        "{cleared}"
    );
    assert!(
        pylsp_handled(
            &server,
            &[
                "Handling notification",
                "'method': 'textDocument/didChange'",
                "'version': 2"
            ]
        )
        .await
    );

    // disconnect is a shutdown request and an exit notification, both of which pylsp saw.
    let gone = send(&state, id, json!({"type":"disconnect"})).await;
    assert!(matches!(gone, ClientSendOutcome::Disconnected), "{gone:?}");
    wait_status(&state, id, ClientStatus::Disconnected).await;
    assert!(pylsp_handled(&server, &["Handling request", "'method': 'shutdown'"]).await);
    assert!(pylsp_handled(&server, &["Handling notification", "'method': 'exit'"]).await);
    state.remove_client(id).await;
}

#[tokio::test]
async fn the_handlers_actions_reach_pylsp() {
    let server = pylsp().await;
    // Every step is the handler's answer to the event before it, through the path the model
    // takes: open on connect; when the diagnostics arrive, hover where the first one points;
    // when the hover answers, ask where the name in it is defined; then disconnect.
    let script = format!(
        r#"import json,sys
i=json.load(sys.stdin); t=i['event_type_id']; e=i['event']
U={uri:?}
if t=='lsp_connected': a=[{{'type':'lsp_open_document','uri':U,'language_id':'python','text':{text:?}}}]
elif t=='lsp_diagnostics':
  d=[x for x in e['diagnostics'] if 'undefined' in x['message']]
  a=[{{'type':'lsp_request','request':'hover','uri':U,'line':d[0]['line']-1,'character':d[0]['character']+2}}] if d else []
elif t=='lsp_response' and e['request']=='hover':
  a=[{{'type':'lsp_request','request':'definition','uri':U,'line':6,'character':8}}] if 'Say hello' in e['contents'] else []
elif t=='lsp_response' and e['request']=='definition':
  a=[{{'type':'lsp_request','request':'references','uri':U,'line':e['locations'][0]['line'],'character':e['locations'][0]['character']}}]
elif t=='lsp_response': a=[{{'type':'disconnect'}}]
else: a=[]
print(json.dumps({{'actions':a}}))"#,
        uri = URI,
        text = TEXT,
    );
    let (state, id) = client_with(
        server.addr(),
        vec![json!({"event_pattern":"*","handler":{"type":"script","language":"python","code":script}})],
        json!({}),
    )
    .await;
    wait_status(&state, id, ClientStatus::Disconnected).await;

    // The diagnostic is at 7:6, so the hover went to 6:8 — a position only pylsp's own
    // diagnostics supplied — and its answer led to the definition request, whose answer
    // (2:4) is where the references request went.
    for needles in [
        [
            "Handling notification",
            "'method': 'textDocument/didOpen'",
            "Say hello to NAME",
        ],
        [
            "Handling request",
            "'method': 'textDocument/hover'",
            "'line': 6",
        ],
        [
            "Handling request",
            "'method': 'textDocument/definition'",
            "'character': 8",
        ],
        [
            "Handling request",
            "'method': 'textDocument/references'",
            "'line': 2",
        ],
        ["Handling request", "'method': 'shutdown'", ""],
    ] {
        assert!(
            pylsp_handled(&server, &needles).await,
            "pylsp never logged {needles:?}:\n{}",
            server.log()
        );
    }
    let references = wait_event(&state, id, &["lsp_response", r#""request":"references""#])
        .await
        .to_string();
    assert!(references.contains(r#""total":2"#), "{references}");
    state.remove_client(id).await;
}

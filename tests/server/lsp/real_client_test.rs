//! Two independent LSP clients against NetGet's server, failing rather than skipping when
//! absent:
//!
//! * **Neovim 0.12's built-in client** (`vim.lsp`, Lua on libuv), headless, through
//!   `nvim_client.lua`: its own initialize, its incremental sync, its diagnostics store, its
//!   formatter and its workspace-edit applier.
//! * **Microsoft's vscode-languageserver-protocol** on Node, the library under VS Code's
//!   language client (`node_modules/vscode-languageserver-protocol` over vscode-jsonrpc),
//!   through `js/client.cjs`: typed requests for every feature, a CancellationToken, and the
//!   lifecycle refusals.
//!
//! What each verb covers:
//!
//! | | Neovim | vscode-languageserver-protocol |
//! |---|---|---|
//! | initialize / initialized / shutdown / exit | yes | yes |
//! | didOpen, incremental didChange | yes (its own diff) | yes (explicit ranges) |
//! | publishDiagnostics | into `vim.diagnostic` | raw params |
//! | hover, completion, definition, references, documentSymbol, codeAction | yes | yes |
//! | rename | applied by `apply_workspace_edit` | raw result |
//! | formatting | applied by `vim.lsp.buf.format` | raw result |
//! | `$/cancelRequest` | no | yes |
//! | request before initialize, after shutdown, unsupported method | no | yes |
//!
//! `tests/server/lsp/install_peers.py <root>` installs both and prints the variables below.
use super::wire_test::{handler_events, handlers, start};
use serde_json::{json, Value};
use std::{path::PathBuf, time::Duration};

fn env_path(var: &str) -> PathBuf {
    std::env::var_os(var).map(PathBuf::from).unwrap_or_else(|| {
        panic!("{var} is required: run `python3 tests/server/lsp/install_peers.py <root>` and export what it prints")
    })
}

fn here(file: &str) -> String {
    format!("{}/tests/server/lsp/{file}", env!("CARGO_MANIFEST_DIR"))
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

fn range(line: u32, character: u32, end_line: u32, end_character: u32) -> Value {
    json!({"start":{"line":line,"character":character},"end":{"line":end_line,"character":end_character}})
}

/// Lua encodes an empty table as `[]` or `{}`; both are "nothing".
fn is_empty(value: &Value) -> bool {
    match value {
        Value::Array(a) => a.is_empty(),
        Value::Object(o) => o.is_empty(),
        Value::Null => true,
        _ => false,
    }
}

fn labels(completion: &Value) -> Vec<&str> {
    completion["items"]
        .as_array()
        .expect("completion items")
        .iter()
        .map(|item| item["label"].as_str().unwrap())
        .collect()
}

#[tokio::test]
async fn neovim_builtin_client() {
    let (state, id, addr) =
        start(handlers(), json!({"completion_trigger_characters": ["."]})).await;
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("example.py");
    let nvim = env_path("NETGET_LSP_NVIM");
    let script = here("nvim_client.lua");
    let output = tokio::time::timeout(
        Duration::from_secs(120),
        tokio::process::Command::new(&nvim)
            .args(["--headless", "--clean", "-l", script.as_str()])
            .arg(addr.port().to_string())
            .arg(&file)
            .stdin(std::process::Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .expect("nvim deadline")
    .unwrap_or_else(|e| panic!("start {}: {e}", nvim.display()));
    let out = report("nvim", output);

    assert_eq!(out["server_info"]["name"], "netget-lsp", "{out}");
    for provider in [
        "hoverProvider",
        "definitionProvider",
        "renameProvider",
        "documentFormattingProvider",
    ] {
        assert_eq!(out["capabilities"][provider], true, "{provider}: {out}");
    }
    // The diagnostics as Neovim's own store holds them.
    assert_eq!(
        out["opened_diagnostics"],
        json!([{"line":1,"character":30,"end_line":1,"end_character":34,"severity":2,
                "message":"TODO found (opened)","code":"T100","source":"netget-lsp"}])
    );
    assert_eq!(
        out["hover"]["result"]["contents"],
        json!({"kind":"markdown","value":"**greet** at 3:9 in `value = greet(\"x\")` (python)"})
    );
    assert_eq!(
        labels(&out["completion"]["result"]),
        ["gre_alpha", "gre_beta", "gre_gamma"],
        "{out}"
    );
    let definition = &out["definition"]["result"];
    assert_eq!(definition[0]["range"], range(0, 4, 0, 9), "{out}");
    assert!(
        definition[0]["uri"]
            .as_str()
            .unwrap()
            .ends_with("/example.py"),
        "a location with no uri of its own names the request's document: {out}"
    );
    assert_eq!(
        out["references"]["result"].as_array().unwrap().len(),
        2,
        "{out}"
    );
    let symbols = &out["symbols"]["result"];
    assert_eq!(
        (
            symbols[0]["name"].clone(),
            symbols[0]["kind"].clone(),
            symbols[0]["children"][0]["name"].clone(),
            symbols[1]["name"].clone()
        ),
        (json!("greet"), json!(12), json!("name"), json!("value")),
        "{out}"
    );
    let action = &out["code_action"]["result"][0];
    assert_eq!(
        action["title"], "Resolve T100 (TODO found (opened))",
        "{out}"
    );
    let uri = definition[0]["uri"].as_str().unwrap();
    assert_eq!(
        action["edit"]["changes"][uri],
        json!([{"range": range(1, 30, 1, 34), "newText": "DONE"}])
    );
    assert!(
        out["missing"]["result"].is_null() && out["missing"]["error"].is_null(),
        "{out}"
    );

    // Neovim's incremental changes were applied to the text the server holds: the handler
    // was shown the edited line, and the diagnostics for the old text were replaced.
    assert!(is_empty(&out["changed_diagnostics"]), "{out}");
    assert_eq!(
        out["hover_after_change"]["result"]["contents"]["value"],
        "**name** at 1:25 in `return \"héllo 😀 \" + name` (python)"
    );
    assert_eq!(
        out["hover_after_insert"]["result"]["contents"]["value"],
        "**my_name** at 1:26 in `return \"héllo 😀 \" + my_name` (python)"
    );
    // The rename's edits and the formatter's single whole-document edit, as Neovim applied
    // them to its buffer.
    assert_eq!(
        out["after_rename"],
        json!([
            "def salute(name):",
            "    return \"héllo 😀 \" + my_name",
            "",
            "value = salute(\"x\")"
        ])
    );
    assert_eq!(
        out["after_format"],
        json!([
            "def salute(name):",
            "    return \"héllo 😀 \" + my_name",
            "x = 1",
            "",
            "value = salute(\"x\")"
        ])
    );
    assert_eq!(
        out["stopped"], true,
        "shutdown and exit ended the session: {out}"
    );

    let renames = handler_events(&state, id, "lsp_rename").await;
    assert!(
        renames.len() == 1 && renames[0].contains(r#""new_name":"salute""#),
        "{renames:?}"
    );
    state.remove_server(id).await;
}

#[tokio::test]
async fn vscode_languageserver_protocol_client() {
    let (state, id, addr) = start(handlers(), json!({})).await;
    // The library is found through NODE_PATH.
    let modules = env_path("NETGET_LSP_NODE_MODULES");
    let library = "node_modules/vscode-languageserver-protocol";
    assert!(
        modules.join("vscode-languageserver-protocol").is_dir(),
        "{} has no {library}: run tests/server/lsp/install_peers.py",
        modules.display()
    );
    let uri = "file:///work/example.py";
    let output = tokio::time::timeout(
        Duration::from_secs(120),
        tokio::process::Command::new("node")
            .arg(here("js/client.cjs"))
            .arg(addr.port().to_string())
            .arg(uri)
            .env("NODE_PATH", &modules)
            .stdin(std::process::Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .expect("node deadline")
    .expect("start node (Node.js 18 or newer is required)");
    let out = report("node", output);

    assert_eq!(out["early"], -32002, "a request before initialize: {out}");
    assert_eq!(out["server_info"]["name"], "netget-lsp");
    assert_eq!(
        out["capabilities"]["textDocumentSync"],
        json!({"openClose":true,"change":2})
    );
    assert_eq!(out["capabilities"]["completionProvider"], json!({}));
    assert_eq!(
        out["diagnostics"][0],
        json!({"uri":uri,"version":1,"diagnostics":[{
            "range":range(1,30,1,34),"severity":2,"message":"TODO found (opened)","code":"T100","source":"netget-lsp"}]})
    );
    assert_eq!(
        out["hover"]["contents"],
        json!({"kind":"markdown","value":"**greet** at 3:9 in `value = greet(\"x\")` (python)"})
    );
    assert_eq!(
        labels(&out["completion"]),
        ["gre_alpha", "gre_beta", "gre_gamma"]
    );
    assert_eq!(out["completion"]["isIncomplete"], true);
    assert_eq!(
        out["definition"],
        json!([{"uri":uri,"range":range(0,4,0,9)}])
    );
    assert_eq!(
        out["references"],
        json!([{"uri":uri,"range":range(0,4,0,9)},{"uri":uri,"range":range(3,8,3,13)}])
    );
    assert_eq!(
        out["symbols"],
        json!([
            {"name":"greet","kind":12,"detail":"function","range":range(0,0,1,0),"selectionRange":range(0,4,0,9),
             "children":[{"name":"name","kind":13,"range":range(0,10,0,14),"selectionRange":range(0,10,0,14)}]},
            {"name":"value","kind":13,"range":range(3,0,3,18),"selectionRange":range(3,0,3,5)},
            {"name":"slow","kind":13,"range":range(4,0,4,8),"selectionRange":range(4,0,4,4)}
        ])
    );
    assert_eq!(
        out["code_action"][0],
        json!({"title":"Resolve T100 (TODO found (opened))","kind":"quickfix","isPreferred":true,
               "edit":{"changes":{uri:[{"range":range(1,30,1,34),"newText":"DONE"}]}}})
    );
    assert_eq!(
        out["rename"],
        json!({"changes":{uri:[
            {"range":range(0,4,0,9),"newText":"salute"},
            {"range":range(3,8,3,13),"newText":"salute"}]}})
    );
    assert_eq!(
        out["formatting"],
        json!([{"range":range(0,0,5,0),
                "newText":"def greet(name):\n    return \"hello \" + name  # TODO polish\n\nvalue = greet(\"x\")\nslow = 1\n"}])
    );
    assert!(out["missing"].is_null(), "{out}");
    assert_eq!(out["unsupported"], -32601, "{out}");

    // The request cancelled behind a slow one was refused without reaching the handler.
    assert_eq!(out["slow"]["contents"]["value"], "slow answer", "{out}");
    assert_eq!(out["cancelled"], -32800, "{out}");
    assert!(
        handler_events(&state, id, "**greet** at 0:5")
            .await
            .is_empty(),
        "the cancelled hover was put to the handler"
    );

    assert_eq!(
        out["diagnostics"][1],
        json!({"uri":uri,"version":2,"diagnostics":[]}),
        "the change replaced the diagnostics: {out}"
    );
    assert_eq!(
        out["hover_after_change"]["contents"]["value"],
        "**name** at 1:25 in `return \"héllo 😀 \" + name` (python)"
    );
    assert_eq!(
        out["hover_after_insert"]["contents"]["value"],
        "**my_name** at 1:26 in `return \"héllo 😀 \" + my_name` (python)"
    );
    assert_eq!(out["after_shutdown"], -32600, "{out}");
    assert_eq!(out["closed"], true, "exit closed the connection: {out}");
    assert!(is_empty(&out["messages"]), "{out}");
    state.remove_server(id).await;
}

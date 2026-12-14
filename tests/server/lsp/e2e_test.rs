//! The LSP server through the real binary with a mocked model: the prompt opens the server,
//! and the model answers a diagnostics event, a hover and a completion from the fields of
//! each event. Four model calls.
use super::wire_test::{Peer, TEXT, URI};
use crate::helpers::{start_netget_server, E2EResult, NetGetConfig};
use serde_json::json;
use std::net::SocketAddr;

#[tokio::test]
async fn the_model_answers_hover_completion_and_diagnostics() -> E2EResult<()> {
    let config = NetGetConfig::new(
        "Listen on port {AVAILABLE_PORT} via LSP. Be the language server for a toy language.",
    )
    .with_mock(|mock| {
        mock.on_instruction_containing("via LSP")
            .respond_with_actions(json!([{
                "type": "open_server",
                "port": 0,
                "base_stack": "LSP",
                "instruction": "Explain the word under the cursor; warn about TODO",
                "startup_params": {"features": ["hover", "completion", "diagnostics"]}
            }]))
            .expect_calls(1)
            .and()
            .on_event("lsp_diagnostics")
            .and_event_data_contains("reason", "opened")
            .respond_with_actions_from_event(|event| {
                json!([{
                    "type": "lsp_publish_diagnostics",
                    "diagnostics": [{
                        "line": 1,
                        "severity": "warning",
                        "message": format!("{} lines of {}", event["line_count"], event["language_id"].as_str().unwrap_or("?")),
                    }]
                }])
            })
            .expect_calls(1)
            .and()
            .on_event("lsp_hover")
            .and_event_data_contains("word", "greet")
            .respond_with_actions_from_event(|event| {
                json!([{
                    "type": "lsp_hover_result",
                    "contents": format!("`{}` on line {}", event["word"].as_str().unwrap_or("?"), event["line"]),
                }])
            })
            .expect_calls(1)
            .and()
            .on_event("lsp_completion")
            .and_event_data_contains("prefix", "value = gre")
            .respond_with_actions(json!([{
                "type": "lsp_completion_result",
                "items": [{"label": "greet", "kind": "function"}, "greeting"]
            }]))
            .expect_calls(1)
            .and()
    });
    let server = start_netget_server(config).await?;
    let mut peer = Peer::connect(SocketAddr::from(([127, 0, 0, 1], server.port))).await;

    let init = peer.initialize().await;
    let capabilities = &init["result"]["capabilities"];
    assert_eq!(capabilities["hoverProvider"], true, "{init}");
    assert_eq!(capabilities["completionProvider"], json!({}), "{init}");
    assert!(capabilities.get("renameProvider").is_none(), "{init}");

    peer.open(URI, TEXT).await;
    let published = peer.notification("textDocument/publishDiagnostics").await;
    assert_eq!(published["uri"], URI);
    assert_eq!(published["diagnostics"][0]["message"], "5 lines of python");
    assert_eq!(published["diagnostics"][0]["severity"], 2);
    // No end was given, so the diagnostic covers its line from the start.
    assert_eq!(
        published["diagnostics"][0]["range"],
        json!({"start":{"line":1,"character":0},"end":{"line":1,"character":41}})
    );

    let hover = peer.hover(3, 9).await;
    assert_eq!(
        hover["result"]["contents"]["value"], "`greet` on line 3",
        "{hover}"
    );

    let completion = peer
        .call(
            "textDocument/completion",
            json!({"textDocument":{"uri":URI},"position":{"line":3,"character":11}}),
        )
        .await;
    assert_eq!(
        completion["result"]["items"],
        json!([{"label":"greet","kind":3},{"label":"greeting"}]),
        "{completion}"
    );

    // A feature the model was not asked to offer is not the model's to answer.
    let rename = peer
        .call(
            "textDocument/rename",
            json!({"textDocument":{"uri":URI},"position":{"line":3,"character":9},"newName":"x"}),
        )
        .await;
    assert_eq!(rename["error"]["code"], -32601, "{rename}");

    server.wait_for_mocks(30).await;
    server.verify_mocks().await?;
    server.stop().await?;
    Ok(())
}

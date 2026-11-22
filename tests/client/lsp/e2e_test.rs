//! The LSP client through the real binary with a mocked model, against NetGet's own LSP
//! server (also the real binary, also mocked): the model opens a document and asks for a
//! hover on connect, and disconnects when the answer arrives. Five model calls.
use crate::helpers::{start_netget_client, start_netget_server, E2EResult, NetGetConfig};
use serde_json::json;

#[tokio::test]
async fn the_model_opens_a_document_and_asks_for_a_hover() -> E2EResult<()> {
    let server_config = NetGetConfig::new(
        "Listen on port {AVAILABLE_PORT} via LSP. Explain the word under the cursor.",
    )
    .with_mock(|mock| {
        mock.on_instruction_containing("via LSP")
            .respond_with_actions(json!([{
                "type": "open_server",
                "port": 0,
                "base_stack": "LSP",
                "instruction": "Explain the word under the cursor",
                "startup_params": {"features": ["hover"]}
            }]))
            .expect_calls(1)
            .and()
            // The hover the client's model asked for: its word and line arrive in the event.
            .on_event("lsp_hover")
            .and_event_data_contains("word", "greet")
            .and_event_data_contains("line_text", "def greet(name):")
            .respond_with_actions(json!([{
                "type": "lsp_hover_result",
                "contents": "greet says hello"
            }]))
            .expect_calls(1)
            .and()
    });
    let server = start_netget_server(server_config).await?;

    let client_config = NetGetConfig::new(format!(
        "Connect to 127.0.0.1:{} via LSP. Open a document and ask what greet is.",
        server.port
    ))
    .with_mock(|mock| {
        mock.on_instruction_containing("Connect to")
            .and_instruction_containing("via LSP")
            .respond_with_actions(json!([{
                "type": "open_client",
                "remote_addr": format!("127.0.0.1:{}", server.port),
                "protocol": "LSP",
                "instruction": "Open a document and ask what greet is"
            }]))
            .expect_calls(1)
            .and()
            .on_event("lsp_connected")
            .and_event_data_contains("features", "hover")
            .respond_with_actions(json!([
                {"type": "lsp_open_document", "uri": "file:///work/example.py", "language_id": "python", "text": "def greet(name):\n    return name\n"},
                {"type": "lsp_request", "request": "hover", "uri": "file:///work/example.py", "line": 0, "character": 5}
            ]))
            .expect_calls(1)
            .and()
            // The server's answer, as the event the model sees.
            .on_event("lsp_response")
            .and_event_data_contains("request", "hover")
            .and_event_data_contains("contents", "greet says hello")
            .respond_with_actions(json!([{"type": "disconnect"}]))
            .expect_calls(1)
            .and()
    });
    let client = start_netget_client(client_config).await?;

    server.wait_for_mocks(30).await;
    client.wait_for_mocks(30).await;
    server.verify_mocks().await?;
    client.verify_mocks().await?;
    server.stop().await?;
    client.stop().await?;
    Ok(())
}

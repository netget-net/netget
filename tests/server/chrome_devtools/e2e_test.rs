//! The DevTools endpoint driven by a mocked model: the model opens the server, then decides a
//! navigation, a script's value and a method the browser does not handle, while a hand-written
//! client checks each reply and event.
//!
//! LLM call budget: 4 (`open_server`, `cdp_navigate`, `cdp_evaluate`, `cdp_method`).
use super::wire_test::{http, Cdp};
use crate::server::helpers::{start_netget_server, E2EResult, NetGetConfig};
use serde_json::{json, Value};
use std::net::SocketAddr;

#[tokio::test]
async fn the_model_answers_a_devtools_client() -> E2EResult<()> {
    let config = NetGetConfig::new(
        "listen on port {AVAILABLE_PORT} via chrome-devtools. Pretend to be a browser.",
    )
    .with_mock(|mock| {
        mock.on_instruction_containing("via chrome-devtools")
            .respond_with_actions(json!([{
                "type": "open_server",
                "base_stack": "chrome-devtools",
                "port": 0,
                "instruction": "Pretend to be a browser"
            }]))
            .expect_calls(1)
            .and()
            .on_event("cdp_navigate")
            .and_event_data_contains("url", "https://shop.test/")
            .respond_with_actions(json!([{"type": "cdp_navigation", "status": 200, "title": "Shop"}]))
            .expect_calls(1)
            .and()
            // The value depends on the script and the page the model said it is.
            .on_event("cdp_evaluate")
            .respond_with_actions_from_event(|event| {
                assert_eq!(event["title"], "Shop");
                json!([{"type": "cdp_evaluate_result", "value": format!("{} on {}", event["expression"].as_str().unwrap_or_default(), event["url"].as_str().unwrap_or_default())}])
            })
            .expect_calls(1)
            .and()
            .on_event("cdp_method")
            .and_event_data_contains("method", "Network.getAllCookies")
            .respond_with_actions(json!([
                {"type": "cdp_result", "result": {"cookies": []}},
                {"type": "cdp_emit", "method": "Log.entryAdded", "params": {"entry": {"source": "other", "level": "info", "text": "cookies read", "timestamp": 0}}}
            ]))
            .expect_calls(1)
            .and()
    });
    let server = start_netget_server(config).await?;
    let addr = SocketAddr::from(([127, 0, 0, 1], server.port));
    let list: Value = serde_json::from_str(&http(addr, "GET", "/json/list").await.1)?;
    let mut cdp = Cdp::connect(list[0]["webSocketDebuggerUrl"].as_str().unwrap_or_default()).await;
    cdp.result(None, "Page.enable", json!({})).await;
    let navigated = cdp
        .result(None, "Page.navigate", json!({"url": "https://shop.test/"}))
        .await;
    assert!(navigated["loaderId"].as_str().is_some(), "{navigated}");
    let events = cdp.until("Page.loadEventFired").await;
    let frame = events
        .iter()
        .find(|e| e["method"] == "Page.frameNavigated")
        .expect("frameNavigated");
    assert_eq!(frame["params"]["frame"]["url"], "https://shop.test/");
    let value = cdp
        .result(
            None,
            "Runtime.evaluate",
            json!({"expression": "location.href", "returnByValue": true}),
        )
        .await;
    assert_eq!(
        value["result"],
        json!({"type": "string", "value": "location.href on https://shop.test/"})
    );
    assert_eq!(
        cdp.result(None, "Network.getAllCookies", json!({})).await,
        json!({"cookies": []})
    );
    let log = cdp.until("Log.entryAdded").await;
    assert_eq!(
        log.last().unwrap()["params"]["entry"]["text"],
        "cookies read",
        "the event follows the answer"
    );
    server.wait_for_mocks(30).await;
    server.verify_mocks().await?;
    server.stop().await?;
    Ok(())
}

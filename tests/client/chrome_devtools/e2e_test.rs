//! The DevTools client driven by a mocked model against NetGet's own endpoint (answered by
//! static rules in this process): the model opens the client, loads a page, evaluates a script
//! that names the title it was told, and disconnects. The endpoint's own records show each of
//! the model's actions arriving as the method it should be.
//!
//! LLM call budget: 4 (`open_client`, `cdp_connected`, `cdp_navigated`, `cdp_evaluated`).
use crate::helpers::*;
use ::netget::cli::management::ServerForm;
use ::netget::state::app_state::AppState;
use serde_json::{json, Value};
use std::time::Duration;
use tokio::sync::mpsc;

#[tokio::test]
async fn the_model_drives_a_browser() -> E2EResult<()> {
    let server = AppState::new_with_options(false, "http://127.0.0.1:1".into());
    let (tx, _) = mpsc::unbounded_channel();
    let rule = |event: &str, actions: Value| json!({"event_pattern": event, "handler": {"type": "static", "actions": actions}});
    let sid = ServerForm {
        protocol: "chrome-devtools".into(),
        port: Some(0),
        host: Some("127.0.0.1".into()),
        instruction: Some(String::new()),
        event_handlers: Some(vec![
            rule("cdp_navigate", json!([{"type": "cdp_navigation", "status": 200, "title": "Inbox (3)"}])),
            // The client reads the title itself after a load.
            json!({"event_pattern": "cdp_evaluate", "match": {"expression": "document.title"},
                "handler": {"type": "static", "actions": [{"type": "cdp_evaluate_result", "value": "Inbox (3)"}]}}),
            rule("cdp_evaluate", json!([{"type": "cdp_evaluate_result", "value": 3}])),
        ]),
        ..Default::default()
    }
    .create(&server, tx)
    .await
    .map_err(|e| format!("{e:#}"))?;
    let port = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Some(a) = server.get_server(sid).await.and_then(|s| s.local_addr) {
                break a.port();
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;
    let remote = format!("127.0.0.1:{port}");
    let config = NetGetConfig::new(format!(
        "Connect to the browser's DevTools at {remote}, open the mail page and count the unread messages"
    ))
    .with_mock(move |mock| {
        mock.on_instruction_containing("browser's DevTools")
            .respond_with_actions(json!([{
                "type": "open_client",
                "protocol": "chrome-devtools",
                "remote_addr": remote,
                "instruction": "Open https://mail.test/ and count the unread messages"
            }]))
            .expect_calls(1)
            .and()
            .on_event("cdp_connected")
            .respond_with_actions(json!([{"type": "cdp_navigate", "url": "https://mail.test/"}]))
            .expect_calls(1)
            .and()
            // The script the model runs depends on the title the browser reported.
            .on_event("cdp_navigated")
            .and_event_data_contains("title", "Inbox (3)")
            .respond_with_actions_from_event(|event| {
                json!([{"type": "cdp_evaluate", "expression": format!("document.querySelectorAll('.unread').length /* {} */", event["title"].as_str().unwrap_or_default())}])
            })
            .expect_calls(1)
            .and()
            .on_event("cdp_evaluated")
            .respond_with_actions(json!([{"type": "disconnect"}]))
            .expect_calls(1)
            .and()
    });
    let netget = start_netget_client(config).await?;
    netget.wait_for_mocks(60).await;
    let seen = |kind: &'static str| {
        let server = server.clone();
        async move {
            server
                .list_access_logs(None)
                .await
                .into_iter()
                .filter(|e| e.event_type == kind)
                .map(|e| e.request)
                .collect::<Vec<Value>>()
        }
    };
    assert_eq!(seen("cdp_navigate").await[0]["url"], "https://mail.test/");
    let scripts: Vec<String> = seen("cdp_evaluate")
        .await
        .iter()
        .map(|e| e["expression"].as_str().unwrap_or_default().to_string())
        .collect();
    assert!(
        scripts
            .contains(&"document.querySelectorAll('.unread').length /* Inbox (3) */".to_string()),
        "the model's script reached the browser: {scripts:?}"
    );
    netget.verify_mocks().await?;
    netget.stop().await?;
    server.remove_server(sid).await;
    Ok(())
}

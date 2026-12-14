//! The eSCL scanner driven by a mocked model: the model opens the server, accepts a scan job
//! and supplies its one page, then ends the job; a hand-written client checks each reply.
//!
//! LLM call budget: 4 (`open_server`, `escl_scan_job`, `escl_next_document` twice).
use super::wire_test::{http, settings};
use crate::server::helpers::{start_netget_server, E2EResult, NetGetConfig};
use serde_json::json;

#[tokio::test]
async fn the_model_answers_a_scan_job() -> E2EResult<()> {
    let config = NetGetConfig::new(
        "listen on port {AVAILABLE_PORT} via escl. Be a scanner holding one receipt.",
    )
    .with_mock(|mock| {
        mock.on_instruction_containing("via escl")
            .respond_with_actions(json!([{
                "type": "open_server",
                "base_stack": "escl",
                "port": 0,
                "instruction": "Be a scanner holding one receipt",
                "startup_params": {"make_and_model": "Mock ScanJet"}
            }]))
            .expect_calls(1)
            .and()
            .on_event("escl_scan_job")
            .and_event_data_contains("color_mode", "Grayscale8")
            .respond_with_actions(json!([{"type": "escl_accept_job"}]))
            .expect_calls(1)
            .and()
            // The answer depends on the page asked for: a receipt, then the end of the job.
            .on_event("escl_next_document")
            .respond_with_actions_from_event(|event| {
                if event["page"] == 1 {
                    json!([{"type": "escl_document", "text": "RECEIPT 77\nCoffee 3.50"}])
                } else {
                    json!([{"type": "escl_no_more_pages"}])
                }
            })
            .expect_calls(2)
            .and()
    });
    let server = start_netget_server(config).await?;
    let base = format!("http://127.0.0.1:{}", server.port);
    let caps = http()
        .get(format!("{base}/eSCL/ScannerCapabilities"))
        .send()
        .await?
        .text()
        .await?;
    assert!(caps.contains("<pwg:MakeAndModel>Mock ScanJet</pwg:MakeAndModel>"));
    let created = http()
        .post(format!("{base}/eSCL/ScanJobs"))
        .body(settings("Grayscale8", "application/pdf", 300, ""))
        .send()
        .await?;
    assert_eq!(created.status(), 201);
    let location = created.headers()["location"].to_str()?.to_string();
    let page = http()
        .get(format!("{location}/NextDocument"))
        .send()
        .await?;
    assert_eq!(page.status(), 200);
    let page = page.bytes().await?;
    assert!(page.starts_with(b"%PDF-"));
    assert_eq!(
        netget::server::escl::pdf::extract_text(&page, 4096),
        "RECEIPT 77\nCoffee 3.50"
    );
    let end = http()
        .get(format!("{location}/NextDocument"))
        .send()
        .await?;
    assert_eq!(end.status(), 404);
    server.wait_for_mocks(30).await;
    server.verify_mocks().await?;
    server.stop().await?;
    Ok(())
}

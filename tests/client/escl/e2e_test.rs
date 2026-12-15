//! The eSCL client driven by a mocked model, against the hand-written scanner fixture: the
//! model opens the client, scans in a format the capabilities it was shown offer, reads the
//! page and disconnects when the job ends. The fixture records what was asked.
//!
//! LLM call budget: 4 (`open_client`, `escl_connected`, `escl_page`, `escl_job_finished`).
use super::session_test::{capabilities, fixture, respond};
use crate::helpers::*;
use ::netget::server::escl::{pdf, xml};
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;

#[tokio::test]
async fn the_model_scans_one_page_and_disconnects() -> E2EResult<()> {
    let page = pdf::render("Invoice 42", 612, 792);
    let (remote, seen) = fixture(Arc::new(
        move |method: &str, path: &str, nth: usize| match (method, path) {
            ("GET", "/eSCL/ScannerCapabilities") => {
                respond(200, &[("Content-Type", "text/xml")], capabilities())
            }
            ("POST", "/eSCL/ScanJobs") => respond(201, &[("Location", "/eSCL/ScanJobs/job-7")], ""),
            ("GET", "/eSCL/ScanJobs/job-7/NextDocument") if nth == 0 => {
                respond(200, &[("Content-Type", "application/pdf")], page.clone())
            }
            _ => respond(404, &[], ""),
        },
    ))
    .await;
    let target = remote.clone();
    let config = NetGetConfig::new(format!(
        "Connect to the scanner at {remote} and scan one grayscale page as PDF"
    ))
    .with_mock(move |mock| {
        mock.on_instruction_containing("Connect to the scanner")
            .respond_with_actions(json!([{
                "type": "open_client",
                "protocol": "escl",
                "remote_addr": target,
                "instruction": "Scan one grayscale page as PDF, then disconnect"
            }]))
            .expect_calls(1)
            .and()
            // The resolution is one the scanner offered.
            .on_event("escl_connected")
            .respond_with_actions_from_event(|event| {
                let dpi = event["resolutions"][1].clone();
                json!([{"type": "escl_scan", "color_mode": "Grayscale8", "x_resolution": dpi, "document_format": "application/pdf"}])
            })
            .expect_calls(1)
            .and()
            .on_event("escl_page")
            .and_event_data_contains("text", "Invoice 42")
            .respond_with_actions(json!([]))
            .expect_calls(1)
            .and()
            .on_event("escl_job_finished")
            .respond_with_actions(json!([{"type": "disconnect"}]))
            .expect_calls(1)
            .and()
    });
    let netget = start_netget_client(config).await?;
    netget.wait_for_mocks(30).await;
    netget.verify_mocks().await?;
    let body = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Some(s) = seen.lock().unwrap().iter().find(|s| s.method == "POST") {
                break s.body.clone();
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;
    let settings = xml::parse(body.as_bytes(), 1 << 16).expect("the ScanSettings parse");
    assert_eq!(settings.text_at(&["XResolution"]).unwrap(), "200");
    assert_eq!(settings.text_at(&["ColorMode"]).unwrap(), "Grayscale8");
    netget.stop().await?;
    Ok(())
}

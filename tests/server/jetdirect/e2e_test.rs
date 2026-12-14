//! The JetDirect printer driven by a mocked model: the model opens the server, reports itself
//! jammed, then acknowledges a job with the page count it derives from the job's form feeds.
//!
//! LLM call budget: 3 (`open_server`, `jetdirect_status_query`, `jetdirect_job_received`).
use super::wire_test::Sender;
use crate::server::helpers::{start_netget_server, E2EResult, NetGetConfig};
use netget::server::jetdirect::wire::UEL;
use serde_json::json;
use std::net::SocketAddr;

#[tokio::test]
async fn the_model_reports_a_jam_and_counts_pages() -> E2EResult<()> {
    let config = NetGetConfig::new(
        "listen on port {AVAILABLE_PORT} via jetdirect. Be an HP LaserJet with a paper jam.",
    )
    .with_mock(|mock| {
        mock.on_instruction_containing("via jetdirect")
            .respond_with_actions(json!([{
                "type": "open_server",
                "base_stack": "jetdirect",
                "port": 0,
                "instruction": "Be an HP LaserJet with a paper jam"
            }]))
            .expect_calls(1)
            .and()
            .on_event("jetdirect_status_query")
            .respond_with_actions(json!([{"type": "jetdirect_status", "code": 41200, "display": "PAPER JAM", "online": false}]))
            .expect_calls(1)
            .and()
            // The page count depends on the job the event describes.
            .on_event("jetdirect_job_received")
            .respond_with_actions_from_event(|event| {
                json!([{"type": "jetdirect_job_done", "pages": event["form_feeds"]}])
            })
            .expect_calls(1)
            .and()
    });
    let server = start_netget_server(config).await?;
    let mut sender = Sender::connect(SocketAddr::from(([127, 0, 0, 1], server.port))).await;
    let mut hello = UEL.to_vec();
    hello.extend_from_slice(b"@PJL\r\n");
    sender.send(&hello).await;
    assert_eq!(
        sender.ask("INFO STATUS").await,
        "@PJL INFO STATUS\r\nCODE=41200\r\nDISPLAY=\"PAPER JAM\"\r\nONLINE=FALSE\r\n"
    );
    let mut job = b"@PJL USTATUS JOB=ON\r\n@PJL JOB NAME=\"three\"\r\n".to_vec();
    sender.send(&job).await;
    assert!(sender.message().await.contains("START"));
    job = b"@PJL ENTER LANGUAGE=PCL\r\n\x1bEone\x0ctwo\x0cthree\x0c".to_vec();
    job.extend_from_slice(UEL);
    job.extend_from_slice(b"@PJL EOJ\r\n");
    sender.send(&job).await;
    assert_eq!(
        sender.message().await,
        "@PJL USTATUS JOB\r\nEND\r\nNAME=\"three\"\r\nPAGES=3\r\n"
    );
    server.wait_for_mocks(30).await;
    server.verify_mocks().await?;
    server.stop().await?;
    Ok(())
}

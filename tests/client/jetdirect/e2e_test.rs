//! The JetDirect client driven by a mocked model, against a hand-written printer: the model
//! opens the client, asks the status, prints only when the printer says it is online, and
//! disconnects once the job is sent. The printer asserts what the model's answers put on the
//! wire.
//!
//! LLM call budget: 4 (`open_client`, `jetdirect_connected`, `jetdirect_pjl_message`,
//! `jetdirect_job_sent`).
use crate::helpers::*;
use ::netget::server::jetdirect::wire::UEL;
use serde_json::json;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

#[tokio::test]
async fn the_model_prints_once_the_printer_is_ready() -> E2EResult<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let remote = listener.local_addr()?.to_string();
    let device = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut query = UEL.to_vec();
        query.extend_from_slice(b"@PJL\r\n@PJL INFO STATUS\r\n");
        query.extend_from_slice(UEL);
        let mut got = vec![0u8; query.len()];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(got, query);
        stream
            .write_all(
                b"@PJL INFO STATUS\r\nCODE=10001\r\nDISPLAY=\"Ready\"\r\nONLINE=TRUE\r\n\x0c",
            )
            .await
            .unwrap();
        let mut rest = Vec::new();
        stream.read_to_end(&mut rest).await.unwrap();
        assert_eq!(
            rest, b"Invoice 42\n",
            "the document, raw, and then the close"
        );
    });
    let config = NetGetConfig::new(format!(
        "Connect to the printer at {remote}, check it is ready, then print Invoice 42"
    ))
    .with_mock(move |mock| {
        mock.on_instruction_containing("Connect to the printer")
            .respond_with_actions(json!([{
                "type": "open_client",
                "protocol": "jetdirect",
                "remote_addr": remote,
                "instruction": "Check the printer is ready, then print Invoice 42 and disconnect"
            }]))
            .expect_calls(1)
            .and()
            .on_event("jetdirect_connected")
            .respond_with_actions(
                json!([{"type": "jetdirect_pjl_query", "command": "INFO", "argument": "STATUS"}]),
            )
            .expect_calls(1)
            .and()
            // Print only on the status the printer sent.
            .on_event("jetdirect_pjl_message")
            .respond_with_actions_from_event(|event| {
                if event["fields"]["ONLINE"] == "TRUE" {
                    json!([{"type": "jetdirect_print", "document": "Invoice 42\n"}])
                } else {
                    json!([{"type": "disconnect"}])
                }
            })
            .expect_calls(1)
            .and()
            .on_event("jetdirect_job_sent")
            .respond_with_actions(json!([{"type": "disconnect"}]))
            .expect_calls(1)
            .and()
    });
    let netget = start_netget_client(config).await?;
    tokio::time::timeout(std::time::Duration::from_secs(60), device).await??;
    netget.wait_for_mocks(30).await;
    netget.verify_mocks().await?;
    netget.stop().await?;
    Ok(())
}

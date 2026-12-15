//! The ISO 8583 acquirer driven by a mocked model, against a hand-written host: the model opens
//! the client, sends a purchase, and on the decline it sees sends a smaller one, then
//! disconnects on the approval. The host asserts each message the model's answers put on the
//! wire.
//!
//! LLM call budget: 4 (`open_client`, `iso8583_connected`, `iso8583_message` twice).
use super::session_test::{framed, framing, message, PAN};
use crate::helpers::*;
use serde_json::json;
use tokio::{io::AsyncWriteExt, net::TcpListener};

#[tokio::test]
async fn the_model_retries_a_declined_purchase() -> E2EResult<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let remote = listener.local_addr()?.to_string();
    let host = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        for (amount, code) in [("000000020000", "51"), ("000000005000", "00")] {
            let request = ::netget::server::iso8583::read_message(&mut stream, framing())
                .await
                .unwrap()
                .expect("the model's purchase");
            assert_eq!(request.mti, "0200");
            assert_eq!(request.fields[&4], amount);
            let stan = request.fields[&11].clone();
            let reply = message("0210", &[(4, amount), (11, &stan), (39, code)]);
            stream.write_all(&framed(&reply)).await.unwrap();
        }
        let end = ::netget::server::iso8583::read_message(&mut stream, framing())
            .await
            .unwrap();
        assert!(end.is_none(), "the model disconnects after the approval");
    });
    let config = NetGetConfig::new(format!(
        "Connect to the ISO 8583 host at {remote} and buy for 200.00, or 50.00 if that is declined"
    ))
    .with_mock(move |mock| {
        mock.on_instruction_containing("Connect to the ISO 8583 host")
            .respond_with_actions(json!([{
                "type": "open_client",
                "protocol": "iso8583",
                "remote_addr": remote,
                "instruction": "Buy for 200.00; if declined, buy for 50.00; disconnect when approved"
            }]))
            .expect_calls(1)
            .and()
            .on_event("iso8583_connected")
            .respond_with_actions(json!([{"type": "iso8583_send", "mti": "0200", "fields": {"2": PAN, "3": "000000", "4": "000000020000"}}]))
            .expect_calls(1)
            .and()
            // The next step depends on the response code the host sent.
            .on_event("iso8583_message")
            .respond_with_actions_from_event(|event| {
                assert_eq!(event["answers"], true);
                if event["fields"]["39"] == "51" {
                    json!([{"type": "iso8583_send", "mti": "0200", "fields": {"2": PAN, "3": "000000", "4": "000000005000"}}])
                } else {
                    json!([{"type": "disconnect"}])
                }
            })
            .expect_calls(2)
            .and()
    });
    let netget = start_netget_client(config).await?;
    tokio::time::timeout(std::time::Duration::from_secs(60), host).await??;
    netget.wait_for_mocks(30).await;
    netget.verify_mocks().await?;
    netget.stop().await?;
    Ok(())
}

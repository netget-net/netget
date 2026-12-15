//! The gpsd client driven by a mocked model, against a hand-written gpsd: the model opens the
//! client, watches, and on the first TPV it sees polls once and then disconnects on the POLL.
//! gpsd asserts each command the model's answers put on the wire.
//!
//! LLM call budget: 5 (`open_client`, `gpsd_connected`, `gpsd_report`, and `gpsd_response`
//! twice: the WATCH, then the POLL).
use super::session_test::{command, tpv, BANNER, WATCH_JSON};
use crate::helpers::*;
use serde_json::json;
use tokio::{
    io::{AsyncWriteExt, BufReader},
    net::TcpListener,
};

#[tokio::test]
async fn the_model_watches_polls_on_a_fix_and_disconnects() -> E2EResult<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let remote = listener.local_addr()?.to_string();
    let gpsd = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut stream = BufReader::new(stream);
        stream.get_mut().write_all(BANNER.as_bytes()).await.unwrap();
        assert_eq!(command(&mut stream).await.unwrap(), WATCH_JSON);
        let out = format!(
            "{{\"class\":\"WATCH\",\"enable\":true,\"json\":true}}\r\n{}",
            tpv(1)
        );
        stream.get_mut().write_all(out.as_bytes()).await.unwrap();
        assert_eq!(command(&mut stream).await.unwrap(), "?POLL;");
        let poll = "{\"class\":\"POLL\",\"active\":1,\"tpv\":[{\"class\":\"TPV\",\"mode\":3}],\"sky\":[]}\r\n";
        stream.get_mut().write_all(poll.as_bytes()).await.unwrap();
        assert_eq!(
            command(&mut stream).await,
            None,
            "the model disconnects after the POLL"
        );
    });
    let config = NetGetConfig::new(format!(
        "Connect to the gpsd at {remote}, watch it, poll once on a fix and then disconnect"
    ))
    .with_mock(move |mock| {
        mock.on_instruction_containing("Connect to the gpsd")
            .respond_with_actions(json!([{
                "type": "open_client",
                "protocol": "gpsd",
                "remote_addr": remote,
                "instruction": "Watch; poll once on the first fix; disconnect on the POLL"
            }]))
            .expect_calls(1)
            .and()
            .on_event("gpsd_connected")
            .respond_with_actions(json!([{"type": "gpsd_watch", "json": true}]))
            .expect_calls(1)
            .and()
            .on_event("gpsd_report")
            .and_event_data_contains("class", "TPV")
            .respond_with_actions(json!([{"type": "gpsd_poll"}]))
            .expect_calls(1)
            .and()
            // The answer depends on which object gpsd sent.
            .on_event("gpsd_response")
            .respond_with_actions_from_event(|event| {
                if event["class"] == "POLL" {
                    json!([{"type": "disconnect"}])
                } else {
                    json!([])
                }
            })
            .expect_calls(2)
            .and()
    });
    let netget = start_netget_client(config).await?;
    tokio::time::timeout(std::time::Duration::from_secs(60), gpsd).await??;
    netget.wait_for_mocks(30).await;
    netget.verify_mocks().await?;
    netget.stop().await?;
    Ok(())
}

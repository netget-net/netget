//! ntplib — the **second** independent NTP client, and the one that measures the clock.
//!
//! `test.rs` drives `rsntp`, a Rust SNTP client compiled into the test binary. `ntplib` is a
//! pure-Python client that packs and unpacks the 48-byte header with `struct`: neither shares a
//! line with the other or with the server's hand-built packet (`src/server/ntp/actions.rs`).
//! It is run as `python3 -I tests/server/ntp/ntplib_client.py`, through a UDP relay so the pcap
//! oracle reads every datagram that crossed, and it **fails** rather than skips when ntplib is
//! missing.
//!
//! What it adds is the measurement a client makes: the clock offset
//! `((T2 - T1) + (T3 - T4)) / 2`. The model is made to take two seconds over each answer
//! (`after_delay`), which is the case the offset is sensitive to. Two defects were invisible to
//! every assertion before it:
//!
//! - **T2 was read when the reply was built**, after the model answered, not when the request
//!   arrived, so T2 == T3 and the client computed an offset of half the model's latency — a
//!   second here, with the server and client on the same clock. `NtpProtocol::received_at`
//!   carries the arrival time now.
//! - **Every timestamp had a zero fraction**: one-second resolution under a precision field
//!   claiming 2^-20 s. `ntp_timestamp_now` fills the fraction.
//!
//! Both were verified by reverting the fix and watching ntplib's own numbers fail
//! (`v3 offset`, `v3 fraction`).
//!
//! ntplib sends version 3 and version 4 requests here, rsntp sends version 4; the server echoes
//! the version, so both are read back.
//!
//! LLM calls: 1 startup + 2 requests = 3.

use crate::helpers::{self, E2EResult, NetGetConfig};
use std::time::Duration;

/// Fail — never skip — when ntplib is absent.
fn require_ntplib() {
    let ok = std::process::Command::new("python3")
        .args(["-I", "-c", "import ntplib"])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    assert!(
        ok,
        "`python3 -I -c 'import ntplib'` failed. This test drives ntplib, the NTP server's second \
         independent client, and skipping it would leave the rating resting on rsntp alone. \
         Install with `python3 -m pip install 'ntplib==0.4.*'`."
    );
}

#[tokio::test]
async fn ntplib_measures_a_zero_offset_against_a_model_that_takes_two_seconds() -> E2EResult<()> {
    require_ntplib();

    let config = NetGetConfig::new(
        "listen on port {AVAILABLE_PORT} via ntp. Answer every request as a stratum 2 server.",
    )
    .with_log_level("debug")
    .with_mock(|mock| {
        mock.on_instruction_containing("via ntp")
            .respond_with_actions(serde_json::json!([{
                "type": "open_server",
                "port": 0,
                "base_stack": "NTP",
                "instruction": "Answer every request as a stratum 2 server"
            }]))
            .expect_calls(1)
            .and()
            .on_event("ntp_request")
            .respond_with_actions(serde_json::json!([{
                "type": "send_ntp_time_response",
                "stratum": 2,
                "reference_id": "LOCL"
            }]))
            .after_delay(Duration::from_secs(2))
            .expect_calls(2)
            .and()
    });

    let server = helpers::start_netget_server(config).await?;
    let (relay, recording) = crate::helpers::recording_relay::udp_relay(
        format!("127.0.0.1:{}", server.port).parse().unwrap(),
    )
    .await;

    let script = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/server/ntp/ntplib_client.py"
    );
    let out = tokio::time::timeout(
        Duration::from_secs(180),
        tokio::process::Command::new("python3")
            .arg("-I")
            .arg(script)
            .arg(relay.port().to_string())
            .args(["3", "4"])
            .output(),
    )
    .await
    .expect("the ntplib client did not finish within 180s")?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    println!(
        "--- ntplib (exit {:?}) ---\n{stdout}\n{stderr}",
        out.status.code()
    );
    assert!(
        out.status.success() && stdout.contains("ALL OK"),
        "ntplib did not accept the server's replies:\n{stdout}\n{stderr}"
    );

    // Wireshark's ntp dissector over both exchanges, as they crossed the relay.
    let datagrams = recording.lock().unwrap().clone();
    assert_eq!(
        datagrams.iter().filter(|(to_server, _)| *to_server).count(),
        2,
        "ntplib sent two requests: {datagrams:?}"
    );
    assert_eq!(
        datagrams
            .iter()
            .filter(|(to_server, _)| !*to_server)
            .count(),
        2,
        "the server answered each request once: {datagrams:?}"
    );
    crate::helpers::recording_relay::replay(
        crate::helpers::pcap_oracle::PcapOracle::udp("ntp"),
        &datagrams,
    )
    .assert_clean();

    server.wait_for_mocks(30).await;
    server.verify_mocks().await?;
    server.stop().await?;
    Ok(())
}

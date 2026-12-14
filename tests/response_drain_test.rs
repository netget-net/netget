//! `drain_after_response` in `src/server/accept_bounded.rs`: the bounded discard of an upload
//! tail after an HTTP response has been flushed (`ollama`, `saml_idp`, `saml_sp`).
//!
//! Each test fails without the bound it names:
//!
//! * remove the byte budget and `response_drain_stops_at_the_byte_budget` reads the last byte
//!   too, leaving nothing behind;
//! * remove the deadline and
//!   `response_drain_stops_even_when_the_peer_keeps_its_write_half_open` hits its own timeout,
//!   because a peer that neither writes nor closes keeps the read pending forever.

use netget::server::accept_bounded::{
    drain_after_response, RESPONSE_DRAIN_BYTES, RESPONSE_DRAIN_TIMEOUT,
};

#[tokio::test]
async fn response_drain_stops_at_the_byte_budget() {
    let bytes = vec![0; RESPONSE_DRAIN_BYTES + 1];
    let mut reader = bytes.as_slice();
    drain_after_response(&mut reader).await;
    assert_eq!(
        reader.len(),
        1,
        "an endless uploader cannot keep the task alive"
    );
}

#[tokio::test]
async fn response_drain_stops_even_when_the_peer_keeps_its_write_half_open() {
    let (mut reader, _silent_peer) = tokio::io::duplex(1);
    let started = tokio::time::Instant::now();
    tokio::time::timeout(
        RESPONSE_DRAIN_TIMEOUT + std::time::Duration::from_secs(5),
        drain_after_response(&mut reader),
    )
    .await
    .expect("a silent peer cannot keep the task alive");
    assert!(started.elapsed() >= RESPONSE_DRAIN_TIMEOUT);
}

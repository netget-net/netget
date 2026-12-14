//! `http::MAX_BODY_BYTES` (the server's declared `max_inbound_bytes`), both sides.
//!
//! A body of exactly the bound is read whole and answered, and the answer reports every byte;
//! one byte more is refused `413`. The body is bytes that are not UTF-8, which the event carries
//! as U+FFFD at three bytes each: the largest event a body at the bound can make. Every event
//! must fit the shared JSON budget, and a bound the budget cannot carry is refused `500` at the
//! bound itself; with the shared 8 MiB `http_common::MAX_REQUEST_BODY_BYTES` this test got
//! exactly that. Model-free: a static rule answers with the body length the event carried.

use std::time::Duration;

use netget::cli::management::ServerForm;
use netget::server::http::MAX_BODY_BYTES;
use netget::state::app_state::AppState;
use tokio::sync::mpsc;

#[tokio::test]
async fn a_body_of_exactly_the_bound_is_answered_and_one_byte_more_is_refused() {
    let state = AppState::new_with_options(false, "http://127.0.0.1:1".to_string());
    state
        .set_llm_client(netget::llm::OllamaClient::new(
            "http://127.0.0.1:1".to_string(),
        ))
        .await;
    let (tx, _rx) = mpsc::unbounded_channel();
    let id = ServerForm {
        protocol: "http".to_string(),
        port: Some(0),
        host: Some("127.0.0.1".to_string()),
        instruction: Some(String::new()),
        event_handlers: Some(vec![serde_json::json!({
            "event_pattern": "http_request",
            "handler": {"type": "static", "actions": [
                {"type": "send_http_response", "status": 200, "body": "got {{event.body_bytes}}"}
            ]}
        })]),
        ..Default::default()
    }
    .create(&state, tx)
    .await
    .expect("create http server");
    let mut port = 0;
    for _ in 0..300 {
        if let Some(addr) = state.get_server(id).await.and_then(|s| s.local_addr) {
            port = addr.port();
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert_ne!(port, 0, "the HTTP server never bound a port");

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(60))
        .no_proxy()
        .build()
        .unwrap();
    let url = format!("http://127.0.0.1:{port}/upload");

    let started = std::time::Instant::now();
    let at_bound = client
        .post(&url)
        .body(vec![0xffu8; MAX_BODY_BYTES])
        .send()
        .await
        .expect("a body of exactly the bound is answered");
    let status = at_bound.status().as_u16();
    let answer = at_bound.text().await.unwrap();
    assert_eq!(
        status, 200,
        "a body of exactly the bound was refused: {answer:?}"
    );
    assert_eq!(
        answer,
        format!("got {MAX_BODY_BYTES}"),
        "the handler saw every byte of a body at the bound"
    );
    assert!(
        started.elapsed() < Duration::from_secs(20),
        "reading {MAX_BODY_BYTES} bytes took {:?}",
        started.elapsed()
    );

    let past = client
        .post(&url)
        .body(vec![0xffu8; MAX_BODY_BYTES + 1])
        .send()
        .await
        .expect("one byte past the bound is answered, not dropped");
    assert_eq!(past.status().as_u16(), 413);
}

//! POP3S's TLS handshake deadline, from both sides. A POP3S client's first bytes are its
//! ClientHello, so `first_byte_timeout_secs` (here 3s) bounds the handshake as it bounds a
//! plain peer that connects and says nothing.
//!
//! | Under it | Over it |
//! |---|---|
//! | a ClientHello 1s after connecting: TLS session, `+OK` greeting inside it | no ClientHello: closed at ~3s, nothing written |
//!
//! Without the deadline the accept waits for a handshake as long as the peer holds the
//! socket open, and the over-side assertion sees no close within 15s.
//!
//! The server is model-free (an empty instruction and a static greeting) and serves a
//! `cert_path` certificate the client trusts as its only root. Loopback only.

use std::sync::Arc;
use std::time::{Duration, Instant};

use netget::cli::management::ServerForm;
use netget::state::app_state::AppState;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_rustls::TlsConnector;

#[tokio::test]
async fn a_pop3s_handshake_must_complete_within_the_first_byte_bound() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let certified =
        rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()]).expect("certificate");
    let dir = tempfile::tempdir().expect("tempdir");
    let cert = dir.path().join("cert.pem");
    let key = dir.path().join("key.pem");
    std::fs::write(&cert, certified.cert.pem()).unwrap();
    std::fs::write(&key, certified.signing_key.serialize_pem()).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(certified.cert.der().clone()).unwrap();
    let connector = TlsConnector::from(Arc::new(
        ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    ));

    let state = AppState::new_with_options(false, "http://127.0.0.1:1".to_string());
    state
        .set_llm_client(netget::llm::OllamaClient::new(
            "http://127.0.0.1:1".to_string(),
        ))
        .await;
    let (tx, _rx) = mpsc::unbounded_channel();
    let id = ServerForm {
        protocol: "pop3".to_string(),
        port: Some(0),
        host: Some("127.0.0.1".to_string()),
        // An empty instruction really is model-free; `None` is replaced by a default one.
        instruction: Some(String::new()),
        event_handlers: Some(vec![serde_json::json!({
            "event_pattern": "*",
            "handler": {
                "type": "static",
                "actions": [{"type": "send_pop3_greeting", "message": "POP3S ready"}]
            }
        })]),
        startup_params: Some(serde_json::json!({
            "tls_enabled": true,
            "cert_path": cert.to_string_lossy(),
            "key_path": key.to_string_lossy(),
            "first_byte_timeout_secs": 3,
        })),
        ..Default::default()
    }
    .create(&state, tx)
    .await
    .expect("create pop3s server");
    let mut port = 0;
    for _ in 0..300 {
        if let Some(addr) = state.get_server(id).await.and_then(|s| s.local_addr) {
            port = addr.port();
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert_ne!(port, 0, "POP3S server never bound a port");

    // Under the bound: the ClientHello comes 1s in, and the greeting arrives inside TLS.
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    let ip = ServerName::IpAddress(std::net::IpAddr::from([127, 0, 0, 1]).into());
    let tls = tokio::time::timeout(Duration::from_secs(15), connector.connect(ip, tcp))
        .await
        .expect("no TLS handshake within 15s")
        .expect("a handshake started 1s in, inside a 3s bound, failed");
    let mut tls = BufReader::new(tls);
    let mut greeting = String::new();
    tokio::time::timeout(Duration::from_secs(15), tls.read_line(&mut greeting))
        .await
        .expect("no greeting within 15s of the handshake")
        .unwrap();
    assert_eq!(greeting, "+OK POP3S ready\r\n");

    // Over it: no ClientHello at all.
    let mut silent = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let started = Instant::now();
    let mut rest = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(15), silent.read_to_end(&mut rest)).await;
    let waited = started.elapsed();
    assert!(
        read.is_ok(),
        "a peer that never started a TLS handshake was never closed"
    );
    assert!(
        rest.is_empty(),
        "the server wrote {rest:?} without a TLS session"
    );
    assert!(
        waited >= Duration::from_millis(2500) && waited < Duration::from_secs(10),
        "closed after {waited:?}; first_byte_timeout_secs is 3"
    );
}

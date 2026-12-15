//! SMTPS's TLS handshake deadline (`src/server/smtp/mod.rs::TLS_HANDSHAKE_TIMEOUT`, 60s,
//! overridden here to 3s with `tls_handshake_timeout_secs`), from both sides.
//!
//! | Under it | Over it |
//! |---|---|
//! | a ClientHello 1s after connecting: TLS session, `220` greeting inside it | no ClientHello: closed at ~3s, nothing written |
//!
//! The handshake runs before any SMTP line, so the 300-second `READ_TIMEOUT` never governs it:
//! without its own deadline a peer that connects to the TLS port and says nothing holds its
//! connection slot for as long as it keeps the socket open, and the over-side assertion sees
//! no close within 15s.
//!
//! The server is model-free (an empty instruction and a static greeting), and its certificate
//! is the one SMTPS generates, so the client trusts any certificate: what is under test is the
//! deadline, not the chain. Loopback only.

use std::sync::Arc;
use std::time::{Duration, Instant};

use netget::cli::management::ServerForm;
use netget::state::app_state::AppState;
use rustls::pki_types::ServerName;
use rustls::ClientConfig;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_rustls::TlsConnector;

#[derive(Debug)]
struct AnyCertificate;

impl rustls::client::danger::ServerCertVerifier for AnyCertificate {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

async fn start(state: &AppState) -> u16 {
    let (tx, _rx) = mpsc::unbounded_channel();
    let id = ServerForm {
        protocol: "smtp".to_string(),
        port: Some(0),
        host: Some("127.0.0.1".to_string()),
        // An empty instruction really is model-free; `None` is replaced by a default one.
        instruction: Some(String::new()),
        event_handlers: Some(vec![serde_json::json!({
            "event_pattern": "*",
            "handler": {
                "type": "static",
                "actions": [{"type": "send_smtp_greeting", "hostname": "tls.test.invalid"}]
            }
        })]),
        startup_params: Some(serde_json::json!({
            "enable_tls": true,
            "tls_handshake_timeout_secs": 3,
        })),
        ..Default::default()
    }
    .create(state, tx)
    .await
    .expect("create smtps server");
    for _ in 0..300 {
        if let Some(addr) = state.get_server(id).await.and_then(|s| s.local_addr) {
            return addr.port();
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    panic!("SMTPS server never bound a port");
}

#[tokio::test]
async fn an_smtps_handshake_must_complete_within_its_deadline() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let state = AppState::new_with_options(false, "http://127.0.0.1:1".to_string());
    state
        .set_llm_client(netget::llm::OllamaClient::new(
            "http://127.0.0.1:1".to_string(),
        ))
        .await;
    let port = start(&state).await;
    let connector = TlsConnector::from(Arc::new(
        ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AnyCertificate))
            .with_no_client_auth(),
    ));

    // Under the bound: the ClientHello comes 1s in, and the greeting arrives inside TLS.
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    let tls = tokio::time::timeout(
        Duration::from_secs(15),
        connector.connect(ServerName::try_from("localhost").unwrap(), tcp),
    )
    .await
    .expect("no TLS handshake within 15s")
    .expect("a handshake started 1s in, inside a 3s deadline, failed");
    let mut tls = BufReader::new(tls);
    let mut greeting = String::new();
    tokio::time::timeout(Duration::from_secs(15), tls.read_line(&mut greeting))
        .await
        .expect("no greeting within 15s of the handshake")
        .unwrap();
    assert!(
        greeting.starts_with("220 ") && greeting.ends_with("\r\n"),
        "{greeting:?}"
    );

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
        "closed after {waited:?}; tls_handshake_timeout_secs is 3"
    );
}

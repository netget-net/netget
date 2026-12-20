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
use netget::state::server::ConnectionStatus;
use netget::state::ServerId;
use rustls::pki_types::ServerName;
use rustls::ClientConfig;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

use super::connection_bounds_test::{new_state, MAX_CONNECTIONS};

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

async fn start(state: &AppState, handshake_timeout_secs: u64) -> (ServerId, u16) {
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
            "tls_handshake_timeout_secs": handshake_timeout_secs,
        })),
        ..Default::default()
    }
    .create(state, tx)
    .await
    .expect("create smtps server");
    for _ in 0..300 {
        if let Some(addr) = state.get_server(id).await.and_then(|s| s.local_addr) {
            return (id, addr.port());
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    panic!("SMTPS server never bound a port");
}

fn connector() -> TlsConnector {
    let _ = rustls::crypto::ring::default_provider().install_default();
    TlsConnector::from(Arc::new(
        ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AnyCertificate))
            .with_no_client_auth(),
    ))
}

#[tokio::test]
async fn an_smtps_handshake_must_complete_within_its_deadline() {
    let connector = connector();
    let state = new_state().await;
    let (_, port) = start(&state, 3).await;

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

#[tokio::test]
async fn smtps_closes_the_peer_over_its_connection_cap_and_returns_the_slot() {
    use tokio::time::{sleep, timeout};

    async fn admitted_peer(connector: &TlsConnector, port: u16) -> BufReader<TlsStream<TcpStream>> {
        let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let tls = connector
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .expect("an available slot admits a TLS handshake");
        let mut peer = BufReader::new(tls);
        let mut greeting = String::new();
        peer.read_line(&mut greeting).await.unwrap();
        assert!(
            greeting.starts_with("220 tls.test.invalid "),
            "{greeting:?}"
        );
        peer
    }

    async fn assert_cap_refusal(port: u16) {
        let mut peer = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let mut byte = [0];
        let count = timeout(Duration::from_secs(5), peer.read(&mut byte))
            .await
            .expect("the cap must close the socket before its handshake deadline")
            .expect("read the over-cap socket");
        assert_eq!(count, 0, "an over-cap SMTPS peer must get an empty close");
    }

    let connector = connector();
    let state = new_state().await;
    let (server_id, port) = start(&state, 60).await;
    let mut held = Vec::with_capacity(MAX_CONNECTIONS);
    timeout(Duration::from_secs(30), async {
        for _ in 0..MAX_CONNECTIONS {
            held.push(admitted_peer(&connector, port).await);
        }
    })
    .await
    .expect("all admitted peers must finish TLS and get a greeting");
    assert_cap_refusal(port).await;

    let released = held.pop().unwrap();
    let remote = released.get_ref().get_ref().0.local_addr().unwrap();
    drop(released);
    timeout(Duration::from_secs(5), async {
        loop {
            let closed = state
                .with_server(server_id, |server| {
                    server.connections.values().any(|connection| {
                        connection.remote_addr == remote
                            && connection.status == ConnectionStatus::Closed
                    })
                })
                .await;
            if closed == Some(true) {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the server must observe the admitted peer's close");
    let _replacement = timeout(Duration::from_secs(5), admitted_peer(&connector, port))
        .await
        .expect("a closed SMTPS connection must return its slot");
    assert_cap_refusal(port).await;

    state.remove_server(server_id).await;
}

#[tokio::test]
async fn configured_smtps_credentials_require_tls_and_both_paths() {
    let state = AppState::new_with_options(false, "http://127.0.0.1:1".into());
    let (tx, _rx) = mpsc::unbounded_channel();
    for (startup_params, reason) in [
        (
            serde_json::json!({"cert_path": "unused.pem", "key_path": "unused.key"}),
            "cert_path and key_path require enable_tls",
        ),
        (
            serde_json::json!({"enable_tls": true, "cert_path": "unused.pem"}),
            "Both cert_path and key_path must be provided together",
        ),
    ] {
        let err = ServerForm {
            protocol: "smtp".into(),
            host: Some("127.0.0.1".into()),
            port: Some(0),
            instruction: Some(String::new()),
            startup_params: Some(startup_params),
            ..Default::default()
        }
        .create(&state, tx.clone())
        .await
        .expect_err("an incomplete SMTPS configuration must fail");
        assert!(format!("{err:#}").contains(reason), "{err:#}");
        assert!(state.get_all_servers().await.is_empty());
    }
}

//! FTPS (RFC 4217) driven from a rustls client: `AUTH TLS` in place on the control
//! connection, `PBSZ`/`PROT` sequencing, TLS data connections, implicit FTPS (`implicit_tls`),
//! `CCC` (`allow_ccc`), and every handshake and shutdown bound from both sides.
//!
//! | Bound | Under it | Over it |
//! |---|---|---|
//! | control handshake after `234`, `idle_timeout_secs` (3) | the client starts it 1s in: TLS session, commands answered | it never does: closed at ~3s |
//! | data handshake, `data_connect_timeout_secs` (3) | the client completes it 1s in: the file crosses | TCP connects, no ClientHello: `425` at ~3s |
//! | implicit handshake, `first_byte_timeout_secs` (3) | the ClientHello comes 1s in: TLS session, greeting | none comes: closed at ~3s, nothing written |
//! | `CCC` shutdown, `idle_timeout_secs` (3) | the client's `close_notify` (or its next clear-text command) comes 1s in: the session goes on in clear text | neither comes: closed at ~3s |
//! | `CCC` shutdown, 64 KiB of records (`tls::MAX_BEFORE_CLOSE_NOTIFY`) | 4 KiB of application data, then `close_notify`: the session goes on | 80 KiB and no `close_notify`: closed long before `idle_timeout_secs` |
//! | `CCC` shutdown, one record's length (`tls::MAX_TLS_RECORD`, 18432) | a header declaring 18432 bytes: waited for | 18433: closed at once |
//! | `require_tls` | off: `USER` and a clear transfer are served | on: `530` before `AUTH TLS`, `521` before `PROT P`, `534` to `CCC` |
//! | `allow_ccc` | on: `CCC` is `200` and the control connection is clear | off (the default): `534`, and the session stays TLS |
//! | a login before `CCC` | after the handler's `230`: `CCC` is `200` | before it: `530`, and the session stays TLS |
//!
//! In-process server, mocked model. Loopback only.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::helpers::mock_builder::MockLlmBuilder;
use crate::helpers::mock_ollama::MockOllamaServer;
use netget::cli::management::ServerForm;
use netget::state::app_state::AppState;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_rustls::TlsConnector;

const NOTES: &str = "first line\nsecond line\n";

fn mock_rules() -> MockLlmBuilder {
    MockLlmBuilder::new()
        .on_event("ftp_command")
        .and_event_data_contains("command", "CONNECTION_ESTABLISHED")
        .respond_with_actions(
            json!([{"type": "send_ftp_response", "code": 220, "message": "ready"}]),
        )
        .expect_at_least(1)
        .and()
        .on_event("ftp_command")
        .and_event_data_contains("command", "USER")
        .respond_with_actions(json!([{"type": "send_ftp_response", "code": 230, "message": "in"}]))
        .expect_at_least(0)
        .and()
        .on_event("ftp_command")
        .and_event_data_contains("command", "RETR notes.txt")
        .respond_with_actions(json!([{"type": "send_ftp_data", "data": NOTES}]))
        .expect_at_least(0)
        .and()
        .on_event("ftp_command")
        .and_event_data_contains("command", "STOR")
        .respond_with_actions_from_event(|e| {
            json!([{
                "type": "send_ftp_response",
                "code": 226,
                "message": format!(
                    "got {} (tls={})",
                    e["upload_text"].as_str().unwrap_or("-"),
                    e["tls"]
                )
            }])
        })
        .expect_at_least(0)
        .and()
        // SYST says back the event's `tls` field, so the client reads what the handler saw.
        .on_event("ftp_command")
        .and_event_data_contains("command", "SYST")
        .respond_with_actions_from_event(|e| {
            json!([{
                "type": "send_ftp_response",
                "code": 215,
                "message": format!("UNIX Type: L8 (tls={})", e["tls"])
            }])
        })
        .expect_at_least(0)
        .and()
        .on_event("ftp_command")
        .and_event_data_contains("command", "FEAT")
        .respond_with_actions(json!([{
            "type": "send_ftp_multiline", "code": 211, "lines": ["Features:", " AUTH TLS", "End"]
        }]))
        .expect_at_least(0)
        .and()
        .on_event("ftp_command")
        .and_event_data_contains("command", "NOOP")
        .respond_with_actions(json!([{"type": "send_ftp_response", "code": 200, "message": "ok"}]))
        .expect_at_least(0)
        .and()
        .on_event("ftp_command")
        .and_event_data_contains("command", "PWD")
        .respond_with_actions_from_event(|e| {
            json!([{
                "type": "send_ftp_response",
                "code": 257,
                "message": format!("\"/\" (tls={})", e["tls"])
            }])
        })
        .expect_at_least(0)
        .and()
        .on_event("ftp_command")
        .and_event_data_contains("command", "HELP")
        .respond_with_actions(
            json!([{"type": "send_ftp_response", "code": 214, "message": "help"}]),
        )
        .expect_at_least(0)
        .and()
}

struct Certs {
    _dir: tempfile::TempDir,
    params: serde_json::Value,
    connector: TlsConnector,
}

/// A certificate for 127.0.0.1, handed to the server as `cert_path`/`key_path` and trusted by
/// the client as its only root.
fn certs() -> Certs {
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
    let config = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    Certs {
        params: json!({
            "cert_path": cert.to_string_lossy(),
            "key_path": key.to_string_lossy(),
        }),
        connector: TlsConnector::from(Arc::new(config)),
        _dir: dir,
    }
}

struct Ftp {
    _mock: MockOllamaServer,
    _state: AppState,
    port: u16,
}

async fn start(startup_params: serde_json::Value) -> Ftp {
    let mock = MockOllamaServer::start(mock_rules().build())
        .await
        .expect("mock ollama");
    let state = AppState::new_with_options(false, mock.base_url());
    state
        .set_llm_client(netget::llm::OllamaClient::new(mock.base_url()))
        .await;
    let (tx, _rx) = mpsc::unbounded_channel();
    let id = ServerForm {
        protocol: "ftp".to_string(),
        port: Some(0),
        host: Some("127.0.0.1".to_string()),
        instruction: Some("Serve notes.txt over FTPS.".to_string()),
        startup_params: Some(startup_params),
        ..Default::default()
    }
    .create(&state, tx)
    .await
    .expect("create ftp server");
    let mut port = 0;
    for _ in 0..300 {
        if let Some(addr) = state.get_server(id).await.and_then(|s| s.local_addr) {
            port = addr.port();
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert_ne!(port, 0, "server never bound");
    Ftp {
        _mock: mock,
        _state: state,
        port,
    }
}

/// One reply line from `reader`.
async fn line<R: AsyncRead + Unpin>(reader: &mut BufReader<R>) -> String {
    let mut line = String::new();
    let n = tokio::time::timeout(Duration::from_secs(15), reader.read_line(&mut line))
        .await
        .expect("no reply within 15s")
        .unwrap();
    assert!(n > 0, "control connection closed");
    assert!(line.ends_with("\r\n"), "{line:?}");
    line.trim_end().to_string()
}

async fn send<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut BufReader<S>,
    command: &str,
) -> String {
    stream
        .get_mut()
        .write_all(format!("{command}\r\n").as_bytes())
        .await
        .unwrap();
    line(stream).await
}

fn ip() -> ServerName<'static> {
    ServerName::IpAddress(std::net::IpAddr::from([127, 0, 0, 1]).into())
}

/// Connect, read the greeting, and send `AUTH TLS`: the plain stream positioned for the
/// handshake.
async fn auth(port: u16) -> TcpStream {
    let mut plain = BufReader::new(TcpStream::connect(("127.0.0.1", port)).await.unwrap());
    assert!(line(&mut plain).await.starts_with("220"));
    assert_eq!(
        send(&mut plain, "AUTH TLS").await,
        "234 AUTH TLS successful; start the TLS handshake"
    );
    assert!(
        plain.buffer().is_empty(),
        "the server wrote past its 234 in the clear"
    );
    plain.into_inner()
}

fn epsv_addr(reply: &str) -> SocketAddr {
    let port: u16 = reply
        .strip_prefix("229 Entering Extended Passive Mode (|||")
        .and_then(|rest| rest.strip_suffix("|)"))
        .unwrap_or_else(|| panic!("not a 229: {reply}"))
        .parse()
        .unwrap();
    SocketAddr::from(([127, 0, 0, 1], port))
}

/// The sequence the RFC requires, and what is refused out of it, all before any handler.
#[tokio::test]
async fn auth_pbsz_prot_are_sequenced_by_the_server() {
    let c = certs();
    let ftp = start(c.params.clone()).await;
    let mut plain = BufReader::new(TcpStream::connect(("127.0.0.1", ftp.port)).await.unwrap());
    assert!(line(&mut plain).await.starts_with("220"));
    assert_eq!(
        send(&mut plain, "PBSZ 0").await,
        "503 PBSZ needs AUTH TLS first"
    );
    assert_eq!(
        send(&mut plain, "PROT P").await,
        "503 PROT needs AUTH TLS first"
    );
    assert_eq!(
        send(&mut plain, "AUTH KERBEROS_V4").await,
        "504 AUTH mechanism not supported; use AUTH TLS"
    );
    // AUTH SSL is what curl sends first; it is the same thing.
    assert!(send(&mut plain, "AUTH SSL").await.starts_with("234 "));
    let tls = c.connector.connect(ip(), plain.into_inner()).await.unwrap();
    let mut tls = BufReader::new(tls);
    assert_eq!(send(&mut tls, "PROT P").await, "503 PROT needs PBSZ first");
    assert_eq!(send(&mut tls, "PBSZ 0").await, "200 PBSZ=0");
    assert!(send(&mut tls, "PROT S").await.starts_with("536 "));
    assert_eq!(
        send(&mut tls, "PROT C").await,
        "200 Protection level set to C"
    );
    assert_eq!(
        send(&mut tls, "AUTH TLS").await,
        "503 The control connection is already TLS"
    );
    // The handler answers over TLS like anywhere else.
    assert_eq!(send(&mut tls, "USER alice").await, "230 in");

    // PROT C: the data connection stays clear text under a TLS control connection.
    let data = epsv_addr(&send(&mut tls, "EPSV").await);
    let mut conn = TcpStream::connect(data).await.unwrap();
    assert!(send(&mut tls, "RETR notes.txt").await.starts_with("150 "));
    let mut got = Vec::new();
    conn.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"first line\r\nsecond line\r\n");
    assert_eq!(line(&mut tls).await, "226 Transfer complete");
}

/// The control handshake bound, both sides: a ClientHello 1s after the `234` makes a TLS
/// session; none closes the connection at `idle_timeout_secs`.
#[tokio::test]
async fn control_handshake_must_start_within_the_idle_bound() {
    let c = certs();
    let mut params = c.params.clone();
    params["idle_timeout_secs"] = json!(3);
    let ftp = start(params).await;

    let plain = auth(ftp.port).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    let mut tls = BufReader::new(c.connector.connect(ip(), plain).await.unwrap());
    assert_eq!(send(&mut tls, "USER alice").await, "230 in");

    let mut plain = auth(ftp.port).await;
    let started = Instant::now();
    let mut rest = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(15), plain.read_to_end(&mut rest)).await;
    let waited = started.elapsed();
    assert!(read.is_ok(), "the connection was never closed");
    assert!(rest.is_empty(), "the server wrote {rest:?} after its 234");
    assert!(
        waited >= Duration::from_millis(2500) && waited < Duration::from_secs(10),
        "closed after {waited:?}; idle_timeout_secs is 3"
    );
}

/// `PROT P` downloads and uploads over TLS data connections, byte-exact, `ABOR` over TLS; and
/// the data handshake bound, both sides.
#[tokio::test]
async fn prot_p_data_connections_are_tls_and_bounded() {
    let c = certs();
    let mut params = c.params.clone();
    params["data_connect_timeout_secs"] = json!(3);
    let ftp = start(params).await;
    let mut tls = BufReader::new(
        c.connector
            .connect(ip(), auth(ftp.port).await)
            .await
            .unwrap(),
    );
    assert_eq!(send(&mut tls, "PBSZ 0").await, "200 PBSZ=0");
    assert_eq!(
        send(&mut tls, "PROT P").await,
        "200 Protection level set to P"
    );
    assert_eq!(send(&mut tls, "TYPE I").await, "200 Type set to I");

    // Download, the handshake 1s into the 3s window.
    let data = epsv_addr(&send(&mut tls, "EPSV").await);
    let tcp = TcpStream::connect(data).await.unwrap();
    assert!(send(&mut tls, "RETR notes.txt").await.starts_with("150 "));
    tokio::time::sleep(Duration::from_secs(1)).await;
    let mut conn = c.connector.connect(ip(), tcp).await.unwrap();
    let mut got = Vec::new();
    conn.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, NOTES.as_bytes());
    assert_eq!(line(&mut tls).await, "226 Transfer complete");

    // Upload, ended with close_notify.
    let data = epsv_addr(&send(&mut tls, "EPSV").await);
    let tcp = TcpStream::connect(data).await.unwrap();
    assert!(send(&mut tls, "STOR up.txt").await.starts_with("150 "));
    let mut conn = c.connector.connect(ip(), tcp).await.unwrap();
    conn.write_all(b"over tls").await.unwrap();
    conn.shutdown().await.unwrap();
    assert_eq!(
        line(&mut tls).await,
        "226 got over tls (tls=true)",
        "a transfer's event must say the control connection is TLS"
    );

    // ABOR on the TLS control connection ends a TLS upload: 426, then 226.
    let data = epsv_addr(&send(&mut tls, "EPSV").await);
    let tcp = TcpStream::connect(data).await.unwrap();
    assert!(send(&mut tls, "STOR aborted.txt").await.starts_with("150 "));
    let mut conn = c.connector.connect(ip(), tcp).await.unwrap();
    conn.write_all(b"part").await.unwrap();
    conn.flush().await.unwrap();
    assert_eq!(
        send(&mut tls, "ABOR").await,
        "426 Connection closed; transfer aborted"
    );
    assert_eq!(line(&mut tls).await, "226 Abort successful");
    drop(conn);

    // TCP connects and never says hello: 425 at the connect bound, not a clear-text file.
    let data = epsv_addr(&send(&mut tls, "EPSV").await);
    let mut tcp = TcpStream::connect(data).await.unwrap();
    let started = Instant::now();
    assert!(send(&mut tls, "RETR notes.txt").await.starts_with("150 "));
    assert_eq!(line(&mut tls).await, "425 Can't open data connection");
    let waited = started.elapsed();
    assert!(
        waited >= Duration::from_millis(2500) && waited < Duration::from_secs(10),
        "425 after {waited:?}; data_connect_timeout_secs is 3"
    );
    let mut leaked = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), tcp.read_to_end(&mut leaked)).await;
    assert!(
        !String::from_utf8_lossy(&leaked).contains("first line"),
        "the file crossed in the clear under PROT P"
    );
}

/// With no `cert_path`/`key_path` the server generates a certificate and FTPS still works.
#[tokio::test]
async fn generated_certificate_serves_ftps() {
    #[derive(Debug)]
    struct AcceptAny(Arc<rustls::crypto::CryptoProvider>);
    impl rustls::client::danger::ServerCertVerifier for AcceptAny {
        fn verify_server_cert(
            &self,
            _: &rustls::pki_types::CertificateDer<'_>,
            _: &[rustls::pki_types::CertificateDer<'_>],
            _: &ServerName<'_>,
            _: &[u8],
            _: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &rustls::pki_types::CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls12_signature(
                message,
                cert,
                dss,
                &self.0.signature_verification_algorithms,
            )
        }
        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &rustls::pki_types::CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls13_signature(
                message,
                cert,
                dss,
                &self.0.signature_verification_algorithms,
            )
        }
        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            self.0.signature_verification_algorithms.supported_schemes()
        }
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny(provider)))
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(config));

    let ftp = start(json!({})).await;
    let mut tls = BufReader::new(connector.connect(ip(), auth(ftp.port).await).await.unwrap());
    assert_eq!(send(&mut tls, "USER alice").await, "230 in");
}

/// `require_tls`, both sides. On: before `AUTH TLS` only AUTH, FEAT, SYST, QUIT, HELP and NOOP
/// are answered, the rest is `530` and never reaches the handler; after it, a transfer without
/// `PROT P` is `521`; with `PROT P` the file crosses. Off: the same commands are served in the
/// clear. Every event says whether the control connection is TLS.
#[tokio::test]
async fn require_tls_refuses_clear_text_until_auth_and_prot_p() {
    let c = certs();
    let mut params = c.params.clone();
    params["require_tls"] = json!(true);
    let ftp = start(params).await;

    let mut plain = BufReader::new(TcpStream::connect(("127.0.0.1", ftp.port)).await.unwrap());
    assert!(line(&mut plain).await.starts_with("220"));
    for refused in [
        "USER alice",
        "PASS secret",
        "PWD",
        "EPSV",
        "TYPE I",
        "RETR notes.txt",
        "ABOR",
    ] {
        assert_eq!(
            send(&mut plain, refused).await,
            "530 This server requires TLS: send AUTH TLS first",
            "{refused} was not refused before AUTH TLS"
        );
    }
    assert_eq!(
        send(&mut plain, "SYST").await,
        "215 UNIX Type: L8 (tls=false)",
        "SYST is allowed before AUTH TLS, and its event says the connection is clear"
    );
    assert_eq!(send(&mut plain, "NOOP").await, "200 ok");
    assert_eq!(send(&mut plain, "HELP").await, "214 help");
    assert_eq!(send(&mut plain, "FEAT").await, "211-Features:");
    assert_eq!(line(&mut plain).await, "211- AUTH TLS");
    assert_eq!(line(&mut plain).await, "211 End");

    assert!(send(&mut plain, "AUTH TLS").await.starts_with("234 "));
    let mut tls = BufReader::new(c.connector.connect(ip(), plain.into_inner()).await.unwrap());
    assert_eq!(send(&mut tls, "USER alice").await, "230 in");
    assert_eq!(send(&mut tls, "SYST").await, "215 UNIX Type: L8 (tls=true)");

    // A transfer before PROT P: refused, its channel left for the next one.
    let data = epsv_addr(&send(&mut tls, "EPSV").await);
    assert_eq!(
        send(&mut tls, "RETR notes.txt").await,
        "521 Data connections must be protected: send PBSZ 0 and PROT P"
    );
    assert_eq!(send(&mut tls, "PBSZ 0").await, "200 PBSZ=0");
    assert_eq!(
        send(&mut tls, "PROT C").await,
        "200 Protection level set to C"
    );
    assert!(send(&mut tls, "LIST").await.starts_with("521 "));
    assert_eq!(
        send(&mut tls, "PROT P").await,
        "200 Protection level set to P"
    );
    let tcp = TcpStream::connect(data).await.unwrap();
    assert!(send(&mut tls, "RETR notes.txt").await.starts_with("150 "));
    let mut conn = c.connector.connect(ip(), tcp).await.unwrap();
    let mut got = Vec::new();
    conn.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"first line\r\nsecond line\r\n");
    assert_eq!(line(&mut tls).await, "226 Transfer complete");

    // Off (the default): the same commands are served in the clear.
    let ftp = start(c.params.clone()).await;
    let mut plain = BufReader::new(TcpStream::connect(("127.0.0.1", ftp.port)).await.unwrap());
    assert!(line(&mut plain).await.starts_with("220"));
    assert_eq!(send(&mut plain, "USER alice").await, "230 in");
    assert_eq!(
        send(&mut plain, "SYST").await,
        "215 UNIX Type: L8 (tls=false)"
    );
    let data = epsv_addr(&send(&mut plain, "EPSV").await);
    let mut conn = TcpStream::connect(data).await.unwrap();
    assert!(send(&mut plain, "RETR notes.txt").await.starts_with("150 "));
    let mut got = Vec::new();
    conn.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"first line\r\nsecond line\r\n");
    assert_eq!(line(&mut plain).await, "226 Transfer complete");
}

type ClientTls = tokio_rustls::client::TlsStream<TcpStream>;

/// Download `notes.txt` over a TLS data connection, through the control connection `control`.
async fn retr_over_tls<S: AsyncRead + AsyncWrite + Unpin>(
    control: &mut BufReader<S>,
    connector: &TlsConnector,
) {
    let data = epsv_addr(&send(control, "EPSV").await);
    let tcp = TcpStream::connect(data).await.unwrap();
    assert!(send(control, "RETR notes.txt").await.starts_with("150 "));
    let mut conn = connector.connect(ip(), tcp).await.unwrap();
    let mut got = Vec::new();
    conn.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"first line\r\nsecond line\r\n");
    assert_eq!(line(control).await, "226 Transfer complete");
}

/// Implicit FTPS: TLS from the first byte, the greeting and every command inside it, data
/// connections protected before any `PROT`, `AUTH` refused as the session is already TLS, and
/// a clear-text peer answered with nothing at all.
#[tokio::test]
async fn implicit_tls_is_tls_from_the_first_byte() {
    let c = certs();
    let mut params = c.params.clone();
    params["implicit_tls"] = json!(true);
    let ftp = start(params).await;

    let tcp = TcpStream::connect(("127.0.0.1", ftp.port)).await.unwrap();
    let mut tls = BufReader::new(c.connector.connect(ip(), tcp).await.unwrap());
    assert_eq!(line(&mut tls).await, "220 ready");
    assert_eq!(send(&mut tls, "SYST").await, "215 UNIX Type: L8 (tls=true)");
    assert_eq!(
        send(&mut tls, "AUTH TLS").await,
        "503 The control connection is already TLS"
    );
    assert_eq!(send(&mut tls, "USER alice").await, "230 in");
    // No PBSZ, no PROT: the data connection is TLS already.
    retr_over_tls(&mut tls, &c.connector).await;
    // PBSZ and PROT are still answered; PROT C makes the next data connection clear.
    assert_eq!(send(&mut tls, "PBSZ 0").await, "200 PBSZ=0");
    assert_eq!(
        send(&mut tls, "PROT C").await,
        "200 Protection level set to C"
    );
    let data = epsv_addr(&send(&mut tls, "EPSV").await);
    let mut conn = TcpStream::connect(data).await.unwrap();
    assert!(send(&mut tls, "RETR notes.txt").await.starts_with("150 "));
    let mut got = Vec::new();
    conn.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"first line\r\nsecond line\r\n");
    assert_eq!(line(&mut tls).await, "226 Transfer complete");
    assert_eq!(
        send(&mut tls, "PROT P").await,
        "200 Protection level set to P"
    );
    retr_over_tls(&mut tls, &c.connector).await;

    // A clear-text client gets no greeting: the server is waiting for a ClientHello, and the
    // bytes it got are not one.
    let mut plain = TcpStream::connect(("127.0.0.1", ftp.port)).await.unwrap();
    plain.write_all(b"USER alice\r\n").await.unwrap();
    let mut rest = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(15), plain.read_to_end(&mut rest)).await;
    assert!(read.is_ok(), "a clear-text peer was never closed");
    let rest = String::from_utf8_lossy(&rest);
    assert!(
        !rest.contains("220") && !rest.contains("230"),
        "an implicit-TLS server answered in the clear: {rest:?}"
    );
}

/// The implicit handshake bound, both sides: a ClientHello 1s in makes a session; none closes
/// the connection at `first_byte_timeout_secs`, with nothing written.
#[tokio::test]
async fn implicit_handshake_must_start_within_the_first_byte_bound() {
    let c = certs();
    let mut params = c.params.clone();
    params["implicit_tls"] = json!(true);
    params["first_byte_timeout_secs"] = json!(3);
    let ftp = start(params).await;

    let tcp = TcpStream::connect(("127.0.0.1", ftp.port)).await.unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    let mut tls = BufReader::new(c.connector.connect(ip(), tcp).await.unwrap());
    assert_eq!(line(&mut tls).await, "220 ready");
    assert_eq!(send(&mut tls, "USER alice").await, "230 in");

    let mut silent = TcpStream::connect(("127.0.0.1", ftp.port)).await.unwrap();
    let started = Instant::now();
    let mut rest = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(15), silent.read_to_end(&mut rest)).await;
    let waited = started.elapsed();
    assert!(read.is_ok(), "the silent connection was never closed");
    assert!(
        rest.is_empty(),
        "the server wrote {rest:?} before a handshake"
    );
    assert!(
        waited >= Duration::from_millis(2500) && waited < Duration::from_secs(10),
        "closed after {waited:?}; first_byte_timeout_secs is 3"
    );
}

/// The client's half of `CCC`, once it has read the `200`: take the server's `close_notify`,
/// send its own unless `reply` is false (what curl's default passive mode does), and go on
/// with the bare socket.
async fn clear(tls: BufReader<ClientTls>, reply: bool) -> TcpStream {
    assert!(
        tls.buffer().is_empty(),
        "the server wrote past its 200 inside TLS"
    );
    let (mut tcp, mut conn) = tls.into_inner().into_inner();
    loop {
        let state = conn
            .process_new_packets()
            .expect("the server's TLS records after its 200");
        if state.peer_has_closed() {
            break;
        }
        let mut chunk = [0u8; 4096];
        let n = tokio::time::timeout(Duration::from_secs(15), tcp.read(&mut chunk))
            .await
            .expect("no close_notify within 15s of the 200")
            .unwrap();
        assert!(
            n > 0,
            "the server closed the socket instead of clearing TLS"
        );
        let mut bytes = &chunk[..n];
        while !bytes.is_empty() {
            conn.read_tls(&mut bytes).unwrap();
        }
    }
    if reply {
        conn.send_close_notify();
        let mut alert = Vec::new();
        while conn.wants_write() {
            conn.write_tls(&mut alert).unwrap();
        }
        tcp.write_all(&alert).await.unwrap();
    }
    tcp
}

/// Explicit FTPS, then `PBSZ 0` and `PROT P`, then `CCC`: the session after the `200`, and
/// the TLS shutdown done by both ends or by the server's alone.
async fn ccc_session(c: &Certs, port: u16, reply: bool) -> BufReader<TcpStream> {
    let mut tls = BufReader::new(c.connector.connect(ip(), auth(port).await).await.unwrap());
    assert_eq!(send(&mut tls, "USER alice").await, "230 in");
    assert_eq!(send(&mut tls, "PBSZ 0").await, "200 PBSZ=0");
    assert_eq!(
        send(&mut tls, "PROT P").await,
        "200 Protection level set to P"
    );
    assert_eq!(
        send(&mut tls, "CCC").await,
        "200 CCC: the control connection continues in clear text"
    );
    BufReader::new(clear(tls, reply).await)
}

/// `CCC` with `allow_ccc`: the control connection is clear text after it, in both shutdown
/// styles, while the data connections stay protected; `PBSZ`, `PROT` and `AUTH` are refused
/// afterwards, and each event says the control connection is no longer TLS.
#[tokio::test]
async fn ccc_clears_the_control_connection_and_keeps_data_protected() {
    let c = certs();
    let mut params = c.params.clone();
    params["allow_ccc"] = json!(true);
    let ftp = start(params).await;

    for reply in [true, false] {
        let mut plain = ccc_session(&c, ftp.port, reply).await;
        assert_eq!(
            send(&mut plain, "SYST").await,
            "215 UNIX Type: L8 (tls=false)",
            "after CCC (client close_notify: {reply}) the command must arrive in clear text"
        );
        assert_eq!(
            send(&mut plain, "PBSZ 0").await,
            "503 PBSZ is not accepted after CCC; data protection stays as PROT set it"
        );
        assert_eq!(
            send(&mut plain, "PROT C").await,
            "503 PROT is not accepted after CCC; data protection stays as PROT set it"
        );
        assert_eq!(
            send(&mut plain, "AUTH TLS").await,
            "534 AUTH is not accepted after CCC"
        );
        assert_eq!(
            send(&mut plain, "CCC").await,
            "533 CCC needs a TLS control connection"
        );
        // PROT P still holds: the file crosses only over TLS.
        retr_over_tls(&mut plain, &c.connector).await;
        assert_eq!(send(&mut plain, "PWD").await, "257 \"/\" (tls=false)");
    }
}

/// `CCC` refused: `533` on a clear control connection; `534` by default (`allow_ccc` off),
/// after which the session goes on inside TLS; and `534` with `require_tls` even with
/// `allow_ccc` on. Also on an implicit-TLS connection, which `CCC` clears like an explicit one.
#[tokio::test]
async fn ccc_is_refused_unless_allowed_and_tls_is_not_required() {
    let c = certs();
    let ftp = start(c.params.clone()).await;
    let mut plain = BufReader::new(TcpStream::connect(("127.0.0.1", ftp.port)).await.unwrap());
    assert!(line(&mut plain).await.starts_with("220"));
    assert_eq!(
        send(&mut plain, "CCC").await,
        "533 CCC needs a TLS control connection"
    );
    assert!(send(&mut plain, "AUTH TLS").await.starts_with("234 "));
    let mut tls = BufReader::new(c.connector.connect(ip(), plain.into_inner()).await.unwrap());
    assert_eq!(
        send(&mut tls, "CCC").await,
        "534 Request denied for policy reason: CCC is not allowed on this server"
    );
    assert_eq!(send(&mut tls, "SYST").await, "215 UNIX Type: L8 (tls=true)");

    let mut params = c.params.clone();
    params["allow_ccc"] = json!(true);
    params["require_tls"] = json!(true);
    let ftp = start(params).await;
    let mut tls = BufReader::new(
        c.connector
            .connect(ip(), auth(ftp.port).await)
            .await
            .unwrap(),
    );
    assert_eq!(
        send(&mut tls, "CCC").await,
        "534 Request denied for policy reason: this server requires TLS on the control \
         connection"
    );
    assert_eq!(send(&mut tls, "SYST").await, "215 UNIX Type: L8 (tls=true)");

    let mut params = c.params.clone();
    params["allow_ccc"] = json!(true);
    params["implicit_tls"] = json!(true);
    let ftp = start(params).await;
    let tcp = TcpStream::connect(("127.0.0.1", ftp.port)).await.unwrap();
    let mut tls = BufReader::new(c.connector.connect(ip(), tcp).await.unwrap());
    assert_eq!(line(&mut tls).await, "220 ready");
    assert_eq!(send(&mut tls, "USER alice").await, "230 in");
    assert!(send(&mut tls, "CCC").await.starts_with("200 "));
    let mut plain = BufReader::new(clear(tls, true).await);
    assert_eq!(
        send(&mut plain, "SYST").await,
        "215 UNIX Type: L8 (tls=false)"
    );
    // Implicit mode started the data connections protected, and CCC does not change that.
    retr_over_tls(&mut plain, &c.connector).await;
}

/// `CCC` waits for a login (RFC 4217 §15.3): before the handler has answered one with `230`,
/// `530` and the session stays TLS; after it, `200`.
#[tokio::test]
async fn ccc_is_refused_before_a_login() {
    let c = certs();
    let mut params = c.params.clone();
    params["allow_ccc"] = json!(true);
    let ftp = start(params).await;
    let mut tls = BufReader::new(
        c.connector
            .connect(ip(), auth(ftp.port).await)
            .await
            .unwrap(),
    );
    assert_eq!(
        send(&mut tls, "CCC").await,
        "530 Please login with USER and PASS before CCC"
    );
    assert_eq!(send(&mut tls, "SYST").await, "215 UNIX Type: L8 (tls=true)");
    assert_eq!(send(&mut tls, "USER alice").await, "230 in");
    assert!(send(&mut tls, "CCC").await.starts_with("200 "));
    let mut plain = BufReader::new(clear(tls, true).await);
    assert_eq!(
        send(&mut plain, "SYST").await,
        "215 UNIX Type: L8 (tls=false)"
    );
}

/// The `CCC` shutdown bound, both sides: a `close_notify` 1s after the `200` keeps the session;
/// neither a `close_notify` nor a command closes the connection at `idle_timeout_secs`.
#[tokio::test]
async fn ccc_shutdown_must_complete_within_the_idle_bound() {
    let c = certs();
    let mut params = c.params.clone();
    params["allow_ccc"] = json!(true);
    params["idle_timeout_secs"] = json!(3);
    let ftp = start(params).await;

    let mut tls = BufReader::new(
        c.connector
            .connect(ip(), auth(ftp.port).await)
            .await
            .unwrap(),
    );
    assert_eq!(send(&mut tls, "USER alice").await, "230 in");
    assert!(send(&mut tls, "CCC").await.starts_with("200 "));
    let (mut tcp, mut conn) = tls.into_inner().into_inner();
    tokio::time::sleep(Duration::from_secs(1)).await;
    conn.send_close_notify();
    let mut alert = Vec::new();
    while conn.wants_write() {
        conn.write_tls(&mut alert).unwrap();
    }
    tcp.write_all(&alert).await.unwrap();
    // The server's own close_notify may still be unread in this socket, ahead of the reply.
    tcp.write_all(b"SYST\r\n").await.unwrap();
    let mut reply = Vec::new();
    tokio::time::timeout(Duration::from_secs(15), async {
        while !(reply.ends_with(b"\r\n") && reply.windows(4).any(|w| w == b"215 ")) {
            let mut byte = [0u8; 1];
            assert_eq!(tcp.read(&mut byte).await.unwrap(), 1, "closed");
            reply.push(byte[0]);
        }
    })
    .await
    .expect("no reply to SYST after CCC");
    assert!(
        reply.ends_with(b"215 UNIX Type: L8 (tls=false)\r\n"),
        "{:?}",
        String::from_utf8_lossy(&reply)
    );

    let mut tls = BufReader::new(
        c.connector
            .connect(ip(), auth(ftp.port).await)
            .await
            .unwrap(),
    );
    assert_eq!(send(&mut tls, "USER alice").await, "230 in");
    assert!(send(&mut tls, "CCC").await.starts_with("200 "));
    let started = Instant::now();
    let (mut tcp, _conn) = tls.into_inner().into_inner();
    let mut rest = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(15), tcp.read_to_end(&mut rest)).await;
    let waited = started.elapsed();
    assert!(read.is_ok(), "the connection was never closed");
    assert!(
        waited >= Duration::from_millis(2500) && waited < Duration::from_secs(10),
        "closed after {waited:?}; idle_timeout_secs is 3"
    );
}

/// The byte bound on `CCC`'s shutdown, both sides: a client that sends a few records of
/// application data before its `close_notify` keeps the session (the data is discarded), and
/// one that sends more than 64 KiB of records and no `close_notify` is closed long before
/// `idle_timeout_secs`.
#[tokio::test]
async fn ccc_shutdown_reads_at_most_64_kib_of_records() {
    let c = certs();
    let mut params = c.params.clone();
    params["allow_ccc"] = json!(true);
    params["idle_timeout_secs"] = json!(60);
    let ftp = start(params).await;

    // Under the bound: 4 KiB of application data, then the close_notify and a clear command.
    let mut tls = BufReader::new(
        c.connector
            .connect(ip(), auth(ftp.port).await)
            .await
            .unwrap(),
    );
    assert_eq!(send(&mut tls, "USER alice").await, "230 in");
    assert!(send(&mut tls, "CCC").await.starts_with("200 "));
    let (mut tcp, mut conn) = tls.into_inner().into_inner();
    std::io::Write::write_all(&mut conn.writer(), &[b'x'; 4096]).unwrap();
    conn.send_close_notify();
    let mut records = Vec::new();
    while conn.wants_write() {
        conn.write_tls(&mut records).unwrap();
    }
    tcp.write_all(&records).await.unwrap();
    tcp.write_all(b"SYST\r\n").await.unwrap();
    let mut reply = Vec::new();
    tokio::time::timeout(Duration::from_secs(15), async {
        while !(reply.ends_with(b"\r\n") && reply.windows(4).any(|w| w == b"215 ")) {
            let mut byte = [0u8; 1];
            assert_eq!(tcp.read(&mut byte).await.unwrap(), 1, "closed");
            reply.push(byte[0]);
        }
    })
    .await
    .expect("no reply to SYST after CCC");
    assert!(
        reply.ends_with(b"215 UNIX Type: L8 (tls=false)\r\n"),
        "{:?}",
        String::from_utf8_lossy(&reply)
    );

    // Over it: 80 KiB of application data and no close_notify.
    let mut tls = BufReader::new(
        c.connector
            .connect(ip(), auth(ftp.port).await)
            .await
            .unwrap(),
    );
    assert_eq!(send(&mut tls, "USER alice").await, "230 in");
    assert!(send(&mut tls, "CCC").await.starts_with("200 "));
    let (mut tcp, mut conn) = tls.into_inner().into_inner();
    // In 16 KiB writes, drained each time: rustls queues at most 64 KiB of records.
    let mut records = Vec::new();
    for _ in 0..5 {
        std::io::Write::write_all(&mut conn.writer(), &[b'x'; 16 * 1024]).unwrap();
        while conn.wants_write() {
            conn.write_tls(&mut records).unwrap();
        }
    }
    let started = Instant::now();
    // The server may close while this is still being written.
    let _ = tcp.write_all(&records).await;
    let mut rest = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(15), tcp.read_to_end(&mut rest)).await;
    assert!(
        read.is_ok(),
        "80 KiB of records and no close_notify did not close the connection"
    );
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "closed after {:?}, which is the idle bound, not the byte bound",
        started.elapsed()
    );
}

/// The record-length bound on `CCC`'s shutdown (`tls::MAX_TLS_RECORD`, 2^14 + 2048 bytes),
/// both sides: a record header declaring exactly the bound is waited for, while one declaring
/// a byte more closes the connection at once rather than at `idle_timeout_secs`.
#[tokio::test]
async fn ccc_shutdown_refuses_a_record_longer_than_tls_allows() {
    const MAX_TLS_RECORD: u16 = 16384 + 2048;
    let c = certs();
    let mut params = c.params.clone();
    params["allow_ccc"] = json!(true);
    params["idle_timeout_secs"] = json!(60);
    let ftp = start(params).await;

    for (declared, closes) in [(MAX_TLS_RECORD, false), (MAX_TLS_RECORD + 1, true)] {
        let mut tls = BufReader::new(
            c.connector
                .connect(ip(), auth(ftp.port).await)
                .await
                .unwrap(),
        );
        assert_eq!(send(&mut tls, "USER alice").await, "230 in");
        assert!(send(&mut tls, "CCC").await.starts_with("200 "));
        let (mut tcp, _conn) = tls.into_inner().into_inner();
        // An application-data record header and none of the body it declares.
        let [hi, lo] = declared.to_be_bytes();
        tcp.write_all(&[23, 3, 3, hi, lo]).await.unwrap();
        let started = Instant::now();
        let mut rest = Vec::new();
        let read = tokio::time::timeout(Duration::from_secs(5), tcp.read_to_end(&mut rest)).await;
        if closes {
            assert!(
                read.is_ok(),
                "a header declaring {declared} bytes did not close the connection within 5s"
            );
            assert!(started.elapsed() < Duration::from_secs(5));
        } else {
            assert!(
                read.is_err(),
                "a header declaring {declared} bytes, the bound itself, closed the connection"
            );
        }
    }
}

//! An NTS server started in-process, its log, a certificate for it, and a hand-driven NTS
//! client: key establishment over rustls and NTS-protected NTP requests built field by field.
use netget::cli::management::ServerForm;
use netget::server::nts::codec::{self, field, record, Field, Record};
use netget::state::{app_state::AppState, AccessLogOwner, ServerId};
use serde_json::{json, Value};
use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    sync::mpsc,
};

pub struct Cert {
    pub cert: String,
    pub key: String,
    _dir: tempfile::TempDir,
}

/// A self-signed certificate for `localhost` and `127.0.0.1`.
pub fn cert() -> Cert {
    let certified =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string(), "127.0.0.1".to_string()])
            .expect("certificate");
    let dir = tempfile::tempdir().expect("tempdir");
    let cert = dir.path().join("cert.pem");
    let key = dir.path().join("key.pem");
    std::fs::write(&cert, certified.cert.pem()).expect("write cert");
    std::fs::write(&key, certified.signing_key.serialize_pem()).expect("write key");
    Cert {
        cert: cert.to_string_lossy().into(),
        key: key.to_string_lossy().into(),
        _dir: dir,
    }
}

pub struct Server {
    pub state: AppState,
    pub id: ServerId,
    pub ke: SocketAddr,
    pub logs: Arc<Mutex<Vec<String>>>,
    pub cert: Cert,
}

/// Handlers that accept every KE with `cookies` and answer every time request as stratum 3.
pub fn accepting(cookies: u64) -> Vec<Value> {
    vec![
        json!({"event_pattern":"nts_ke_request","handler":{"type":"static","actions":[{"type":"nts_ke_accept","cookies":cookies}]}}),
        json!({"event_pattern":"nts_ntp_request","handler":{"type":"static","actions":[{"type":"send_ntp_time_response","stratum":3,"reference_id":"GPS"}]}}),
    ]
}

pub async fn try_start(handlers: Vec<Value>, mut params: Value) -> Result<Server, String> {
    let cert = cert();
    params["cert_path"] = json!(cert.cert);
    params["key_path"] = json!(cert.key);
    let state = AppState::new_with_options(false, "http://127.0.0.1:1".into());
    state
        .set_llm_client(netget::llm::OllamaClient::new("http://127.0.0.1:1"))
        .await;
    let (tx, mut rx) = mpsc::unbounded_channel::<String>();
    let logs = Arc::new(Mutex::new(Vec::new()));
    let sink = logs.clone();
    tokio::spawn(async move {
        while let Some(line) = rx.recv().await {
            sink.lock().unwrap().push(line);
        }
    });
    let id = ServerForm {
        protocol: "nts".into(),
        port: Some(0),
        host: Some("127.0.0.1".into()),
        instruction: Some("Serve authenticated time".into()),
        startup_params: Some(params),
        event_handlers: Some(handlers),
        ..Default::default()
    }
    .create(&state, tx)
    .await
    .map_err(|e| format!("{e:#}"))?;
    let addr = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match state.get_server(id).await {
                Some(server) if server.local_addr.is_some() => {
                    break Ok(server.local_addr.unwrap())
                }
                Some(server) if format!("{:?}", server.status).contains("Error") => {
                    break Err(format!("{:?}", server.status))
                }
                _ => tokio::time::sleep(Duration::from_millis(10)).await,
            }
        }
    })
    .await
    .map_err(|_| "the server never bound a port".to_string())??;
    Ok(Server {
        state,
        id,
        ke: SocketAddr::from(([127, 0, 0, 1], addr.port())),
        logs,
        cert,
    })
}

pub async fn start(handlers: Vec<Value>, params: Value) -> Server {
    try_start(handlers, params)
        .await
        .expect("start the NTS server")
}

impl Server {
    /// Wait until a log line contains `needle`; return it.
    pub async fn log_line(&self, needle: &str) -> String {
        tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                if let Some(line) = self
                    .logs
                    .lock()
                    .unwrap()
                    .iter()
                    .find(|l| l.contains(needle))
                {
                    break line.clone();
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "no log line with {needle:?}: {:?}",
                self.logs.lock().unwrap()
            )
        })
    }

    pub async fn events(&self, kind: &str) -> Vec<Value> {
        self.state
            .list_access_logs_for(Some(AccessLogOwner::Server(self.id.as_u32())), None)
            .await
            .into_iter()
            .rev()
            .filter(|entry| entry.event_type == kind)
            .map(|entry| entry.request)
            .collect()
    }

    pub fn tls(&self) -> Arc<rustls::ClientConfig> {
        tls_trusting(&self.cert.cert)
    }
}

pub fn tls_trusting(cert: &str) -> Arc<rustls::ClientConfig> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut roots = rustls::RootCertStore::empty();
    let pem = std::fs::read(cert).expect("read cert");
    for c in rustls_pemfile::certs(&mut pem.as_slice()) {
        roots.add(c.expect("pem")).expect("root");
    }
    let mut tls = rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![codec::ALPN.to_vec()];
    Arc::new(tls)
}

/// The usual NTS-KE request: NTPv4, AEAD_AES_SIV_CMAC_256.
pub fn ke_request() -> Vec<u8> {
    codec::encode_records(&[
        Record::u16s(true, record::NEXT_PROTOCOL, &[codec::NEXT_PROTOCOL_NTPV4]),
        Record::u16s(
            false,
            record::AEAD_ALGORITHM,
            &[codec::AEAD_AES_SIV_CMAC_256],
        ),
        Record::new(true, record::END_OF_MESSAGE, vec![]),
    ])
}

pub struct Keys {
    pub c2s: [u8; 32],
    pub s2c: [u8; 32],
}

/// Send `request` over a fresh NTS-KE session; the answer's records (None when the server
/// closed without one) and the session keys.
pub async fn ke(server: &Server, request: &[u8]) -> (Option<Vec<Record>>, Keys) {
    ke_at(server.ke, server.tls(), request).await
}

/// [`ke`] against any NTS-KE address, trusting `tls`'s roots.
pub async fn ke_at(
    addr: SocketAddr,
    tls: Arc<rustls::ClientConfig>,
    request: &[u8],
) -> (Option<Vec<Record>>, Keys) {
    let tcp = TcpStream::connect(addr).await.expect("connect KE");
    let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let mut tls = tokio_rustls::TlsConnector::from(tls)
        .connect(name, tcp)
        .await
        .expect("TLS handshake");
    tls.write_all(request).await.expect("send KE request");
    let mut buf = Vec::new();
    let records = tokio::time::timeout(Duration::from_secs(20), async {
        let mut chunk = [0u8; 2048];
        loop {
            let n = tls.read(&mut chunk).await.unwrap_or(0);
            if n == 0 {
                break None;
            }
            buf.extend_from_slice(&chunk[..n]);
            if let Some(records) = codec::parse_records(&buf).expect("well-formed records") {
                break Some(records);
            }
        }
    })
    .await
    .expect("KE answer in time");
    let conn = tls.get_ref().1;
    let c2s = conn
        .export_keying_material(
            [0u8; 32],
            codec::EXPORTER_LABEL,
            Some(&codec::exporter_context(0)),
        )
        .unwrap();
    let s2c = conn
        .export_keying_material(
            [0u8; 32],
            codec::EXPORTER_LABEL,
            Some(&codec::exporter_context(1)),
        )
        .unwrap();
    (records, Keys { c2s, s2c })
}

pub fn cookies(records: &[Record]) -> Vec<Vec<u8>> {
    records
        .iter()
        .filter(|r| r.kind == record::NEW_COOKIE)
        .map(|r| r.body.clone())
        .collect()
}

pub fn ntp_port(records: &[Record]) -> u16 {
    records
        .iter()
        .find(|r| r.kind == record::NTPV4_PORT)
        .map(|r| r.values()[0])
        .unwrap_or(123)
}

/// An NTS-protected NTPv4 client request.
pub struct Request {
    pub packet: Vec<u8>,
    pub unique_id: [u8; 32],
    pub transmit: u64,
}

/// Build a request with `cookie`, `placeholders` cookie placeholders and `extra` unknown
/// extension fields of `extra_len` bytes each before the authenticator.
pub fn request(
    keys: &Keys,
    cookie: &[u8],
    placeholders: usize,
    extra: usize,
    extra_len: usize,
) -> Request {
    let unique_id: [u8; 32] = rand::random();
    let transmit: u64 = rand::random();
    let mut packet = vec![0u8; 48];
    packet[0] = (4 << 3) | 3;
    packet[40..48].copy_from_slice(&transmit.to_be_bytes());
    codec::encode_field(&mut packet, field::UNIQUE_IDENTIFIER, &unique_id);
    codec::encode_field(&mut packet, field::COOKIE, cookie);
    for _ in 0..placeholders {
        codec::encode_field(
            &mut packet,
            field::COOKIE_PLACEHOLDER,
            &vec![0u8; cookie.len()],
        );
    }
    for _ in 0..extra {
        codec::encode_field(&mut packet, 0x7777, &vec![0u8; extra_len]);
    }
    codec::seal_authenticator(&mut packet, &keys.c2s, &[]);
    Request {
        packet,
        unique_id,
        transmit,
    }
}

/// Send a datagram and wait up to `wait` for an answer.
pub async fn exchange(to: SocketAddr, packet: &[u8], wait: Duration) -> Option<Vec<u8>> {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.send_to(packet, to).await.unwrap();
    let mut buf = vec![0u8; 4096];
    match tokio::time::timeout(wait, socket.recv_from(&mut buf)).await {
        Ok(Ok((n, _))) => Some(buf[..n].to_vec()),
        _ => None,
    }
}

/// A reply checked against its request: the header, and the fields inside the authenticator
/// (None when the reply carries no authenticator).
pub fn open_reply(keys: &Keys, request: &Request, reply: &[u8]) -> (Vec<u8>, Option<Vec<Field>>) {
    assert!(reply.len() >= 48, "reply shorter than an NTP header");
    assert_eq!(reply[0] & 0x07, 4, "server mode");
    assert_eq!(
        reply[24..32],
        request.transmit.to_be_bytes(),
        "origin timestamp echoes the request"
    );
    let fields = codec::parse_fields(reply).expect("extension fields");
    assert!(
        fields
            .iter()
            .any(|f| f.kind == field::UNIQUE_IDENTIFIER && f.body == request.unique_id),
        "the unique identifier is echoed"
    );
    let inner = fields
        .iter()
        .find(|f| f.kind == field::AUTHENTICATOR)
        .map(|auth| {
            let plain = codec::open_authenticator(reply, auth, &keys.s2c).expect("authentic reply");
            codec::parse_inner_fields(&plain).expect("inner fields")
        });
    (reply[..48].to_vec(), inner)
}

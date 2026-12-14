//! The Mumble server over TLS, spoken by hand with prost: the login sequence and its order,
//! pings, channel moves, channel and private text answered by handlers, refused logins and
//! their reject types, both sides of the frame bound, the text bound and the handler-call cap,
//! the idle deadline, startup refusals, operator messages through the peer handle, and the
//! fail-closed answers when no handler answers. The password never reaches an event or a log.
use netget::cli::management::ServerForm;
use netget::server::mumble::proto::{self, reject};
use netget::server::mumble::{MAX_HANDLER_CALLS, MAX_MESSAGE_BYTES, MAX_TEXT_CHARS, SESSION};
use netget::state::{app_state::AppState, AccessLogOwner, ServerId};
use prost::Message;
use serde_json::{json, Value};
use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::mpsc,
};
use tokio_rustls::TlsConnector;

/// What the wire carries when the handler gives no usable answer, by `WireFailure` category.
pub const UNAVAILABLE: &str = "request could not be processed";
pub const OVERLOADED: &str = "backend at capacity, retry later";

pub fn rule(pattern: &str, actions: Value) -> Value {
    json!({"event_pattern": pattern, "handler": {"type": "static", "actions": actions}})
}

/// Lets everyone in with "Hi"; answers a channel message in the channel and a private one
/// privately, with the text's length and where it came from.
pub fn team() -> Vec<Value> {
    vec![
        rule(
            "mumble_authenticate",
            json!([{"type":"mumble_accept","welcome_text":"Hi"}]),
        ),
        json!({"event_pattern":"mumble_text_message","handler":{"type":"script","language":"python","code":concat!(
            "import json,sys\n",
            "e=json.load(sys.stdin)['event']\n",
            "t=e['text']\n",
            "s=('len=%d ' % len(t)) + (t if len(t) < 100 else '') + ' in ' + (e['channel'] or 'private')\n",
            "print(json.dumps({'actions':[{'type':'mumble_send_text','text':s,'to':'user' if e['private'] else 'channel'}]}))\n"
        )}}),
    ]
}

pub struct Started {
    pub state: AppState,
    pub id: ServerId,
    pub addr: SocketAddr,
    pub logs: Arc<Mutex<Vec<String>>>,
}

pub async fn try_start(handlers: Vec<Value>, params: Value) -> Result<Started, String> {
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
        protocol: "mumble".into(),
        port: Some(0),
        host: Some("127.0.0.1".into()),
        instruction: Some("Be the team's Mumble server".into()),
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
    Ok(Started {
        state,
        id,
        addr: SocketAddr::from(([127, 0, 0, 1], addr.port())),
        logs,
    })
}

pub async fn start(handlers: Vec<Value>, params: Value) -> Started {
    try_start(handlers, params)
        .await
        .expect("start the Mumble server")
}

/// The events of one type the server raised, as their data, in arrival order.
pub async fn events_now(state: &AppState, id: ServerId, kind: &str) -> Vec<Value> {
    state
        .list_access_logs_for(Some(AccessLogOwner::Server(id.as_u32())), None)
        .await
        .into_iter()
        .rev()
        .filter(|entry| entry.event_type == kind)
        .map(|entry| entry.request)
        .collect()
}

/// Wait for a status line containing `needle`; the log sink runs on its own task.
pub async fn wait_log(logs: &Arc<Mutex<Vec<String>>>, needle: &str) {
    tokio::time::timeout(Duration::from_secs(10), async {
        while !logs.lock().unwrap().iter().any(|l| l.contains(needle)) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("no log line containing {needle}"));
}

/// [`events_now`], once there are `count`.
pub async fn events(state: &AppState, id: ServerId, kind: &str, count: usize) -> Vec<Value> {
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let rows = events_now(state, id, kind).await;
            if rows.len() >= count {
                break rows;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for {count} {kind} events"))
}

#[derive(Debug)]
struct AcceptAnyCertificate;

impl rustls::client::danger::ServerCertVerifier for AcceptAnyCertificate {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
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

/// A Mumble client's side of the control channel, by hand. Mumble servers use self-signed
/// certificates, and Mumble clients accept them on first use.
pub struct Client {
    pub tls: tokio_rustls::client::TlsStream<TcpStream>,
}

impl Client {
    /// Connect and read the server's Version, which it sends before anything is asked.
    pub async fn connect(addr: SocketAddr) -> Self {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let config = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyCertificate))
            .with_no_client_auth();
        let tcp = TcpStream::connect(addr).await.unwrap();
        let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let tls = tokio::time::timeout(
            Duration::from_secs(10),
            TlsConnector::from(Arc::new(config)).connect(name, tcp),
        )
        .await
        .expect("TLS handshake within 10s")
        .expect("TLS handshake");
        let mut client = Self { tls };
        let version: proto::Version = client.expect(proto::VERSION).await;
        assert_eq!(
            version.version_v1,
            Some(netget::server::mumble::SERVER_VERSION)
        );
        client
    }

    pub async fn raw(&mut self, bytes: &[u8]) {
        self.tls.write_all(bytes).await.unwrap();
        self.tls.flush().await.unwrap();
    }

    pub async fn send<M: Message>(&mut self, kind: u16, message: &M) {
        self.raw(&proto::frame(kind, message)).await;
    }

    /// The next frame, or `None` when the server closed.
    pub async fn next(&mut self) -> Option<(u16, Vec<u8>)> {
        let mut header = [0u8; 6];
        match tokio::time::timeout(Duration::from_secs(20), self.tls.read_exact(&mut header))
            .await
            .expect("a frame or a close within 20s")
        {
            Ok(_) => {}
            Err(_) => return None,
        }
        let kind = u16::from_be_bytes([header[0], header[1]]);
        let len = u32::from_be_bytes([header[2], header[3], header[4], header[5]]) as usize;
        let mut payload = vec![0u8; len];
        self.tls.read_exact(&mut payload).await.unwrap();
        Some((kind, payload))
    }

    pub async fn expect<M: Message + Default>(&mut self, kind: u16) -> M {
        let (got, payload) = self.next().await.expect("a frame, not a close");
        assert_eq!(got, kind, "frame type {got}, expected {kind}");
        M::decode(payload.as_slice()).expect("the frame decodes")
    }

    /// The server closes without sending anything more.
    pub async fn closed(&mut self) {
        if let Some((kind, _)) = self.next().await {
            panic!("expected a close, got frame type {kind}");
        }
    }

    pub async fn authenticate(&mut self, username: &str, password: Option<&str>) {
        self.send(
            proto::VERSION,
            &proto::Version {
                version_v1: Some((1 << 16) | (4 << 8)),
                release: Some("wire-test 1.0".into()),
                os: Some("Test".into()),
                os_version: Some("1".into()),
            },
        )
        .await;
        self.send(
            proto::AUTHENTICATE,
            &proto::Authenticate {
                username: Some(username.into()),
                password: password.map(str::to_string),
                tokens: vec!["red".into()],
                opus: Some(true),
            },
        )
        .await;
    }

    /// Log in and read the whole login sequence, `channels` ChannelStates first.
    pub async fn login(&mut self, username: &str, channels: usize) -> proto::ServerSync {
        self.authenticate(username, None).await;
        for _ in 0..channels {
            let _: proto::ChannelState = self.expect(proto::CHANNEL_STATE).await;
        }
        let _: proto::UserState = self.expect(proto::USER_STATE).await;
        let sync: proto::ServerSync = self.expect(proto::SERVER_SYNC).await;
        let _: proto::ServerConfig = self.expect(proto::SERVER_CONFIG).await;
        sync
    }

    pub async fn text_to_channel(&mut self, channel: u32, text: &str) {
        self.send(
            proto::TEXT_MESSAGE,
            &proto::TextMessage {
                channel_id: vec![channel],
                message: text.into(),
                ..Default::default()
            },
        )
        .await;
    }

    pub async fn ping(&mut self, timestamp: u64) {
        self.send(
            proto::PING,
            &proto::Ping {
                timestamp: Some(timestamp),
            },
        )
        .await;
        let pong: proto::Ping = self.expect(proto::PING).await;
        assert_eq!(pong.timestamp, Some(timestamp));
    }
}

#[tokio::test]
async fn a_login_gets_the_channel_tree_the_user_and_server_sync_in_order() {
    let s = start(team(), json!({"channels": ["Engineering", "Stand-up"]})).await;
    let mut client = Client::connect(s.addr).await;
    client.authenticate("alice", Some("hunter2-secret")).await;
    for (id, name) in [(0, "Root"), (1, "Engineering"), (2, "Stand-up")] {
        let channel: proto::ChannelState = client.expect(proto::CHANNEL_STATE).await;
        assert_eq!(channel.channel_id, Some(id));
        assert_eq!(channel.name.as_deref(), Some(name));
        assert_eq!(channel.parent, if id == 0 { None } else { Some(0) });
    }
    let user: proto::UserState = client.expect(proto::USER_STATE).await;
    assert_eq!(user.session, Some(SESSION));
    assert_eq!(user.name.as_deref(), Some("alice"));
    assert_eq!(user.channel_id, Some(0));
    let sync: proto::ServerSync = client.expect(proto::SERVER_SYNC).await;
    assert_eq!(sync.session, Some(SESSION));
    assert_eq!(sync.welcome_text.as_deref(), Some("Hi"));
    let config: proto::ServerConfig = client.expect(proto::SERVER_CONFIG).await;
    assert_eq!(config.message_length, Some(MAX_TEXT_CHARS as u32));
    assert_eq!(config.allow_html, Some(false));
    client.ping(42).await;

    let login = events(&s.state, s.id, "mumble_authenticate", 1).await;
    assert_eq!(login[0]["username"], "alice");
    assert_eq!(login[0]["has_password"], true);
    assert_eq!(login[0]["access_tokens"], 1);
    assert_eq!(login[0]["client_release"], "wire-test 1.0");
    assert_eq!(login[0]["client_os"], "Test 1");
    let everything = serde_json::to_string(
        &s.state
            .list_access_logs_for(Some(AccessLogOwner::Server(s.id.as_u32())), None)
            .await,
    )
    .unwrap();
    assert!(
        !everything.contains("hunter2"),
        "the password is in an event"
    );
    assert!(
        !s.logs.lock().unwrap().iter().any(|l| l.contains("hunter2")),
        "the password is in a log line"
    );
}

#[tokio::test]
async fn channel_and_private_text_are_answered_and_a_move_is_confirmed() {
    let s = start(team(), json!({"channels": ["Engineering"]})).await;
    let mut client = Client::connect(s.addr).await;
    client.login("bob", 2).await;

    client
        .send(
            proto::USER_STATE,
            &proto::UserState {
                session: Some(SESSION),
                channel_id: Some(1),
                ..Default::default()
            },
        )
        .await;
    let moved: proto::UserState = client.expect(proto::USER_STATE).await;
    assert_eq!((moved.session, moved.channel_id), (Some(SESSION), Some(1)));

    client.text_to_channel(1, "hello").await;
    let reply: proto::TextMessage = client.expect(proto::TEXT_MESSAGE).await;
    assert_eq!(reply.message, "len=5 hello in Engineering");
    assert_eq!(reply.channel_id, vec![1]);
    assert!(reply.session.is_empty());

    client
        .send(
            proto::TEXT_MESSAGE,
            &proto::TextMessage {
                session: vec![SESSION],
                message: "psst".into(),
                ..Default::default()
            },
        )
        .await;
    let reply: proto::TextMessage = client.expect(proto::TEXT_MESSAGE).await;
    assert_eq!(reply.message, "len=4 psst in private");
    assert_eq!(reply.session, vec![SESSION]);
    assert!(reply.channel_id.is_empty());

    let texts = events(&s.state, s.id, "mumble_text_message", 2).await;
    assert_eq!(texts[0]["from"], "bob");
    assert_eq!(texts[0]["text"], "hello");
    assert_eq!(texts[0]["channel"], "Engineering");
    assert_eq!(texts[0]["private"], false);
    assert_eq!(texts[1]["private"], true);

    // A channel that does not exist is refused and the user stays where it is.
    client
        .send(
            proto::USER_STATE,
            &proto::UserState {
                channel_id: Some(9),
                ..Default::default()
            },
        )
        .await;
    let denied: proto::PermissionDenied = client.expect(proto::PERMISSION_DENIED).await;
    assert_eq!(denied.kind, Some(proto::DENY_TEXT));
    client.text_to_channel(1, "still").await;
    let reply: proto::TextMessage = client.expect(proto::TEXT_MESSAGE).await;
    assert_eq!(reply.channel_id, vec![1]);
}

#[tokio::test]
async fn a_refused_login_is_a_reject_of_the_handlers_type_and_a_close() {
    let s = start(
        vec![rule(
            "mumble_authenticate",
            json!([{"type":"mumble_reject","reason":"Wrong password","kind":"wrong_password"}]),
        )],
        json!({}),
    )
    .await;
    let mut client = Client::connect(s.addr).await;
    client.authenticate("mallory", Some("guess")).await;
    let refused: proto::Reject = client.expect(proto::REJECT).await;
    assert_eq!(refused.kind, Some(reject::WRONG_USER_PW));
    assert_eq!(refused.reason.as_deref(), Some("Wrong password"));
    client.closed().await;

    // A name no handler could answer for is refused without asking one.
    let too_long = "n".repeat(129);
    for name in ["", "   ", "bell\u{7}name", too_long.as_str()] {
        let mut client = Client::connect(s.addr).await;
        client.authenticate(name, None).await;
        let refused: proto::Reject = client.expect(proto::REJECT).await;
        assert_eq!(refused.kind, Some(reject::INVALID_USERNAME), "{name:?}");
        client.closed().await;
    }
    assert_eq!(
        events_now(&s.state, s.id, "mumble_authenticate")
            .await
            .len(),
        1
    );
    // The longest name is still asked about.
    let mut client = Client::connect(s.addr).await;
    client.authenticate(&"n".repeat(128), None).await;
    let refused: proto::Reject = client.expect(proto::REJECT).await;
    assert_eq!(refused.kind, Some(reject::WRONG_USER_PW));
    assert_eq!(
        events(&s.state, s.id, "mumble_authenticate", 2).await.len(),
        2
    );
}

#[tokio::test]
async fn no_usable_answer_fails_closed_in_mumbles_own_terms() {
    // Silence on a login is a Reject (AuthenticatorFail) with a category.
    let s = start(vec![rule("mumble_authenticate", json!([]))], json!({})).await;
    let mut client = Client::connect(s.addr).await;
    client.authenticate("alice", None).await;
    let refused: proto::Reject = client.expect(proto::REJECT).await;
    assert_eq!(refused.kind, Some(reject::AUTHENTICATOR_FAIL));
    assert_eq!(refused.reason.as_deref(), Some(UNAVAILABLE));
    client.closed().await;
    wait_log(&s.logs, "decision=model_silent").await;

    // An unknown reject type is refused as a whole, never sent.
    let s = start(
        vec![rule(
            "mumble_authenticate",
            json!([{"type":"mumble_reject","reason":"no","kind":"banned_forever"}]),
        )],
        json!({}),
    )
    .await;
    let mut client = Client::connect(s.addr).await;
    client.authenticate("alice", None).await;
    let refused: proto::Reject = client.expect(proto::REJECT).await;
    assert_eq!(refused.kind, Some(reject::AUTHENTICATOR_FAIL));
    assert_eq!(refused.reason.as_deref(), Some(UNAVAILABLE));

    // No handler: the model is unreachable and the client is told a category, not the error.
    let s = start(vec![], json!({})).await;
    let mut client = Client::connect(s.addr).await;
    client.authenticate("alice", None).await;
    let refused: proto::Reject = client.expect(proto::REJECT).await;
    assert_eq!(refused.kind, Some(reject::AUTHENTICATOR_FAIL));
    let reason = refused.reason.unwrap_or_default();
    assert!(
        reason == UNAVAILABLE || reason == OVERLOADED,
        "a category: {reason}"
    );

    // A text answer that cannot be sent is a PermissionDenied with a category; silence sends
    // nothing, which the next ping proves.
    let s = start(
        vec![
            rule("mumble_authenticate", json!([{"type":"mumble_accept"}])),
            json!({"event_pattern":"mumble_text_message","handler":{"type":"script","language":"python","code":concat!(
                "import json,sys\n",
                "e=json.load(sys.stdin)['event']\n",
                "a=[] if e['text']=='quiet' else [{'type':'mumble_send_text','text':'x','to':'everyone'}]\n",
                "print(json.dumps({'actions':a}))\n"
            )}}),
        ],
        json!({}),
    )
    .await;
    let mut client = Client::connect(s.addr).await;
    let sync = client.login("alice", 1).await;
    assert_eq!(sync.welcome_text, None, "the default welcome is empty");
    client.text_to_channel(0, "loud").await;
    let denied: proto::PermissionDenied = client.expect(proto::PERMISSION_DENIED).await;
    assert_eq!(denied.kind, Some(proto::DENY_TEXT));
    assert_eq!(denied.reason.as_deref(), Some(UNAVAILABLE));
    client.text_to_channel(0, "quiet").await;
    events(&s.state, s.id, "mumble_text_message", 2).await;
    client.ping(7).await;
}

#[tokio::test]
async fn the_frame_bound_admits_its_limit_and_closes_one_byte_over() {
    let s = start(team(), json!({})).await;
    let mut client = Client::connect(s.addr).await;
    client.login("carol", 1).await;
    // A tunnelled voice frame exactly at the bound is read and dropped.
    let mut at_bound = proto::UDP_TUNNEL.to_be_bytes().to_vec();
    at_bound.extend_from_slice(&(MAX_MESSAGE_BYTES as u32).to_be_bytes());
    at_bound.resize(6 + MAX_MESSAGE_BYTES, 0);
    client.raw(&at_bound).await;
    client.ping(1).await;
    // One byte over: the header alone closes the connection; the payload is never awaited.
    let mut over = proto::UDP_TUNNEL.to_be_bytes().to_vec();
    over.extend_from_slice(&(MAX_MESSAGE_BYTES as u32 + 1).to_be_bytes());
    client.raw(&over).await;
    let started = std::time::Instant::now();
    client.closed().await;
    assert!(started.elapsed() < Duration::from_secs(5));
    wait_log(&s.logs, "decision=fail_closed_message_too_large").await;
}

#[tokio::test]
async fn the_text_bound_admits_its_limit_and_refuses_one_character_over() {
    let s = start(team(), json!({})).await;
    let mut client = Client::connect(s.addr).await;
    client.login("dave", 1).await;
    // Multi-byte characters: the bound counts characters, as Murmur does.
    client.text_to_channel(0, &"é".repeat(MAX_TEXT_CHARS)).await;
    let reply: proto::TextMessage = client.expect(proto::TEXT_MESSAGE).await;
    assert_eq!(reply.message, format!("len={MAX_TEXT_CHARS}  in Root"));
    client
        .text_to_channel(0, &"é".repeat(MAX_TEXT_CHARS + 1))
        .await;
    let denied: proto::PermissionDenied = client.expect(proto::PERMISSION_DENIED).await;
    assert_eq!(denied.kind, Some(proto::DENY_TEXT_TOO_LONG));
    assert_eq!(
        events_now(&s.state, s.id, "mumble_text_message")
            .await
            .len(),
        1
    );
}

#[tokio::test]
async fn the_handler_call_cap_answers_its_last_call_and_refuses_the_next() {
    let s = start(
        vec![
            rule("mumble_authenticate", json!([{"type":"mumble_accept"}])),
            rule(
                "mumble_text_message",
                json!([{"type":"mumble_send_text","text":"ok","to":"user"}]),
            ),
        ],
        json!({}),
    )
    .await;
    let mut client = Client::connect(s.addr).await;
    client.login("erin", 1).await;
    let started = std::time::Instant::now();
    // The login was call 1; calls 2..=MAX are text messages, each answered.
    for _ in 1..MAX_HANDLER_CALLS {
        client.text_to_channel(0, "again").await;
        let reply: proto::TextMessage = client.expect(proto::TEXT_MESSAGE).await;
        assert_eq!(reply.message, "ok");
    }
    client.text_to_channel(0, "once more").await;
    let denied: proto::PermissionDenied = client.expect(proto::PERMISSION_DENIED).await;
    assert_eq!(
        denied.reason.as_deref(),
        Some("Too many messages on this connection")
    );
    assert!(started.elapsed() < Duration::from_secs(60));
    // The connection itself stays up.
    client.ping(3).await;
}

#[tokio::test]
async fn an_idle_client_is_closed() {
    let s = start(team(), json!({"idle_timeout_secs": 1})).await;
    let mut client = Client::connect(s.addr).await;
    let started = std::time::Instant::now();
    client.closed().await;
    assert!(started.elapsed() >= Duration::from_millis(900));

    // A ping resets the deadline.
    let mut client = Client::connect(s.addr).await;
    for n in 0..3 {
        tokio::time::sleep(Duration::from_millis(600)).await;
        client.ping(n).await;
    }
}

async fn send(
    s: &Started,
    connection: u32,
    action: Value,
) -> netget::state::client_handles::ClientSendOutcome {
    s.state
        .send_to_peer(s.id, connection, action, Duration::from_secs(5))
        .await
        .unwrap()
}

#[tokio::test]
async fn an_operator_message_reaches_the_user_and_a_bad_one_is_refused() {
    use netget::state::client_handles::ClientSendOutcome;
    let s = start(team(), json!({})).await;
    let mut client = Client::connect(s.addr).await;
    let connection = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Some(server) = s.state.get_server(s.id).await {
                for conn in server.connections.keys() {
                    if s.state.has_peer_handle(s.id, conn.as_u32()).await {
                        return conn.as_u32();
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the connection registers a peer handle");
    let early = send(
        &s,
        connection,
        json!({"type":"mumble_send_text","text":"hello"}),
    )
    .await;
    assert!(
        matches!(early, ClientSendOutcome::Rejected { .. }),
        "before login: {early:?}"
    );
    client.login("frank", 1).await;
    for bad in [
        json!({"type":"mumble_send_text","text":"x","to":"everyone"}),
        json!({"type":"mumble_send_text","text":""}),
        json!({"type":"mumble_accept"}),
    ] {
        let refused = send(&s, connection, bad.clone()).await;
        assert!(
            matches!(refused, ClientSendOutcome::Rejected { .. }),
            "{bad}: {refused:?}"
        );
    }
    let sent = send(
        &s,
        connection,
        json!({"type":"mumble_send_text","text":"from the operator","to":"user"}),
    )
    .await;
    assert!(
        matches!(sent, ClientSendOutcome::Executed { .. }),
        "{sent:?}"
    );
    // The refused actions sent nothing: the next frame is the operator's message.
    let message: proto::TextMessage = client.expect(proto::TEXT_MESSAGE).await;
    assert_eq!(message.message, "from the operator");
    assert_eq!(message.session, vec![SESSION]);
    drop(client);
    tokio::time::timeout(Duration::from_secs(10), async {
        while s.state.has_peer_handle(s.id, connection).await {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the peer handle goes with the connection");
}

#[tokio::test]
async fn startup_parameters_are_checked() {
    let many: Vec<String> = (0..65).map(|n| format!("c{n}")).collect();
    for params in [
        json!({"idle_timeout_secs": 0}),
        json!({"idle_timeout_secs": 86401}),
        json!({"idle_timeout_secs": "soon"}),
        json!({"channels": [1]}),
        json!({"channels": ["A", "A"]}),
        json!({"channels": many}),
        json!({"channels": ["x".repeat(65)]}),
        json!({"root_channel": ""}),
        json!({"welcome_text": "\u{1b}[2J"}),
        json!({"welcome_text": "w".repeat(MAX_TEXT_CHARS + 1)}),
    ] {
        assert!(
            try_start(team(), params.clone()).await.is_err(),
            "{params} is refused"
        );
    }
    let s = start(
        team(),
        json!({
            "idle_timeout_secs": 86400,
            "channels": many[..64],
            "root_channel": "Lobby",
            "welcome_text": "w".repeat(MAX_TEXT_CHARS),
        }),
    )
    .await;
    let mut client = Client::connect(s.addr).await;
    client.authenticate("gina", None).await;
    let root: proto::ChannelState = client.expect(proto::CHANNEL_STATE).await;
    assert_eq!(root.name.as_deref(), Some("Lobby"));
    for _ in 0..64 {
        let _: proto::ChannelState = client.expect(proto::CHANNEL_STATE).await;
    }
    let _: proto::UserState = client.expect(proto::USER_STATE).await;
    let sync: proto::ServerSync = client.expect(proto::SERVER_SYNC).await;
    // The handler's own welcome text wins over the startup one.
    assert_eq!(sync.welcome_text.as_deref(), Some("Hi"));
}

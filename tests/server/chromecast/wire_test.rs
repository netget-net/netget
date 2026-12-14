//! The Chromecast receiver over raw TLS with hand-built frames: virtual connections and
//! heartbeats answered by the server, device authentication refused with AuthError, receiver
//! and media requests answered by the handler with the requestId carried over, unprompted
//! messages pushed with `send_to_peer`, the frame and field bounds at the bound and one past
//! it, the idle timeout, and the fail-closed reply when no handler answers.
use netget::cli::management::ServerForm;
use netget::server::chromecast::wire::{self, CastMessage, Payload};
use netget::state::{app_state::AppState, AccessLogOwner, ServerId};
use serde_json::{json, Value};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::mpsc,
};
use tokio_rustls::TlsConnector;

/// A receiver as a script handler, its state in the server's memory (the generic facility;
/// the server stores nothing): volume, the running app, and one media session.
pub const RECEIVER: &str = r#"import json,sys
i=json.load(sys.stdin); e=i['event']; t=e.get('type'); p=e.get('payload') or {}
m=dict(l.split(': ',1) for l in i['server']['memory'].splitlines() if ': ' in l)
vol=float(m.get('volume','0.5')); app=m.get('app',''); media=json.loads(m.get('media','null'))
out=[]
def remember(k,v): out.append({'type':'append_memory','value':k+': '+v})
def send(payload): out.append({'type':'cast_send','payload':payload})
def receiver_status(vol,app):
    apps=[{'appId':app,'displayName':'Default Media Receiver','sessionId':'session-1','transportId':'web-1','namespaces':[{'name':'urn:x-cast:com.google.cast.media'}],'statusText':'Ready','isIdleScreen':False}] if app else []
    send({'type':'RECEIVER_STATUS','status':{'volume':{'level':vol,'muted':False},'applications':apps}})
def media_status(media):
    send({'type':'MEDIA_STATUS','status':[media] if media else []})
if e['namespace']=='urn:x-cast:com.google.cast.receiver':
    if t=='GET_STATUS': receiver_status(vol,app)
    elif t=='SET_VOLUME':
        vol=p['volume']['level']; remember('volume',str(vol)); receiver_status(vol,app)
    elif t=='LAUNCH' and p.get('appId')=='CC1AD845':
        remember('app','CC1AD845'); receiver_status(vol,'CC1AD845')
    elif t=='LAUNCH': send({'type':'LAUNCH_ERROR','reason':'NOT_FOUND'})
    elif t=='STOP': remember('app',''); remember('media','null'); receiver_status(vol,'')
    else: send({'type':'INVALID_REQUEST','reason':'INVALID_COMMAND'})
elif e['namespace']=='urn:x-cast:com.google.cast.media':
    if t=='GET_STATUS': media_status(media)
    elif t=='LOAD':
        media={'mediaSessionId':1,'playerState':'PLAYING','currentTime':0,'playbackRate':1,'supportedMediaCommands':15,'volume':{'level':1,'muted':False},'media':p['media']}
        remember('media',json.dumps(media)); media_status(media)
    elif t in ('PAUSE','PLAY') and media:
        media['playerState']='PAUSED' if t=='PAUSE' else 'PLAYING'; remember('media',json.dumps(media)); media_status(media)
    else: send({'type':'INVALID_REQUEST','reason':'INVALID_MEDIA_SESSION_ID'})
elif e['namespace']=='urn:x-cast:com.example.echo' and 'payload' in e:
    out.append({'type':'cast_send','payload':p,'destination_id':p['to']} if 'to' in p else {'type':'cast_send','payload':p})
print(json.dumps({'actions':out}))"#;

pub fn handlers() -> Vec<Value> {
    vec![
        json!({"event_pattern":"cast_message","handler":{"type":"script","language":"python","code":RECEIVER}}),
    ]
}

pub async fn try_start(
    handlers: Vec<Value>,
    params: Value,
) -> Result<(AppState, ServerId, SocketAddr), String> {
    let state = AppState::new_with_options(false, "http://127.0.0.1:1".into());
    state
        .set_llm_client(netget::llm::OllamaClient::new("http://127.0.0.1:1"))
        .await;
    let (tx, _) = mpsc::unbounded_channel();
    let id = ServerForm {
        protocol: "chromecast".into(),
        port: Some(0),
        host: Some("127.0.0.1".into()),
        instruction: Some("Be a Chromecast".into()),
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
    Ok((state, id, SocketAddr::from(([127, 0, 0, 1], addr.port()))))
}

pub async fn start(handlers: Vec<Value>, params: Value) -> (AppState, ServerId, SocketAddr) {
    try_start(handlers, params)
        .await
        .expect("start the Chromecast receiver")
}

pub async fn events(state: &AppState, id: ServerId) -> Vec<Value> {
    state
        .list_access_logs_for(Some(AccessLogOwner::Server(id.as_u32())), None)
        .await
        .into_iter()
        .rev()
        .filter(|entry| entry.event_type == "cast_message")
        .map(|entry| entry.request)
        .collect()
}

#[derive(Debug)]
struct AcceptAnyCertificate;

impl rustls::client::danger::ServerCertVerifier for AcceptAnyCertificate {
    fn verify_server_cert(
        &self,
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// One sender connection, speaking raw frames.
pub struct Sender {
    pub tls: tokio_rustls::client::TlsStream<TcpStream>,
}

impl Sender {
    pub async fn open(addr: SocketAddr) -> Self {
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
        Self { tls }
    }

    pub async fn raw(&mut self, bytes: &[u8]) {
        self.tls.write_all(bytes).await.unwrap();
        self.tls.flush().await.unwrap();
    }

    pub async fn send(&mut self, namespace: &str, destination: &str, payload: Value) {
        let message = CastMessage::text("sender-0", destination, namespace, payload.to_string());
        self.raw(&wire::frame(&message).unwrap()).await;
    }

    /// The next message, or `None` when the receiver closed the connection.
    pub async fn recv(&mut self) -> Option<CastMessage> {
        let body = tokio::time::timeout(
            Duration::from_secs(20),
            wire::read_frame(&mut self.tls, Duration::from_secs(20)),
        )
        .await
        .expect("an answer within 20s")
        .ok()??;
        Some(wire::decode(&body).expect("a well-formed CastMessage"))
    }

    pub async fn recv_json(&mut self) -> (CastMessage, Value) {
        let message = self.recv().await.expect("a message, not a close");
        let Payload::Text(text) = &message.payload else {
            panic!("a binary answer: {message:?}")
        };
        let value = serde_json::from_str(text).unwrap();
        (message, value)
    }

    /// Whether the receiver closes the connection within `within`.
    pub async fn closed_within(&mut self, within: Duration) -> bool {
        let mut buf = [0u8; 256];
        loop {
            match tokio::time::timeout(within, self.tls.read(&mut buf)).await {
                Err(_) => return false,
                Ok(Ok(0)) | Ok(Err(_)) => return true,
                Ok(Ok(_)) => {}
            }
        }
    }
}

#[tokio::test]
async fn the_server_owns_connections_heartbeats_and_device_auth() {
    let (state, id, addr) = start(handlers(), json!({})).await;
    let mut s = Sender::open(addr).await;
    s.send(
        wire::NS_CONNECTION,
        wire::PLATFORM,
        json!({"type":"CONNECT","origin":{}}),
    )
    .await;
    s.send(wire::NS_HEARTBEAT, wire::PLATFORM, json!({"type":"PING"}))
        .await;
    let (pong, payload) = s.recv_json().await;
    assert_eq!(payload, json!({"type":"PONG"}));
    assert_eq!(
        (
            pong.source_id.as_str(),
            pong.destination_id.as_str(),
            pong.namespace.as_str()
        ),
        (wire::PLATFORM, "sender-0", wire::NS_HEARTBEAT)
    );
    // An AuthChallenge (DeviceAuthMessage { challenge: {} }) is refused with AuthError.
    let challenge = CastMessage {
        source_id: "sender-0".into(),
        destination_id: wire::PLATFORM.into(),
        namespace: wire::NS_DEVICE_AUTH.into(),
        payload: Payload::Binary(vec![0x0a, 0x00]),
    };
    s.raw(&wire::frame(&challenge).unwrap()).await;
    let answer = s.recv().await.unwrap();
    assert_eq!(answer.payload, Payload::Binary(wire::device_auth_error()));
    // None of it reached the handler.
    s.send(
        wire::NS_RECEIVER,
        wire::PLATFORM,
        json!({"type":"GET_STATUS","requestId":1}),
    )
    .await;
    s.recv_json().await;
    let seen = events(&state, id).await;
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(seen[0]["type"], "GET_STATUS");
}

#[tokio::test]
async fn receiver_and_media_requests_are_the_handlers() {
    let (state, id, addr) = start(handlers(), json!({})).await;
    let mut s = Sender::open(addr).await;
    s.send(
        wire::NS_RECEIVER,
        wire::PLATFORM,
        json!({"type":"GET_STATUS","requestId":7}),
    )
    .await;
    let (status, payload) = s.recv_json().await;
    assert_eq!(status.source_id, wire::PLATFORM);
    assert_eq!(status.destination_id, "sender-0");
    assert_eq!(payload["type"], "RECEIVER_STATUS");
    assert_eq!(payload["requestId"], 7, "the requestId is carried over");
    assert_eq!(payload["status"]["volume"]["level"], 0.5);
    s.send(
        wire::NS_RECEIVER,
        wire::PLATFORM,
        json!({"type":"SET_VOLUME","volume":{"level":0.25},"requestId":8}),
    )
    .await;
    let (_, payload) = s.recv_json().await;
    assert_eq!(payload["status"]["volume"]["level"], 0.25);
    s.send(
        wire::NS_RECEIVER,
        wire::PLATFORM,
        json!({"type":"LAUNCH","appId":"BOGUS","requestId":9}),
    )
    .await;
    let (_, payload) = s.recv_json().await;
    assert_eq!(
        payload,
        json!({"type":"LAUNCH_ERROR","reason":"NOT_FOUND","requestId":9})
    );
    s.send(
        wire::NS_RECEIVER,
        wire::PLATFORM,
        json!({"type":"LAUNCH","appId":"CC1AD845","requestId":10}),
    )
    .await;
    let (_, payload) = s.recv_json().await;
    assert_eq!(payload["status"]["applications"][0]["transportId"], "web-1");
    // The media session lives on the app's transportId.
    s.send(wire::NS_MEDIA, "web-1", json!({"type":"LOAD","requestId":11,"media":{"contentId":"http://x/a.mp3","contentType":"audio/mpeg","streamType":"BUFFERED"}}))
        .await;
    let (status, payload) = s.recv_json().await;
    assert_eq!(status.source_id, "web-1");
    assert_eq!(status.namespace, wire::NS_MEDIA);
    assert_eq!(payload["status"][0]["playerState"], "PLAYING");
    assert_eq!(payload["status"][0]["media"]["contentId"], "http://x/a.mp3");
    // A namespace of the app's own, with text that is not JSON: the event carries the text.
    let text = CastMessage::text(
        "sender-0",
        "web-1",
        "urn:x-cast:com.example.echo",
        "plain words".into(),
    );
    s.raw(&wire::frame(&text).unwrap()).await;
    let seen = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let seen = events(&state, id).await;
            if seen.len() == 6 {
                return seen;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("six events");
    assert_eq!(seen[5]["payload_text"], "plain words");
    assert_eq!(seen[5]["request_id"], Value::Null);
    assert_eq!(seen[4]["destination_id"], "web-1");
    assert_eq!(seen[4]["request_id"], 11);
    // An unprompted MEDIA_STATUS pushed from outside.
    let conn = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Some(c) = state
                .get_server(id)
                .await
                .and_then(|s| s.connections.keys().next().copied())
            {
                if state.has_peer_handle(id, c.as_u32()).await {
                    break c;
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let sent = state
        .send_to_peer(
            id,
            conn.as_u32(),
            json!({"type":"cast_send","namespace":wire::NS_MEDIA,"source_id":"web-1","payload":{"type":"MEDIA_STATUS","requestId":0,"status":[{"mediaSessionId":1,"playerState":"BUFFERING"}]}}),
            Duration::from_secs(10),
        )
        .await
        .unwrap();
    assert!(format!("{sent:?}").contains("Sent"), "{sent:?}");
    let (pushed, payload) = s.recv_json().await;
    assert_eq!(pushed.destination_id, "*");
    assert_eq!(payload["status"][0]["playerState"], "BUFFERING");
    // Without a namespace an unprompted send has no meaning and is refused.
    let refused = state
        .send_to_peer(
            id,
            conn.as_u32(),
            json!({"type":"cast_send","payload":{"type":"MEDIA_STATUS"}}),
            Duration::from_secs(10),
        )
        .await
        .unwrap();
    assert!(format!("{refused:?}").contains("namespace"), "{refused:?}");
}

#[tokio::test]
async fn frame_and_field_bounds() {
    let (_state, _id, addr) = start(handlers(), json!({})).await;
    // A frame at the bound is read and answered (an echo of a padded payload).
    let mut s = Sender::open(addr).await;
    let shell = CastMessage::text(
        "sender-0",
        "web-1",
        "urn:x-cast:com.example.echo",
        String::new(),
    );
    let overhead = wire::encode(&shell).len() + 2 + r#"{"pad":""}"#.len();
    let pad = "x".repeat(wire::MAX_MESSAGE - overhead);
    let at_bound = CastMessage::text(
        "sender-0",
        "web-1",
        "urn:x-cast:com.example.echo",
        json!({"pad": pad}).to_string(),
    );
    let frame = wire::frame(&at_bound).unwrap();
    assert_eq!(frame.len(), wire::MAX_MESSAGE + 4);
    s.raw(&frame).await;
    // The echo swaps ids of the same length, so it is exactly at the bound too and is sent.
    let (echo, payload) = s.recv_json().await;
    assert_eq!(wire::encode(&echo).len(), wire::MAX_MESSAGE);
    assert_eq!(payload["pad"].as_str().unwrap().len(), pad.len());
    // An answer one byte over the bound is refused (the handler's fault, not the sender's):
    // the request is at the bound and its echo goes to a destination one byte longer. No
    // answer is owed without a requestId, and the connection goes on.
    let wide = json!({"pad": "", "to": "sender-0x"}).to_string().len();
    let pad = "x".repeat(wire::MAX_MESSAGE - (wire::encode(&shell).len() + 2 + wide));
    let request = CastMessage::text(
        "sender-0",
        "web-1",
        "urn:x-cast:com.example.echo",
        json!({"pad": pad, "to": "sender-0x"}).to_string(),
    );
    assert_eq!(wire::encode(&request).len(), wire::MAX_MESSAGE);
    s.raw(&wire::frame(&request).unwrap()).await;
    s.send(wire::NS_HEARTBEAT, wire::PLATFORM, json!({"type":"PING"}))
        .await;
    let (_, payload) = s.recv_json().await;
    assert_eq!(payload["type"], "PONG", "the oversized echo was not sent");
    // One byte over the bound is refused from its length prefix and the connection closed.
    let mut s = Sender::open(addr).await;
    s.raw(&((wire::MAX_MESSAGE as u32 + 1).to_be_bytes())).await;
    assert!(
        s.closed_within(Duration::from_secs(10)).await,
        "an oversized frame was accepted"
    );
    // A field that declares more bytes than the frame holds closes the connection.
    let mut s = Sender::open(addr).await;
    s.raw(&[0, 0, 0, 4, 0x12, 0x7f, b'a', b'b']).await;
    assert!(s.closed_within(Duration::from_secs(10)).await);
    // An id over 128 bytes likewise; 128 is accepted.
    let mut s = Sender::open(addr).await;
    let ok = CastMessage::text(
        &"s".repeat(wire::MAX_ID),
        wire::PLATFORM,
        wire::NS_HEARTBEAT,
        r#"{"type":"PING"}"#.into(),
    );
    s.raw(&wire::frame(&ok).unwrap()).await;
    let (pong, _) = s.recv_json().await;
    assert_eq!(pong.destination_id.len(), wire::MAX_ID);
    let long = CastMessage::text(
        &"s".repeat(wire::MAX_ID + 1),
        wire::PLATFORM,
        wire::NS_HEARTBEAT,
        r#"{"type":"PING"}"#.into(),
    );
    s.raw(&wire::frame(&long).unwrap()).await;
    assert!(s.closed_within(Duration::from_secs(10)).await);
}

#[test]
fn the_decoder_refuses_what_cast_does_not_use() {
    let good = wire::encode(&CastMessage::text("a", "b", "urn:x-cast:x", "{}".into()));
    assert!(wire::decode(&good).is_ok());
    // An unknown varint field is skipped.
    let mut extra = good.clone();
    extra.extend_from_slice(&[0x40, 0x01]);
    assert!(wire::decode(&extra).is_ok());
    // A group (wire type 3) is refused, as is an eleven-byte varint.
    let mut group = good.clone();
    group.extend_from_slice(&[0x43]);
    assert!(wire::decode(&group).is_err());
    let mut long = good.clone();
    long.push(0x40);
    long.extend_from_slice(&[0xff; 10]);
    long.push(0x01);
    assert!(wire::decode(&long).is_err());
    // A protocol version other than CASTV2_1_0, a missing namespace.
    let mut version = good.clone();
    version[1] = 1;
    assert!(wire::decode(&version).is_err());
    assert!(wire::decode(&[
        0x08, 0x00, 0x12, 0x01, b'a', 0x1a, 0x01, b'b', 0x28, 0x00, 0x32, 0x00
    ])
    .is_err());
}

#[tokio::test]
async fn a_silent_sender_is_dropped_after_its_idle_timeout() {
    let (_state, _id, addr) = start(handlers(), json!({"idle_timeout_secs": 1})).await;
    let mut s = Sender::open(addr).await;
    let started = std::time::Instant::now();
    assert!(s.closed_within(Duration::from_secs(10)).await);
    let waited = started.elapsed();
    assert!(
        waited >= Duration::from_millis(900),
        "closed after {waited:?}"
    );
}

#[tokio::test]
async fn no_usable_answer_is_a_category() {
    // No handler at all and an unreachable model; a silent handler; an invalid answer.
    for handlers in [
        vec![],
        vec![json!({"event_pattern":"*","handler":{"type":"static","actions":[]}})],
        vec![
            json!({"event_pattern":"*","handler":{"type":"static","actions":[{"type":"cast_send","payload":"not an object"}]}}),
        ],
    ] {
        let (_state, _id, addr) = start(handlers, json!({})).await;
        let mut s = Sender::open(addr).await;
        s.send(
            wire::NS_RECEIVER,
            wire::PLATFORM,
            json!({"type":"GET_STATUS","requestId":42}),
        )
        .await;
        let (_, payload) = s.recv_json().await;
        assert_eq!(payload["type"], "INVALID_REQUEST");
        assert_eq!(payload["requestId"], 42);
        let text = payload.to_string();
        assert!(
            !text.contains("127.0.0.1:1") && !text.contains("error sending"),
            "{text}"
        );
        // A message without a requestId gets no answer; the connection goes on.
        s.send(wire::NS_MEDIA, "web-1", json!({"type":"MEDIA_STATUS"}))
            .await;
        s.send(wire::NS_HEARTBEAT, wire::PLATFORM, json!({"type":"PING"}))
            .await;
        let (_, payload) = s.recv_json().await;
        assert_eq!(payload["type"], "PONG");
    }
}

#[tokio::test]
async fn startup_parameters_are_checked() {
    for bad in [
        json!({"idle_timeout_secs": 0}),
        json!({"idle_timeout_secs": 86401}),
    ] {
        assert!(try_start(handlers(), bad.clone()).await.is_err(), "{bad}");
    }
    assert!(try_start(handlers(), json!({"idle_timeout_secs": 86400}))
        .await
        .is_ok());
}

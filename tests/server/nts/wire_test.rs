//! The NTS server on the wire, driven by a hand-written client: key establishment and its
//! refusals, authenticated time with fresh cookies, the NTS NAK, a bad authenticator, the
//! model-failure answers, and the bounds on both sides.
use super::support::{self, accepting, ke, ke_request, request};
use netget::server::nts::codec::{self, field, ke_error, record, Record};
use serde_json::json;
use std::{net::SocketAddr, time::Duration};

const WAIT: Duration = Duration::from_secs(10);

fn error_code(records: &[Record]) -> Option<u16> {
    records
        .iter()
        .find(|r| r.kind == record::ERROR)
        .map(|r| r.values()[0])
}

#[tokio::test]
async fn aes_siv_matches_rfc_5297_a1() {
    let key: [u8; 32] =
        hex::decode("fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")
            .unwrap()
            .try_into()
            .unwrap();
    let ad = hex::decode("101112131415161718191a1b1c1d1e1f2021222324252627").unwrap();
    let plain = hex::decode("112233445566778899aabbccddee").unwrap();
    let sealed = codec::siv_seal(&key, &[&ad], &plain);
    assert_eq!(
        hex::encode(&sealed),
        "85632d07c6e8f37f950acd320a2ecc9340c02b9690c4dc04daef7f6afe5c"
    );
    assert_eq!(codec::siv_open(&key, &[&ad], &sealed).unwrap(), plain);
    let mut forged = sealed.clone();
    forged[20] ^= 1;
    assert!(codec::siv_open(&key, &[&ad], &forged).is_err());
}

#[tokio::test]
async fn key_establishment_then_authenticated_time_with_fresh_cookies() {
    let server = support::start(accepting(3), json!({})).await;
    let (records, keys) = ke(&server, &ke_request()).await;
    let records = records.expect("a KE answer");
    let next: Vec<_> = records
        .iter()
        .find(|r| r.kind == record::NEXT_PROTOCOL)
        .unwrap()
        .values();
    assert_eq!(next, [codec::NEXT_PROTOCOL_NTPV4]);
    let aead: Vec<_> = records
        .iter()
        .find(|r| r.kind == record::AEAD_ALGORITHM)
        .unwrap()
        .values();
    assert_eq!(aead, [codec::AEAD_AES_SIV_CMAC_256]);
    let cookies = support::cookies(&records);
    assert_eq!(cookies.len(), 3);
    assert!(cookies.iter().all(|c| c.len() == codec::COOKIE_LEN));
    assert_eq!(records.last().unwrap().kind, record::END_OF_MESSAGE);
    let ntp = SocketAddr::from(([127, 0, 0, 1], support::ntp_port(&records)));

    let req = request(&keys, &cookies[0], 2, 0, 0);
    let reply = support::exchange(ntp, &req.packet, WAIT)
        .await
        .expect("a reply");
    let (header, inner) = support::open_reply(&keys, &req, &reply);
    assert_eq!(header[1], 3, "the handler's stratum");
    assert_eq!(&header[12..16], b"GPS\0");
    let inner = inner.expect("an authenticated reply");
    let fresh: Vec<_> = inner.iter().filter(|f| f.kind == field::COOKIE).collect();
    assert_eq!(fresh.len(), 3, "one cookie plus one per placeholder");

    // A fresh cookie works as well as the first.
    let again = request(&keys, &fresh[0].body, 0, 0, 0);
    let reply = support::exchange(ntp, &again.packet, WAIT)
        .await
        .expect("a reply");
    let (_, inner) = support::open_reply(&keys, &again, &reply);
    assert_eq!(
        inner
            .unwrap()
            .iter()
            .filter(|f| f.kind == field::COOKIE)
            .count(),
        1
    );
    let events = server.events("nts_ntp_request").await;
    assert_eq!(events.len(), 2);
    assert_eq!(events[0]["cookies_requested"], 3);
    server.log_line("decision=rule_answer").await;
}

#[tokio::test]
async fn a_cookie_not_from_this_server_gets_an_nts_nak() {
    let server = support::start(accepting(1), json!({})).await;
    let (records, keys) = ke(&server, &ke_request()).await;
    let records = records.unwrap();
    let ntp = SocketAddr::from(([127, 0, 0, 1], support::ntp_port(&records)));
    let mut cookie = support::cookies(&records).remove(0);
    cookie[30] ^= 0xff;
    let req = request(&keys, &cookie, 0, 0, 0);
    let reply = support::exchange(ntp, &req.packet, WAIT)
        .await
        .expect("a NAK");
    let (header, inner) = support::open_reply(&keys, &req, &reply);
    assert_eq!(header[1], 0, "Kiss-o'-Death");
    assert_eq!(&header[12..16], b"NTSN");
    assert!(inner.is_none(), "an NTS NAK is not authenticated");
    server.log_line("decision=fail_closed_bad_cookie").await;
    assert!(server.events("nts_ntp_request").await.is_empty());
}

#[tokio::test]
async fn a_bad_authenticator_gets_no_answer_and_a_good_one_does() {
    let server = support::start(accepting(1), json!({})).await;
    let (records, keys) = ke(&server, &ke_request()).await;
    let records = records.unwrap();
    let ntp = SocketAddr::from(([127, 0, 0, 1], support::ntp_port(&records)));
    let cookie = support::cookies(&records).remove(0);
    let mut req = request(&keys, &cookie, 0, 0, 0);
    let last = req.packet.len() - 1;
    req.packet[last] ^= 1;
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.send_to(&req.packet, ntp).await.unwrap();
    server
        .log_line("decision=fail_closed_bad_authenticator")
        .await;
    // The control: the same request unmodified, from the same socket, is answered - and it
    // is the first datagram that socket receives.
    req.packet[last] ^= 1;
    socket.send_to(&req.packet, ntp).await.unwrap();
    let mut buf = vec![0u8; 2048];
    let (n, _) = tokio::time::timeout(WAIT, socket.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let (header, inner) = support::open_reply(&keys, &req, &buf[..n]);
    assert_eq!(header[1], 3);
    assert!(inner.is_some());
}

#[tokio::test]
async fn key_establishment_refusals_are_error_records() {
    // The handler refuses.
    let server = support::start(
        vec![json!({"event_pattern":"nts_ke_request","handler":{"type":"static","actions":[{"type":"nts_ke_reject","error":"bad_request"}]}})],
        json!({}),
    )
    .await;
    let (records, _) = ke(&server, &ke_request()).await;
    assert_eq!(error_code(&records.unwrap()), Some(ke_error::BAD_REQUEST));
    server.log_line("decision=model_reject").await;

    // An unknown critical record is refused without asking.
    let mut odd = codec::encode_records(&[
        Record::u16s(true, record::NEXT_PROTOCOL, &[0]),
        Record::u16s(false, record::AEAD_ALGORITHM, &[15]),
        Record::new(true, 0x4321, vec![1, 2]),
    ]);
    odd.extend(codec::encode_records(&[Record::new(
        true,
        record::END_OF_MESSAGE,
        vec![],
    )]));
    let (records, _) = ke(&server, &odd).await;
    assert_eq!(
        error_code(&records.unwrap()),
        Some(ke_error::UNRECOGNIZED_CRITICAL_RECORD)
    );

    // No protocol in common: an empty Next Protocol record.
    let other = codec::encode_records(&[
        Record::u16s(true, record::NEXT_PROTOCOL, &[0x8000]),
        Record::u16s(false, record::AEAD_ALGORITHM, &[15]),
        Record::new(true, record::END_OF_MESSAGE, vec![]),
    ]);
    let (records, _) = ke(&server, &other).await;
    let records = records.unwrap();
    let next = records
        .iter()
        .find(|r| r.kind == record::NEXT_PROTOCOL)
        .unwrap();
    assert!(next.body.is_empty());
    assert_eq!(
        server.events("nts_ke_request").await.len(),
        1,
        "only the first was asked"
    );
}

#[tokio::test]
async fn model_failure_is_an_internal_error_and_an_authenticated_init() {
    // No handler for anything: KE goes to the (unreachable) model.
    let server = support::start(vec![], json!({})).await;
    let (records, _) = ke(&server, &ke_request()).await;
    assert_eq!(
        error_code(&records.unwrap()),
        Some(ke_error::INTERNAL_SERVER_ERROR)
    );
    server.log_line("decision=fail_closed_llm").await;

    // KE answered by a rule, time by the unreachable model.
    let server = support::start(vec![accepting(1).remove(0)], json!({})).await;
    let (records, keys) = ke(&server, &ke_request()).await;
    let records = records.unwrap();
    let ntp = SocketAddr::from(([127, 0, 0, 1], support::ntp_port(&records)));
    let req = request(&keys, &support::cookies(&records)[0], 0, 0, 0);
    let reply = support::exchange(ntp, &req.packet, Duration::from_secs(60))
        .await
        .expect("an answer despite the failure");
    let (header, inner) = support::open_reply(&keys, &req, &reply);
    assert_eq!(header[1], 0);
    assert_eq!(&header[12..16], b"INIT");
    assert!(inner.is_some(), "the failure answer is authenticated");
}

#[tokio::test]
async fn the_ke_request_size_bound() {
    let server = support::start(accepting(1), json!({})).await;
    // Pad with a non-critical unknown record to exactly the bound, then one byte over.
    let pad = |total: usize| {
        let base = ke_request().len() + 4;
        let records = vec![
            Record::u16s(true, record::NEXT_PROTOCOL, &[0]),
            Record::u16s(false, record::AEAD_ALGORITHM, &[15]),
            Record::new(false, 0x1234, vec![0; total - base]),
            Record::new(true, record::END_OF_MESSAGE, vec![]),
        ];
        let bytes = codec::encode_records(&records);
        assert_eq!(bytes.len(), total);
        bytes
    };
    let (records, _) = ke(&server, &pad(codec::MAX_KE_REQUEST)).await;
    assert!(support::cookies(&records.expect("the bound itself completes")).len() == 1);
    let (records, _) = ke(&server, &pad(codec::MAX_KE_REQUEST + 1)).await;
    assert!(
        records.is_none(),
        "one byte over is closed without an answer"
    );
    server.log_line("decision=fail_closed_bad_request").await;
}

#[tokio::test]
async fn the_ke_handshake_timeout() {
    let server = support::start(accepting(1), json!({"handshake_timeout_secs": 1})).await;
    let started = std::time::Instant::now();
    let mut idle = tokio::net::TcpStream::connect(server.ke).await.unwrap();
    let mut buf = [0u8; 16];
    let n = tokio::time::timeout(WAIT, tokio::io::AsyncReadExt::read(&mut idle, &mut buf))
        .await
        .expect("closed by the server")
        .unwrap_or(0);
    assert_eq!(n, 0);
    assert!(started.elapsed() >= Duration::from_millis(900));
    server.log_line("decision=fail_closed_timeout").await;
    // A client inside the timeout completes.
    let (records, _) = ke(&server, &ke_request()).await;
    assert!(records.is_some());
    for bad in [0, 301] {
        let refused = support::try_start(vec![], json!({"handshake_timeout_secs": bad})).await;
        assert!(
            refused.is_err(),
            "handshake_timeout_secs {bad} must be refused"
        );
    }
}

#[tokio::test]
async fn the_datagram_and_extension_field_bounds() {
    let server = support::start(accepting(1), json!({})).await;
    let (records, keys) = ke(&server, &ke_request()).await;
    let records = records.unwrap();
    let ntp = SocketAddr::from(([127, 0, 0, 1], support::ntp_port(&records)));
    let cookie = support::cookies(&records).remove(0);
    let size = |extra_len: usize| request(&keys, &cookie, 0, 1, extra_len).packet.len();
    // One unknown field sized so the datagram is exactly the bound.
    let base = size(0);
    let exact = request(&keys, &cookie, 0, 1, codec::MAX_NTP_DATAGRAM - base);
    assert_eq!(exact.packet.len(), codec::MAX_NTP_DATAGRAM);
    let reply = support::exchange(ntp, &exact.packet, WAIT).await;
    assert!(
        reply.is_some(),
        "a datagram of exactly the bound is answered"
    );
    let over = request(&keys, &cookie, 0, 1, codec::MAX_NTP_DATAGRAM - base + 4);
    assert!(over.packet.len() > codec::MAX_NTP_DATAGRAM);
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.send_to(&over.packet, ntp).await.unwrap();
    server.log_line("decision=fail_closed_oversized").await;

    // Fields: unique id, cookie, authenticator and 13 more is the bound; 14 more is over.
    let at_bound = request(&keys, &cookie, 0, codec::MAX_EXTENSION_FIELDS - 3, 4);
    assert!(support::exchange(ntp, &at_bound.packet, WAIT)
        .await
        .is_some());
    let beyond = request(&keys, &cookie, 0, codec::MAX_EXTENSION_FIELDS - 2, 4);
    socket.send_to(&beyond.packet, ntp).await.unwrap();
    server.log_line("decision=fail_closed_not_nts").await;

    // Cookies: placeholders beyond seven still get eight.
    let many = request(&keys, &cookie, 10, 0, 0);
    let reply = support::exchange(ntp, &many.packet, WAIT).await.unwrap();
    let (_, inner) = support::open_reply(&keys, &many, &reply);
    assert_eq!(
        inner
            .unwrap()
            .iter()
            .filter(|f| f.kind == field::COOKIE)
            .count(),
        codec::MAX_COOKIES
    );
}

#[tokio::test]
async fn the_pending_request_bound() {
    use netget::server::nts::MAX_PENDING_REQUESTS;
    let server = support::start(
        vec![
            accepting(1).remove(0),
            json!({"event_pattern":"nts_ntp_request","handler":{"type":"manual","timeout_secs":120}}),
        ],
        json!({}),
    )
    .await;
    let (records, keys) = ke(&server, &ke_request()).await;
    let records = records.unwrap();
    let ntp = SocketAddr::from(([127, 0, 0, 1], support::ntp_port(&records)));
    let cookie = support::cookies(&records).remove(0);
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    for _ in 0..MAX_PENDING_REQUESTS {
        let req = request(&keys, &cookie, 0, 0, 0);
        socket.send_to(&req.packet, ntp).await.unwrap();
    }
    // Wait until every one of them is parked for the manual handler: the bound itself is
    // admitted. (A parked event reaches the access log only once it is answered.)
    tokio::time::timeout(Duration::from_secs(30), async {
        while server.state.list_intercepts().await.len() < MAX_PENDING_REQUESTS {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the bound itself is admitted");
    let one_more = request(&keys, &cookie, 0, 0, 0);
    socket.send_to(&one_more.packet, ntp).await.unwrap();
    let mut buf = vec![0u8; 2048];
    let (n, _) = tokio::time::timeout(WAIT, socket.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let (header, inner) = support::open_reply(&keys, &one_more, &buf[..n]);
    assert_eq!(
        &header[12..16],
        b"RATE",
        "one over the bound is told to slow down"
    );
    assert!(inner.is_some());
    server.log_line("decision=fail_closed_pending_limit").await;
}

/// The KE deadline reaches past the TLS handshake: a client that completes TLS and then says
/// nothing is closed when the deadline passes, not left holding its slot.
#[tokio::test]
async fn the_ke_deadline_covers_the_request_after_the_handshake() {
    let server = support::start(accepting(1), json!({"handshake_timeout_secs": 1})).await;
    let tcp = tokio::net::TcpStream::connect(server.ke).await.unwrap();
    let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let started = std::time::Instant::now();
    let mut tls = tokio_rustls::TlsConnector::from(server.tls())
        .connect(name, tcp)
        .await
        .expect("TLS handshake");
    let mut buf = [0u8; 16];
    let n = tokio::time::timeout(WAIT, tokio::io::AsyncReadExt::read(&mut tls, &mut buf))
        .await
        .expect("closed by the server")
        .unwrap_or(0);
    assert_eq!(n, 0, "no answer to a request never sent");
    assert!(started.elapsed() >= Duration::from_millis(900));
    server.log_line("decision=fail_closed_timeout").await;
}

/// `MAX_CONNECTIONS` KE connections are admitted (each gets a connection row); one more is
/// closed at once and logged; releasing one admitted connection lets a full KE through.
#[tokio::test]
async fn the_ke_connection_cap() {
    use netget::server::nts::MAX_CONNECTIONS;
    let server = support::start(accepting(1), json!({"handshake_timeout_secs": 120})).await;
    let mut held = Vec::new();
    for _ in 0..MAX_CONNECTIONS {
        held.push(tokio::net::TcpStream::connect(server.ke).await.unwrap());
    }
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let active = server
                .state
                .get_server(server.id)
                .await
                .map(|s| {
                    s.connections
                        .values()
                        .filter(|c| {
                            matches!(c.status, netget::state::server::ConnectionStatus::Active)
                        })
                        .count()
                })
                .unwrap_or(0);
            if active >= MAX_CONNECTIONS {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the bound itself is admitted");

    let mut over = tokio::net::TcpStream::connect(server.ke).await.unwrap();
    let mut buf = [0u8; 16];
    let closed = tokio::time::timeout(WAIT, tokio::io::AsyncReadExt::read(&mut over, &mut buf))
        .await
        .expect("one over the cap is closed promptly");
    assert!(matches!(closed, Ok(0) | Err(_)), "{closed:?}");
    server.log_line("decision=fail_closed_connection_cap").await;

    // Releasing one admitted connection frees a slot: a full key establishment completes.
    drop(held.pop());
    let (addr, tls) = (server.ke, server.tls());
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let tls = tls.clone();
            let attempt =
                tokio::spawn(async move { support::ke_at(addr, tls, &ke_request()).await.0 }).await;
            if let Ok(Some(_)) = attempt {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("a released slot admits a new key establishment");
    drop(held);
}

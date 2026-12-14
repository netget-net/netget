//! The BMC on raw RMCP: ASF ping, Get Channel Authentication Capabilities, the cipher suite
//! list, Open Session refusals, and the bounds - datagram size, session count and session
//! timeout - each with both sides. Full sessions are in `real_client_test.rs`, run by
//! third-party consoles.
use crate::helpers::in_process::{start_server, try_start_server};
use netget::server::ipmi::codec::{self, OpenSessionRequest, Packet};
use serde_json::json;
use std::{net::SocketAddr, time::Duration};
use tokio::net::UdpSocket;

async fn ask(socket: &UdpSocket, to: SocketAddr, datagram: &[u8]) -> Option<Vec<u8>> {
    socket.send_to(datagram, to).await.unwrap();
    let mut buf = vec![0u8; 2048];
    match tokio::time::timeout(Duration::from_secs(5), socket.recv_from(&mut buf)).await {
        Ok(Ok((n, _))) => Some(buf[..n].to_vec()),
        _ => None,
    }
}

/// Open Session request for cipher suite 17 from console session `sid`.
fn open(sid: u32, auth: u8) -> Vec<u8> {
    let request = codec::encode_open_request(&OpenSessionRequest {
        tag: sid as u8,
        max_privilege: 4,
        console_sid: sid,
        auth,
        integrity: if auth == 3 { 4 } else { 1 },
        confidentiality: 1,
    });
    codec::encode_v20(0x10, 0, 0, &request, None)
}

fn open_status(reply: &[u8]) -> u8 {
    match codec::decode(reply).expect("an RMCP+ reply") {
        Packet::V20(frame) => codec::decode_open_response(&frame.payload).unwrap().status,
        other => panic!("not an RMCP+ reply: {other:?}"),
    }
}

#[tokio::test]
async fn ping_and_channel_capabilities_need_no_session() {
    let server = start_server("ipmi", vec![], json!({})).await;
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let pong = ask(&s, server.addr, &codec::encode_ping(9))
        .await
        .expect("a pong");
    assert_eq!(pong, codec::encode_pong(9));

    // Get Channel Authentication Capabilities, IPMI v1.5 framed, asking for v2.0 data.
    let caps = codec::encode_request(0x06, 1, 0x38, &[0x8e, 0x04]);
    let reply = ask(&s, server.addr, &codec::encode_v15(0, 0, &caps))
        .await
        .expect("caps");
    let Packet::V15 { message, .. } = codec::decode(&reply).unwrap() else {
        panic!("a v1.5 reply")
    };
    let response = codec::decode_response(&message).unwrap();
    assert_eq!(response.completion, 0);
    assert_eq!(
        response.data[1] & 0x80,
        0x80,
        "IPMI v2.0 extended capabilities"
    );
    assert_eq!(response.data[3] & 0x02, 0x02, "RMCP+ supported");
    assert!(
        server.events("ipmi_command").await.is_empty(),
        "nothing asked the handler"
    );
}

#[tokio::test]
async fn open_session_refuses_what_it_cannot_speak() {
    let server = start_server("ipmi", vec![], json!({})).await;
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    // Authentication algorithm 0 (none) is not offered: it would mean no password at all.
    let reply = ask(&s, server.addr, &open(1, 0)).await.unwrap();
    assert_eq!(
        open_status(&reply),
        0x04,
        "invalid authentication algorithm"
    );
    server.log_line("decision=fail_closed_open_session").await;
    // The control: HMAC-SHA256 with AES opens.
    let reply = ask(&s, server.addr, &open(2, 3)).await.unwrap();
    assert_eq!(open_status(&reply), 0);
}

#[tokio::test]
async fn the_session_count_bound() {
    let server = start_server("ipmi", vec![], json!({"max_sessions": 2})).await;
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    for sid in [1, 2] {
        let reply = ask(&s, server.addr, &open(sid, 3)).await.unwrap();
        assert_eq!(open_status(&reply), 0, "session {sid} is within the bound");
    }
    let reply = ask(&s, server.addr, &open(3, 3)).await.unwrap();
    assert_eq!(open_status(&reply), 0x01, "insufficient resources");
    for bad in [0, 257] {
        assert!(
            try_start_server("ipmi", vec![], json!({"max_sessions": bad}))
                .await
                .is_err()
        );
    }
}

#[tokio::test]
async fn the_session_timeout() {
    let server = start_server(
        "ipmi",
        vec![],
        json!({"max_sessions": 1, "session_timeout_secs": 1}),
    )
    .await;
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    assert_eq!(
        open_status(&ask(&s, server.addr, &open(1, 3)).await.unwrap()),
        0
    );
    // Within the timeout the slot is still taken.
    assert_eq!(
        open_status(&ask(&s, server.addr, &open(2, 3)).await.unwrap()),
        0x01
    );
    let started = std::time::Instant::now();
    loop {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if open_status(&ask(&s, server.addr, &open(3, 3)).await.unwrap()) == 0 {
            break;
        }
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "the idle session never expired"
        );
    }
    assert!(started.elapsed() >= Duration::from_millis(500));
    assert!(
        try_start_server("ipmi", vec![], json!({"session_timeout_secs": 0}))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn the_datagram_size_bound() {
    let server = start_server("ipmi", vec![], json!({})).await;
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut exact = codec::encode_ping(1);
    exact.resize(codec::MAX_DATAGRAM, 0);
    s.send_to(&exact, server.addr).await.unwrap();
    let mut over = exact.clone();
    over.push(0);
    s.send_to(&over, server.addr).await.unwrap();
    server.log_line("decision=fail_closed_oversized").await;
    // Exactly the bound was read (and answered or refused as a malformed ping), never
    // dropped for its size: exactly one oversized line.
    let oversized = server
        .logs
        .lock()
        .unwrap()
        .iter()
        .filter(|l| l.contains("fail_closed_oversized"))
        .count();
    assert_eq!(oversized, 1);
}

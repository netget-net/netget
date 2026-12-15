//! What a hostile SSH client controls beneath the handler, and the bound NetGet puts on each.
//!
//! russh 0.45 and russh-sftp 2.1 own the transport and the SFTP framing, and each of these was
//! found by reading their source rather than trusting it (`src/server/ssh/AGENTS.md`, "The
//! crates beneath"). Every test drives the defect from the wire with libssh2 or a raw socket,
//! and each was checked by removing NetGet's bound and watching it fail.
//!
//! | what the peer sends | without the bound | with it |
//! |---|---|---|
//! | `zlib` in its KEXINIT | russh's inflater has no output cap: one packet becomes ~260 MB | the server offers `none` only |
//! | CHANNEL_OPEN with maximum packet 0 | the first echoed byte loops forever queueing empty packets | the channel is refused |
//! | an SFTP length of `FF FF FF FF` | `vec![0; 4 GiB]`, then a wait for 4 GiB | the channel is closed |
//! | a seventh password | one more model call, without end | the connection ends |
//!
//! No model: the LLM endpoint is a dead port and every rule is static. Loopback only.

use std::io::{Read, Write};
use std::time::{Duration, Instant};

use netget::cli::management::ServerForm;
use netget::server::ssh::{MAX_AUTH_ATTEMPTS, MAX_SFTP_PACKET_BYTES};
use netget::state::app_state::AppState;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

async fn start_server(allow: bool) -> (AppState, u16) {
    let state = AppState::new_with_options(false, "http://127.0.0.1:1".to_string());
    state
        .set_llm_client(netget::llm::OllamaClient::new(
            "http://127.0.0.1:1".to_string(),
        ))
        .await;
    let (tx, _rx) = mpsc::unbounded_channel();
    let server_id = ServerForm {
        protocol: "ssh".to_string(),
        port: Some(0),
        instruction: Some(String::new()),
        event_handlers: Some(vec![serde_json::json!({
            "event_pattern": "ssh_auth",
            "handler": {"type": "static", "actions": [
                {"type": "ssh_auth_decision", "allowed": allow}
            ]}
        })]),
        ..Default::default()
    }
    .create(&state, tx)
    .await
    .expect("create ssh server");
    for _ in 0..300 {
        if let Some(s) = state.get_server(server_id).await {
            if let Some(addr) = s.local_addr {
                return (state, addr.port());
            }
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    panic!("SSH server never bound a port");
}

/// An authenticated libssh2 session (the handler admits everyone).
fn session(port: u16) -> ssh2::Session {
    let tcp = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect");
    let mut sess = ssh2::Session::new().expect("libssh2 session");
    sess.set_tcp_stream(tcp);
    sess.set_timeout(30_000);
    sess.handshake().expect("SSH handshake");
    sess.userauth_password("operator", "anything")
        .expect("password login");
    sess
}

/// The server's KEXINIT, read in clear from a raw socket, offers no compression.
#[tokio::test]
async fn the_server_offers_no_compression() {
    let (_state, port) = start_server(true).await;
    let mut tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    tcp.write_all(b"SSH-2.0-netget-probe\r\n").await.unwrap();

    // The identification line, then the first binary packet, which is the server's KEXINIT.
    let mut seen = Vec::new();
    let mut byte = [0u8; 1];
    while !seen.ends_with(b"\n") {
        tcp.read_exact(&mut byte)
            .await
            .expect("identification line");
        seen.push(byte[0]);
    }
    let mut len = [0u8; 4];
    tcp.read_exact(&mut len).await.expect("packet length");
    let mut packet = vec![0u8; u32::from_be_bytes(len) as usize];
    tcp.read_exact(&mut packet).await.expect("packet");
    let padding = packet[0] as usize;
    let payload = &packet[1..packet.len() - padding];
    assert_eq!(payload[0], 20, "the first packet is not KEXINIT");

    // Ten name-lists after the 16-byte cookie: kex, host key, two ciphers, two MACs, then the
    // two compression lists.
    let mut rest = &payload[17..];
    let mut lists = Vec::new();
    for _ in 0..10 {
        let n = u32::from_be_bytes(rest[..4].try_into().unwrap()) as usize;
        lists.push(String::from_utf8_lossy(&rest[4..4 + n]).into_owned());
        rest = &rest[4 + n..];
    }
    assert_eq!(
        (&lists[6][..], &lists[7][..]),
        ("none", "none"),
        "the server offers compression ({:?} / {:?}); russh's zlib inflater has no output \
         bound, so a client choosing it can inflate one packet into hundreds of megabytes",
        lists[6],
        lists[7]
    );
}

/// A session channel declaring a maximum packet size of zero is refused; the same open with a
/// real packet size is the control.
#[tokio::test]
async fn a_session_channel_with_a_zero_packet_size_is_refused() {
    let (_state, port) = start_server(true).await;
    let outcome = tokio::task::spawn_blocking(move || {
        let sess = session(port);
        let zero = sess
            .channel_open("session", 2 * 1024 * 1024, 0, None)
            .map(|_| ());
        let normal = sess
            .channel_open("session", 2 * 1024 * 1024, 32 * 1024, None)
            .map(|_| ());
        (zero, normal)
    })
    .await
    .expect("libssh2 task");
    assert!(
        outcome.0.is_err(),
        "a channel with maximum packet size 0 was opened; russh would loop forever on the \
         first byte written to it"
    );
    assert!(
        outcome.1.is_ok(),
        "the control channel, with a real packet size, was refused: {:?}",
        outcome.1
    );
}

/// The guard on its own, either side of the bound.
#[tokio::test]
async fn the_sftp_length_guard_passes_the_bound_and_refuses_one_more() {
    use netget::server::ssh::sftp_guard::SftpLengthGuard;

    for (length, passes) in [
        (MAX_SFTP_PACKET_BYTES, true),
        (MAX_SFTP_PACKET_BYTES + 1, false),
    ] {
        let (mut peer, ours) = tokio::io::duplex(64 * 1024);
        let (mut guard, mut refused) = SftpLengthGuard::new(ours);
        let writer = tokio::spawn(async move {
            peer.write_all(&(length as u32).to_be_bytes()).await.ok();
            let body = vec![7u8; length];
            peer.write_all(&body).await.ok();
            peer
        });
        let started = Instant::now();
        let mut header = [0u8; 4];
        let first = guard.read_exact(&mut header).await;
        if passes {
            first.expect("a length at the bound passes");
            let mut body = vec![0u8; length];
            guard.read_exact(&mut body).await.expect("the body passes");
            assert!(body.iter().all(|b| *b == 7));
            assert!(
                refused.try_recv().is_err(),
                "a legal length fired the refusal"
            );
        } else {
            let err = first.expect_err("a length one past the bound was handed on");
            assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
            assert!(refused.try_recv().is_ok(), "the refusal was not signalled");
        }
        assert!(started.elapsed() < Duration::from_secs(5));
        writer.abort();
    }
}

/// From the wire: an SFTP length of `FF FF FF FF` ends the subsystem's channel promptly.
#[tokio::test]
async fn an_oversized_sftp_length_closes_the_channel() {
    let (_state, port) = start_server(true).await;
    let read = tokio::task::spawn_blocking(move || {
        let sess = session(port);
        sess.set_timeout(20_000);
        let mut channel = sess.channel_session().expect("session channel");
        channel.subsystem("sftp").expect("sftp subsystem");
        channel.write_all(&[0xFF, 0xFF, 0xFF, 0xFF]).expect("write");
        let mut buf = [0u8; 64];
        let started = Instant::now();
        let r = channel.read(&mut buf).map_err(|e| e.to_string());
        (r, started.elapsed(), channel.eof())
    })
    .await
    .expect("libssh2 task");
    assert!(
        matches!(read.0, Ok(0)),
        "the channel was not closed after a 4 GiB SFTP length (read: {:?} after {:?}); \
         russh-sftp allocates the length and waits for its bytes",
        read.0,
        read.1
    );
    assert!(read.2, "the channel did not reach EOF");
}

/// Six refused passwords are answered as refusals; the seventh ends the connection.
#[tokio::test]
async fn login_attempts_past_max_auth_tries_end_the_connection() {
    let (_state, port) = start_server(false).await;
    let codes = tokio::task::spawn_blocking(move || {
        let tcp = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect");
        let mut sess = ssh2::Session::new().expect("libssh2 session");
        sess.set_tcp_stream(tcp);
        sess.set_timeout(30_000);
        sess.handshake().expect("SSH handshake");
        (1..=MAX_AUTH_ATTEMPTS + 2)
            .map(|i| {
                sess.userauth_password("root", &format!("guess{i}"))
                    .err()
                    .map(|e| e.code())
            })
            .collect::<Vec<_>>()
    })
    .await
    .expect("libssh2 task");
    let refused = ssh2::ErrorCode::Session(-18); // LIBSSH2_ERROR_AUTHENTICATION_FAILED
    for (i, code) in codes.iter().enumerate().take(MAX_AUTH_ATTEMPTS as usize) {
        assert_eq!(
            *code,
            Some(refused),
            "attempt {} was not an ordinary refusal",
            i + 1
        );
    }
    let past = &codes[MAX_AUTH_ATTEMPTS as usize..];
    assert!(
        past.iter().all(|c| c.is_some() && *c != Some(refused)),
        "attempts past MaxAuthTries were still answered as refusals ({past:?}); the connection \
         should have ended"
    );
}

//! The lockstep's failure cases, driven from raw UDP sockets so each one can be provoked.
//!
//! Real clients rarely lose a datagram on loopback, so `real_client_test.rs` cannot show any
//! of this: what a client does when a packet is late, repeated, or from the wrong place.
//!
//! * **A repeated RRQ is one transfer.** Two copies of the same request from the same port
//!   (what a client sends while the model is thinking) reach the model once and produce one
//!   stream of DATA from one TID. Verified by removing `claim_request`: the read rule is then
//!   called twice and a second TID answers (block 1 then arrives from another port).
//! * **An unacknowledged block is sent again**, on the same TID, and the transfer continues
//!   once it is acknowledged.
//! * **A stale ACK is not answered** (no Sorcerer's Apprentice), and **a stranger's datagram on
//!   the TID gets ERROR 5** without disturbing the transfer.
//! * **A repeated upload block gets its ACK again and does not reach the model**: the data-block
//!   rule expects exactly as many calls as there are distinct blocks.
//! * **Lost final ACKs are recoverable during dally.** A repeat gets the same ACK and the
//!   peer can start a new transfer after the original dally window.
//! * **Silence ends both transfer directions.** Each sends the outstanding packet six
//!   times, then admits a fresh request from that same peer.
//! * **Retries follow the two-second deadline** for both DATA and ACK.
//! * **A netascii download is encoded**: its lines end CR LF on the wire.

use crate::server::helpers::{start_netget_server, E2EResult, NetGetConfig};
use netget::cli::management::ServerForm;
use netget::llm::OllamaClient;
use netget::state::AppState;
use serde_json::json;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::time::{advance, timeout, Instant};

fn request(opcode: u16, filename: &str) -> Vec<u8> {
    request_in(opcode, filename, "octet")
}

fn request_in(opcode: u16, filename: &str, mode: &str) -> Vec<u8> {
    let mut packet = opcode.to_be_bytes().to_vec();
    packet.extend_from_slice(filename.as_bytes());
    packet.push(0);
    packet.extend_from_slice(mode.as_bytes());
    packet.push(0);
    packet
}

fn ack(block: u16) -> Vec<u8> {
    let mut packet = 4u16.to_be_bytes().to_vec();
    packet.extend_from_slice(&block.to_be_bytes());
    packet
}

fn data(block: u16, bytes: &[u8]) -> Vec<u8> {
    let mut packet = 3u16.to_be_bytes().to_vec();
    packet.extend_from_slice(&block.to_be_bytes());
    packet.extend_from_slice(bytes);
    packet
}

/// The next datagram, its sender, opcode and block (or error code).
async fn recv(socket: &UdpSocket, secs: u64) -> E2EResult<(SocketAddr, u16, u16, Vec<u8>)> {
    let mut buf = vec![0u8; 600];
    let (n, from) = timeout(Duration::from_secs(secs), socket.recv_from(&mut buf))
        .await
        .map_err(|_| format!("no datagram within {secs}s"))??;
    let packet = buf[..n].to_vec();
    assert!(n >= 4, "short packet {packet:?}");
    let opcode = u16::from_be_bytes([packet[0], packet[1]]);
    let field = u16::from_be_bytes([packet[2], packet[3]]);
    Ok((from, opcode, field, packet[4..].to_vec()))
}

/// Nothing arrives within the observation window.
async fn quiet(socket: &UdpSocket, window: Duration) -> bool {
    let mut buf = vec![0u8; 600];
    timeout(window, socket.recv_from(&mut buf)).await.is_err()
}

/// Wait for the transfer's receive loop without supplying its expected DATA or ACK.
async fn probe_transfer(probe: &UdpSocket, tid: SocketAddr) -> E2EResult<()> {
    probe.send_to(&ack(0), tid).await?;
    let (from, opcode, code, _) = recv(probe, 5).await?;
    assert_eq!((from, opcode, code), (tid, 5, 5));
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn tftp_download_and_upload_retry_at_two_seconds() -> E2EResult<()> {
    // Keep virtual time fixed while the kernel queues loopback datagrams. The wall-clock
    // escape lets a missing reply hit recv's virtual timeout.
    let (release_clock, hold_clock) = std::sync::mpsc::channel::<()>();
    let clock_guard = tokio::task::spawn_blocking(move || {
        let _ = hold_clock.recv_timeout(Duration::from_secs(20));
    });

    let state = AppState::new_with_options(false, "http://127.0.0.1:1".into());
    state.set_llm_client(OllamaClient::disabled()).await;
    let (tx, _status) = tokio::sync::mpsc::unbounded_channel();
    let rule = |event, action| json!({"event_pattern": event, "handler": {"type": "static", "actions": [action]}});
    let server_id = ServerForm {
        protocol: "TFTP".into(),
        host: Some("127.0.0.1".into()),
        port: Some(0),
        instruction: Some(String::new()),
        event_handlers: Some(vec![
            rule(
                "tftp_read_request",
                json!({"type": "send_tftp_file", "content": "fixture"}),
            ),
            rule(
                "tftp_write_request",
                json!({"type": "send_tftp_ack", "block_number": 0}),
            ),
            rule(
                "tftp_data_block",
                json!({"type": "send_tftp_ack", "block_number": 1}),
            ),
        ]),
        ..Default::default()
    }
    .create(&state, tx)
    .await?;
    let listener = state
        .get_server(server_id)
        .await
        .unwrap()
        .local_addr
        .unwrap();
    let reader = UdpSocket::bind("127.0.0.1:0").await?;
    let writer = UdpSocket::bind("127.0.0.1:0").await?;
    let probe = UdpSocket::bind("127.0.0.1:0").await?;
    let started_at = Instant::now();
    reader.send_to(&request(1, "fixture.txt"), listener).await?;
    writer.send_to(&request(2, "upload.txt"), listener).await?;
    let (download, upload_ack) = tokio::try_join!(recv(&reader, 5), recv(&writer, 5))?;
    let (read_tid, write_tid) = (download.0, upload_ack.0);
    assert_ne!(read_tid, write_tid);
    assert_eq!(download, (read_tid, 3, 1, b"fixture".to_vec()));
    assert_eq!(upload_ack, (write_tid, 4, 0, Vec::new()));
    for tid in [read_tid, write_tid] {
        probe_transfer(&probe, tid).await?;
    }
    assert_eq!(
        Instant::now(),
        started_at,
        "both retry timers started at the fixed clock"
    );

    advance(Duration::from_millis(1_999)).await;
    for tid in [read_tid, write_tid] {
        // If a shortened deadline and the first probe became ready together, the
        // second probe is handled after the transfer has processed that deadline.
        probe_transfer(&probe, tid).await?;
        probe_transfer(&probe, tid).await?;
    }
    let snapshot = state.get_server(server_id).await.unwrap();
    for tid in [read_tid, write_tid] {
        let transfer = snapshot
            .connections
            .values()
            .find(|conn| conn.local_addr == tid)
            .unwrap();
        assert_eq!(
            transfer.packets_sent, 1,
            "transfer {tid} retried before two seconds"
        );
    }

    // One timer tick of margin accounts for rounding to milliseconds.
    advance(Duration::from_millis(2)).await;
    let (download_retry, upload_retry) = tokio::try_join!(recv(&reader, 5), recv(&writer, 5))?;
    assert_eq!(
        started_at.elapsed(),
        Duration::from_millis(2_001),
        "both retries must already be due at the controlled clock"
    );
    assert_eq!(download_retry, download);
    assert_eq!(upload_retry, upload_ack);

    reader.send_to(&ack(1), read_tid).await?;
    writer.send_to(&data(1, b"uploaded"), write_tid).await?;
    assert_eq!(recv(&writer, 5).await?, (write_tid, 4, 1, Vec::new()));
    state.remove_server(server_id).await;
    drop(release_clock);
    clock_guard.await?;
    Ok(())
}

#[tokio::test]
async fn tftp_transfers_survive_repeats_losses_and_strangers() -> E2EResult<()> {
    let file: String = (0..40)
        .map(|i| format!("line {i:03} of the file\n"))
        .collect();
    assert!(file.len() > 512 && file.len() < 1024, "two blocks");
    let served = file.clone();
    let config = NetGetConfig::new_no_scripts("listen on port {AVAILABLE_PORT} via tftp")
        .with_mock(move |mock| {
            mock.on_instruction_containing("via tftp")
                .respond_with_actions(serde_json::json!([{
                    "type": "open_server", "port": 0, "base_stack": "TFTP",
                    "instruction": "serve files"
                }]))
                .expect_calls(1)
                .and()
                .on_event("tftp_read_request")
                .respond_with_actions(serde_json::json!([
                    {"type": "send_tftp_file", "content": served}
                ]))
                .expect_calls(2)
                .and()
                .on_event("tftp_write_request")
                .respond_with_actions(serde_json::json!([
                    {"type": "send_tftp_ack", "block_number": 0}
                ]))
                .expect_calls(2)
                .and()
                .on_event("tftp_data_block")
                .respond_with_actions_from_event(|event| {
                    serde_json::json!([{"type": "send_tftp_ack",
                            "block_number": event["block_number"].as_u64().unwrap_or(0)}])
                })
                .expect_calls(3)
                .and()
        });
    let server = start_netget_server(config).await?;
    let main: SocketAddr = format!("127.0.0.1:{}", server.port).parse()?;
    let client = UdpSocket::bind("127.0.0.1:0").await?;

    // The same RRQ twice, back to back: one transfer.
    let rrq = request(1, "two-blocks.txt");
    client.send_to(&rrq, main).await?;
    client.send_to(&rrq, main).await?;
    let (tid, opcode, block, first) = recv(&client, 30).await?;
    assert_eq!((opcode, block), (3, 1), "DATA 1");
    assert_eq!(first.len(), 512);

    // Withhold the ACK: block 1 comes again, from the same TID.
    let (again_from, opcode, block, again) = recv(&client, 10).await?;
    assert_eq!(
        (again_from, opcode, block),
        (tid, 3, 1),
        "block 1 retransmitted"
    );
    assert_eq!(again, first);

    // A stranger writing to the TID is told it has the wrong transfer.
    let stranger = UdpSocket::bind("127.0.0.1:0").await?;
    stranger.send_to(&ack(1), tid).await?;
    let (_, opcode, code, _) = recv(&stranger, 10).await?;
    assert_eq!(
        (opcode, code),
        (5, 5),
        "ERROR 5 (unknown transfer ID) to the stranger"
    );

    // ACK 1: block 2. Then a stale ACK 1 again: answered with nothing.
    client.send_to(&ack(1), tid).await?;
    let (from, opcode, block, second) = recv(&client, 10).await?;
    assert_eq!((from, opcode, block), (tid, 3, 2));
    client.send_to(&ack(1), tid).await?;
    client.send_to(&ack(2), tid).await?;
    let mut whole = first.clone();
    whole.extend_from_slice(&second);
    assert_eq!(String::from_utf8_lossy(&whole), file);
    assert!(
        quiet(&client, Duration::from_secs(3)).await,
        "a stale ACK must not be answered with a retransmission, and nothing follows ACK 2"
    );

    // Upload: block 1 twice (the client missed our ACK), then the final block.
    let uploader = UdpSocket::bind("127.0.0.1:0").await?;
    uploader.send_to(&request(2, "up.txt"), main).await?;
    let (utid, opcode, block, _) = recv(&uploader, 30).await?;
    assert_eq!((opcode, block), (4, 0), "ACK 0 for the WRQ");
    let block1 = vec![b'u'; 512];
    uploader.send_to(&data(1, &block1), utid).await?;
    let (_, opcode, block, _) = recv(&uploader, 30).await?;
    assert_eq!((opcode, block), (4, 1));
    uploader.send_to(&data(1, &block1), utid).await?;
    let (_, opcode, block, _) = recv(&uploader, 10).await?;
    assert_eq!(
        (opcode, block),
        (4, 1),
        "the repeated block gets its ACK again"
    );
    let final_block = data(2, b"end\n");
    uploader.send_to(&final_block, utid).await?;
    let final_ack = recv(&uploader, 30).await?;
    assert_eq!(final_ack, (utid, 4, 2, Vec::new()));
    let first_ack_at = Instant::now();

    // A client that missed the final ACK repeats the final DATA during the two-second dally.
    assert!(
        quiet(&uploader, Duration::from_millis(1250)).await,
        "the server must wait for repeated DATA before resending the final ACK"
    );
    let repeated_at = Instant::now();
    uploader.send_to(&final_block, utid).await?;
    let repeated_ack = recv(&uploader, 10).await?;
    assert_eq!(repeated_ack, final_ack);

    // This interval covers the original dally deadline and stays inside a restarted one.
    let probe_at = first_ack_at + Duration::from_millis(2550);
    assert!(
        quiet(
            &uploader,
            probe_at.saturating_duration_since(Instant::now())
        )
        .await,
        "dally must stay quiet after the repeated ACK"
    );
    assert!(
        repeated_at.elapsed() < Duration::from_secs(2),
        "the next WRQ must probe before a restarted dally would expire"
    );
    uploader
        .send_to(&request(2, "after-dally.txt"), main)
        .await?;
    let (new_tid, opcode, block, _) = recv(&uploader, 10).await?;
    assert_eq!((opcode, block), (4, 0), "WRQ after the original dally");
    uploader.send_to(&data(1, b"next file\n"), new_tid).await?;
    assert_eq!(recv(&uploader, 10).await?, (new_tid, 4, 1, Vec::new()));

    // netascii: the same file again, encoded on the wire (RFC 1350 §5). Neither real client in
    // real_client_test.rs tells the difference for text with no CR in it, so it is checked
    // here, from the bytes. Verified by serving the content unencoded: block 1 then holds bare
    // LFs and this assertion fails.
    let reader = UdpSocket::bind("127.0.0.1:0").await?;
    reader
        .send_to(&request_in(1, "two-blocks.txt", "netascii"), main)
        .await?;
    let encoded = file.replace('\n', "\r\n").into_bytes();
    let mut wire = Vec::new();
    for expected_block in 1u16.. {
        let (from, opcode, block, bytes) = recv(&reader, 30).await?;
        assert_eq!((opcode, block), (3, expected_block));
        reader.send_to(&ack(block), from).await?;
        let last = bytes.len() < 512;
        wire.extend_from_slice(&bytes);
        if last {
            break;
        }
    }
    assert_eq!(
        String::from_utf8_lossy(&wire),
        String::from_utf8_lossy(&encoded),
        "a netascii file goes out with CR LF line endings"
    );

    server.wait_for_mocks(30).await;
    server.verify_mocks().await?;
    server.stop().await?;
    Ok(())
}

#[tokio::test]
async fn tftp_silent_download_and_upload_retire_after_six_sends() -> E2EResult<()> {
    let file = "retry fixture";
    let config = NetGetConfig::new_no_scripts("listen on port {AVAILABLE_PORT} via tftp")
        .with_mock(move |mock| {
            mock.on_instruction_containing("via tftp")
                .respond_with_actions(serde_json::json!([{
                    "type": "open_server", "port": 0, "base_stack": "TFTP",
                    "instruction": "serve files"
                }]))
                .expect_calls(1)
                .and()
                .on_event("tftp_read_request")
                .respond_with_actions(serde_json::json!([
                    {"type": "send_tftp_file", "content": file}
                ]))
                .expect_calls(2)
                .and()
                .on_event("tftp_write_request")
                .respond_with_actions(serde_json::json!([
                    {"type": "send_tftp_ack", "block_number": 0}
                ]))
                .expect_calls(2)
                .and()
                .on_event("tftp_data_block")
                .respond_with_actions(serde_json::json!([
                    {"type": "send_tftp_ack", "block_number": 1}
                ]))
                .expect_calls(2)
                .and()
        });
    let server = start_netget_server(config).await?;
    let listener: SocketAddr = format!("127.0.0.1:{}", server.port).parse()?;
    let reader = UdpSocket::bind("127.0.0.1:0").await?;
    let writer = UdpSocket::bind("127.0.0.1:0").await?;
    let read_request = request(1, "retry-download.txt");
    let write_request = request(2, "retry-upload.txt");
    reader.send_to(&read_request, listener).await?;
    writer.send_to(&write_request, listener).await?;
    let (download, (write_tid, opcode, block, rest)) =
        tokio::try_join!(recv(&reader, 30), recv(&writer, 30))?;
    let read_tid = download.0;
    assert_eq!(download, (read_tid, 3, 1, file.as_bytes().to_vec()));
    assert_eq!((opcode, block, rest), (4, 0, Vec::new()));

    writer.send_to(&data(1, &[b'w'; 512]), write_tid).await?;
    let upload_ack = recv(&writer, 30).await?;
    assert_eq!(upload_ack, (write_tid, 4, 1, Vec::new()));

    // Stop acknowledging the download and sending upload blocks. The original
    // packet and five retransmissions must be identical in each direction.
    for send in 2..=6 {
        let (download_retry, upload_retry) =
            tokio::try_join!(recv(&reader, 10), recv(&writer, 10))?;
        assert_eq!(download_retry, download, "download send {send}");
        assert_eq!(upload_retry, upload_ack, "upload ACK send {send}");
    }
    let (download_quiet, upload_quiet) = tokio::join!(
        quiet(&reader, Duration::from_secs(4)),
        quiet(&writer, Duration::from_secs(4))
    );
    assert!(download_quiet, "download must stop after six sends");
    assert!(upload_quiet, "upload must stop after six ACKs");

    // The same peers can retry the original requests once the transfers retire.
    reader.send_to(&read_request, listener).await?;
    writer.send_to(&write_request, listener).await?;
    let (
        (read_tid, read_opcode, read_block, read_body),
        (write_tid, write_opcode, write_block, rest),
    ) = tokio::try_join!(recv(&reader, 10), recv(&writer, 10))?;
    assert_eq!(
        (read_opcode, read_block, read_body),
        (3, 1, file.as_bytes().to_vec())
    );
    assert_eq!((write_opcode, write_block, rest), (4, 0, Vec::new()));
    reader.send_to(&ack(1), read_tid).await?;
    writer.send_to(&data(1, b"completed\n"), write_tid).await?;
    assert_eq!(recv(&writer, 10).await?, (write_tid, 4, 1, Vec::new()));

    server.wait_for_mocks(30).await;
    server.verify_mocks().await?;
    server.stop().await?;
    Ok(())
}

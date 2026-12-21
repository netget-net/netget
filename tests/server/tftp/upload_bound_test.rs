//! The upload bound (`src/server/tftp/mod.rs::MAX_UPLOAD_BYTES`, overridden here to 1000 with
//! `max_upload_bytes`), from both sides, driven from raw UDP sockets.
//!
//! | At the bound | One byte over it |
//! |---|---|
//! | 512 + 488 bytes: both blocks reach the handler and are acknowledged | 512 + 489 bytes: block 2 is answered ERROR 3 and never reaches the handler |
//!
//! Without the bound every block reaches the handler: the data-block rule is then called four
//! times rather than three, and the over-bound upload's block 2 is acknowledged rather than
//! refused.

use crate::server::helpers::{start_netget_server, E2EResult, NetGetConfig};
use netget::cli::management::ServerForm;
use netget::llm::OllamaClient;
use netget::server::tftp::MAX_UPLOAD_BYTES;
use netget::state::AppState;
use serde_json::json;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time::timeout;

fn wrq(filename: &str) -> Vec<u8> {
    let mut packet = 2u16.to_be_bytes().to_vec();
    packet.extend_from_slice(filename.as_bytes());
    packet.push(0);
    packet.extend_from_slice(b"octet");
    packet.push(0);
    packet
}

fn data(block: u16, bytes: &[u8]) -> Vec<u8> {
    let mut packet = 3u16.to_be_bytes().to_vec();
    packet.extend_from_slice(&block.to_be_bytes());
    packet.extend_from_slice(bytes);
    packet
}

/// The next datagram: its sender, opcode, block (or error code) and the rest.
async fn recv(socket: &UdpSocket) -> E2EResult<(SocketAddr, u16, u16, Vec<u8>)> {
    let mut buf = vec![0u8; 600];
    let (n, from) = timeout(Duration::from_secs(30), socket.recv_from(&mut buf))
        .await
        .map_err(|_| "no datagram within 30s")??;
    let packet = buf[..n].to_vec();
    assert!(n >= 4, "short packet {packet:?}");
    let opcode = u16::from_be_bytes([packet[0], packet[1]]);
    let field = u16::from_be_bytes([packet[2], packet[3]]);
    Ok((from, opcode, field, packet[4..].to_vec()))
}

/// Upload `second` as block 2 after a full block 1; what the server answers to block 2.
async fn upload(main: SocketAddr, name: &str, second: usize) -> E2EResult<(u16, u16, Vec<u8>)> {
    let client = UdpSocket::bind("127.0.0.1:0").await?;
    client.send_to(&wrq(name), main).await?;
    let (tid, opcode, block, _) = recv(&client).await?;
    assert_eq!((opcode, block), (4, 0), "ACK 0 for the WRQ");
    client.send_to(&data(1, &[b'a'; 512]), tid).await?;
    let (_, opcode, block, _) = recv(&client).await?;
    assert_eq!((opcode, block), (4, 1), "ACK 1");
    client.send_to(&data(2, &vec![b'b'; second]), tid).await?;
    let (_, opcode, field, rest) = recv(&client).await?;
    Ok((opcode, field, rest))
}

/// LLM calls: 1 startup + 2 WRQ + 3 data blocks = **6**.
#[tokio::test]
async fn an_upload_is_refused_one_byte_past_max_upload_bytes() -> E2EResult<()> {
    let config = NetGetConfig::new_no_scripts("listen on port {AVAILABLE_PORT} via tftp")
        .with_mock(|mock| {
            mock.on_instruction_containing("via tftp")
                .respond_with_actions(serde_json::json!([{
                    "type": "open_server", "port": 0, "base_stack": "TFTP",
                    "instruction": "accept uploads",
                    "startup_params": {"max_upload_bytes": 1000}
                }]))
                .expect_calls(1)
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

    let (opcode, block, _) = upload(main, "exactly.bin", 1000 - 512).await?;
    assert_eq!(
        (opcode, block),
        (4, 2),
        "an upload of exactly max_upload_bytes must be acknowledged to its last block"
    );

    let (opcode, code, message) = upload(main, "over.bin", 1000 - 512 + 1).await?;
    assert_eq!(
        (opcode, code),
        (5, 3),
        "one byte over max_upload_bytes must be ERROR 3 (allocation exceeded), got opcode \
         {opcode} field {code}"
    );
    assert_eq!(
        String::from_utf8_lossy(&message),
        "Upload exceeds the server's allocation\0"
    );

    server.wait_for_mocks(30).await;
    server.verify_mocks().await?;
    server.stop().await?;
    Ok(())
}

#[tokio::test]
async fn request_and_transfer_datagrams_have_an_exact_wire_bound() -> E2EResult<()> {
    use netget::server::tftp::{BLOCK_SIZE, MAX_PACKET_BYTES};
    let config = NetGetConfig::new_no_scripts("listen on port {AVAILABLE_PORT} via tftp")
        .with_mock(|mock| {
            mock.on_instruction_containing("via tftp")
                .respond_with_actions(serde_json::json!([{
                    "type": "open_server", "port": 0, "protocol": "TFTP",
                    "instruction": "accept bounded uploads"
                }]))
                .expect_calls(1)
                .and()
                .on_event("tftp_write_request")
                .respond_with_actions(serde_json::json!([
                    {"type": "send_tftp_ack", "block_number": 0}
                ]))
                .expect_calls(1)
                .and()
                .on_event("tftp_data_block")
                .respond_with_actions(serde_json::json!([
                    {"type": "send_tftp_ack", "block_number": 1}
                ]))
                .expect_calls(1)
                .and()
        });
    let server = start_netget_server(config).await?;
    let main: SocketAddr = format!("127.0.0.1:{}", server.port).parse()?;
    let client = UdpSocket::bind("127.0.0.1:0").await?;
    let filename_len = MAX_PACKET_BYTES - wrq("").len();
    for extra in [1, BLOCK_SIZE] {
        client
            .send_to(&wrq(&"a".repeat(filename_len + extra)), main)
            .await?;
        let (from, opcode, code, _) = recv(&client).await?;
        assert_eq!((from, opcode, code), (main, 5, 4));
    }

    client
        .send_to(&wrq(&"a".repeat(filename_len)), main)
        .await?;
    let (tid, opcode, block, _) = recv(&client).await?;
    assert_ne!(tid, main, "valid request starts a transfer");
    assert_eq!((opcode, block), (4, 0));
    client.send_to(&data(1, &[b'a'; BLOCK_SIZE]), tid).await?;
    let (from, opcode, block, _) = recv(&client).await?;
    assert_eq!((from, opcode, block), (tid, 4, 1));

    client
        .send_to(&data(2, &[b'b'; BLOCK_SIZE + 1]), tid)
        .await?;
    let (from, opcode, code, _) = recv(&client).await?;
    assert_eq!((from, opcode, code), (tid, 5, 4));
    server.wait_for_mocks(30).await;
    server.verify_mocks().await?;
    server.stop().await?;
    Ok(())
}

#[tokio::test]
async fn upload_configuration_is_bounded_by_the_16_bit_block_sequence() -> E2EResult<()> {
    let state = AppState::new_with_options(false, "http://127.0.0.1:1".into());
    state.set_llm_client(OllamaClient::disabled()).await;
    let (tx, _status) = mpsc::unbounded_channel();
    let form = |limit| ServerForm {
        protocol: "TFTP".into(),
        host: Some("127.0.0.1".into()),
        port: Some(0),
        instruction: Some(String::new()),
        startup_params: Some(json!({"max_upload_bytes": limit})),
        ..Default::default()
    };

    let id = form(MAX_UPLOAD_BYTES).create(&state, tx.clone()).await?;
    let address = state
        .get_server(id)
        .await
        .expect("configured server")
        .local_addr
        .expect("bound address");
    assert!(address.ip().is_loopback());
    assert_ne!(address.port(), 0);
    state.remove_server(id).await;

    let error = form(MAX_UPLOAD_BYTES + 1)
        .create(&state, tx)
        .await
        .expect_err("a larger upload would require a block number after 65535");
    assert!(
        format!("{error:#}").contains(&format!(
            "max_upload_bytes must be at most {MAX_UPLOAD_BYTES}"
        )),
        "{error:#}"
    );
    Ok(())
}

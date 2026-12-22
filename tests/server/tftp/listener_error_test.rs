//! The listener's local socket receive policy, driven with scripted receive results.

use netget::server::tftp::{receive_listener_datagram, ListenerReceiver};
use netget::state::server::ServerInstance;
use netget::state::{AppState, ServerId, ServerStatus};
use std::io;
use std::net::SocketAddr;
use tokio::sync::mpsc;

const REQUEST: &[u8] = b"\0\x01fixture.txt\0octet\0";

struct FixtureReceiver {
    calls: usize,
    peer: SocketAddr,
}

impl ListenerReceiver for FixtureReceiver {
    async fn recv_from(&mut self, buffer: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        self.calls += 1;
        assert!(
            self.calls <= 192,
            "the socket was read beyond the error cutoff"
        );
        if matches!(self.calls, 64 | 128) {
            buffer[..REQUEST.len()].copy_from_slice(REQUEST);
            Ok((REQUEST.len(), self.peer))
        } else {
            Err(io::ErrorKind::ConnectionRefused.into())
        }
    }
}

#[tokio::test]
async fn successful_datagrams_reset_the_listener_socket_error_limit() {
    let peer = "127.0.0.1:1069".parse().unwrap();
    let mut buffer = [0; 64];
    let (tx, mut status) = mpsc::unbounded_channel();
    let mut receiver = FixtureReceiver { calls: 0, peer };
    let state = AppState::new();
    let server_id = state
        .add_server(ServerInstance::new(
            ServerId::new(0),
            0,
            "TFTP".into(),
            String::new(),
        ))
        .await;
    state
        .update_server_status(server_id, ServerStatus::Running)
        .await;

    // Two successful datagrams, each after 63 failures. The second needs a fresh error budget.
    for _ in 0..2 {
        assert_eq!(
            receive_listener_datagram(&mut buffer, &mut receiver, &state, server_id, &tx).await,
            Some((REQUEST.len(), peer))
        );
        assert_eq!(&buffer[..REQUEST.len()], REQUEST);
        assert_eq!(
            state.get_server(server_id).await.unwrap().status,
            ServerStatus::Running
        );
    }
    assert_eq!(
        receive_listener_datagram(&mut buffer, &mut receiver, &state, server_id, &tx).await,
        None,
        "64 consecutive errors must halt the listener"
    );
    assert_eq!(receiver.calls, 192);
    let status_value = state.get_server(server_id).await.unwrap().status;
    assert!(matches!(status_value, ServerStatus::Error(message) if message.contains("64 times")));
    let stops = std::iter::from_fn(|| status.try_recv().ok())
        .filter(|message| message.contains("stopping the accept loop"))
        .count();
    assert_eq!(stops, 1);
}

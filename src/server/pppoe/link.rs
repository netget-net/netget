//! The two ways PPPoE frames move, shared by the access concentrator and the host.
//!
//! * **`raw`** — real Ethernet (EtherTypes 0x8863 and 0x8864, optionally behind one 802.1Q
//!   tag) on a named interface, through the packet socket PROFINET and EtherCAT also use
//!   (`server::profinet::l2::open_packet_socket`: `AF_PACKET` on Linux, BPF on macOS). Needs
//!   `CAP_NET_RAW`, BPF device access or root. Frames carrying this interface's own source MAC
//!   are dropped on receive, because BPF hands a socket back what it sent.
//! * **`udp`** — a test transport: one complete Ethernet frame per UDP datagram, exactly the
//!   octets that would be on the wire (no FCS). No PPPoE device speaks it natively; the
//!   real-peer tests reach one through `tests/server/pppoe/peer/relay.py`, which copies frames
//!   between a veth interface and this socket unmodified.
//!
//! On the UDP transport the access concentrator learns which datagram source each MAC address
//! spoke from, like a learning bridge, so several hosts can share one socket. The host sends
//! everything to the one address it was given.

use super::codec::{self, EthernetFrame};
use anyhow::{anyhow, Context, Result};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tokio::net::UdpSocket;

pub const TRANSPORT_RAW: &str = "raw";
pub const TRANSPORT_UDP: &str = "udp";

/// The most MAC → datagram-source entries the UDP transport remembers. Past it, the oldest
/// half is forgotten; a host that is forgotten is relearned from its next frame.
pub const MAX_LEARNED_PEERS: usize = 4096;

/// A received PPPoE frame.
pub struct Received {
    pub frame: EthernetFrame,
    /// The datagram's source on the UDP transport (the dashboard's "remote address").
    pub udp_from: Option<SocketAddr>,
}

pub enum Link {
    Raw {
        l2: crate::server::profinet::l2::L2Link,
    },
    Udp {
        socket: UdpSocket,
        /// Sends go through the plain socket: a tokio `try_send_to` on a socket the reactor has
        /// not polled yet reports WouldBlock (PROFINET lost a first frame to exactly that).
        send_socket: Arc<std::net::UdpSocket>,
        mac: [u8; 6],
        fixed_peer: Option<SocketAddr>,
        learned: Arc<Mutex<Learned>>,
    },
}

/// MAC → datagram source, in learning order.
#[derive(Default)]
pub struct Learned {
    by_mac: HashMap<[u8; 6], SocketAddr>,
    order: std::collections::VecDeque<[u8; 6]>,
    last: Option<SocketAddr>,
}

impl Learned {
    fn learn(&mut self, mac: [u8; 6], from: SocketAddr) {
        self.last = Some(from);
        if self.by_mac.insert(mac, from).is_none() {
            self.order.push_back(mac);
            if self.order.len() > MAX_LEARNED_PEERS {
                for _ in 0..MAX_LEARNED_PEERS / 2 {
                    if let Some(old) = self.order.pop_front() {
                        self.by_mac.remove(&old);
                    }
                }
            }
        }
    }
}

/// A clonable sender for either transport.
#[derive(Clone)]
pub enum LinkTx {
    Raw(crate::server::profinet::l2::L2Tx),
    Udp {
        socket: Arc<std::net::UdpSocket>,
        fixed_peer: Option<SocketAddr>,
        learned: Arc<Mutex<Learned>>,
    },
}

fn is_pppoe(ethertype: u16) -> bool {
    ethertype == codec::ETHERTYPE_PPPOE_DISCOVERY || ethertype == codec::ETHERTYPE_PPPOE_SESSION
}

impl Link {
    /// Real Ethernet on `interface`.
    pub fn open_raw(interface: &str) -> Result<Self> {
        let l2 =
            crate::server::profinet::l2::open_packet_socket(interface, "PPPoE", |raw, own| {
                let frame = crate::server::profinet::rt::parse_eth(raw)?;
                (is_pppoe(frame.ethertype) && frame.src != *own).then_some(frame)
            })?;
        Ok(Link::Raw { l2 })
    }

    /// The UDP test transport. `fixed_peer` is the host's access concentrator (or relay); an
    /// access concentrator passes `None` and answers whoever spoke.
    pub async fn open_udp(
        bind: SocketAddr,
        mac: [u8; 6],
        fixed_peer: Option<SocketAddr>,
    ) -> Result<Self> {
        let std_socket = std::net::UdpSocket::bind(bind)
            .with_context(|| format!("binding the PPPoE udp transport on {bind}"))?;
        std_socket.set_nonblocking(true)?;
        let send_socket = Arc::new(std_socket.try_clone()?);
        let socket = UdpSocket::from_std(std_socket)?;
        Ok(Link::Udp {
            socket,
            send_socket,
            mac,
            fixed_peer,
            learned: Arc::new(Mutex::new(Learned::default())),
        })
    }

    pub fn mac(&self) -> [u8; 6] {
        match self {
            Link::Raw { l2 } => l2.mac,
            Link::Udp { mac, .. } => *mac,
        }
    }

    pub fn local_addr(&self) -> Option<SocketAddr> {
        match self {
            Link::Raw { .. } => None,
            Link::Udp { socket, .. } => socket.local_addr().ok(),
        }
    }

    pub fn describe(&self) -> String {
        match self {
            Link::Raw { l2 } => l2.description.clone(),
            Link::Udp { socket, .. } => format!(
                "udp test transport {}",
                socket
                    .local_addr()
                    .map(|a| a.to_string())
                    .unwrap_or_default()
            ),
        }
    }

    pub fn sender(&self) -> LinkTx {
        match self {
            Link::Raw { l2 } => LinkTx::Raw(l2.tx.clone()),
            Link::Udp {
                send_socket,
                fixed_peer,
                learned,
                ..
            } => LinkTx::Udp {
                socket: send_socket.clone(),
                fixed_peer: *fixed_peer,
                learned: learned.clone(),
            },
        }
    }

    /// The next PPPoE frame. `None` when the link has closed. Datagrams that are not a PPPoE
    /// Ethernet frame, are longer than [`codec::MAX_ETHERNET_FRAME`], come from a source other
    /// than the fixed peer, or carry this end's own source MAC are skipped.
    pub async fn recv(&mut self) -> Option<Received> {
        match self {
            Link::Raw { l2 } => {
                let f = l2.rx.recv().await?;
                Some(Received {
                    frame: EthernetFrame {
                        destination: f.dst,
                        source: f.src,
                        vlan_tci: f.vlan_tci,
                        ethertype: f.ethertype,
                        payload: f.payload,
                    },
                    udp_from: None,
                })
            }
            Link::Udp {
                socket,
                mac,
                fixed_peer,
                learned,
                ..
            } => {
                let mut buf = vec![0u8; codec::MAX_ETHERNET_FRAME + 1];
                let mut errors = 0u32;
                loop {
                    // An ICMP error from an earlier send can surface here; it says nothing
                    // about this socket, so only a run of errors closes the link.
                    let (n, from) = match socket.recv_from(&mut buf).await {
                        Ok(r) => {
                            errors = 0;
                            r
                        }
                        Err(e) => {
                            errors += 1;
                            tracing::debug!("PPPoE udp transport receive error: {e}");
                            if errors >= 100 {
                                return None;
                            }
                            continue;
                        }
                    };
                    if fixed_peer.is_some_and(|p| p != from) || n > codec::MAX_ETHERNET_FRAME {
                        tracing::debug!(
                            "PPPoE udp transport skipped a {n}-octet datagram from {from}"
                        );
                        continue;
                    }
                    let Ok(frame) = codec::parse_ethernet(&buf[..n]) else {
                        continue;
                    };
                    if !is_pppoe(frame.ethertype) || frame.source == *mac {
                        continue;
                    }
                    learned
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .learn(frame.source, from);
                    return Some(Received {
                        frame,
                        udp_from: Some(from),
                    });
                }
            }
        }
    }
}

impl LinkTx {
    /// Send one complete Ethernet frame to `destination`. Never blocks.
    pub fn send(&self, destination: [u8; 6], frame: &[u8]) -> Result<()> {
        match self {
            LinkTx::Raw(tx) => tx.send(frame.to_vec()),
            LinkTx::Udp {
                socket,
                fixed_peer,
                learned,
            } => {
                let peer = match fixed_peer {
                    Some(p) => *p,
                    None => {
                        let table = learned.lock().unwrap_or_else(|e| e.into_inner());
                        table
                            .by_mac
                            .get(&destination)
                            .copied()
                            .or(table.last)
                            .ok_or_else(|| {
                                anyhow!("the udp transport has heard from no host yet")
                            })?
                    }
                };
                socket
                    .send_to(frame, peer)
                    .with_context(|| format!("PPPoE udp transport send to {peer}"))?;
                Ok(())
            }
        }
    }
}

/// A locally administered unicast MAC for the UDP transport, from a seed.
pub fn test_mac(prefix: u8, seed: u32) -> [u8; 6] {
    let s = seed.to_be_bytes();
    [0x02, prefix, s[0], s[1], s[2], s[3]]
}

/// Parse `aa:bb:cc:dd:ee:ff` (or with `-`).
pub fn parse_mac(text: &str) -> Result<[u8; 6]> {
    let parts: Vec<&str> = text.split([':', '-']).collect();
    if parts.len() != 6 {
        anyhow::bail!("'{text}' is not a MAC address (six hex octets separated by ':')");
    }
    let mut mac = [0u8; 6];
    for (slot, part) in mac.iter_mut().zip(parts) {
        *slot = u8::from_str_radix(part, 16)
            .with_context(|| format!("'{text}' is not a MAC address"))?;
    }
    if mac[0] & 0x01 == 0x01 {
        anyhow::bail!("'{text}' is a group (multicast or broadcast) address, not a station's");
    }
    Ok(mac)
}

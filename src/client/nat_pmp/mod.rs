//! NAT-PMP / PCP client: one request per action, retransmitted on the RFC's doubling
//! schedule, each answer reported to the handler.
pub mod actions;

use crate::client::exchange_loop::{self, Exchanges, Pending, Step};
use crate::protocol::{ConnectContext, Event};
use crate::server::nat_pmp::codec::{self, NatPmpRequest, PcpMap, Transport};
pub use actions::NatPmpClientProtocol;
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::net::UdpSocket;

pub const DEFAULT_VERSION: &str = "nat-pmp";
pub const DEFAULT_LIFETIME: u32 = 7200;
/// RFC 6886 §3.1 starts at 250 ms and doubles; four attempts wait 3.75 s in all.
pub const FIRST_WAIT: Duration = Duration::from_millis(250);
pub const ATTEMPTS: u32 = 4;

struct Gateway {
    socket: UdpSocket,
    pcp: bool,
    /// The address this host sends from, which PCP requests must name.
    local_ip: IpAddr,
    /// PCP nonce of each mapping, so a renewal or deletion matches it.
    nonces: HashMap<(Transport, u16), [u8; 12]>,
}

pub async fn connect(ctx: ConnectContext) -> Result<SocketAddr> {
    let version = ctx
        .startup_params
        .as_ref()
        .map(|p| p.get_optional_string("protocol_version"))
        .transpose()?
        .flatten()
        .unwrap_or_else(|| DEFAULT_VERSION.into());
    let pcp = match version.as_str() {
        "nat-pmp" => false,
        "pcp" => true,
        _ => bail!("protocol_version must be nat-pmp or pcp"),
    };
    let remote: SocketAddr = match ctx.remote_addr.parse() {
        Ok(addr) => addr,
        Err(_) => tokio::net::lookup_host(&ctx.remote_addr)
            .await?
            .find(|a| a.is_ipv4())
            .context("the gateway address resolved to no IPv4 address")?,
    };
    let socket = UdpSocket::bind(if remote.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    })
    .await?;
    socket.connect(remote).await?;
    let local = socket.local_addr()?;
    let first = Event::new(
        &actions::CONNECTED_EVENT,
        json!({"remote_addr": remote.to_string(), "protocol_version": version}),
    );
    exchange_loop::start(
        ctx,
        Arc::new(NatPmpClientProtocol),
        "NAT-PMP",
        Gateway {
            socket,
            pcp,
            local_ip: local.ip(),
            nonces: HashMap::new(),
        },
        first,
    )
    .await?;
    Ok(local)
}

impl Gateway {
    /// Send `request` and return the first datagram `accept` takes, retransmitting on silence.
    async fn ask<T>(
        &self,
        request: &[u8],
        accept: impl Fn(&[u8]) -> Option<T>,
    ) -> Result<Option<T>> {
        let mut buf = vec![0u8; codec::MAX_MESSAGE + 1];
        let mut wait = FIRST_WAIT;
        for _ in 0..ATTEMPTS {
            self.socket.send(request).await?;
            let deadline = tokio::time::Instant::now() + wait;
            while let Ok(received) =
                tokio::time::timeout_at(deadline, self.socket.recv(&mut buf)).await
            {
                let n = received?;
                if n > codec::MAX_MESSAGE {
                    continue;
                }
                if let Some(answer) = accept(&buf[..n]) {
                    return Ok(Some(answer));
                }
            }
            wait *= 2;
        }
        Ok(None)
    }

    async fn address(&self) -> Result<Step> {
        if self.pcp {
            return Ok(Step::Refused(
                "PCP has no address request; the external address comes with each mapping".into(),
            ));
        }
        let request = codec::encode_natpmp_request(&NatPmpRequest::Address);
        let answer = self
            .ask(&request, |b| {
                codec::decode_natpmp_response(b)
                    .ok()
                    .filter(|r| r.opcode == codec::OP_ADDRESS)
            })
            .await?;
        let fields = match answer {
            Some(r) => {
                let mut f = json!({
                    "ok": r.result == codec::natpmp_result::SUCCESS,
                    "result": codec::natpmp_result_name(r.result),
                    "epoch": r.epoch,
                });
                if let Some(address) = r.address.filter(|_| r.result == 0) {
                    f["address"] = json!(address.to_string());
                }
                f
            }
            None => json!({"ok": false, "result": "no_answer"}),
        };
        Ok(Step::Events(vec![Event::new(
            &actions::ADDRESS_EVENT,
            fields,
        )]))
    }

    async fn map(&mut self, name: &str, action: &Value) -> Result<Step> {
        let (transport, internal, suggested, lifetime) = match actions::mapping(name, action) {
            Ok(m) => m,
            Err(e) => return Ok(Step::Refused(format!("{e:#}"))),
        };
        let mut fields = json!({
            "request": name,
            "transport": transport.name(),
            "internal_port": internal,
        });
        if self.pcp {
            let nonce = *self
                .nonces
                .entry((transport, internal))
                .or_insert_with(rand::random);
            let map = PcpMap {
                nonce,
                protocol: transport.ip_protocol(),
                internal_port: internal,
                external_port: suggested,
                external_address: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                peer: None,
            };
            let request =
                codec::encode_pcp_request(codec::PCP_MAP, lifetime, self.local_ip, Some(&map));
            let answer = self
                .ask(&request, |b| {
                    codec::decode_pcp_response(b).ok().filter(|r| {
                        r.opcode == codec::PCP_MAP
                            && r.map
                                .as_ref()
                                .is_some_and(|m| m.nonce == nonce && m.internal_port == internal)
                    })
                })
                .await?;
            match answer {
                Some(r) => {
                    fields["ok"] = json!(r.result == codec::pcp_result::SUCCESS);
                    fields["result"] = json!(codec::pcp_result_name(r.result));
                    fields["lifetime"] = json!(r.lifetime);
                    fields["epoch"] = json!(r.epoch);
                    if let Some(m) = r.map.filter(|_| r.result == 0) {
                        fields["external_port"] = json!(m.external_port);
                        fields["external_address"] = json!(m.external_address.to_string());
                    }
                    if lifetime == 0 && r.result == 0 {
                        self.nonces.remove(&(transport, internal));
                    }
                }
                None => {
                    fields["ok"] = json!(false);
                    fields["result"] = json!("no_answer");
                }
            }
        } else {
            let request = codec::encode_natpmp_request(&NatPmpRequest::Map {
                transport,
                internal_port: internal,
                suggested_external_port: suggested,
                lifetime,
            });
            let answer = self
                .ask(&request, |b| {
                    codec::decode_natpmp_response(b).ok().filter(|r| {
                        r.opcode == transport.natpmp_opcode() && r.internal_port == internal
                    })
                })
                .await?;
            match answer {
                Some(r) => {
                    fields["ok"] = json!(r.result == codec::natpmp_result::SUCCESS);
                    fields["result"] = json!(codec::natpmp_result_name(r.result));
                    fields["external_port"] = json!(r.external_port);
                    fields["lifetime"] = json!(r.lifetime);
                    fields["epoch"] = json!(r.epoch);
                }
                None => {
                    fields["ok"] = json!(false);
                    fields["result"] = json!("no_answer");
                }
            }
        }
        Ok(Step::Events(vec![Event::new(
            &actions::MAPPING_EVENT,
            fields,
        )]))
    }
}

impl Exchanges for Gateway {
    fn perform<'a>(&'a mut self, name: &'a str, action: &'a Value) -> Pending<'a, Result<Step>> {
        Box::pin(async move {
            match name {
                "nat_pmp_get_external_address" => self.address().await,
                "nat_pmp_map" | "nat_pmp_delete" => self.map(name, action).await,
                other => Ok(Step::Refused(format!("{other} is not a NAT-PMP request"))),
            }
        })
    }
}

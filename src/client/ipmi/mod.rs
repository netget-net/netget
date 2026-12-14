//! IPMI over LAN console: opens an RMCP+ session with a BMC (Open Session, RAKP 1-4), raises
//! the privilege level, and then runs one command per action, reporting each answer.
pub mod actions;

use crate::client::exchange_loop::{self, Exchanges, Pending, Step};
use crate::logging::emit::Log;
use crate::protocol::{ConnectContext, Event};
use crate::server::ipmi::codec::{self, payload, rakp_status, AuthAlg, Keys, Packet};
pub use actions::IpmiClientProtocol;
use anyhow::{bail, ensure, Context, Result};
use serde_json::{json, Value};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::net::UdpSocket;

/// The anonymous (null) user, which a BMC may or may not enable.
pub const DEFAULT_USERNAME: &str = "";
pub const DEFAULT_PRIVILEGE: &str = "administrator";
pub const DEFAULT_CIPHER_SUITE: u64 = 17;
/// How long one attempt waits for the BMC, and how many attempts a request gets.
pub const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(1);
pub const ATTEMPTS: usize = 3;

struct Console {
    socket: UdpSocket,
    managed_sid: u32,
    keys: Keys,
    seq: u32,
    rq_seq: u8,
}

/// Send `packet` and wait for a datagram `accept` takes, retransmitting on silence.
async fn exchange<T>(
    socket: &UdpSocket,
    packet: &[u8],
    mut accept: impl FnMut(Packet) -> Option<Result<T>>,
) -> Result<T> {
    let mut buf = vec![0u8; codec::MAX_DATAGRAM + 1];
    for _ in 0..ATTEMPTS {
        socket.send(packet).await?;
        let deadline = tokio::time::Instant::now() + ATTEMPT_TIMEOUT;
        loop {
            let Ok(received) = tokio::time::timeout_at(deadline, socket.recv(&mut buf)).await
            else {
                break;
            };
            let n = received?;
            if n > codec::MAX_DATAGRAM {
                continue;
            }
            if let Ok(decoded) = codec::decode(&buf[..n]) {
                if let Some(result) = accept(decoded) {
                    return result;
                }
            }
        }
    }
    bail!("the BMC did not answer after {ATTEMPTS} attempts")
}

fn v20_payload(packet: Packet, kind: u8) -> Option<Vec<u8>> {
    match packet {
        Packet::V20(frame) if frame.payload_type == kind && frame.session_id == 0 => {
            Some(frame.payload)
        }
        _ => None,
    }
}

pub async fn connect(ctx: ConnectContext) -> Result<SocketAddr> {
    let params = ctx.startup_params.as_ref();
    let username = params
        .map(|p| p.get_optional_string("username"))
        .transpose()?
        .flatten()
        .unwrap_or_else(|| DEFAULT_USERNAME.to_string());
    ensure!(
        username.len() <= codec::MAX_USERNAME,
        "username must be at most {} bytes",
        codec::MAX_USERNAME
    );
    let password = params
        .map(|p| p.get_string("password"))
        .transpose()?
        .context("the password startup parameter is required")?;
    ensure!(
        password.len() <= codec::MAX_PASSWORD,
        "password must be at most {} bytes",
        codec::MAX_PASSWORD
    );
    let privilege_name = params
        .map(|p| p.get_optional_string("privilege"))
        .transpose()?
        .flatten()
        .unwrap_or_else(|| DEFAULT_PRIVILEGE.to_string());
    let privilege = match privilege_name.as_str() {
        "user" | "operator" | "administrator" => codec::privilege_level(&privilege_name).unwrap(),
        _ => bail!("privilege must be user, operator or administrator"),
    };
    let suite = params
        .map(|p| p.get_optional_u64("cipher_suite"))
        .transpose()?
        .flatten()
        .unwrap_or(DEFAULT_CIPHER_SUITE);
    let (alg, encrypt) = u8::try_from(suite)
        .ok()
        .and_then(codec::cipher_suite)
        .context("cipher_suite must be 2, 3, 16 or 17")?;

    let remote: SocketAddr = match ctx.remote_addr.parse() {
        Ok(addr) => addr,
        Err(_) => tokio::net::lookup_host(&ctx.remote_addr)
            .await?
            .find(|a| a.is_ipv4())
            .context("the BMC address resolved to no IPv4 address")?,
    };
    let socket = UdpSocket::bind(if remote.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    })
    .await?;
    socket.connect(remote).await?;
    let local = socket.local_addr()?;

    // Channel capabilities, as every console asks first (IPMI v1.5 framing, no session).
    let caps = codec::encode_request(
        codec::netfn::APP,
        0,
        codec::cmd::GET_CHANNEL_AUTH_CAPABILITIES,
        &[0x8e, privilege],
    );
    let caps = exchange(&socket, &codec::encode_v15(0, 0, &caps), |p| match p {
        Packet::V15 { message, .. } => Some(codec::decode_response(&message)),
        _ => None,
    })
    .await?;
    ensure!(
        caps.completion == codec::cc::OK && caps.data.get(3).is_some_and(|b| b & 0x02 != 0),
        "the BMC does not offer IPMI v2.0 sessions"
    );

    let console_sid: u32 = rand::random::<u32>().max(1);
    let open = codec::OpenSessionRequest {
        tag: 0,
        max_privilege: privilege,
        console_sid,
        auth: alg.auth_id(),
        integrity: alg.integrity_id(),
        confidentiality: u8::from(encrypt),
    };
    let packet = codec::encode_v20(
        payload::OPEN_SESSION_REQUEST,
        0,
        0,
        &codec::encode_open_request(&open),
        None,
    );
    let opened = exchange(&socket, &packet, |p| {
        v20_payload(p, payload::OPEN_SESSION_RESPONSE).map(|b| codec::decode_open_response(&b))
    })
    .await?;
    ensure!(
        opened.status == rakp_status::OK,
        "the BMC refused Open Session with status {:#04x}",
        opened.status
    );
    ensure!(
        opened.console_sid == console_sid,
        "Open Session answered another console"
    );
    ensure!(
        AuthAlg::from_ids(opened.auth, opened.integrity) == Some(alg)
            && opened.confidentiality == u8::from(encrypt),
        "the BMC chose other algorithms than cipher suite {suite}"
    );

    let rm: [u8; 16] = rand::random();
    // Look the user up by name and privilege.
    let role = privilege;
    let rakp1 = codec::Rakp1 {
        tag: 1,
        managed_sid: opened.managed_sid,
        rm,
        role,
        username: username.as_bytes().to_vec(),
    };
    let packet = codec::encode_v20(payload::RAKP1, 0, 0, &codec::encode_rakp1(&rakp1), None);
    let rakp2 = exchange(&socket, &packet, |p| v20_payload(p, payload::RAKP2).map(Ok)).await?;
    let head = codec::decode_rakp_head(&rakp2)?;
    ensure!(
        head.status == rakp_status::OK,
        "the BMC refused the login in RAKP 2 with status {:#04x}",
        head.status
    );
    ensure!(
        rakp2.len() >= 40 + alg.rakp_code_len(),
        "RAKP 2 is too short"
    );
    let rc: [u8; 16] = rakp2[8..24].try_into().expect("16 bytes");
    let guid: [u8; 16] = rakp2[24..40].try_into().expect("16 bytes");
    let exchange_data = codec::Exchange {
        console_sid,
        managed_sid: opened.managed_sid,
        rm: &rm,
        rc: &rc,
        guid: &guid,
        role,
        username: username.as_bytes(),
    };
    let kuid = password.as_bytes();
    if !codec::constant_time_eq(
        &exchange_data.rakp2_code(alg, kuid),
        &rakp2[40..40 + alg.rakp_code_len()],
    ) {
        // Tell the BMC, as the specification asks, then give up: it does not know our
        // password, or it is not the BMC we meant.
        let refusal = codec::encode_rakp3(
            2,
            rakp_status::INVALID_INTEGRITY_CHECK,
            opened.managed_sid,
            &[],
        );
        let _ = socket
            .send(&codec::encode_v20(payload::RAKP3, 0, 0, &refusal, None))
            .await;
        bail!("the BMC's RAKP 2 code does not match the password");
    }
    let rakp3 = codec::encode_rakp3(
        2,
        rakp_status::OK,
        opened.managed_sid,
        &exchange_data.rakp3_code(alg, kuid),
    );
    let packet = codec::encode_v20(payload::RAKP3, 0, 0, &rakp3, None);
    let rakp4 = exchange(&socket, &packet, |p| v20_payload(p, payload::RAKP4).map(Ok)).await?;
    let head = codec::decode_rakp_head(&rakp4)?;
    ensure!(
        head.status == rakp_status::OK,
        "the BMC refused the login in RAKP 4 with status {:#04x}",
        head.status
    );
    let sik = exchange_data.sik(alg, kuid);
    ensure!(
        codec::constant_time_eq(&exchange_data.rakp4_icv(alg, &sik), &rakp4[8..]),
        "the BMC's RAKP 4 integrity value does not match"
    );
    let mut console = Console {
        socket,
        managed_sid: opened.managed_sid,
        keys: Keys::derive(alg, encrypt, &sik),
        seq: 0,
        rq_seq: 0,
    };
    let raised = console
        .command(
            codec::netfn::APP,
            codec::cmd::SET_SESSION_PRIVILEGE_LEVEL,
            &[privilege],
        )
        .await?;
    ensure!(
        raised.completion == codec::cc::OK,
        "the BMC refused privilege {privilege_name} with completion {:#04x}",
        raised.completion
    );
    Log::new(Some(&ctx.status_tx)).info(format!(
        "IPMI client {} logged in to {remote} as {} ({privilege_name})",
        ctx.client_id,
        crate::utils::sanitize::line_field(&username)
    ));
    let first = Event::new(
        &actions::CONNECTED_EVENT,
        json!({
            "remote_addr": remote.to_string(),
            "username": username,
            "privilege": privilege_name,
            "cipher_suite": suite,
        }),
    );
    exchange_loop::start(ctx, Arc::new(IpmiClientProtocol), "IPMI", console, first).await?;
    Ok(local)
}

impl Console {
    async fn command(&mut self, netfn: u8, cmd: u8, data: &[u8]) -> Result<codec::Response> {
        self.rq_seq = (self.rq_seq + 1) & 0x3f;
        let rq_seq = self.rq_seq;
        let message = codec::encode_request(netfn, rq_seq, cmd, data);
        let keys = self.keys.clone();
        let mut buf = vec![0u8; codec::MAX_DATAGRAM + 1];
        for _ in 0..ATTEMPTS {
            self.seq = self.seq.wrapping_add(1).max(1);
            let packet = codec::encode_v20(
                payload::IPMI,
                self.managed_sid,
                self.seq,
                &message,
                Some(&keys),
            );
            self.socket.send(&packet).await?;
            let deadline = tokio::time::Instant::now() + ATTEMPT_TIMEOUT;
            while let Ok(received) =
                tokio::time::timeout_at(deadline, self.socket.recv(&mut buf)).await
            {
                let n = received?;
                if n > codec::MAX_DATAGRAM {
                    continue;
                }
                let Ok(Packet::V20(frame)) = codec::decode(&buf[..n]) else {
                    continue;
                };
                if frame.payload_type != payload::IPMI || frame.session_id == 0 {
                    continue;
                }
                // An answer that fails its integrity check is not the BMC's.
                let Ok(plain) = frame.open(&keys) else {
                    continue;
                };
                let Ok(response) = codec::decode_response(&plain) else {
                    continue;
                };
                if response.rq_seq == rq_seq && response.cmd == cmd {
                    return Ok(response);
                }
            }
        }
        bail!(
            "the BMC did not answer {} after {ATTEMPTS} attempts",
            codec::command_name(netfn, cmd)
        )
    }
}

/// The event fields an answer carries, decoded where the command is a known one.
pub fn response_fields(name: &str, netfn: u8, cmd: u8, response: &codec::Response) -> Value {
    let mut fields = json!({
        "request": name,
        "command_name": codec::command_name(netfn, cmd),
        "ok": response.completion == codec::cc::OK,
        "completion_code": response.completion,
        "data": hex::encode(&response.data),
        "encoding": "hex",
    });
    if response.completion != codec::cc::OK {
        return fields;
    }
    let d = &response.data;
    if netfn == codec::netfn::CHASSIS && cmd == codec::cmd::GET_CHASSIS_STATUS && !d.is_empty() {
        fields["power_on"] = json!(d[0] & 1 != 0);
        fields["power_fault"] = json!(d[0] & 0x08 != 0);
        if let Some(policy) = codec::RESTORE_POLICIES.get(((d[0] >> 5) & 3) as usize) {
            fields["power_restore_policy"] = json!(policy);
        }
    }
    if netfn == codec::netfn::APP && cmd == codec::cmd::GET_DEVICE_ID && d.len() >= 11 {
        fields["device_id"] = json!(d[0]);
        fields["firmware"] = json!(format!("{}.{:02x}", d[2] & 0x7f, d[3]));
        fields["manufacturer_id"] = json!(u32::from_le_bytes([d[6], d[7], d[8], 0]));
        fields["product_id"] = json!(u16::from_le_bytes([d[9], d[10]]));
    }
    fields
}

impl Exchanges for Console {
    fn perform<'a>(&'a mut self, name: &'a str, action: &'a Value) -> Pending<'a, Result<Step>> {
        Box::pin(async move {
            let (netfn, cmd, data) = match actions::request(name, action) {
                Ok(request) => request,
                Err(e) => return Ok(Step::Refused(format!("{e:#}"))),
            };
            let fields = match self.command(netfn, cmd, &data).await {
                Ok(response) => response_fields(name, netfn, cmd, &response),
                Err(e) => json!({
                    "request": name,
                    "command_name": codec::command_name(netfn, cmd),
                    "ok": false,
                    "error": format!("{e:#}"),
                }),
            };
            Ok(Step::Events(vec![Event::new(
                &actions::RESPONSE_EVENT,
                fields,
            )]))
        })
    }

    fn close(&mut self) -> Pending<'_, ()> {
        Box::pin(async move {
            let sid = self.managed_sid.to_le_bytes();
            let _ = self
                .command(codec::netfn::APP, codec::cmd::CLOSE_SESSION, &sid)
                .await;
        })
    }
}

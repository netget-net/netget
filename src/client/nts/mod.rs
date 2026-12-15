//! NTS client: key establishment over TLS 1.3, then NTS-authenticated NTPv4 queries, one per
//! action, each answer verified and reported to the handler.
pub mod actions;

use crate::client::exchange_loop::{self, Exchanges, Pending, Step};
use crate::protocol::{ConnectContext, Event};
use crate::server::nts::codec::{self, field, record, Record};
use crate::utils::clock::{SystemTime, UNIX_EPOCH};
pub use actions::NtsClientProtocol;
use anyhow::{bail, ensure, Context, Result};
use serde_json::{json, Value};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;

/// How long key establishment, and each NTP attempt, may take.
pub const KE_TIMEOUT: Duration = Duration::from_secs(10);
pub const NTP_WAIT: Duration = Duration::from_secs(2);
pub const NTP_ATTEMPTS: u32 = 3;
/// The largest KE answer read.
pub const MAX_KE_RESPONSE: usize = 8192;
const NTP_UNIX_OFFSET: u64 = 2_208_988_800;

struct Ke {
    tls: Arc<rustls::ClientConfig>,
    remote: String,
    name: rustls::pki_types::ServerName<'static>,
}

struct Session {
    ke: Ke,
    socket: UdpSocket,
    ntp: SocketAddr,
    c2s: [u8; 32],
    s2c: [u8; 32],
    cookies: Vec<Vec<u8>>,
}

pub async fn connect(ctx: ConnectContext) -> Result<SocketAddr> {
    let params = ctx.startup_params.as_ref();
    let get = |key: &str| -> Result<Option<String>> {
        Ok(params
            .map(|p| p.get_optional_string(key))
            .transpose()?
            .flatten())
    };
    let mut roots = rustls::RootCertStore::empty();
    match get("ca_cert_path")? {
        Some(ca) => {
            let pem = tokio::fs::read(&ca)
                .await
                .with_context(|| format!("reading {ca}"))?;
            for cert in rustls_pemfile::certs(&mut pem.as_slice()) {
                roots.add(cert.with_context(|| format!("{ca} holds no PEM certificate"))?)?;
            }
            ensure!(!roots.is_empty(), "{ca} holds no PEM certificate");
        }
        None => roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
    }
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut tls = rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![codec::ALPN.to_vec()];
    let host = match get("server_name")? {
        Some(n) => n,
        None => ctx
            .remote_addr
            .rsplit_once(':')
            .map(|(h, _)| h.trim_matches(['[', ']']).to_owned())
            .context("remote_addr is host:port")?,
    };
    let name = rustls::pki_types::ServerName::try_from(host.clone())
        .with_context(|| format!("{host} is not a TLS name"))?;
    let ke = Ke {
        tls: Arc::new(tls),
        remote: ctx.remote_addr.clone(),
        name,
    };
    let established = ke.establish().await?;
    let socket = UdpSocket::bind(if established.ntp.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    })
    .await?;
    socket.connect(established.ntp).await?;
    let local = socket.local_addr()?;
    let session = Session {
        ke,
        socket,
        ntp: established.ntp,
        c2s: established.c2s,
        s2c: established.s2c,
        cookies: established.cookies,
    };
    let first = session.established_event();
    exchange_loop::start(ctx, Arc::new(NtsClientProtocol), "NTS", session, first).await?;
    Ok(local)
}

struct Established {
    ntp: SocketAddr,
    c2s: [u8; 32],
    s2c: [u8; 32],
    cookies: Vec<Vec<u8>>,
}

impl Ke {
    async fn establish(&self) -> Result<Established> {
        tokio::time::timeout(KE_TIMEOUT, self.exchange())
            .await
            .context("NTS key establishment timed out")?
    }

    async fn exchange(&self) -> Result<Established> {
        let tcp = tokio::net::TcpStream::connect(&self.remote).await?;
        let ke_peer = tcp.peer_addr()?;
        let mut tls = tokio_rustls::TlsConnector::from(self.tls.clone())
            .connect(self.name.clone(), tcp)
            .await
            .context("NTS-KE TLS handshake")?;
        ensure!(
            tls.get_ref().1.alpn_protocol() == Some(codec::ALPN),
            "the server did not negotiate ALPN ntske/1"
        );
        let request = codec::encode_records(&[
            Record::u16s(true, record::NEXT_PROTOCOL, &[codec::NEXT_PROTOCOL_NTPV4]),
            Record::u16s(
                false,
                record::AEAD_ALGORITHM,
                &[codec::AEAD_AES_SIV_CMAC_256],
            ),
            Record::new(true, record::END_OF_MESSAGE, vec![]),
        ]);
        tls.write_all(&request).await?;
        tls.flush().await?;
        let mut buf = Vec::new();
        let mut chunk = [0u8; 1024];
        let records = loop {
            let n = tls.read(&mut chunk).await?;
            ensure!(n > 0, "the server closed before End of Message");
            buf.extend_from_slice(&chunk[..n]);
            ensure!(
                buf.len() <= MAX_KE_RESPONSE,
                "KE answer longer than {MAX_KE_RESPONSE} bytes"
            );
            if let Some(records) = codec::parse_records(&buf)? {
                break records;
            }
        };
        let mut protocol_ok = false;
        let mut aead_ok = false;
        let mut cookies = Vec::new();
        let mut server = None;
        let mut port = 123u16;
        for r in &records {
            match r.kind {
                record::ERROR => bail!(
                    "the NTS-KE server refused: error {}",
                    r.values().first().copied().unwrap_or(u16::MAX)
                ),
                record::NEXT_PROTOCOL => protocol_ok = r.values() == [codec::NEXT_PROTOCOL_NTPV4],
                record::AEAD_ALGORITHM => aead_ok = r.values() == [codec::AEAD_AES_SIV_CMAC_256],
                record::NEW_COOKIE if cookies.len() < codec::MAX_COOKIES => {
                    cookies.push(r.body.clone())
                }
                record::NTPV4_SERVER => {
                    server = Some(
                        String::from_utf8(r.body.clone()).context("NTPv4 server is not text")?,
                    )
                }
                record::NTPV4_PORT => {
                    port = *r.values().first().context("empty NTPv4 port record")?
                }
                _ => {}
            }
        }
        ensure!(protocol_ok, "the server does not speak NTPv4 over NTS");
        ensure!(aead_ok, "the server does not speak AEAD_AES_SIV_CMAC_256");
        ensure!(!cookies.is_empty(), "the server sent no cookies");
        let conn = tls.get_ref().1;
        let c2s = conn.export_keying_material(
            [0u8; 32],
            codec::EXPORTER_LABEL,
            Some(&codec::exporter_context(0)),
        )?;
        let s2c = conn.export_keying_material(
            [0u8; 32],
            codec::EXPORTER_LABEL,
            Some(&codec::exporter_context(1)),
        )?;
        let _ = tls.shutdown().await;
        let ntp = match server {
            None => SocketAddr::new(ke_peer.ip(), port),
            Some(host) => tokio::net::lookup_host((host.as_str(), port))
                .await?
                .next()
                .with_context(|| format!("{host} does not resolve"))?,
        };
        Ok(Established {
            ntp,
            c2s,
            s2c,
            cookies,
        })
    }
}

fn now_ntp() -> u64 {
    let d = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    ((d.as_secs() + NTP_UNIX_OFFSET) << 32) | (((d.subsec_nanos() as u64) << 32) / 1_000_000_000)
}

fn ntp_seconds(t: u64) -> f64 {
    (t >> 32) as f64 + (t & 0xffff_ffff) as f64 / 4_294_967_296.0
}

impl Session {
    fn established_event(&self) -> Event {
        Event::new(
            &actions::ESTABLISHED_EVENT,
            json!({
                "ntp_server": self.ntp.ip().to_string(),
                "ntp_port": self.ntp.port(),
                "cookies": self.cookies.len(),
            }),
        )
    }

    fn time_event(&self, mut fields: Value) -> Step {
        fields["cookies"] = json!(self.cookies.len());
        Step::Events(vec![Event::new(&actions::TIME_EVENT, fields)])
    }

    async fn query(&mut self) -> Result<Step> {
        let Some(cookie) = self.cookies.pop() else {
            return Ok(self.time_event(json!({"ok": false, "result": "no_cookies"})));
        };
        let unique_id: [u8; 32] = rand::random();
        let mut packet = vec![0u8; 48];
        packet[0] = (4 << 3) | 3;
        let t1 = now_ntp() ^ (rand::random::<u64>() & 0xffff); // low bits as a nonce
        packet[40..48].copy_from_slice(&t1.to_be_bytes());
        codec::encode_field(&mut packet, field::UNIQUE_IDENTIFIER, &unique_id);
        codec::encode_field(&mut packet, field::COOKIE, &cookie);
        let want = codec::MAX_COOKIES - 1 - self.cookies.len();
        for _ in 0..want {
            codec::encode_field(
                &mut packet,
                field::COOKIE_PLACEHOLDER,
                &vec![0u8; cookie.len()],
            );
        }
        codec::seal_authenticator(&mut packet, &self.c2s, &[]);

        let mut buf = vec![0u8; codec::MAX_NTP_DATAGRAM + 1];
        for _ in 0..NTP_ATTEMPTS {
            self.socket.send(&packet).await?;
            let deadline = tokio::time::Instant::now() + NTP_WAIT;
            while let Ok(received) =
                tokio::time::timeout_at(deadline, self.socket.recv(&mut buf)).await
            {
                let n = received?;
                let t4 = now_ntp();
                if n > codec::MAX_NTP_DATAGRAM {
                    continue;
                }
                if let Some(step) = self.reply(&buf[..n], t1, t4, &unique_id) {
                    return Ok(step);
                }
            }
        }
        Ok(self.time_event(json!({"ok": false, "result": "no_answer"})))
    }

    /// The step a datagram comes to, or `None` when it is not the answer to this request.
    fn reply(&mut self, p: &[u8], t1: u64, t4: u64, unique_id: &[u8]) -> Option<Step> {
        if p.len() < 48 || p[0] & 0x07 != 4 || p[24..32] != t1.to_be_bytes() {
            return None;
        }
        let fields = codec::parse_fields(p).ok()?;
        if !fields
            .iter()
            .any(|f| f.kind == field::UNIQUE_IDENTIFIER && f.body == unique_id)
        {
            return None;
        }
        let stratum = p[1];
        let reference = &p[12..16];
        let auth = fields.iter().find(|f| f.kind == field::AUTHENTICATOR);
        let Some(auth) = auth else {
            // Only an NTS NAK may come unauthenticated.
            if stratum == 0 && reference == b"NTSN" {
                self.cookies.clear();
                return Some(self.time_event(json!({
                    "ok": false, "result": "nts_nak", "stratum": 0, "reference_id": "NTSN"
                })));
            }
            return None;
        };
        let inner = codec::open_authenticator(p, auth, &self.s2c)
            .and_then(|plain| codec::parse_inner_fields(&plain))
            .ok()?;
        for f in inner.iter().filter(|f| f.kind == field::COOKIE) {
            if self.cookies.len() < codec::MAX_COOKIES {
                self.cookies.push(f.body.clone());
            }
        }
        let reference_id: String = reference
            .iter()
            .map(|&b| if b.is_ascii_graphic() { b as char } else { '.' })
            .collect();
        if stratum == 0 {
            return Some(self.time_event(json!({
                "ok": false, "result": "kiss_o_death", "stratum": 0, "reference_id": reference_id
            })));
        }
        let t2 = u64::from_be_bytes(p[32..40].try_into().ok()?);
        let t3 = u64::from_be_bytes(p[40..48].try_into().ok()?);
        let (t1, t2, t3, t4) = (
            ntp_seconds(t1),
            ntp_seconds(t2),
            ntp_seconds(t3),
            ntp_seconds(t4),
        );
        Some(self.time_event(json!({
            "ok": true,
            "result": "time",
            "stratum": stratum,
            "reference_id": reference_id,
            "server_time": t3 - NTP_UNIX_OFFSET as f64,
            "offset_seconds": ((t2 - t1) + (t3 - t4)) / 2.0,
            "delay_seconds": (t4 - t1) - (t3 - t2),
        })))
    }

    async fn rekey(&mut self) -> Result<Step> {
        let established = match self.ke.establish().await {
            Ok(e) => e,
            Err(e) => {
                return Ok(Step::Refused(format!(
                    "NTS key establishment failed: {e:#}"
                )))
            }
        };
        if established.ntp != self.ntp {
            self.socket.connect(established.ntp).await?;
            self.ntp = established.ntp;
        }
        self.c2s = established.c2s;
        self.s2c = established.s2c;
        self.cookies = established.cookies;
        Ok(Step::Events(vec![self.established_event()]))
    }
}

impl Exchanges for Session {
    fn perform<'a>(&'a mut self, name: &'a str, _action: &'a Value) -> Pending<'a, Result<Step>> {
        Box::pin(async move {
            match name {
                "nts_query" => self.query().await,
                "nts_rekey" => self.rekey().await,
                other => Ok(Step::Refused(format!("{other} is not an NTS request"))),
            }
        })
    }
}

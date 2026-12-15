//! IPMI over LAN on the wire: the RMCP header, ASF presence ping, the IPMI v1.5 and v2.0
//! (RMCP+) session wrappers, the IPMI LAN message, the RMCP+ session establishment payloads
//! (Open Session and RAKP 1-4) and the RAKP-HMAC-SHA1 / RAKP-HMAC-SHA256 key exchange with
//! HMAC-SHA1-96 / HMAC-SHA256-128 integrity and AES-CBC-128 confidentiality.
//!
//! Shared by the BMC (`server::ipmi`) and the console (`client::ipmi`). Multi-byte session
//! fields are little-endian, as the IPMI v2.0 specification has them.
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use anyhow::{bail, ensure, Context, Result};
use hmac::{Hmac, Mac};
use std::ops::Range;

pub const RMCP_VERSION: u8 = 0x06;
/// RMCP sequence number meaning "no RMCP ACK wanted", which every IPMI message uses.
pub const RMCP_NO_ACK: u8 = 0xff;
pub const CLASS_ASF: u8 = 0x06;
pub const CLASS_IPMI: u8 = 0x07;
pub const ASF_IANA: u32 = 4542;
pub const ASF_PING: u8 = 0x80;
pub const ASF_PONG: u8 = 0x40;
pub const AUTH_TYPE_NONE: u8 = 0x00;
pub const AUTH_TYPE_RMCP_PLUS: u8 = 0x06;
/// The BMC's responder address and the remote console's software id.
pub const BMC_ADDR: u8 = 0x20;
pub const CONSOLE_ADDR: u8 = 0x81;
/// The largest datagram either side reads. An IPMI LAN message is at most a few hundred
/// bytes; anything longer is refused before it is parsed.
pub const MAX_DATAGRAM: usize = 1024;
/// Data bytes one IPMI response may carry after the completion code.
pub const MAX_RESPONSE_DATA: usize = 240;
/// The longest user name RAKP carries.
pub const MAX_USERNAME: usize = 16;
/// The longest password (K_UID) IPMI v2.0 has.
pub const MAX_PASSWORD: usize = 20;

pub mod payload {
    pub const IPMI: u8 = 0x00;
    pub const OPEN_SESSION_REQUEST: u8 = 0x10;
    pub const OPEN_SESSION_RESPONSE: u8 = 0x11;
    pub const RAKP1: u8 = 0x12;
    pub const RAKP2: u8 = 0x13;
    pub const RAKP3: u8 = 0x14;
    pub const RAKP4: u8 = 0x15;
}

pub mod netfn {
    pub const CHASSIS: u8 = 0x00;
    pub const SENSOR_EVENT: u8 = 0x04;
    pub const APP: u8 = 0x06;
    pub const STORAGE: u8 = 0x0a;
    pub const TRANSPORT: u8 = 0x0c;
}

pub mod cmd {
    pub const GET_DEVICE_ID: u8 = 0x01;
    pub const GET_CHASSIS_STATUS: u8 = 0x01;
    pub const CHASSIS_CONTROL: u8 = 0x02;
    pub const GET_CHANNEL_AUTH_CAPABILITIES: u8 = 0x38;
    pub const GET_SESSION_CHALLENGE: u8 = 0x39;
    pub const ACTIVATE_SESSION: u8 = 0x3a;
    pub const SET_SESSION_PRIVILEGE_LEVEL: u8 = 0x3b;
    pub const CLOSE_SESSION: u8 = 0x3c;
    pub const GET_CHANNEL_CIPHER_SUITES: u8 = 0x54;
}

/// RAKP message status codes (IPMI v2.0 table 13-15) used here.
pub mod rakp_status {
    pub const OK: u8 = 0x00;
    pub const INSUFFICIENT_RESOURCES: u8 = 0x01;
    pub const INVALID_SESSION_ID: u8 = 0x02;
    pub const INVALID_PAYLOAD_TYPE: u8 = 0x03;
    pub const INVALID_AUTH_ALGORITHM: u8 = 0x04;
    pub const INVALID_INTEGRITY_ALGORITHM: u8 = 0x05;
    pub const INVALID_ROLE: u8 = 0x09;
    pub const UNAUTHORIZED_ROLE: u8 = 0x0a;
    pub const INVALID_NAME_LENGTH: u8 = 0x0c;
    pub const UNAUTHORIZED_NAME: u8 = 0x0d;
    pub const INVALID_INTEGRITY_CHECK: u8 = 0x0f;
    pub const INVALID_CONFIDENTIALITY_ALGORITHM: u8 = 0x10;
    pub const NO_CIPHER_SUITE_MATCH: u8 = 0x11;
}

/// IPMI completion codes used here.
pub mod cc {
    pub const OK: u8 = 0x00;
    pub const NODE_BUSY: u8 = 0xc0;
    pub const INVALID_COMMAND: u8 = 0xc1;
    pub const REQUEST_DATA_LENGTH_INVALID: u8 = 0xc7;
    pub const PARAMETER_OUT_OF_RANGE: u8 = 0xc9;
    pub const INVALID_DATA_FIELD: u8 = 0xcc;
    pub const INSUFFICIENT_PRIVILEGE: u8 = 0xd4;
    pub const UNSPECIFIED: u8 = 0xff;
    /// Set Session Privilege Level: the level exceeds what the user may have.
    pub const PRIVILEGE_EXCEEDS_LIMIT: u8 = 0x81;
}

/// A session privilege level, by name and by number.
pub const PRIVILEGES: [(&str, u8); 5] = [
    ("callback", 1),
    ("user", 2),
    ("operator", 3),
    ("administrator", 4),
    ("oem", 5),
];

pub fn privilege_name(level: u8) -> &'static str {
    PRIVILEGES
        .iter()
        .find(|(_, n)| *n == level & 0x0f)
        .map(|(name, _)| *name)
        .unwrap_or("highest_available")
}

pub fn privilege_level(name: &str) -> Option<u8> {
    PRIVILEGES.iter().find(|(n, _)| *n == name).map(|(_, l)| *l)
}

/// The authentication algorithm of an RMCP+ session; it also fixes the integrity algorithm
/// (HMAC-SHA1-96 goes with RAKP-HMAC-SHA1, HMAC-SHA256-128 with RAKP-HMAC-SHA256).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthAlg {
    Sha1,
    Sha256,
}

impl AuthAlg {
    pub fn from_ids(auth: u8, integrity: u8) -> Option<Self> {
        match (auth, integrity) {
            (1, 1) => Some(Self::Sha1),
            (3, 4) => Some(Self::Sha256),
            _ => None,
        }
    }
    pub fn auth_id(self) -> u8 {
        match self {
            Self::Sha1 => 1,
            Self::Sha256 => 3,
        }
    }
    pub fn integrity_id(self) -> u8 {
        match self {
            Self::Sha1 => 1,
            Self::Sha256 => 4,
        }
    }
    pub fn auth_name(self) -> &'static str {
        match self {
            Self::Sha1 => "rakp_hmac_sha1",
            Self::Sha256 => "rakp_hmac_sha256",
        }
    }
    pub fn integrity_name(self) -> &'static str {
        match self {
            Self::Sha1 => "hmac_sha1_96",
            Self::Sha256 => "hmac_sha256_128",
        }
    }
    /// Length of the RAKP 2 and RAKP 3 key exchange authentication codes.
    pub fn rakp_code_len(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha256 => 32,
        }
    }
    /// Length of the RAKP 4 integrity check value and of each packet's AuthCode.
    pub fn icv_len(self) -> usize {
        match self {
            Self::Sha1 => 12,
            Self::Sha256 => 16,
        }
    }
    pub fn hmac(self, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        match self {
            Self::Sha1 => {
                let mut mac = <Hmac<sha1::Sha1> as Mac>::new_from_slice(key).expect("any HMAC key");
                for part in parts {
                    mac.update(part);
                }
                mac.finalize().into_bytes().to_vec()
            }
            Self::Sha256 => {
                let mut mac =
                    <Hmac<sha2::Sha256> as Mac>::new_from_slice(key).expect("any HMAC key");
                for part in parts {
                    mac.update(part);
                }
                mac.finalize().into_bytes().to_vec()
            }
        }
    }
}

/// The cipher suites this implementation speaks, as (id, algorithm, AES-CBC-128 on).
pub const CIPHER_SUITES: [(u8, AuthAlg, bool); 4] = [
    (2, AuthAlg::Sha1, false),
    (3, AuthAlg::Sha1, true),
    (16, AuthAlg::Sha256, false),
    (17, AuthAlg::Sha256, true),
];

pub fn cipher_suite(id: u8) -> Option<(AuthAlg, bool)> {
    CIPHER_SUITES
        .iter()
        .find(|(n, _, _)| *n == id)
        .map(|(_, alg, enc)| (*alg, *enc))
}

/// The cipher suite records Get Channel Cipher Suites lists, all of them in order.
pub fn cipher_suite_records() -> Vec<u8> {
    let mut out = Vec::new();
    for (id, alg, encrypt) in CIPHER_SUITES {
        out.extend_from_slice(&[
            0xc0,
            id,
            alg.auth_id(),
            0x40 | alg.integrity_id(),
            0x80 | u8::from(encrypt),
        ]);
    }
    out
}

/// Session keys: SIK, K1 (integrity) and K2 (confidentiality, first 16 bytes).
#[derive(Clone)]
pub struct Keys {
    pub alg: AuthAlg,
    pub encrypt: bool,
    pub k1: Vec<u8>,
    pub k2: Vec<u8>,
}

/// What both RAKP sides hash: the randoms, ids and the requested role and name.
pub struct Exchange<'a> {
    pub console_sid: u32,
    pub managed_sid: u32,
    pub rm: &'a [u8; 16],
    pub rc: &'a [u8; 16],
    pub guid: &'a [u8; 16],
    pub role: u8,
    pub username: &'a [u8],
}

impl Exchange<'_> {
    /// RAKP 2's key exchange authentication code: HMAC_Kuid(SIDm, SIDc, Rm, Rc, GUIDc, ROLEm,
    /// ULENGTHm, UNAMEm).
    pub fn rakp2_code(&self, alg: AuthAlg, kuid: &[u8]) -> Vec<u8> {
        alg.hmac(
            kuid,
            &[
                &self.console_sid.to_le_bytes(),
                &self.managed_sid.to_le_bytes(),
                self.rm,
                self.rc,
                self.guid,
                &[self.role, self.username.len() as u8],
                self.username,
            ],
        )
    }
    /// RAKP 3's code: HMAC_Kuid(Rc, SIDm, ROLEm, ULENGTHm, UNAMEm).
    pub fn rakp3_code(&self, alg: AuthAlg, kuid: &[u8]) -> Vec<u8> {
        alg.hmac(
            kuid,
            &[
                self.rc,
                &self.console_sid.to_le_bytes(),
                &[self.role, self.username.len() as u8],
                self.username,
            ],
        )
    }
    /// SIK = HMAC_Kg(Rm, Rc, ROLEm, ULENGTHm, UNAMEm); K_G is K_UID when the BMC has no key.
    pub fn sik(&self, alg: AuthAlg, kg: &[u8]) -> Vec<u8> {
        alg.hmac(
            kg,
            &[
                self.rm,
                self.rc,
                &[self.role, self.username.len() as u8],
                self.username,
            ],
        )
    }
    /// RAKP 4's integrity check value: HMAC_SIK(Rm, SIDc, GUIDc), truncated.
    pub fn rakp4_icv(&self, alg: AuthAlg, sik: &[u8]) -> Vec<u8> {
        let mut icv = alg.hmac(sik, &[self.rm, &self.managed_sid.to_le_bytes(), self.guid]);
        icv.truncate(alg.icv_len());
        icv
    }
}

impl Keys {
    pub fn derive(alg: AuthAlg, encrypt: bool, sik: &[u8]) -> Self {
        Self {
            alg,
            encrypt,
            k1: alg.hmac(sik, &[&[0x01; 20]]),
            k2: alg.hmac(sik, &[&[0x02; 20]]),
        }
    }

    fn aes(&self) -> aes::Aes128 {
        let key: [u8; 16] = self.k2[..16].try_into().expect("K2 is at least 16 bytes");
        aes::Aes128::new(&key.into())
    }

    /// AES-CBC-128 as IPMI uses it: a random IV in front, and the plaintext padded with
    /// 1, 2, 3, ... and the pad length to a whole number of blocks.
    pub fn encrypt(&self, plain: &[u8]) -> Vec<u8> {
        let mut data = plain.to_vec();
        let pad = (16 - (data.len() + 1) % 16) % 16;
        data.extend((1..=pad as u8).collect::<Vec<_>>());
        data.push(pad as u8);
        let iv: [u8; 16] = rand::random();
        let cipher = self.aes();
        let mut out = iv.to_vec();
        let mut previous = iv;
        for chunk in data.chunks(16) {
            let mut block = [0u8; 16];
            for i in 0..16 {
                block[i] = chunk[i] ^ previous[i];
            }
            let mut ga = block.into();
            cipher.encrypt_block(&mut ga);
            let encrypted: [u8; 16] = ga.into();
            previous = encrypted;
            out.extend_from_slice(&encrypted);
        }
        out
    }

    pub fn decrypt(&self, data: &[u8]) -> Result<Vec<u8>> {
        ensure!(
            data.len() >= 32 && data.len().is_multiple_of(16),
            "encrypted payload is not an IV and whole AES blocks"
        );
        let cipher = self.aes();
        let mut previous: [u8; 16] = data[..16].try_into().expect("16 bytes");
        let mut out = Vec::with_capacity(data.len() - 16);
        for chunk in data[16..].chunks(16) {
            let block: [u8; 16] = chunk.try_into().expect("whole blocks");
            let mut ga = block.into();
            cipher.decrypt_block(&mut ga);
            let plain: [u8; 16] = ga.into();
            for i in 0..16 {
                out.push(plain[i] ^ previous[i]);
            }
            previous.copy_from_slice(chunk);
        }
        let pad = *out.last().context("empty plaintext")? as usize;
        ensure!(
            pad < 16 && pad < out.len(),
            "bad confidentiality pad length"
        );
        let body = out.len() - 1 - pad;
        ensure!(
            out[body..out.len() - 1]
                .iter()
                .enumerate()
                .all(|(i, b)| *b as usize == i + 1),
            "bad confidentiality pad"
        );
        out.truncate(body);
        Ok(out)
    }
}

/// One decoded datagram.
#[derive(Debug)]
pub enum Packet {
    /// ASF Presence Ping, with its message tag.
    Ping { tag: u8 },
    /// ASF Presence Pong: the responder supports IPMI when `ipmi` is set.
    Pong { tag: u8, ipmi: bool },
    /// IPMI v1.5 session wrapper with no authentication.
    V15 {
        session_id: u32,
        seq: u32,
        message: Vec<u8>,
    },
    /// IPMI v2.0 (RMCP+) session wrapper.
    V20(Frame),
}

#[derive(Debug)]
pub struct Frame {
    pub payload_type: u8,
    pub encrypted: bool,
    pub authenticated: bool,
    pub session_id: u32,
    pub seq: u32,
    /// The payload as it was on the wire (still encrypted when `encrypted`).
    pub payload: Vec<u8>,
    /// The bytes the AuthCode covers (AuthType through Next Header), and the AuthCode.
    pub covered: Vec<u8>,
    pub auth_code: Vec<u8>,
}

impl Frame {
    /// Check the AuthCode and decrypt, as the session's keys require.
    pub fn open(&self, keys: &Keys) -> Result<Vec<u8>> {
        ensure!(self.authenticated, "the packet is not authenticated");
        let mut expected = keys.alg.hmac(&keys.k1, &[&self.covered]);
        expected.truncate(keys.alg.icv_len());
        ensure!(
            constant_time_eq(&expected, &self.auth_code),
            "the AuthCode does not match"
        );
        if keys.encrypt {
            ensure!(self.encrypted, "the packet is not encrypted");
            keys.decrypt(&self.payload)
        } else {
            Ok(self.payload.clone())
        }
    }
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn le32(bytes: &[u8], at: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(
        bytes
            .get(at..at + 4)
            .context("truncated")?
            .try_into()
            .expect("4 bytes"),
    ))
}

pub fn decode(datagram: &[u8]) -> Result<Packet> {
    ensure!(datagram.len() <= MAX_DATAGRAM, "datagram too long");
    ensure!(datagram.len() >= 4, "shorter than an RMCP header");
    ensure!(datagram[0] == RMCP_VERSION, "not RMCP version 1.0");
    let body = &datagram[4..];
    match datagram[3] & 0x1f {
        CLASS_ASF => {
            ensure!(body.len() >= 8, "short ASF message");
            ensure!(
                u32::from_be_bytes(body[..4].try_into().unwrap()) == ASF_IANA,
                "not an ASF message"
            );
            let tag = body[5];
            match body[4] {
                ASF_PING => Ok(Packet::Ping { tag }),
                ASF_PONG => {
                    let ipmi = body.get(16).is_some_and(|e| e & 0x80 != 0);
                    Ok(Packet::Pong { tag, ipmi })
                }
                other => bail!("ASF message type {other:#04x} is not a presence ping or pong"),
            }
        }
        CLASS_IPMI => {
            let auth_type = *body.first().context("no session header")? & 0x0f;
            match auth_type {
                AUTH_TYPE_NONE => {
                    let seq = le32(body, 1)?;
                    let session_id = le32(body, 5)?;
                    let length = *body.get(9).context("no message length")? as usize;
                    let message = body
                        .get(10..10 + length)
                        .context("message shorter than its length")?
                        .to_vec();
                    Ok(Packet::V15 {
                        session_id,
                        seq,
                        message,
                    })
                }
                AUTH_TYPE_RMCP_PLUS => decode_v20(body).map(Packet::V20),
                other => bail!("IPMI v1.5 authentication type {other} is not supported"),
            }
        }
        other => bail!("RMCP class {other:#04x} is not ASF or IPMI"),
    }
}

fn decode_v20(body: &[u8]) -> Result<Frame> {
    let kind = *body.get(1).context("no payload type")?;
    let payload_type = kind & 0x3f;
    ensure!(
        payload_type != 0x02,
        "OEM explicit payloads are not supported"
    );
    let session_id = le32(body, 2)?;
    let seq = le32(body, 6)?;
    let length =
        u16::from_le_bytes(body.get(10..12).context("no payload length")?.try_into()?) as usize;
    let end = 12 + length;
    let payload = body
        .get(12..end)
        .context("payload shorter than its length")?
        .to_vec();
    let authenticated = kind & 0x40 != 0;
    let (covered, auth_code) = if authenticated {
        // Integrity pad, pad length, next header, AuthCode: the pad makes everything from the
        // AuthType through the Next Header whole DWORDs, and the AuthCode is the rest.
        let pad = (4 - (end + 2) % 4) % 4;
        let pad_length = *body.get(end + pad).context("no pad length")? as usize;
        ensure!(pad_length == pad, "integrity pad length disagrees");
        let next = body.get(end + pad + 1).context("no next header")?;
        ensure!(*next == 0x07, "next header is not 07h");
        let covered: Range<usize> = 0..end + pad + 2;
        (body[covered.clone()].to_vec(), body[covered.end..].to_vec())
    } else {
        (Vec::new(), Vec::new())
    };
    Ok(Frame {
        payload_type,
        encrypted: kind & 0x80 != 0,
        authenticated,
        session_id,
        seq,
        payload,
        covered,
        auth_code,
    })
}

fn rmcp(class: u8) -> Vec<u8> {
    vec![RMCP_VERSION, 0x00, RMCP_NO_ACK, class]
}

pub fn encode_ping(tag: u8) -> Vec<u8> {
    let mut out = rmcp(CLASS_ASF);
    out.extend_from_slice(&ASF_IANA.to_be_bytes());
    out.extend_from_slice(&[ASF_PING, tag, 0x00, 0x00]);
    out
}

/// ASF Presence Pong: IANA 4542, no OEM, "IPMI supported, ASF 1.0", no interactions.
pub fn encode_pong(tag: u8) -> Vec<u8> {
    let mut out = rmcp(CLASS_ASF);
    out.extend_from_slice(&ASF_IANA.to_be_bytes());
    out.extend_from_slice(&[ASF_PONG, tag, 0x00, 0x10]);
    out.extend_from_slice(&ASF_IANA.to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, 0, 0x81, 0x00, 0, 0, 0, 0, 0, 0]);
    out
}

pub fn encode_v15(session_id: u32, seq: u32, message: &[u8]) -> Vec<u8> {
    let mut out = rmcp(CLASS_IPMI);
    out.push(AUTH_TYPE_NONE);
    out.extend_from_slice(&seq.to_le_bytes());
    out.extend_from_slice(&session_id.to_le_bytes());
    out.push(message.len() as u8);
    out.extend_from_slice(message);
    out
}

/// An RMCP+ packet; with `keys` it is authenticated, and encrypted when the session is.
pub fn encode_v20(
    payload_type: u8,
    session_id: u32,
    seq: u32,
    payload: &[u8],
    keys: Option<&Keys>,
) -> Vec<u8> {
    let mut kind = payload_type & 0x3f;
    let body = match keys {
        Some(keys) if keys.encrypt && payload_type == payload::IPMI => {
            kind |= 0x80;
            keys.encrypt(payload)
        }
        _ => payload.to_vec(),
    };
    if keys.is_some() {
        kind |= 0x40;
    }
    let mut session = vec![AUTH_TYPE_RMCP_PLUS, kind];
    session.extend_from_slice(&session_id.to_le_bytes());
    session.extend_from_slice(&seq.to_le_bytes());
    session.extend_from_slice(&(body.len() as u16).to_le_bytes());
    session.extend_from_slice(&body);
    if let Some(keys) = keys {
        let pad = (4 - (session.len() + 2) % 4) % 4;
        session.extend(std::iter::repeat_n(0xff, pad));
        session.extend_from_slice(&[pad as u8, 0x07]);
        let mut code = keys.alg.hmac(&keys.k1, &[&session]);
        code.truncate(keys.alg.icv_len());
        session.extend_from_slice(&code);
    }
    let mut out = rmcp(CLASS_IPMI);
    out.extend_from_slice(&session);
    out
}

fn checksum(bytes: &[u8]) -> u8 {
    bytes
        .iter()
        .fold(0u8, |acc, b| acc.wrapping_add(*b))
        .wrapping_neg()
}

/// An IPMI LAN request message.
#[derive(Clone, Debug)]
pub struct Request {
    pub rs_addr: u8,
    pub netfn: u8,
    pub rs_lun: u8,
    pub rq_addr: u8,
    pub rq_seq: u8,
    pub rq_lun: u8,
    pub cmd: u8,
    pub data: Vec<u8>,
}

pub fn decode_request(message: &[u8]) -> Result<Request> {
    ensure!(message.len() >= 7, "IPMI message shorter than 7 bytes");
    ensure!(checksum(&message[..2]) == message[2], "bad header checksum");
    let last = message.len() - 1;
    ensure!(
        checksum(&message[3..last]) == message[last],
        "bad data checksum"
    );
    ensure!(message[1] >> 2 & 1 == 0, "a response, not a request");
    Ok(Request {
        rs_addr: message[0],
        netfn: message[1] >> 2,
        rs_lun: message[1] & 3,
        rq_addr: message[3],
        rq_seq: message[4] >> 2,
        rq_lun: message[4] & 3,
        cmd: message[5],
        data: message[6..last].to_vec(),
    })
}

pub fn encode_request(netfn: u8, rq_seq: u8, cmd: u8, data: &[u8]) -> Vec<u8> {
    let mut out = vec![BMC_ADDR, netfn << 2];
    out.push(checksum(&out));
    out.extend_from_slice(&[CONSOLE_ADDR, (rq_seq & 0x3f) << 2, cmd]);
    out.extend_from_slice(data);
    out.push(checksum(&out[3..]));
    out
}

pub fn encode_response(request: &Request, completion: u8, data: &[u8]) -> Vec<u8> {
    let mut out = vec![request.rq_addr, ((request.netfn | 1) << 2) | request.rq_lun];
    out.push(checksum(&out));
    out.extend_from_slice(&[
        request.rs_addr,
        (request.rq_seq << 2) | request.rs_lun,
        request.cmd,
        completion,
    ]);
    out.extend_from_slice(data);
    out.push(checksum(&out[3..]));
    out
}

#[derive(Clone, Debug)]
pub struct Response {
    pub netfn: u8,
    pub rq_seq: u8,
    pub cmd: u8,
    pub completion: u8,
    pub data: Vec<u8>,
}

pub fn decode_response(message: &[u8]) -> Result<Response> {
    ensure!(message.len() >= 8, "IPMI response shorter than 8 bytes");
    ensure!(checksum(&message[..2]) == message[2], "bad header checksum");
    let last = message.len() - 1;
    ensure!(
        checksum(&message[3..last]) == message[last],
        "bad data checksum"
    );
    Ok(Response {
        netfn: message[1] >> 2,
        rq_seq: message[4] >> 2,
        cmd: message[5],
        completion: message[6],
        data: message[7..last].to_vec(),
    })
}

#[derive(Clone, Debug)]
pub struct OpenSessionRequest {
    pub tag: u8,
    pub max_privilege: u8,
    pub console_sid: u32,
    pub auth: u8,
    pub integrity: u8,
    pub confidentiality: u8,
}

fn algorithm(payload: &[u8], at: usize, kind: u8) -> Result<u8> {
    let record = payload.get(at..at + 8).context("short algorithm payload")?;
    ensure!(record[0] == kind, "algorithm payload {kind} out of order");
    Ok(record[4] & 0x3f)
}

pub fn decode_open_request(payload: &[u8]) -> Result<OpenSessionRequest> {
    ensure!(
        payload.len() >= 32,
        "Open Session Request shorter than 32 bytes"
    );
    Ok(OpenSessionRequest {
        tag: payload[0],
        max_privilege: payload[1] & 0x0f,
        console_sid: le32(payload, 4)?,
        auth: algorithm(payload, 8, 0)?,
        integrity: algorithm(payload, 16, 1)?,
        confidentiality: algorithm(payload, 24, 2)?,
    })
}

fn algorithms(out: &mut Vec<u8>, auth: u8, integrity: u8, confidentiality: u8) {
    for (kind, value) in [(0u8, auth), (1, integrity), (2, confidentiality)] {
        out.extend_from_slice(&[kind, 0, 0, 8, value, 0, 0, 0]);
    }
}

pub fn encode_open_request(request: &OpenSessionRequest) -> Vec<u8> {
    let mut out = vec![request.tag, request.max_privilege, 0, 0];
    out.extend_from_slice(&request.console_sid.to_le_bytes());
    algorithms(
        &mut out,
        request.auth,
        request.integrity,
        request.confidentiality,
    );
    out
}

#[derive(Clone, Debug)]
pub struct OpenSessionResponse {
    pub tag: u8,
    pub status: u8,
    pub max_privilege: u8,
    pub console_sid: u32,
    pub managed_sid: u32,
    pub auth: u8,
    pub integrity: u8,
    pub confidentiality: u8,
}

pub fn encode_open_response(response: &OpenSessionResponse) -> Vec<u8> {
    let mut out = vec![response.tag, response.status, response.max_privilege, 0];
    out.extend_from_slice(&response.console_sid.to_le_bytes());
    if response.status == rakp_status::OK {
        out.extend_from_slice(&response.managed_sid.to_le_bytes());
        algorithms(
            &mut out,
            response.auth,
            response.integrity,
            response.confidentiality,
        );
    }
    out
}

pub fn decode_open_response(payload: &[u8]) -> Result<OpenSessionResponse> {
    ensure!(
        payload.len() >= 8,
        "Open Session Response shorter than 8 bytes"
    );
    let status = payload[1];
    let mut response = OpenSessionResponse {
        tag: payload[0],
        status,
        max_privilege: payload[2] & 0x0f,
        console_sid: le32(payload, 4)?,
        managed_sid: 0,
        auth: 0,
        integrity: 0,
        confidentiality: 0,
    };
    if status == rakp_status::OK {
        ensure!(
            payload.len() >= 36,
            "Open Session Response shorter than 36 bytes"
        );
        response.managed_sid = le32(payload, 8)?;
        response.auth = algorithm(payload, 12, 0)?;
        response.integrity = algorithm(payload, 20, 1)?;
        response.confidentiality = algorithm(payload, 28, 2)?;
    }
    Ok(response)
}

#[derive(Clone, Debug)]
pub struct Rakp1 {
    pub tag: u8,
    pub managed_sid: u32,
    pub rm: [u8; 16],
    pub role: u8,
    pub username: Vec<u8>,
}

pub fn decode_rakp1(payload: &[u8]) -> Result<Rakp1> {
    ensure!(payload.len() >= 28, "RAKP 1 shorter than 28 bytes");
    let length = payload[27] as usize;
    ensure!(length <= MAX_USERNAME, "user name longer than 16 bytes");
    Ok(Rakp1 {
        tag: payload[0],
        managed_sid: le32(payload, 4)?,
        rm: payload[8..24].try_into().expect("16 bytes"),
        role: payload[24],
        username: payload
            .get(28..28 + length)
            .context("user name shorter than its length")?
            .to_vec(),
    })
}

pub fn encode_rakp1(rakp: &Rakp1) -> Vec<u8> {
    let mut out = vec![rakp.tag, 0, 0, 0];
    out.extend_from_slice(&rakp.managed_sid.to_le_bytes());
    out.extend_from_slice(&rakp.rm);
    out.extend_from_slice(&[rakp.role, 0, 0, rakp.username.len() as u8]);
    out.extend_from_slice(&rakp.username);
    out
}

/// RAKP 2 and RAKP 4 share a layout: tag, status, the console's session id, then the rest.
pub fn encode_rakp_reply(tag: u8, status: u8, console_sid: u32, rest: &[u8]) -> Vec<u8> {
    let mut out = vec![tag, status, 0, 0];
    out.extend_from_slice(&console_sid.to_le_bytes());
    if status == rakp_status::OK {
        out.extend_from_slice(rest);
    }
    out
}

/// RAKP 3: tag, status, the BMC's session id, the authentication code.
pub fn encode_rakp3(tag: u8, status: u8, managed_sid: u32, code: &[u8]) -> Vec<u8> {
    let mut out = vec![tag, status, 0, 0];
    out.extend_from_slice(&managed_sid.to_le_bytes());
    out.extend_from_slice(code);
    out
}

/// The fixed part of a RAKP 2/3/4 message: tag, status and the session id it names.
pub struct RakpHead {
    pub tag: u8,
    pub status: u8,
    pub session_id: u32,
}

pub fn decode_rakp_head(payload: &[u8]) -> Result<RakpHead> {
    ensure!(payload.len() >= 8, "RAKP message shorter than 8 bytes");
    Ok(RakpHead {
        tag: payload[0],
        status: payload[1],
        session_id: le32(payload, 4)?,
    })
}

pub const NETFN_NAMES: [(u8, &str); 9] = [
    (0x00, "chassis"),
    (0x02, "bridge"),
    (0x04, "sensor_event"),
    (0x06, "app"),
    (0x08, "firmware"),
    (0x0a, "storage"),
    (0x0c, "transport"),
    (0x2c, "group_extension"),
    (0x2e, "oem_group"),
];

pub const COMMAND_NAMES: [(u8, u8, &str); 42] = [
    (0x00, 0x00, "get_chassis_capabilities"),
    (0x00, 0x01, "get_chassis_status"),
    (0x00, 0x02, "chassis_control"),
    (0x00, 0x03, "chassis_reset"),
    (0x00, 0x04, "chassis_identify"),
    (0x00, 0x06, "set_power_restore_policy"),
    (0x00, 0x07, "get_system_restart_cause"),
    (0x00, 0x08, "set_system_boot_options"),
    (0x00, 0x09, "get_system_boot_options"),
    (0x00, 0x0f, "get_poh_counter"),
    (0x04, 0x20, "get_device_sdr_info"),
    (0x04, 0x21, "get_device_sdr"),
    (0x04, 0x22, "reserve_device_sdr_repository"),
    (0x04, 0x2d, "get_sensor_reading"),
    (0x04, 0x2f, "get_sensor_type"),
    (0x06, 0x01, "get_device_id"),
    (0x06, 0x02, "cold_reset"),
    (0x06, 0x03, "warm_reset"),
    (0x06, 0x04, "get_self_test_results"),
    (0x06, 0x08, "get_device_guid"),
    (0x06, 0x22, "reset_watchdog_timer"),
    (0x06, 0x24, "set_watchdog_timer"),
    (0x06, 0x25, "get_watchdog_timer"),
    (0x06, 0x37, "get_system_guid"),
    (0x06, 0x38, "get_channel_auth_capabilities"),
    (0x06, 0x42, "get_channel_info"),
    (0x06, 0x44, "get_user_access"),
    (0x06, 0x46, "get_user_name"),
    (0x06, 0x54, "get_channel_cipher_suites"),
    (0x0a, 0x10, "get_fru_inventory_area_info"),
    (0x0a, 0x11, "read_fru_data"),
    (0x0a, 0x20, "get_sdr_repository_info"),
    (0x0a, 0x22, "reserve_sdr_repository"),
    (0x0a, 0x23, "get_sdr"),
    (0x0a, 0x40, "get_sel_info"),
    (0x0a, 0x41, "get_sel_allocation_info"),
    (0x0a, 0x42, "reserve_sel"),
    (0x0a, 0x43, "get_sel_entry"),
    (0x0a, 0x47, "clear_sel"),
    (0x0a, 0x48, "get_sel_time"),
    (0x0c, 0x01, "set_lan_configuration_parameters"),
    (0x0c, 0x02, "get_lan_configuration_parameters"),
];

pub fn netfn_name(netfn: u8) -> &'static str {
    NETFN_NAMES
        .iter()
        .find(|(n, _)| *n == netfn & 0x3e)
        .map(|(_, name)| *name)
        .unwrap_or("unknown")
}

pub fn command_name(netfn: u8, cmd: u8) -> &'static str {
    COMMAND_NAMES
        .iter()
        .find(|(n, c, _)| *n == netfn & 0x3e && *c == cmd)
        .map(|(_, _, name)| *name)
        .unwrap_or("unknown")
}

/// Chassis Control's operations, by request byte.
pub const CHASSIS_OPERATIONS: [&str; 6] = [
    "power_down",
    "power_up",
    "power_cycle",
    "hard_reset",
    "pulse_diagnostic_interrupt",
    "soft_shutdown",
];

/// Power restore policies, by the two bits Get Chassis Status carries.
pub const RESTORE_POLICIES: [&str; 3] = ["always_off", "previous", "always_on"];

/// Decode a bare hex string an action carries, or its text when `encoding` is utf8.
pub fn action_bytes(data: Option<&str>, encoding: Option<&str>) -> Result<Vec<u8>> {
    let data = data.unwrap_or("");
    let bytes = match encoding.unwrap_or("hex") {
        "hex" => {
            let cleaned: String = data.chars().filter(|c| !c.is_ascii_whitespace()).collect();
            hex::decode(&cleaned).context("data is not hex (two digits per byte)")?
        }
        "utf8" => data.as_bytes().to_vec(),
        other => bail!("encoding must be hex or utf8, not {other}"),
    };
    ensure!(
        bytes.len() <= MAX_RESPONSE_DATA,
        "data exceeds {MAX_RESPONSE_DATA} bytes"
    );
    Ok(bytes)
}

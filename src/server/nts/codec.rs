//! Network Time Security (RFC 8915) on the wire, shared by the server (`server::nts`) and the
//! client (`client::nts`): NTS-KE records, the TLS exporter keys, NTP extension fields
//! (RFC 7822) carrying the NTS unique identifier, cookies and authenticator, and
//! AEAD_AES_SIV_CMAC_256 (RFC 5297), the one AEAD algorithm this implementation speaks.
use crate::server::lorawan::mac::{aes_cmac, aes_encrypt};
use anyhow::{bail, ensure, Context, Result};

pub const ALPN: &[u8] = b"ntske/1";
pub const EXPORTER_LABEL: &[u8] = b"EXPORTER-network-time-security";
/// NTS Next Protocol id of NTPv4.
pub const NEXT_PROTOCOL_NTPV4: u16 = 0;
/// IANA AEAD id of AEAD_AES_SIV_CMAC_256.
pub const AEAD_AES_SIV_CMAC_256: u16 = 15;
/// Cookies one NTS-KE answer may carry, and one NTP reply.
pub const MAX_COOKIES: usize = 8;
/// The largest NTS-KE request (all records together) the server reads.
pub const MAX_KE_REQUEST: usize = 1024;
/// Records one NTS-KE message may have.
pub const MAX_KE_RECORDS: usize = 32;
/// The largest NTP datagram either side reads.
pub const MAX_NTP_DATAGRAM: usize = 1500;
/// Extension fields one NTP packet may carry.
pub const MAX_EXTENSION_FIELDS: usize = 16;
/// The size of every cookie this server issues.
pub const COOKIE_LEN: usize = 104;

pub mod record {
    pub const END_OF_MESSAGE: u16 = 0;
    pub const NEXT_PROTOCOL: u16 = 1;
    pub const ERROR: u16 = 2;
    pub const WARNING: u16 = 3;
    pub const AEAD_ALGORITHM: u16 = 4;
    pub const NEW_COOKIE: u16 = 5;
    pub const NTPV4_SERVER: u16 = 6;
    pub const NTPV4_PORT: u16 = 7;
}

pub mod ke_error {
    pub const UNRECOGNIZED_CRITICAL_RECORD: u16 = 0;
    pub const BAD_REQUEST: u16 = 1;
    pub const INTERNAL_SERVER_ERROR: u16 = 2;
}

pub mod field {
    pub const UNIQUE_IDENTIFIER: u16 = 0x0104;
    pub const COOKIE: u16 = 0x0204;
    pub const COOKIE_PLACEHOLDER: u16 = 0x0304;
    pub const AUTHENTICATOR: u16 = 0x0404;
}

// ---------------------------------------------------------------------------------------
// AEAD_AES_SIV_CMAC_256 (RFC 5297): a 32-byte key, the first half for S2V, the second for CTR.
// ---------------------------------------------------------------------------------------

fn dbl(block: &[u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    let mut carry = 0u8;
    for i in (0..16).rev() {
        out[i] = (block[i] << 1) | carry;
        carry = block[i] >> 7;
    }
    if block[0] & 0x80 != 0 {
        out[15] ^= 0x87;
    }
    out
}

fn xor(a: &mut [u8; 16], b: &[u8; 16]) {
    for (x, y) in a.iter_mut().zip(b) {
        *x ^= y;
    }
}

fn s2v(key: &[u8; 16], components: &[&[u8]], plaintext: &[u8]) -> [u8; 16] {
    let mut d = aes_cmac(key, &[0u8; 16]);
    for component in components {
        d = dbl(&d);
        xor(&mut d, &aes_cmac(key, component));
    }
    if plaintext.len() >= 16 {
        let mut t = plaintext.to_vec();
        let at = t.len() - 16;
        for (x, y) in t[at..].iter_mut().zip(d) {
            *x ^= y;
        }
        aes_cmac(key, &t)
    } else {
        let mut padded = [0u8; 16];
        padded[..plaintext.len()].copy_from_slice(plaintext);
        padded[plaintext.len()] = 0x80;
        let mut t = dbl(&d);
        xor(&mut t, &padded);
        aes_cmac(key, &t)
    }
}

fn ctr(key: &[u8; 16], iv: &[u8; 16], data: &mut [u8]) {
    let mut counter = u128::from_be_bytes(*iv) & !(1u128 << 63) & !(1u128 << 31);
    for chunk in data.chunks_mut(16) {
        let stream = aes_encrypt(key, &counter.to_be_bytes());
        for (x, y) in chunk.iter_mut().zip(stream) {
            *x ^= y;
        }
        counter = counter.wrapping_add(1);
    }
}

fn halves(key: &[u8; 32]) -> ([u8; 16], [u8; 16]) {
    (
        key[..16].try_into().expect("16 bytes"),
        key[16..].try_into().expect("16 bytes"),
    )
}

/// SIV-encrypt `plaintext` under the associated data `components` (the nonce last, as the
/// AEAD interface of RFC 5297 §3 has it). The result is the 16-byte tag, then the ciphertext.
pub fn siv_seal(key: &[u8; 32], components: &[&[u8]], plaintext: &[u8]) -> Vec<u8> {
    let (mac_key, ctr_key) = halves(key);
    let v = s2v(&mac_key, components, plaintext);
    let mut out = v.to_vec();
    let mut body = plaintext.to_vec();
    ctr(&ctr_key, &v, &mut body);
    out.extend_from_slice(&body);
    out
}

pub fn siv_open(key: &[u8; 32], components: &[&[u8]], sealed: &[u8]) -> Result<Vec<u8>> {
    ensure!(sealed.len() >= 16, "ciphertext shorter than its tag");
    let (mac_key, ctr_key) = halves(key);
    let v: [u8; 16] = sealed[..16].try_into().expect("16 bytes");
    let mut plain = sealed[16..].to_vec();
    ctr(&ctr_key, &v, &mut plain);
    let expected = s2v(&mac_key, components, &plain);
    ensure!(
        expected.iter().zip(v).fold(0u8, |a, (x, y)| a | (x ^ y)) == 0,
        "authentication tag does not match"
    );
    Ok(plain)
}

// ---------------------------------------------------------------------------------------
// NTS-KE records
// ---------------------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub critical: bool,
    pub kind: u16,
    pub body: Vec<u8>,
}

impl Record {
    pub fn new(critical: bool, kind: u16, body: Vec<u8>) -> Self {
        Self {
            critical,
            kind,
            body,
        }
    }
    pub fn u16s(critical: bool, kind: u16, values: &[u16]) -> Self {
        Self::new(
            critical,
            kind,
            values.iter().flat_map(|v| v.to_be_bytes()).collect(),
        )
    }
    pub fn values(&self) -> Vec<u16> {
        self.body
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect()
    }
    pub fn encode(&self, out: &mut Vec<u8>) {
        let kind = self.kind | if self.critical { 0x8000 } else { 0 };
        out.extend_from_slice(&kind.to_be_bytes());
        out.extend_from_slice(&(self.body.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.body);
    }
}

pub fn encode_records(records: &[Record]) -> Vec<u8> {
    let mut out = Vec::new();
    for record in records {
        record.encode(&mut out);
    }
    out
}

/// Parse whole records from `buf`. `Ok(None)` when End of Message has not arrived yet.
pub fn parse_records(buf: &[u8]) -> Result<Option<Vec<Record>>> {
    let mut records = Vec::new();
    let mut at = 0;
    while buf.len() - at >= 4 {
        ensure!(
            records.len() < MAX_KE_RECORDS,
            "more than {MAX_KE_RECORDS} records"
        );
        let kind = u16::from_be_bytes([buf[at], buf[at + 1]]);
        let length = u16::from_be_bytes([buf[at + 2], buf[at + 3]]) as usize;
        if buf.len() - at - 4 < length {
            return Ok(None);
        }
        let record = Record::new(
            kind & 0x8000 != 0,
            kind & 0x7fff,
            buf[at + 4..at + 4 + length].to_vec(),
        );
        at += 4 + length;
        let end = record.kind == record::END_OF_MESSAGE;
        records.push(record);
        if end {
            ensure!(at == buf.len(), "bytes after End of Message");
            return Ok(Some(records));
        }
    }
    Ok(None)
}

/// The NTPv4 keys the TLS exporter gives for one direction: 0 client-to-server, 1 back.
pub fn exporter_context(direction: u8) -> [u8; 5] {
    let protocol = NEXT_PROTOCOL_NTPV4.to_be_bytes();
    let aead = AEAD_AES_SIV_CMAC_256.to_be_bytes();
    [protocol[0], protocol[1], aead[0], aead[1], direction]
}

// ---------------------------------------------------------------------------------------
// NTP extension fields
// ---------------------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct Field {
    pub kind: u16,
    /// Where the field starts in the packet.
    pub offset: usize,
    pub body: Vec<u8>,
}

/// The extension fields after the 48-byte header.
pub fn parse_fields(packet: &[u8]) -> Result<Vec<Field>> {
    ensure!(packet.len() >= 48, "shorter than an NTP header");
    let mut fields = Vec::new();
    let mut at = 48;
    while at < packet.len() {
        ensure!(
            fields.len() < MAX_EXTENSION_FIELDS,
            "more than {MAX_EXTENSION_FIELDS} extension fields"
        );
        ensure!(packet.len() - at >= 4, "extension field header truncated");
        let kind = u16::from_be_bytes([packet[at], packet[at + 1]]);
        let length = u16::from_be_bytes([packet[at + 2], packet[at + 3]]) as usize;
        ensure!(
            length >= 4 && length.is_multiple_of(4) && length <= packet.len() - at,
            "bad extension field length"
        );
        fields.push(Field {
            kind,
            offset: at,
            body: packet[at + 4..at + length].to_vec(),
        });
        at += length;
    }
    Ok(fields)
}

pub fn encode_field(out: &mut Vec<u8>, kind: u16, body: &[u8]) {
    let padded = body.len().div_ceil(4) * 4;
    out.extend_from_slice(&kind.to_be_bytes());
    out.extend_from_slice(&((4 + padded) as u16).to_be_bytes());
    out.extend_from_slice(body);
    out.resize(out.len() + padded - body.len(), 0);
}

/// Append an NTS Authenticator and Encrypted Extension Fields field: `plaintext` (encoded
/// extension fields) sealed under everything already in `packet` and a fresh nonce.
pub fn seal_authenticator(packet: &mut Vec<u8>, key: &[u8; 32], plaintext: &[u8]) {
    let nonce: [u8; 16] = rand::random();
    let sealed = siv_seal(key, &[packet.as_slice(), &nonce], plaintext);
    let mut body = Vec::new();
    body.extend_from_slice(&(nonce.len() as u16).to_be_bytes());
    body.extend_from_slice(&(sealed.len() as u16).to_be_bytes());
    body.extend_from_slice(&nonce);
    body.extend_from_slice(&sealed);
    encode_field(packet, field::AUTHENTICATOR, &body);
}

/// Check the authenticator `field` of `packet` and return the encrypted fields it carries.
pub fn open_authenticator(packet: &[u8], auth: &Field, key: &[u8; 32]) -> Result<Vec<u8>> {
    let b = &auth.body;
    ensure!(b.len() >= 4, "authenticator truncated");
    let nonce_len = u16::from_be_bytes([b[0], b[1]]) as usize;
    let ct_len = u16::from_be_bytes([b[2], b[3]]) as usize;
    let nonce_end = 4 + nonce_len;
    let ct_start = 4 + nonce_len.div_ceil(4) * 4;
    ensure!(
        nonce_len >= 16 && ct_start + ct_len <= b.len(),
        "authenticator lengths do not fit"
    );
    siv_open(
        key,
        &[&packet[..auth.offset], &b[4..nonce_end]],
        &b[ct_start..ct_start + ct_len],
    )
}

/// Extension fields encoded back to back, as the plaintext of an authenticator.
pub fn parse_inner_fields(plaintext: &[u8]) -> Result<Vec<Field>> {
    let mut padded = vec![0u8; 48];
    padded.extend_from_slice(plaintext);
    parse_fields(&padded)
}

// ---------------------------------------------------------------------------------------
// Cookies: the session keys sealed under the server's own key.
// ---------------------------------------------------------------------------------------

pub struct CookieKey {
    pub id: u32,
    pub key: [u8; 32],
}

impl CookieKey {
    pub fn random() -> Self {
        Self {
            id: rand::random(),
            key: rand::random(),
        }
    }

    /// key id (4) | nonce (16) | SIV(AEAD id, 2 reserved bytes, C2S key, S2C key).
    pub fn seal(&self, c2s: &[u8; 32], s2c: &[u8; 32]) -> Vec<u8> {
        let nonce: [u8; 16] = rand::random();
        let mut plain = AEAD_AES_SIV_CMAC_256.to_be_bytes().to_vec();
        plain.extend_from_slice(&[0, 0]);
        plain.extend_from_slice(c2s);
        plain.extend_from_slice(s2c);
        let mut out = self.id.to_be_bytes().to_vec();
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&siv_seal(&self.key, &[&nonce], &plain));
        out
    }

    pub fn open(&self, cookie: &[u8]) -> Result<([u8; 32], [u8; 32])> {
        ensure!(cookie.len() == COOKIE_LEN, "not a cookie of this server");
        ensure!(
            cookie[..4] == self.id.to_be_bytes(),
            "cookie sealed under another key"
        );
        let plain = siv_open(&self.key, &[&cookie[4..20]], &cookie[20..])?;
        ensure!(
            plain[..2] == AEAD_AES_SIV_CMAC_256.to_be_bytes(),
            "cookie for another algorithm"
        );
        Ok((
            plain[4..36].try_into().expect("32 bytes"),
            plain[36..68].try_into().expect("32 bytes"),
        ))
    }
}

/// The fields of a request this server reads, in the order RFC 8915 requires them.
pub struct NtsRequest {
    pub unique_id: Vec<u8>,
    pub cookie: Vec<u8>,
    pub placeholders: usize,
    pub authenticator: Field,
}

pub fn read_request(fields: &[Field]) -> Result<NtsRequest> {
    let mut unique_id = None;
    let mut cookie = None;
    let mut placeholders = 0;
    for (i, f) in fields.iter().enumerate() {
        match f.kind {
            field::UNIQUE_IDENTIFIER => {
                ensure!(unique_id.is_none(), "two unique identifiers");
                ensure!(
                    f.body.len() >= 32,
                    "unique identifier shorter than 32 bytes"
                );
                unique_id = Some(f.body.clone());
            }
            field::COOKIE => {
                ensure!(cookie.is_none(), "two cookies");
                cookie = Some(f.body.clone());
            }
            field::COOKIE_PLACEHOLDER => placeholders += 1,
            field::AUTHENTICATOR => {
                ensure!(
                    i + 1 == fields.len(),
                    "the authenticator is not the last field"
                );
                return Ok(NtsRequest {
                    unique_id: unique_id.context("no unique identifier")?,
                    cookie: cookie.context("no cookie")?,
                    placeholders,
                    authenticator: f.clone(),
                });
            }
            _ => {}
        }
    }
    bail!("no NTS authenticator")
}

//! IEEE 1588-2019 (PTPv2) messages over UDP (Annex C): the common header, timestamps,
//! Sync, Follow_Up, Delay_Req, Delay_Resp, Announce and Signaling with the unicast
//! negotiation TLVs (§16.1).
use anyhow::{ensure, Result};

/// The largest PTP datagram read. Every message this implementation handles is far smaller;
/// Signaling may carry several TLVs.
pub const MAX_MESSAGE: usize = 512;
/// TLVs one Signaling message may carry.
pub const MAX_TLVS: usize = 8;
pub const HEADER_LEN: usize = 34;

pub mod message {
    pub const SYNC: u8 = 0x0;
    pub const DELAY_REQ: u8 = 0x1;
    pub const PDELAY_REQ: u8 = 0x2;
    pub const PDELAY_RESP: u8 = 0x3;
    pub const FOLLOW_UP: u8 = 0x8;
    pub const DELAY_RESP: u8 = 0x9;
    pub const PDELAY_RESP_FOLLOW_UP: u8 = 0xA;
    pub const ANNOUNCE: u8 = 0xB;
    pub const SIGNALING: u8 = 0xC;
    pub const MANAGEMENT: u8 = 0xD;
}

pub mod tlv {
    pub const REQUEST_UNICAST_TRANSMISSION: u16 = 0x0004;
    pub const GRANT_UNICAST_TRANSMISSION: u16 = 0x0005;
    pub const CANCEL_UNICAST_TRANSMISSION: u16 = 0x0006;
    pub const ACKNOWLEDGE_CANCEL_UNICAST_TRANSMISSION: u16 = 0x0007;
}

/// flagField bits (§13.3.2.8): octet 0 bit 1 twoStepFlag, bit 2 unicastFlag.
pub const FLAG_TWO_STEP: u16 = 0x0200;
pub const FLAG_UNICAST: u16 = 0x0400;
/// octet 1 bits: ptpTimescale.
pub const FLAG_PTP_TIMESCALE: u16 = 0x0008;
pub const FLAG_UTC_OFFSET_VALID: u16 = 0x0004;

pub fn message_name(kind: u8) -> &'static str {
    match kind {
        message::SYNC => "sync",
        message::DELAY_REQ => "delay_req",
        message::PDELAY_REQ => "pdelay_req",
        message::PDELAY_RESP => "pdelay_resp",
        message::FOLLOW_UP => "follow_up",
        message::DELAY_RESP => "delay_resp",
        message::PDELAY_RESP_FOLLOW_UP => "pdelay_resp_follow_up",
        message::ANNOUNCE => "announce",
        message::SIGNALING => "signaling",
        message::MANAGEMENT => "management",
        _ => "unknown",
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PortIdentity {
    pub clock: [u8; 8],
    pub port: u16,
}

impl PortIdentity {
    pub const ALL: PortIdentity = PortIdentity {
        clock: [0xff; 8],
        port: 0xffff,
    };
    fn read(b: &[u8]) -> Self {
        Self {
            clock: b[..8].try_into().expect("8 bytes"),
            port: u16::from_be_bytes([b[8], b[9]]),
        }
    }
    fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.clock);
        out.extend_from_slice(&self.port.to_be_bytes());
    }
    /// The clock identity as ptp4l prints it: `001122.fffe.334455`.
    pub fn clock_text(&self) -> String {
        let c = self.clock;
        format!(
            "{:02x}{:02x}{:02x}.{:02x}{:02x}.{:02x}{:02x}{:02x}",
            c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]
        )
    }
}

/// A PTP timestamp: 48-bit seconds and nanoseconds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Timestamp {
    pub seconds: u64,
    pub nanos: u32,
}

impl Timestamp {
    pub fn from_duration(d: std::time::Duration) -> Self {
        Self {
            seconds: d.as_secs() & 0xffff_ffff_ffff,
            nanos: d.subsec_nanos(),
        }
    }
    fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.seconds.to_be_bytes()[2..]);
        out.extend_from_slice(&self.nanos.to_be_bytes());
    }
    pub fn read(b: &[u8]) -> Self {
        let mut s = [0u8; 8];
        s[2..].copy_from_slice(&b[..6]);
        Self {
            seconds: u64::from_be_bytes(s),
            nanos: u32::from_be_bytes([b[6], b[7], b[8], b[9]]),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Header {
    pub kind: u8,
    pub version: u8,
    pub length: u16,
    pub domain: u8,
    pub flags: u16,
    pub correction: i64,
    pub source: PortIdentity,
    pub sequence: u16,
    pub log_interval: i8,
}

pub fn decode_header(b: &[u8]) -> Result<Header> {
    ensure!(b.len() >= HEADER_LEN, "shorter than a PTP header");
    let length = u16::from_be_bytes([b[2], b[3]]);
    ensure!(
        (HEADER_LEN..=b.len()).contains(&(length as usize)),
        "messageLength {length} does not fit the datagram"
    );
    Ok(Header {
        kind: b[0] & 0x0f,
        version: b[1] & 0x0f,
        length,
        domain: b[4],
        flags: u16::from_be_bytes([b[6], b[7]]),
        correction: i64::from_be_bytes(b[8..16].try_into().expect("8 bytes")),
        source: PortIdentity::read(&b[20..30]),
        sequence: u16::from_be_bytes([b[30], b[31]]),
        log_interval: b[33] as i8,
    })
}

/// controlField values (§13.3.2.13), kept for PTPv1 hardware.
fn control(kind: u8) -> u8 {
    match kind {
        message::SYNC => 0,
        message::DELAY_REQ => 1,
        message::FOLLOW_UP => 2,
        message::DELAY_RESP => 3,
        _ => 5,
    }
}

/// Everything a message this server sends shares.
pub struct Origin {
    pub domain: u8,
    pub source: PortIdentity,
}

pub fn encode(
    origin: &Origin,
    kind: u8,
    flags: u16,
    sequence: u16,
    log_interval: i8,
    body: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_LEN + body.len());
    out.push(kind);
    out.push(2);
    out.extend_from_slice(&((HEADER_LEN + body.len()) as u16).to_be_bytes());
    out.push(origin.domain);
    out.push(0);
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&[0; 8]);
    out.extend_from_slice(&[0; 4]);
    origin.source.write(&mut out);
    out.extend_from_slice(&sequence.to_be_bytes());
    out.push(control(kind));
    out.push(log_interval as u8);
    out.extend_from_slice(body);
    out
}

pub fn timestamp_body(t: Timestamp) -> Vec<u8> {
    let mut b = Vec::with_capacity(10);
    t.write(&mut b);
    b
}

pub fn delay_resp_body(receive: Timestamp, requester: PortIdentity) -> Vec<u8> {
    let mut b = timestamp_body(receive);
    requester.write(&mut b);
    b
}

/// The grandmaster dataset an Announce carries.
#[derive(Clone, Copy, Debug)]
pub struct Grandmaster {
    pub utc_offset: i16,
    pub priority1: u8,
    pub clock_class: u8,
    pub clock_accuracy: u8,
    pub variance: u16,
    pub priority2: u8,
    pub identity: [u8; 8],
    pub time_source: u8,
}

pub fn announce_body(origin: Timestamp, gm: &Grandmaster) -> Vec<u8> {
    let mut b = timestamp_body(origin);
    b.extend_from_slice(&gm.utc_offset.to_be_bytes());
    b.push(0);
    b.push(gm.priority1);
    b.push(gm.clock_class);
    b.push(gm.clock_accuracy);
    b.extend_from_slice(&gm.variance.to_be_bytes());
    b.push(gm.priority2);
    b.extend_from_slice(&gm.identity);
    b.extend_from_slice(&0u16.to_be_bytes()); // stepsRemoved
    b.push(gm.time_source);
    b
}

/// A unicast negotiation TLV of a Signaling message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Negotiation {
    Request {
        kind: u8,
        log_period: i8,
        duration: u32,
    },
    Grant {
        kind: u8,
        log_period: i8,
        duration: u32,
        renewal: bool,
    },
    Cancel {
        kind: u8,
    },
    AckCancel {
        kind: u8,
    },
    /// A TLV this implementation does not negotiate with, by type.
    Other(u16),
}

pub struct Signaling {
    pub header: Header,
    pub target: PortIdentity,
    pub tlvs: Vec<Negotiation>,
}

pub fn decode_signaling(b: &[u8]) -> Result<Signaling> {
    let header = decode_header(b)?;
    ensure!(header.kind == message::SIGNALING, "not a Signaling message");
    let end = header.length as usize;
    ensure!(
        end >= HEADER_LEN + 10,
        "Signaling without a target port identity"
    );
    let target = PortIdentity::read(&b[HEADER_LEN..HEADER_LEN + 10]);
    let mut at = HEADER_LEN + 10;
    let mut tlvs = Vec::new();
    while at < end {
        ensure!(tlvs.len() < MAX_TLVS, "more than {MAX_TLVS} TLVs");
        ensure!(end - at >= 4, "TLV header truncated");
        let kind = u16::from_be_bytes([b[at], b[at + 1]]);
        let length = u16::from_be_bytes([b[at + 2], b[at + 3]]) as usize;
        ensure!(length <= end - at - 4, "TLV longer than the message");
        let v = &b[at + 4..at + 4 + length];
        let message = v.first().map(|m| m >> 4).unwrap_or(0);
        tlvs.push(match kind {
            tlv::REQUEST_UNICAST_TRANSMISSION => {
                ensure!(length >= 6, "REQUEST_UNICAST_TRANSMISSION too short");
                Negotiation::Request {
                    kind: message,
                    log_period: v[1] as i8,
                    duration: u32::from_be_bytes([v[2], v[3], v[4], v[5]]),
                }
            }
            tlv::GRANT_UNICAST_TRANSMISSION => {
                ensure!(length >= 8, "GRANT_UNICAST_TRANSMISSION too short");
                Negotiation::Grant {
                    kind: message,
                    log_period: v[1] as i8,
                    duration: u32::from_be_bytes([v[2], v[3], v[4], v[5]]),
                    renewal: v[7] & 1 != 0,
                }
            }
            tlv::CANCEL_UNICAST_TRANSMISSION => {
                ensure!(length >= 2, "CANCEL_UNICAST_TRANSMISSION too short");
                Negotiation::Cancel { kind: message }
            }
            tlv::ACKNOWLEDGE_CANCEL_UNICAST_TRANSMISSION => {
                ensure!(length >= 2, "ACKNOWLEDGE_CANCEL too short");
                Negotiation::AckCancel { kind: message }
            }
            other => Negotiation::Other(other),
        });
        at += 4 + length;
    }
    Ok(Signaling {
        header,
        target,
        tlvs,
    })
}

pub fn encode_tlv(n: &Negotiation, out: &mut Vec<u8>) {
    let (kind, value): (u16, Vec<u8>) = match *n {
        Negotiation::Request {
            kind,
            log_period,
            duration,
        } => {
            let mut v = vec![kind << 4, log_period as u8];
            v.extend_from_slice(&duration.to_be_bytes());
            (tlv::REQUEST_UNICAST_TRANSMISSION, v)
        }
        Negotiation::Grant {
            kind,
            log_period,
            duration,
            renewal,
        } => {
            let mut v = vec![kind << 4, log_period as u8];
            v.extend_from_slice(&duration.to_be_bytes());
            v.push(0);
            v.push(renewal as u8);
            (tlv::GRANT_UNICAST_TRANSMISSION, v)
        }
        Negotiation::Cancel { kind } => (tlv::CANCEL_UNICAST_TRANSMISSION, vec![kind << 4, 0]),
        Negotiation::AckCancel { kind } => (
            tlv::ACKNOWLEDGE_CANCEL_UNICAST_TRANSMISSION,
            vec![kind << 4, 0],
        ),
        Negotiation::Other(_) => return,
    };
    out.extend_from_slice(&kind.to_be_bytes());
    out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    out.extend_from_slice(&value);
}

pub fn signaling_body(target: PortIdentity, tlvs: &[Negotiation]) -> Vec<u8> {
    let mut b = Vec::new();
    target.write(&mut b);
    for t in tlvs {
        encode_tlv(t, &mut b);
    }
    b
}

//! PPPoE (RFC 2516) and the part of PPP an access concentrator speaks: LCP (RFC 1661), PAP
//! (RFC 1334), CHAP with MD5 (RFC 1994) and IPCP with the DNS options (RFC 1332, RFC 1877).
//!
//! Pure: no I/O, no clock, no randomness. Every function takes bytes and returns bytes or a
//! [`CodecError`], so `tests/server/pppoe/codec_test.rs` pins each one against literal frames.
//!
//! # Every length a peer declares is checked before it is used
//!
//! Five layers carry a length the sender chose: the Ethernet frame itself, the PPPoE header's
//! LENGTH, each discovery tag's TAG_LENGTH, a PPP control packet's Length and each
//! configuration option's Length. Each decoder compares the declared length with the bytes
//! actually present before it slices, so a lying length is an error rather than a panic or a
//! read into the next field. None of the decoders recurses or follows an offset: tags and
//! options are flat lists walked once, front to back.
//!
//! Each encoder refuses a value its length field cannot describe instead of narrowing it,
//! because a narrowed length produces a well-formed frame that describes a different packet.
//!
//! # Padding is ignored, not rejected
//!
//! The shortest Ethernet frame is 60 octets, so a PADT or an LCP Echo-Reply arrives padded.
//! The PPPoE LENGTH and the PPP Length fields exist to see past that padding: decoders read
//! what the length says and ignore what follows it.

use std::fmt;
use std::net::Ipv4Addr;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// A frame or field that does not decode, or a value an encoder cannot represent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodecError(pub String);

impl fmt::Display for CodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for CodecError {}

pub type CodecResult<T> = Result<T, CodecError>;

fn fail<T>(message: impl Into<String>) -> CodecResult<T> {
    Err(CodecError(message.into()))
}

fn be16(bytes: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([bytes[at], bytes[at + 1]])
}

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// EtherType of the PPPoE Discovery stage (PADI, PADO, PADR, PADS, PADT).
pub const ETHERTYPE_PPPOE_DISCOVERY: u16 = 0x8863;
/// EtherType of the PPPoE Session stage (PPP frames).
pub const ETHERTYPE_PPPOE_SESSION: u16 = 0x8864;
/// IEEE 802.1Q VLAN tag.
pub const ETHERTYPE_VLAN: u16 = 0x8100;
/// IEEE 802.1ad service tag (QinQ). Recognised only to be refused by name.
pub const ETHERTYPE_QINQ: u16 = 0x88a8;

pub const BROADCAST_MAC: [u8; 6] = [0xff; 6];

pub const ETHERNET_HEADER_LEN: usize = 14;
pub const VLAN_TAG_LEN: usize = 4;
/// The shortest Ethernet frame without its frame check sequence. Shorter frames are padded.
pub const MIN_ETHERNET_FRAME: usize = 60;
/// The largest payload an Ethernet frame carries without jumbo frames.
pub const MAX_ETHERNET_PAYLOAD: usize = 1500;
/// The largest frame this server accepts or builds: a full payload behind one VLAN tag, with no
/// frame check sequence (libpcap and the UDP test transport both deliver frames without one).
pub const MAX_ETHERNET_FRAME: usize = ETHERNET_HEADER_LEN + VLAN_TAG_LEN + MAX_ETHERNET_PAYLOAD;

/// VER = 1, TYPE = 1, in the first octet of every PPPoE header (RFC 2516 §4).
pub const PPPOE_VER_TYPE: u8 = 0x11;
pub const PPPOE_HEADER_LEN: usize = 6;
/// The most a PPPoE packet can carry inside a 1500-octet Ethernet payload.
pub const MAX_PPPOE_PAYLOAD: usize = MAX_ETHERNET_PAYLOAD - PPPOE_HEADER_LEN;
/// RFC 2516 §7: the MRU must not be negotiated above 1492 — 1500 less the six-octet PPPoE
/// header and the two-octet PPP protocol field.
pub const PPPOE_MRU: u16 = 1492;

// PPPoE codes (RFC 2516 §5).
pub const CODE_SESSION_DATA: u8 = 0x00;
pub const CODE_PADO: u8 = 0x07;
pub const CODE_PADI: u8 = 0x09;
pub const CODE_PADR: u8 = 0x19;
pub const CODE_PADS: u8 = 0x65;
pub const CODE_PADT: u8 = 0xa7;

// Discovery tags (RFC 2516 Appendix A).
pub const TAG_END_OF_LIST: u16 = 0x0000;
pub const TAG_SERVICE_NAME: u16 = 0x0101;
pub const TAG_AC_NAME: u16 = 0x0102;
pub const TAG_HOST_UNIQ: u16 = 0x0103;
pub const TAG_AC_COOKIE: u16 = 0x0104;
pub const TAG_VENDOR_SPECIFIC: u16 = 0x0105;
pub const TAG_RELAY_SESSION_ID: u16 = 0x0110;
pub const TAG_PPP_MAX_PAYLOAD: u16 = 0x0120;
pub const TAG_SERVICE_NAME_ERROR: u16 = 0x0201;
pub const TAG_AC_SYSTEM_ERROR: u16 = 0x0202;
pub const TAG_GENERIC_ERROR: u16 = 0x0203;

// PPP protocol numbers.
pub const PPP_IPV4: u16 = 0x0021;
pub const PPP_IPV6: u16 = 0x0057;
pub const PPP_IPCP: u16 = 0x8021;
pub const PPP_IPV6CP: u16 = 0x8057;
pub const PPP_CCP: u16 = 0x80fd;
pub const PPP_LCP: u16 = 0xc021;
pub const PPP_PAP: u16 = 0xc023;
pub const PPP_CHAP: u16 = 0xc223;

// Control protocol codes (RFC 1661 §5). Codes 8 and above are LCP-only.
pub const CONFIGURE_REQUEST: u8 = 1;
pub const CONFIGURE_ACK: u8 = 2;
pub const CONFIGURE_NAK: u8 = 3;
pub const CONFIGURE_REJECT: u8 = 4;
pub const TERMINATE_REQUEST: u8 = 5;
pub const TERMINATE_ACK: u8 = 6;
pub const CODE_REJECT: u8 = 7;
pub const PROTOCOL_REJECT: u8 = 8;
pub const ECHO_REQUEST: u8 = 9;
pub const ECHO_REPLY: u8 = 10;
pub const DISCARD_REQUEST: u8 = 11;

// LCP configuration options (RFC 1661 §6).
pub const LCP_OPT_MRU: u8 = 1;
pub const LCP_OPT_ACCM: u8 = 2;
pub const LCP_OPT_AUTH_PROTOCOL: u8 = 3;
pub const LCP_OPT_QUALITY_PROTOCOL: u8 = 4;
pub const LCP_OPT_MAGIC_NUMBER: u8 = 5;
pub const LCP_OPT_PFC: u8 = 7;
pub const LCP_OPT_ACFC: u8 = 8;
/// FCS-Alternatives (RFC 1570). RFC 2516 §7: MUST NOT be requested, MUST be rejected.
pub const LCP_OPT_FCS_ALTERNATIVES: u8 = 9;

/// The smallest MRU this implementation accepts from a peer. RFC 1661 §6.1 lets a peer ask for
/// less than 1500; below 64 octets an LCP packet with its options no longer fits.
pub const MIN_MRU: u16 = 64;

/// SESSION_ID 0 is "no session" in discovery packets and 0xFFFF is reserved (RFC 2516 §4), so
/// an access concentrator assigns from 1 to 0xFFFE.
pub const FIRST_SESSION_ID: u16 = 0x0001;
pub const LAST_SESSION_ID: u16 = 0xfffe;

// IPCP configuration options (RFC 1332 §3, RFC 1877).
pub const IPCP_OPT_IP_ADDRESSES: u8 = 1;
pub const IPCP_OPT_COMPRESSION: u8 = 2;
pub const IPCP_OPT_IP_ADDRESS: u8 = 3;
pub const IPCP_OPT_PRIMARY_DNS: u8 = 129;
pub const IPCP_OPT_PRIMARY_NBNS: u8 = 130;
pub const IPCP_OPT_SECONDARY_DNS: u8 = 131;
pub const IPCP_OPT_SECONDARY_NBNS: u8 = 132;

// PAP codes (RFC 1334 §2.2).
pub const PAP_AUTHENTICATE_REQUEST: u8 = 1;
pub const PAP_AUTHENTICATE_ACK: u8 = 2;
pub const PAP_AUTHENTICATE_NAK: u8 = 3;

// CHAP codes (RFC 1994 §4) and the one algorithm implemented.
pub const CHAP_CHALLENGE: u8 = 1;
pub const CHAP_RESPONSE: u8 = 2;
pub const CHAP_SUCCESS: u8 = 3;
pub const CHAP_FAILURE: u8 = 4;
pub const CHAP_ALGORITHM_MD5: u8 = 5;
pub const CHAP_MD5_LEN: usize = 16;

/// The longest text a PAP Ack/Nak message can carry: its length is one octet.
pub const MAX_MESSAGE_LEN: usize = 255;

// ---------------------------------------------------------------------------
// Ethernet
// ---------------------------------------------------------------------------

/// One Ethernet II frame, with at most one 802.1Q tag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EthernetFrame {
    pub destination: [u8; 6],
    pub source: [u8; 6],
    /// The 802.1Q tag control information (priority, drop-eligible bit and VLAN ID) when the
    /// frame is tagged. Replies mirror it, so a device dialling on VLAN 7 is answered on VLAN 7.
    pub vlan_tci: Option<u16>,
    /// The EtherType after the tag, if there is one.
    pub ethertype: u16,
    /// Everything after the EtherType, Ethernet padding included.
    pub payload: Vec<u8>,
}

/// Decode an Ethernet frame. Frames longer than [`MAX_ETHERNET_FRAME`] are refused.
pub fn parse_ethernet(frame: &[u8]) -> CodecResult<EthernetFrame> {
    if frame.len() > MAX_ETHERNET_FRAME {
        return fail(format!(
            "a {}-octet frame exceeds the {}-octet maximum",
            frame.len(),
            MAX_ETHERNET_FRAME
        ));
    }
    if frame.len() < ETHERNET_HEADER_LEN {
        return fail(format!(
            "a {}-octet frame is shorter than an Ethernet header",
            frame.len()
        ));
    }
    let mut destination = [0u8; 6];
    destination.copy_from_slice(&frame[0..6]);
    let mut source = [0u8; 6];
    source.copy_from_slice(&frame[6..12]);
    let outer = be16(frame, 12);

    match outer {
        ETHERTYPE_VLAN => {
            if frame.len() < ETHERNET_HEADER_LEN + VLAN_TAG_LEN {
                return fail("an 802.1Q-tagged frame is truncated inside its tag");
            }
            let tci = be16(frame, 14);
            let inner = be16(frame, 16);
            if inner == ETHERTYPE_VLAN || inner == ETHERTYPE_QINQ {
                return fail("stacked VLAN tags (QinQ) are not supported");
            }
            Ok(EthernetFrame {
                destination,
                source,
                vlan_tci: Some(tci),
                ethertype: inner,
                payload: frame[ETHERNET_HEADER_LEN + VLAN_TAG_LEN..].to_vec(),
            })
        }
        ETHERTYPE_QINQ => fail("stacked VLAN tags (QinQ) are not supported"),
        ethertype => Ok(EthernetFrame {
            destination,
            source,
            vlan_tci: None,
            ethertype,
            payload: frame[ETHERNET_HEADER_LEN..].to_vec(),
        }),
    }
}

/// Build an Ethernet frame, padded to [`MIN_ETHERNET_FRAME`] octets.
pub fn build_ethernet(
    destination: [u8; 6],
    source: [u8; 6],
    vlan_tci: Option<u16>,
    ethertype: u16,
    payload: &[u8],
) -> CodecResult<Vec<u8>> {
    if payload.len() > MAX_ETHERNET_PAYLOAD {
        return fail(format!(
            "a {}-octet payload exceeds the {}-octet Ethernet maximum",
            payload.len(),
            MAX_ETHERNET_PAYLOAD
        ));
    }
    let header = ETHERNET_HEADER_LEN + if vlan_tci.is_some() { VLAN_TAG_LEN } else { 0 };
    let mut frame = Vec::with_capacity((header + payload.len()).max(MIN_ETHERNET_FRAME));
    frame.extend_from_slice(&destination);
    frame.extend_from_slice(&source);
    if let Some(tci) = vlan_tci {
        frame.extend_from_slice(&ETHERTYPE_VLAN.to_be_bytes());
        frame.extend_from_slice(&tci.to_be_bytes());
    }
    frame.extend_from_slice(&ethertype.to_be_bytes());
    frame.extend_from_slice(payload);
    if frame.len() < MIN_ETHERNET_FRAME {
        frame.resize(MIN_ETHERNET_FRAME, 0);
    }
    Ok(frame)
}

/// The VLAN ID inside a tag control field.
pub fn vlan_id(tci: u16) -> u16 {
    tci & 0x0fff
}

/// `aa:bb:cc:dd:ee:ff`.
pub fn format_mac(mac: &[u8; 6]) -> String {
    mac.iter()
        .map(|b| format!("{:02x}", b))
        .collect::<Vec<_>>()
        .join(":")
}

// ---------------------------------------------------------------------------
// PPPoE header
// ---------------------------------------------------------------------------

/// A PPPoE packet: the header's CODE and SESSION_ID, and exactly LENGTH octets of payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PppoePacket {
    pub code: u8,
    pub session_id: u16,
    pub payload: Vec<u8>,
}

/// Decode a PPPoE packet from an Ethernet payload. Octets after LENGTH are padding.
pub fn parse_pppoe(data: &[u8]) -> CodecResult<PppoePacket> {
    if data.len() < PPPOE_HEADER_LEN {
        return fail(format!(
            "a {}-octet PPPoE packet is shorter than its 6-octet header",
            data.len()
        ));
    }
    if data[0] != PPPOE_VER_TYPE {
        return fail(format!(
            "PPPoE version/type octet 0x{:02x} is not 0x11",
            data[0]
        ));
    }
    let length = usize::from(be16(data, 4));
    let available = data.len() - PPPOE_HEADER_LEN;
    if length > available {
        return fail(format!(
            "PPPoE LENGTH declares {} octets but {} are present",
            length, available
        ));
    }
    Ok(PppoePacket {
        code: data[1],
        session_id: be16(data, 2),
        payload: data[PPPOE_HEADER_LEN..PPPOE_HEADER_LEN + length].to_vec(),
    })
}

/// Encode a PPPoE header and payload.
pub fn encode_pppoe(code: u8, session_id: u16, payload: &[u8]) -> CodecResult<Vec<u8>> {
    if payload.len() > MAX_PPPOE_PAYLOAD {
        return fail(format!(
            "a {}-octet PPPoE payload exceeds the {}-octet maximum",
            payload.len(),
            MAX_PPPOE_PAYLOAD
        ));
    }
    let length = u16::try_from(payload.len())
        .map_err(|_| CodecError("PPPoE payload length does not fit in 16 bits".into()))?;
    let mut out = Vec::with_capacity(PPPOE_HEADER_LEN + payload.len());
    out.push(PPPOE_VER_TYPE);
    out.push(code);
    out.extend_from_slice(&session_id.to_be_bytes());
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// The name of a PPPoE code, for log lines.
pub fn pppoe_code_name(code: u8) -> &'static str {
    match code {
        CODE_SESSION_DATA => "session data",
        CODE_PADI => "PADI",
        CODE_PADO => "PADO",
        CODE_PADR => "PADR",
        CODE_PADS => "PADS",
        CODE_PADT => "PADT",
        _ => "unknown",
    }
}

// ---------------------------------------------------------------------------
// Discovery tags
// ---------------------------------------------------------------------------

/// One discovery-stage TAG (RFC 2516 Appendix A).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tag {
    pub tag_type: u16,
    pub value: Vec<u8>,
}

impl Tag {
    pub fn new(tag_type: u16, value: impl Into<Vec<u8>>) -> Self {
        Self {
            tag_type,
            value: value.into(),
        }
    }
}

/// Decode the tags of a discovery packet. An End-Of-List tag ends the list early.
pub fn parse_tags(data: &[u8]) -> CodecResult<Vec<Tag>> {
    let mut tags = Vec::new();
    let mut offset = 0usize;
    while offset < data.len() {
        if data.len() - offset < 4 {
            return fail(format!(
                "{} octets left over after the last tag; a tag header is 4",
                data.len() - offset
            ));
        }
        let tag_type = be16(data, offset);
        let length = usize::from(be16(data, offset + 2));
        let start = offset + 4;
        if length > data.len() - start {
            return fail(format!(
                "tag 0x{:04x} declares {} octets but {} remain",
                tag_type,
                length,
                data.len() - start
            ));
        }
        if tag_type == TAG_END_OF_LIST {
            break;
        }
        tags.push(Tag {
            tag_type,
            value: data[start..start + length].to_vec(),
        });
        offset = start + length;
    }
    Ok(tags)
}

/// Encode tags back to back. The total is bounded by [`encode_pppoe`].
pub fn encode_tags(tags: &[Tag]) -> CodecResult<Vec<u8>> {
    let mut out = Vec::new();
    for tag in tags {
        let length = u16::try_from(tag.value.len()).map_err(|_| {
            CodecError(format!(
                "tag 0x{:04x} value of {} octets does not fit in 16 bits",
                tag.tag_type,
                tag.value.len()
            ))
        })?;
        out.extend_from_slice(&tag.tag_type.to_be_bytes());
        out.extend_from_slice(&length.to_be_bytes());
        out.extend_from_slice(&tag.value);
    }
    Ok(out)
}

/// The first tag of a type, if present.
pub fn find_tag(tags: &[Tag], tag_type: u16) -> Option<&Tag> {
    tags.iter().find(|t| t.tag_type == tag_type)
}

/// A whole discovery packet: PPPoE header plus encoded tags.
pub fn build_discovery(code: u8, session_id: u16, tags: &[Tag]) -> CodecResult<Vec<u8>> {
    encode_pppoe(code, session_id, &encode_tags(tags)?)
}

// ---------------------------------------------------------------------------
// PPP
// ---------------------------------------------------------------------------

/// A PPP frame inside a PPPoE session packet: the protocol number and its information field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PppFrame {
    pub protocol: u16,
    pub information: Vec<u8>,
}

/// Decode the PPP protocol field and what follows it.
///
/// RFC 2516 §7 forbids Address-and-Control-Field-Compression, so the payload normally starts
/// with the protocol number. Two deviations are understood anyway: a leading `FF 03` (the
/// Address and Control fields, which some implementations send) and a one-octet protocol
/// field (Protocol-Field-Compression, which this server rejects but a peer may use regardless).
/// `FF 03` cannot be mistaken for a protocol number: its first octet is odd.
pub fn parse_ppp(data: &[u8]) -> CodecResult<PppFrame> {
    let data = if data.len() >= 2 && data[0] == 0xff && data[1] == 0x03 {
        &data[2..]
    } else {
        data
    };
    let Some(&first) = data.first() else {
        return fail("an empty PPP frame");
    };
    if first & 0x01 == 0x01 {
        return Ok(PppFrame {
            protocol: u16::from(first),
            information: data[1..].to_vec(),
        });
    }
    if data.len() < 2 {
        return fail("a PPP frame truncated inside its protocol field");
    }
    let protocol = be16(data, 0);
    if protocol & 0x0001 == 0 {
        return fail(format!(
            "PPP protocol 0x{:04x} is invalid: its last octet must be odd",
            protocol
        ));
    }
    Ok(PppFrame {
        protocol,
        information: data[2..].to_vec(),
    })
}

/// Encode a PPP frame with a two-octet protocol field.
pub fn encode_ppp(protocol: u16, information: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + information.len());
    out.extend_from_slice(&protocol.to_be_bytes());
    out.extend_from_slice(information);
    out
}

/// The name of a PPP protocol, for log lines.
pub fn ppp_protocol_name(protocol: u16) -> &'static str {
    match protocol {
        PPP_IPV4 => "IPv4",
        PPP_IPV6 => "IPv6",
        PPP_IPCP => "IPCP",
        PPP_IPV6CP => "IPv6CP",
        PPP_CCP => "CCP",
        PPP_LCP => "LCP",
        PPP_PAP => "PAP",
        PPP_CHAP => "CHAP",
        _ => "unknown",
    }
}

/// A session-stage PPPoE packet carrying one PPP frame.
pub fn build_session(session_id: u16, protocol: u16, information: &[u8]) -> CodecResult<Vec<u8>> {
    encode_pppoe(
        CODE_SESSION_DATA,
        session_id,
        &encode_ppp(protocol, information),
    )
}

// ---------------------------------------------------------------------------
// Control packets (LCP, IPCP, PAP, CHAP share the header)
// ---------------------------------------------------------------------------

/// Code, Identifier and the octets the Length field covers after the 4-octet header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlPacket {
    pub code: u8,
    pub identifier: u8,
    pub data: Vec<u8>,
}

/// Decode a control packet. Octets past its Length are padding.
pub fn parse_control(information: &[u8]) -> CodecResult<ControlPacket> {
    if information.len() < 4 {
        return fail(format!(
            "a {}-octet control packet is shorter than its 4-octet header",
            information.len()
        ));
    }
    let length = usize::from(be16(information, 2));
    if length < 4 {
        return fail(format!(
            "a control packet declares Length {}, below its own 4-octet header",
            length
        ));
    }
    if length > information.len() {
        return fail(format!(
            "a control packet declares {} octets but {} are present",
            length,
            information.len()
        ));
    }
    Ok(ControlPacket {
        code: information[0],
        identifier: information[1],
        data: information[4..length].to_vec(),
    })
}

/// Encode a control packet. It must fit in one PPP frame of [`PPPOE_MRU`] octets.
pub fn encode_control(code: u8, identifier: u8, data: &[u8]) -> CodecResult<Vec<u8>> {
    let length = 4 + data.len();
    if length > usize::from(PPPOE_MRU) {
        return fail(format!(
            "a {}-octet control packet exceeds the {}-octet MRU",
            length, PPPOE_MRU
        ));
    }
    let declared = u16::try_from(length)
        .map_err(|_| CodecError("control packet length does not fit in 16 bits".into()))?;
    let mut out = Vec::with_capacity(length);
    out.push(code);
    out.push(identifier);
    out.extend_from_slice(&declared.to_be_bytes());
    out.extend_from_slice(data);
    Ok(out)
}

/// The name of a control-protocol code, for log lines.
pub fn control_code_name(code: u8) -> &'static str {
    match code {
        CONFIGURE_REQUEST => "Configure-Request",
        CONFIGURE_ACK => "Configure-Ack",
        CONFIGURE_NAK => "Configure-Nak",
        CONFIGURE_REJECT => "Configure-Reject",
        TERMINATE_REQUEST => "Terminate-Request",
        TERMINATE_ACK => "Terminate-Ack",
        CODE_REJECT => "Code-Reject",
        PROTOCOL_REJECT => "Protocol-Reject",
        ECHO_REQUEST => "Echo-Request",
        ECHO_REPLY => "Echo-Reply",
        DISCARD_REQUEST => "Discard-Request",
        _ => "unknown",
    }
}

// ---------------------------------------------------------------------------
// Configuration options
// ---------------------------------------------------------------------------

/// One LCP or IPCP configuration option.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigOption {
    pub option_type: u8,
    pub value: Vec<u8>,
}

impl ConfigOption {
    pub fn new(option_type: u8, value: impl Into<Vec<u8>>) -> Self {
        Self {
            option_type,
            value: value.into(),
        }
    }
}

/// Decode the options of a Configure-Request, -Ack, -Nak or -Reject.
pub fn parse_options(data: &[u8]) -> CodecResult<Vec<ConfigOption>> {
    let mut options = Vec::new();
    let mut offset = 0usize;
    while offset < data.len() {
        let remaining = data.len() - offset;
        if remaining < 2 {
            return fail("an option truncated inside its 2-octet header");
        }
        let option_type = data[offset];
        let length = usize::from(data[offset + 1]);
        if length < 2 {
            return fail(format!(
                "option {} declares Length {}, below its own 2-octet header",
                option_type, length
            ));
        }
        if length > remaining {
            return fail(format!(
                "option {} declares {} octets but {} remain",
                option_type, length, remaining
            ));
        }
        options.push(ConfigOption {
            option_type,
            value: data[offset + 2..offset + length].to_vec(),
        });
        offset += length;
    }
    Ok(options)
}

/// Encode options back to back. Each value must fit a one-octet Length that counts the header.
pub fn encode_options(options: &[ConfigOption]) -> CodecResult<Vec<u8>> {
    let mut out = Vec::new();
    for option in options {
        let length = u8::try_from(option.value.len() + 2).map_err(|_| {
            CodecError(format!(
                "option {} value of {} octets does not fit a one-octet Length",
                option.option_type,
                option.value.len()
            ))
        })?;
        out.push(option.option_type);
        out.push(length);
        out.extend_from_slice(&option.value);
    }
    Ok(out)
}

/// A two-octet option value (MRU).
pub fn option_u16(value: &[u8]) -> Option<u16> {
    (value.len() == 2).then(|| u16::from_be_bytes([value[0], value[1]]))
}

/// A four-octet option value (Magic-Number).
pub fn option_u32(value: &[u8]) -> Option<u32> {
    (value.len() == 4).then(|| u32::from_be_bytes([value[0], value[1], value[2], value[3]]))
}

/// A four-octet IPv4 address option value (IP-Address, the DNS servers).
pub fn option_ipv4(value: &[u8]) -> Option<Ipv4Addr> {
    (value.len() == 4).then(|| Ipv4Addr::new(value[0], value[1], value[2], value[3]))
}

/// An IPv4 address as a configuration option (IP-Address, Primary-DNS, …).
pub fn ipv4_option(option_type: u8, address: Ipv4Addr) -> ConfigOption {
    ConfigOption::new(option_type, address.octets().to_vec())
}

/// What an Authentication-Protocol option value asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthProtocol {
    Pap,
    ChapMd5,
}

impl AuthProtocol {
    pub fn name(self) -> &'static str {
        match self {
            AuthProtocol::Pap => "pap",
            AuthProtocol::ChapMd5 => "chap",
        }
    }

    /// The option value requesting this protocol.
    pub fn option_value(self) -> Vec<u8> {
        match self {
            AuthProtocol::Pap => auth_option_pap(),
            AuthProtocol::ChapMd5 => auth_option_chap_md5(),
        }
    }

    /// Read an Authentication-Protocol option value. `None` for anything this codec does not
    /// implement (CHAP with another algorithm, MS-CHAP, EAP) or a value of the wrong length.
    pub fn from_option(value: &[u8]) -> Option<Self> {
        match value {
            [0xc0, 0x23] => Some(AuthProtocol::Pap),
            [0xc2, 0x23, CHAP_ALGORITHM_MD5] => Some(AuthProtocol::ChapMd5),
            _ => None,
        }
    }
}

/// The Authentication-Protocol option value asking for PAP.
pub fn auth_option_pap() -> Vec<u8> {
    PPP_PAP.to_be_bytes().to_vec()
}

/// The Authentication-Protocol option value asking for CHAP with MD5.
pub fn auth_option_chap_md5() -> Vec<u8> {
    let mut value = PPP_CHAP.to_be_bytes().to_vec();
    value.push(CHAP_ALGORITHM_MD5);
    value
}

// ---------------------------------------------------------------------------
// PAP (RFC 1334 §2.2)
// ---------------------------------------------------------------------------

/// The credentials of a PAP Authenticate-Request, as sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PapRequest {
    pub peer_id: Vec<u8>,
    pub password: Vec<u8>,
}

/// Decode the data of a PAP Authenticate-Request: Peer-ID-Length, Peer-ID, Passwd-Length,
/// Password.
pub fn parse_pap_request(data: &[u8]) -> CodecResult<PapRequest> {
    let Some(&peer_len) = data.first() else {
        return fail("a PAP Authenticate-Request with no Peer-ID-Length");
    };
    let peer_end = 1 + usize::from(peer_len);
    if peer_end > data.len() {
        return fail(format!(
            "PAP Peer-ID declares {} octets but {} remain",
            peer_len,
            data.len() - 1
        ));
    }
    let Some(&password_len) = data.get(peer_end) else {
        return fail("a PAP Authenticate-Request with no Passwd-Length");
    };
    let password_start = peer_end + 1;
    let password_end = password_start + usize::from(password_len);
    if password_end > data.len() {
        return fail(format!(
            "PAP Password declares {} octets but {} remain",
            password_len,
            data.len() - password_start
        ));
    }
    Ok(PapRequest {
        peer_id: data[1..peer_end].to_vec(),
        password: data[password_start..password_end].to_vec(),
    })
}

/// A PAP Authenticate-Request, as a device sends it. Used by the tests to play the device.
pub fn encode_pap_request(identifier: u8, peer_id: &[u8], password: &[u8]) -> CodecResult<Vec<u8>> {
    let peer_len = u8::try_from(peer_id.len())
        .map_err(|_| CodecError("a PAP Peer-ID longer than 255 octets".into()))?;
    let password_len = u8::try_from(password.len())
        .map_err(|_| CodecError("a PAP Password longer than 255 octets".into()))?;
    let mut data = Vec::with_capacity(2 + peer_id.len() + password.len());
    data.push(peer_len);
    data.extend_from_slice(peer_id);
    data.push(password_len);
    data.extend_from_slice(password);
    encode_control(PAP_AUTHENTICATE_REQUEST, identifier, &data)
}

fn pap_message(message: &[u8]) -> CodecResult<Vec<u8>> {
    let length = u8::try_from(message.len()).map_err(|_| {
        CodecError(format!(
            "a {}-octet PAP message exceeds the {}-octet maximum",
            message.len(),
            MAX_MESSAGE_LEN
        ))
    })?;
    let mut data = Vec::with_capacity(1 + message.len());
    data.push(length);
    data.extend_from_slice(message);
    Ok(data)
}

/// PAP Authenticate-Ack: the device's credentials were accepted.
pub fn encode_pap_ack(identifier: u8, message: &[u8]) -> CodecResult<Vec<u8>> {
    encode_control(PAP_AUTHENTICATE_ACK, identifier, &pap_message(message)?)
}

/// PAP Authenticate-Nak: the device's credentials were refused.
pub fn encode_pap_nak(identifier: u8, message: &[u8]) -> CodecResult<Vec<u8>> {
    encode_control(PAP_AUTHENTICATE_NAK, identifier, &pap_message(message)?)
}

// ---------------------------------------------------------------------------
// CHAP (RFC 1994 §4)
// ---------------------------------------------------------------------------

/// The Value and Name of a CHAP Challenge or Response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChapValue {
    pub value: Vec<u8>,
    pub name: Vec<u8>,
}

/// Decode the data of a CHAP Challenge or Response: Value-Size, Value, Name.
pub fn parse_chap_value(data: &[u8]) -> CodecResult<ChapValue> {
    let Some(&size) = data.first() else {
        return fail("a CHAP packet with no Value-Size");
    };
    let value_end = 1 + usize::from(size);
    if value_end > data.len() {
        return fail(format!(
            "CHAP Value-Size declares {} octets but {} remain",
            size,
            data.len() - 1
        ));
    }
    Ok(ChapValue {
        value: data[1..value_end].to_vec(),
        name: data[value_end..].to_vec(),
    })
}

fn chap_value_data(value: &[u8], name: &[u8]) -> CodecResult<Vec<u8>> {
    let size = u8::try_from(value.len())
        .map_err(|_| CodecError("a CHAP Value longer than 255 octets".into()))?;
    let mut data = Vec::with_capacity(1 + value.len() + name.len());
    data.push(size);
    data.extend_from_slice(value);
    data.extend_from_slice(name);
    Ok(data)
}

/// A CHAP Challenge carrying `challenge` and this server's `name`.
pub fn encode_chap_challenge(
    identifier: u8,
    challenge: &[u8],
    name: &[u8],
) -> CodecResult<Vec<u8>> {
    encode_control(
        CHAP_CHALLENGE,
        identifier,
        &chap_value_data(challenge, name)?,
    )
}

/// A CHAP Response, as a device sends it. Used by the tests to play the device.
pub fn encode_chap_response(identifier: u8, response: &[u8], name: &[u8]) -> CodecResult<Vec<u8>> {
    encode_control(CHAP_RESPONSE, identifier, &chap_value_data(response, name)?)
}

/// CHAP Success: the device's response was accepted.
pub fn encode_chap_success(identifier: u8, message: &[u8]) -> CodecResult<Vec<u8>> {
    if message.len() > MAX_MESSAGE_LEN {
        return fail(format!(
            "a {}-octet CHAP message exceeds the {}-octet maximum",
            message.len(),
            MAX_MESSAGE_LEN
        ));
    }
    encode_control(CHAP_SUCCESS, identifier, message)
}

/// CHAP Failure: the device's response was refused.
pub fn encode_chap_failure(identifier: u8, message: &[u8]) -> CodecResult<Vec<u8>> {
    if message.len() > MAX_MESSAGE_LEN {
        return fail(format!(
            "a {}-octet CHAP message exceeds the {}-octet maximum",
            message.len(),
            MAX_MESSAGE_LEN
        ));
    }
    encode_control(CHAP_FAILURE, identifier, message)
}

/// The CHAP-MD5 response a holder of `secret` sends: `MD5(Identifier || Secret || Challenge)`
/// (RFC 1994 §2.2). The order matters, and `Secret || Identifier || Challenge` is the classic
/// slip: self-consistent, and it refuses every real device.
pub fn chap_md5_response(identifier: u8, secret: &[u8], challenge: &[u8]) -> [u8; CHAP_MD5_LEN] {
    use md5::{Digest, Md5};
    let mut hasher = Md5::new();
    hasher.update([identifier]);
    hasher.update(secret);
    hasher.update(challenge);
    hasher.finalize().into()
}

/// Whether `response` proves knowledge of `secret` for this challenge. Constant-time in the
/// response's contents, and false for any response that is not exactly 16 octets.
pub fn chap_md5_matches(identifier: u8, secret: &[u8], challenge: &[u8], response: &[u8]) -> bool {
    let expected = chap_md5_response(identifier, secret, challenge);
    constant_time_eq(&expected, response)
}

// ---------------------------------------------------------------------------
// Session data (only summarised: NetGet does not route it)
// ---------------------------------------------------------------------------

/// The fields of an IPv4 header a log line names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipv4Summary {
    pub source: Ipv4Addr,
    pub destination: Ipv4Addr,
    /// The IP protocol number (1 ICMP, 6 TCP, 17 UDP).
    pub protocol: u8,
    /// The header's Total Length.
    pub total_length: u16,
}

/// Read the addresses, protocol and length of an IPv4 packet carried in a session, refusing a
/// header that is not IPv4 or is shorter than the 20 octets it must have.
pub fn summarise_ipv4(packet: &[u8]) -> CodecResult<Ipv4Summary> {
    if packet.len() < 20 {
        return fail(format!(
            "a {}-octet IPv4 packet is shorter than its 20-octet header",
            packet.len()
        ));
    }
    if packet[0] >> 4 != 4 {
        return fail(format!("IP version {} is not 4", packet[0] >> 4));
    }
    Ok(Ipv4Summary {
        source: Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]),
        destination: Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]),
        protocol: packet[9],
        total_length: be16(packet, 2),
    })
}

/// Equality that does not stop at the first difference. Lengths are compared first; they are
/// not secret here (a CHAP digest is always 16 octets, and a PAP password's length is on the
/// wire already).
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

//! NAT-PMP (RFC 6886, version 0) and PCP (RFC 6887, version 2) messages, shared by the
//! server (`server::nat_pmp`) and the client (`client::nat_pmp`). All fields are big-endian.
use anyhow::{bail, ensure, Context, Result};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const NAT_PMP_VERSION: u8 = 0;
pub const PCP_VERSION: u8 = 2;
/// RFC 6887 §7: a PCP message is at most 1100 bytes; a longer request is dropped unread.
pub const MAX_MESSAGE: usize = 1100;
/// Options one PCP request may carry before it is refused as malformed.
pub const MAX_OPTIONS: usize = 16;

pub const OP_ADDRESS: u8 = 0;
pub const OP_MAP_UDP: u8 = 1;
pub const OP_MAP_TCP: u8 = 2;
pub const PCP_ANNOUNCE: u8 = 0;
pub const PCP_MAP: u8 = 1;
pub const PCP_PEER: u8 = 2;

/// NAT-PMP result codes.
pub mod natpmp_result {
    pub const SUCCESS: u16 = 0;
    pub const UNSUPPORTED_VERSION: u16 = 1;
    pub const NOT_AUTHORIZED: u16 = 2;
    pub const NETWORK_FAILURE: u16 = 3;
    pub const OUT_OF_RESOURCES: u16 = 4;
    pub const UNSUPPORTED_OPCODE: u16 = 5;
}

/// PCP result codes.
pub mod pcp_result {
    pub const SUCCESS: u8 = 0;
    pub const UNSUPP_VERSION: u8 = 1;
    pub const NOT_AUTHORIZED: u8 = 2;
    pub const MALFORMED_REQUEST: u8 = 3;
    pub const UNSUPP_OPCODE: u8 = 4;
    pub const UNSUPP_OPTION: u8 = 5;
    pub const MALFORMED_OPTION: u8 = 6;
    pub const NETWORK_FAILURE: u8 = 7;
    pub const NO_RESOURCES: u8 = 8;
    pub const UNSUPP_PROTOCOL: u8 = 9;
    pub const USER_EX_QUOTA: u8 = 10;
    pub const CANNOT_PROVIDE_EXTERNAL: u8 = 11;
    pub const ADDRESS_MISMATCH: u8 = 12;
}

pub fn natpmp_result_name(code: u16) -> &'static str {
    match code {
        0 => "success",
        1 => "unsupported_version",
        2 => "not_authorized",
        3 => "network_failure",
        4 => "out_of_resources",
        5 => "unsupported_opcode",
        _ => "unknown",
    }
}

pub fn pcp_result_name(code: u8) -> &'static str {
    match code {
        0 => "success",
        1 => "unsupp_version",
        2 => "not_authorized",
        3 => "malformed_request",
        4 => "unsupp_opcode",
        5 => "unsupp_option",
        6 => "malformed_option",
        7 => "network_failure",
        8 => "no_resources",
        9 => "unsupp_protocol",
        10 => "user_ex_quota",
        11 => "cannot_provide_external",
        12 => "address_mismatch",
        13 => "excessive_remote_peers",
        _ => "unknown",
    }
}

/// The transport a mapping is for: TCP or UDP.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Transport {
    Udp,
    Tcp,
}

impl Transport {
    pub fn name(self) -> &'static str {
        match self {
            Self::Udp => "udp",
            Self::Tcp => "tcp",
        }
    }
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "udp" => Some(Self::Udp),
            "tcp" => Some(Self::Tcp),
            _ => None,
        }
    }
    pub fn natpmp_opcode(self) -> u8 {
        match self {
            Self::Udp => OP_MAP_UDP,
            Self::Tcp => OP_MAP_TCP,
        }
    }
    pub fn ip_protocol(self) -> u8 {
        match self {
            Self::Udp => 17,
            Self::Tcp => 6,
        }
    }
    pub fn from_ip_protocol(number: u8) -> Option<Self> {
        match number {
            17 => Some(Self::Udp),
            6 => Some(Self::Tcp),
            _ => None,
        }
    }
}

fn be16(b: &[u8], at: usize) -> Result<u16> {
    Ok(u16::from_be_bytes(
        b.get(at..at + 2).context("truncated")?.try_into()?,
    ))
}

fn be32(b: &[u8], at: usize) -> Result<u32> {
    Ok(u32::from_be_bytes(
        b.get(at..at + 4).context("truncated")?.try_into()?,
    ))
}

/// A 16-byte PCP address field: IPv4 as an IPv4-mapped IPv6 address.
pub fn address_field(ip: IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        IpAddr::V6(v6) => v6.octets(),
    }
}

pub fn address_from_field(bytes: &[u8]) -> Result<IpAddr> {
    let octets: [u8; 16] = bytes.get(..16).context("truncated address")?.try_into()?;
    let v6 = Ipv6Addr::from(octets);
    Ok(match v6.to_ipv4_mapped() {
        Some(v4) => IpAddr::V4(v4),
        None => IpAddr::V6(v6),
    })
}

/// One NAT-PMP request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NatPmpRequest {
    Address,
    Map {
        transport: Transport,
        internal_port: u16,
        suggested_external_port: u16,
        lifetime: u32,
    },
}

pub fn decode_natpmp_request(b: &[u8]) -> Result<NatPmpRequest> {
    ensure!(b.len() >= 2, "shorter than a NAT-PMP header");
    ensure!(b[0] == NAT_PMP_VERSION, "not NAT-PMP version 0");
    match b[1] {
        OP_ADDRESS => Ok(NatPmpRequest::Address),
        op @ (OP_MAP_UDP | OP_MAP_TCP) => {
            ensure!(b.len() >= 12, "mapping request shorter than 12 bytes");
            Ok(NatPmpRequest::Map {
                transport: if op == OP_MAP_UDP {
                    Transport::Udp
                } else {
                    Transport::Tcp
                },
                internal_port: be16(b, 4)?,
                suggested_external_port: be16(b, 6)?,
                lifetime: be32(b, 8)?,
            })
        }
        other => bail!("NAT-PMP opcode {other} is not defined"),
    }
}

pub fn encode_natpmp_request(request: &NatPmpRequest) -> Vec<u8> {
    match request {
        NatPmpRequest::Address => vec![NAT_PMP_VERSION, OP_ADDRESS],
        NatPmpRequest::Map {
            transport,
            internal_port,
            suggested_external_port,
            lifetime,
        } => {
            let mut out = vec![NAT_PMP_VERSION, transport.natpmp_opcode(), 0, 0];
            out.extend_from_slice(&internal_port.to_be_bytes());
            out.extend_from_slice(&suggested_external_port.to_be_bytes());
            out.extend_from_slice(&lifetime.to_be_bytes());
            out
        }
    }
}

/// The header every NAT-PMP response starts with: version, opcode + 128, result, epoch.
pub fn natpmp_header(opcode: u8, result: u16, epoch: u32) -> Vec<u8> {
    let mut out = vec![NAT_PMP_VERSION, 128 + (opcode & 0x7f)];
    out.extend_from_slice(&result.to_be_bytes());
    out.extend_from_slice(&epoch.to_be_bytes());
    out
}

pub fn encode_natpmp_address(result: u16, epoch: u32, address: Ipv4Addr) -> Vec<u8> {
    let mut out = natpmp_header(OP_ADDRESS, result, epoch);
    out.extend_from_slice(&address.octets());
    out
}

pub fn encode_natpmp_map(
    transport: Transport,
    result: u16,
    epoch: u32,
    internal_port: u16,
    external_port: u16,
    lifetime: u32,
) -> Vec<u8> {
    let mut out = natpmp_header(transport.natpmp_opcode(), result, epoch);
    out.extend_from_slice(&internal_port.to_be_bytes());
    out.extend_from_slice(&external_port.to_be_bytes());
    out.extend_from_slice(&lifetime.to_be_bytes());
    out
}

/// One NAT-PMP response.
#[derive(Clone, Debug)]
pub struct NatPmpResponse {
    pub opcode: u8,
    pub result: u16,
    pub epoch: u32,
    pub address: Option<Ipv4Addr>,
    pub internal_port: u16,
    pub external_port: u16,
    pub lifetime: u32,
}

pub fn decode_natpmp_response(b: &[u8]) -> Result<NatPmpResponse> {
    ensure!(b.len() >= 8, "shorter than a NAT-PMP response header");
    ensure!(b[0] == NAT_PMP_VERSION, "not a NAT-PMP version 0 response");
    ensure!(b[1] >= 128, "a request, not a response");
    let opcode = b[1] - 128;
    let mut response = NatPmpResponse {
        opcode,
        result: be16(b, 2)?,
        epoch: be32(b, 4)?,
        address: None,
        internal_port: 0,
        external_port: 0,
        lifetime: 0,
    };
    if opcode == OP_ADDRESS && b.len() >= 12 {
        response.address = Some(Ipv4Addr::new(b[8], b[9], b[10], b[11]));
    } else if b.len() >= 16 {
        response.internal_port = be16(b, 8)?;
        response.external_port = be16(b, 10)?;
        response.lifetime = be32(b, 12)?;
    }
    Ok(response)
}

/// The opcode-specific part of a PCP MAP or PEER request or response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PcpMap {
    pub nonce: [u8; 12],
    pub protocol: u8,
    pub internal_port: u16,
    pub external_port: u16,
    pub external_address: IpAddr,
    /// PEER only: the remote peer's port and address.
    pub peer: Option<(u16, IpAddr)>,
}

/// One PCP request.
#[derive(Clone, Debug)]
pub struct PcpRequest {
    pub opcode: u8,
    pub lifetime: u32,
    pub client_address: IpAddr,
    pub map: Option<PcpMap>,
    /// Option codes present, in order.
    pub options: Vec<u8>,
}

/// Why a PCP request cannot be read: the result code to answer it with.
#[derive(Debug)]
pub struct PcpError(pub u8, pub &'static str);

fn decode_map(b: &[u8], peer: bool) -> Option<PcpMap> {
    let need = if peer { 56 } else { 36 };
    if b.len() < need {
        return None;
    }
    Some(PcpMap {
        nonce: b[..12].try_into().ok()?,
        protocol: b[12],
        internal_port: u16::from_be_bytes([b[16], b[17]]),
        external_port: u16::from_be_bytes([b[18], b[19]]),
        external_address: address_from_field(&b[20..36]).ok()?,
        peer: if peer {
            Some((
                u16::from_be_bytes([b[36], b[37]]),
                address_from_field(&b[40..56]).ok()?,
            ))
        } else {
            None
        },
    })
}

pub fn encode_map(map: &PcpMap) -> Vec<u8> {
    let mut out = map.nonce.to_vec();
    out.extend_from_slice(&[map.protocol, 0, 0, 0]);
    out.extend_from_slice(&map.internal_port.to_be_bytes());
    out.extend_from_slice(&map.external_port.to_be_bytes());
    out.extend_from_slice(&address_field(map.external_address));
    if let Some((port, address)) = map.peer {
        out.extend_from_slice(&port.to_be_bytes());
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(&address_field(address));
    }
    out
}

pub fn decode_pcp_request(b: &[u8]) -> std::result::Result<PcpRequest, PcpError> {
    use pcp_result::*;
    if b.len() < 24 || !b.len().is_multiple_of(4) {
        return Err(PcpError(
            MALFORMED_REQUEST,
            "not a whole number of 32-bit words of at least 24 bytes",
        ));
    }
    if b[1] & 0x80 != 0 {
        return Err(PcpError(MALFORMED_REQUEST, "a response, not a request"));
    }
    let opcode = b[1] & 0x7f;
    let lifetime = u32::from_be_bytes([b[4], b[5], b[6], b[7]]);
    let client_address = address_from_field(&b[8..24])
        .map_err(|_| PcpError(MALFORMED_REQUEST, "bad client address"))?;
    let (map, rest) = match opcode {
        PCP_ANNOUNCE => (None, &b[24..]),
        PCP_MAP | PCP_PEER => {
            let peer = opcode == PCP_PEER;
            let map = decode_map(&b[24..], peer)
                .ok_or(PcpError(MALFORMED_REQUEST, "opcode data truncated"))?;
            (Some(map), &b[24 + if peer { 56 } else { 36 }..])
        }
        _ => return Err(PcpError(UNSUPP_OPCODE, "opcode not supported")),
    };
    let mut options = Vec::new();
    let mut at = 0;
    while at < rest.len() {
        if options.len() >= MAX_OPTIONS {
            return Err(PcpError(MALFORMED_OPTION, "too many options"));
        }
        if rest.len() - at < 4 {
            return Err(PcpError(MALFORMED_OPTION, "option header truncated"));
        }
        let code = rest[at];
        let length = u16::from_be_bytes([rest[at + 2], rest[at + 3]]) as usize;
        let padded = length.div_ceil(4) * 4;
        if rest.len() - at - 4 < padded {
            return Err(PcpError(MALFORMED_OPTION, "option data truncated"));
        }
        options.push(code);
        at += 4 + padded;
    }
    Ok(PcpRequest {
        opcode,
        lifetime,
        client_address,
        map,
        options,
    })
}

pub fn encode_pcp_request(
    opcode: u8,
    lifetime: u32,
    client_address: IpAddr,
    map: Option<&PcpMap>,
) -> Vec<u8> {
    let mut out = vec![PCP_VERSION, opcode & 0x7f, 0, 0];
    out.extend_from_slice(&lifetime.to_be_bytes());
    out.extend_from_slice(&address_field(client_address));
    if let Some(map) = map {
        out.extend_from_slice(&encode_map(map));
    }
    out
}

pub fn encode_pcp_response(
    opcode: u8,
    result: u8,
    lifetime: u32,
    epoch: u32,
    map: Option<&PcpMap>,
) -> Vec<u8> {
    let mut out = vec![PCP_VERSION, 0x80 | (opcode & 0x7f), 0, result];
    out.extend_from_slice(&lifetime.to_be_bytes());
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(&[0; 12]);
    if let Some(map) = map {
        out.extend_from_slice(&encode_map(map));
    }
    out
}

#[derive(Clone, Debug)]
pub struct PcpResponse {
    pub opcode: u8,
    pub result: u8,
    pub lifetime: u32,
    pub epoch: u32,
    pub map: Option<PcpMap>,
}

pub fn decode_pcp_response(b: &[u8]) -> Result<PcpResponse> {
    ensure!(b.len() >= 24, "shorter than a PCP response header");
    ensure!(b[0] == PCP_VERSION, "not a PCP version 2 response");
    ensure!(b[1] & 0x80 != 0, "a request, not a response");
    let opcode = b[1] & 0x7f;
    let map = match opcode {
        PCP_MAP => decode_map(&b[24..], false),
        PCP_PEER => decode_map(&b[24..], true),
        _ => None,
    };
    Ok(PcpResponse {
        opcode,
        result: b[3],
        lifetime: be32(b, 4)?,
        epoch: be32(b, 8)?,
        map,
    })
}

//! What each side asks for and accepts in LCP and IPCP: the [`fsm::Policy`] halves.
//!
//! LCP follows RFC 2516 §7 on top of RFC 1661 §6: the MRU is never above 1492, Magic-Number is
//! used for loop detection, and ACCM, Address-and-Control-Field-Compression and
//! FCS-Alternatives are always rejected. Protocol-Field-Compression is NOT RECOMMENDED there
//! and is rejected too. IPCP follows RFC 1332 and RFC 1877 (the DNS options).

use super::codec::{self, AuthProtocol, ConfigOption};
use super::fsm::{Policy, Verdict};
use std::net::Ipv4Addr;

/// A random Magic-Number that is neither zero nor `avoid`.
pub fn fresh_magic(avoid: Option<u32>) -> u32 {
    loop {
        let m: u32 = rand::random();
        if m != 0 && Some(m) != avoid {
            return m;
        }
    }
}

/// Collects a verdict option by option: any Reject wins, then any Nak, else Ack.
#[derive(Default)]
struct Judgement {
    naks: Vec<ConfigOption>,
    rejects: Vec<ConfigOption>,
}

impl Judgement {
    fn nak(&mut self, exhausted: bool, original: &ConfigOption, suggestion: ConfigOption) {
        if exhausted {
            self.rejects.push(original.clone());
        } else {
            self.naks.push(suggestion);
        }
    }

    fn verdict(self) -> Verdict {
        if !self.rejects.is_empty() {
            Verdict::Reject(self.rejects)
        } else if !self.naks.is_empty() {
            Verdict::Nak(self.naks)
        } else {
            Verdict::Ack
        }
    }
}

// ---------------------------------------------------------------------------
// LCP
// ---------------------------------------------------------------------------

/// LCP for either role. The access concentrator sets `request_auth` (what it demands of the
/// host) and `auth_alternatives`; the host sets `accept_auth` (what it will do if asked).
pub struct LcpPolicy {
    pub our_mru: Option<u16>,
    pub our_magic: Option<u32>,
    /// The Authentication-Protocol this side demands of the peer, if any.
    pub request_auth: Option<AuthProtocol>,
    /// What this side will switch `request_auth` to when the peer Naks it, in order.
    pub auth_alternatives: Vec<AuthProtocol>,
    /// What this side will authenticate itself with when the peer demands it. Empty means it
    /// rejects the option (it has no credentials).
    pub accept_auth: Vec<AuthProtocol>,
    /// The MRU the peer asked this side to respect (RFC 1661's default is 1500, which PPPoE
    /// cannot carry, so 1492 until the peer says otherwise).
    pub peer_mru: u16,
    pub peer_magic: Option<u32>,
    /// The Authentication-Protocol the peer demanded and this side acknowledged.
    pub peer_auth: Option<AuthProtocol>,
}

impl LcpPolicy {
    pub fn concentrator(auth: Vec<AuthProtocol>) -> Self {
        Self {
            our_mru: Some(codec::PPPOE_MRU),
            our_magic: Some(fresh_magic(None)),
            request_auth: auth.first().copied(),
            auth_alternatives: auth,
            accept_auth: Vec::new(),
            peer_mru: codec::PPPOE_MRU,
            peer_magic: None,
            peer_auth: None,
        }
    }

    pub fn host(accept_auth: Vec<AuthProtocol>) -> Self {
        Self {
            our_mru: Some(codec::PPPOE_MRU),
            our_magic: Some(fresh_magic(None)),
            request_auth: None,
            auth_alternatives: Vec::new(),
            accept_auth,
            peer_mru: codec::PPPOE_MRU,
            peer_magic: None,
            peer_auth: None,
        }
    }

    /// The MRU this side receives: what it asked for, or 1492 when the peer rejected the
    /// option (RFC 2516 §7 caps it there regardless).
    pub fn receive_mru(&self) -> u16 {
        self.our_mru.unwrap_or(codec::PPPOE_MRU)
    }
}

impl Policy for LcpPolicy {
    fn our_options(&self) -> Vec<ConfigOption> {
        let mut options = Vec::new();
        if let Some(mru) = self.our_mru {
            options.push(ConfigOption::new(
                codec::LCP_OPT_MRU,
                mru.to_be_bytes().to_vec(),
            ));
        }
        if let Some(auth) = self.request_auth {
            options.push(ConfigOption::new(
                codec::LCP_OPT_AUTH_PROTOCOL,
                auth.option_value(),
            ));
        }
        if let Some(magic) = self.our_magic {
            options.push(ConfigOption::new(
                codec::LCP_OPT_MAGIC_NUMBER,
                magic.to_be_bytes().to_vec(),
            ));
        }
        options
    }

    fn judge(&mut self, options: &[ConfigOption], exhausted: bool) -> Verdict {
        let mut j = Judgement::default();
        let (mut mru, mut magic, mut auth) = (codec::PPPOE_MRU, None, None);
        for option in options {
            match option.option_type {
                codec::LCP_OPT_MRU => match codec::option_u16(&option.value) {
                    Some(v) if (codec::MIN_MRU..=codec::PPPOE_MRU).contains(&v) => mru = v,
                    Some(_) => j.nak(
                        exhausted,
                        option,
                        ConfigOption::new(
                            codec::LCP_OPT_MRU,
                            codec::PPPOE_MRU.to_be_bytes().to_vec(),
                        ),
                    ),
                    None => j.rejects.push(option.clone()),
                },
                codec::LCP_OPT_MAGIC_NUMBER => match codec::option_u32(&option.value) {
                    // RFC 1661 §6.4: zero is illegal and our own number means a looped-back
                    // link; both are Nak'd with a different value.
                    Some(v) if v == 0 || Some(v) == self.our_magic => j.nak(
                        exhausted,
                        option,
                        ConfigOption::new(
                            codec::LCP_OPT_MAGIC_NUMBER,
                            fresh_magic(self.our_magic).to_be_bytes().to_vec(),
                        ),
                    ),
                    Some(v) => magic = Some(v),
                    None => j.rejects.push(option.clone()),
                },
                codec::LCP_OPT_AUTH_PROTOCOL => {
                    if self.accept_auth.is_empty() {
                        j.rejects.push(option.clone());
                    } else {
                        match AuthProtocol::from_option(&option.value) {
                            Some(p) if self.accept_auth.contains(&p) => auth = Some(p),
                            _ => j.nak(
                                exhausted,
                                option,
                                ConfigOption::new(
                                    codec::LCP_OPT_AUTH_PROTOCOL,
                                    self.accept_auth[0].option_value(),
                                ),
                            ),
                        }
                    }
                }
                // ACCM, ACFC and FCS-Alternatives: RFC 2516 §7 MUST reject. PFC: NOT
                // RECOMMENDED there. Quality-Protocol and anything unknown: not implemented.
                _ => j.rejects.push(option.clone()),
            }
        }
        let verdict = j.verdict();
        if verdict == Verdict::Ack {
            self.peer_mru = mru;
            self.peer_magic = magic;
            self.peer_auth = auth;
        }
        verdict
    }

    fn naked(&mut self, options: &[ConfigOption]) -> Result<(), String> {
        for option in options {
            match option.option_type {
                codec::LCP_OPT_MRU => match codec::option_u16(&option.value) {
                    Some(v) if v >= codec::MIN_MRU => self.our_mru = Some(v.min(codec::PPPOE_MRU)),
                    _ => return Err(format!("the peer Nak'd the MRU with {:?}", option.value)),
                },
                codec::LCP_OPT_MAGIC_NUMBER => self.our_magic = Some(fresh_magic(self.our_magic)),
                codec::LCP_OPT_AUTH_PROTOCOL => {
                    let suggested = AuthProtocol::from_option(&option.value);
                    match suggested.filter(|p| self.auth_alternatives.contains(p)) {
                        Some(p) => self.request_auth = Some(p),
                        None => {
                            return Err(format!(
                                "the peer will authenticate only with an Authentication-Protocol \
                                 this side does not accept (option value {:02x?})",
                                option.value
                            ))
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn rejected(&mut self, options: &[ConfigOption]) -> Result<(), String> {
        for option in options {
            match option.option_type {
                codec::LCP_OPT_MRU => self.our_mru = None,
                codec::LCP_OPT_MAGIC_NUMBER => self.our_magic = None,
                codec::LCP_OPT_AUTH_PROTOCOL if self.request_auth.is_some() => {
                    return Err("the peer refused to authenticate".into())
                }
                _ => {}
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// IPCP
// ---------------------------------------------------------------------------

/// The access concentrator's IPCP: its own address, and the host's address and DNS servers as
/// decided for this session.
pub struct IpcpConcentrator {
    pub local: Option<Ipv4Addr>,
    pub assigned: Ipv4Addr,
    pub dns: [Option<Ipv4Addr>; 2],
}

impl Policy for IpcpConcentrator {
    fn our_options(&self) -> Vec<ConfigOption> {
        self.local
            .map(|a| vec![codec::ipv4_option(codec::IPCP_OPT_IP_ADDRESS, a)])
            .unwrap_or_default()
    }

    fn judge(&mut self, options: &[ConfigOption], exhausted: bool) -> Verdict {
        let mut j = Judgement::default();
        for option in options {
            let wanted = match option.option_type {
                codec::IPCP_OPT_IP_ADDRESS => Some(self.assigned),
                codec::IPCP_OPT_PRIMARY_DNS => self.dns[0],
                codec::IPCP_OPT_SECONDARY_DNS => self.dns[1],
                _ => None,
            };
            match (wanted, codec::option_ipv4(&option.value)) {
                (Some(w), Some(v)) if w == v => {}
                (Some(w), Some(_)) => {
                    j.nak(exhausted, option, codec::ipv4_option(option.option_type, w))
                }
                // A DNS option with nothing to hand out, a malformed value, VJ compression,
                // the deprecated IP-Addresses option, NBNS, anything unknown.
                _ => j.rejects.push(option.clone()),
            }
        }
        j.verdict()
    }

    fn naked(&mut self, options: &[ConfigOption]) -> Result<(), String> {
        for option in options {
            if option.option_type == codec::IPCP_OPT_IP_ADDRESS {
                if let Some(a) = codec::option_ipv4(&option.value).filter(|a| !a.is_unspecified()) {
                    self.local = Some(a);
                }
            }
        }
        Ok(())
    }

    fn rejected(&mut self, options: &[ConfigOption]) -> Result<(), String> {
        if options
            .iter()
            .any(|o| o.option_type == codec::IPCP_OPT_IP_ADDRESS)
        {
            self.local = None;
        }
        Ok(())
    }
}

/// The host's IPCP: ask for an address and, unless told not to, two DNS servers, adopting what
/// the access concentrator Naks back.
pub struct IpcpHost {
    pub address: Option<Ipv4Addr>,
    pub dns: [Option<Ipv4Addr>; 2],
    pub peer_address: Option<Ipv4Addr>,
}

impl IpcpHost {
    pub fn new(request_dns: bool) -> Self {
        let dns = if request_dns {
            [Some(Ipv4Addr::UNSPECIFIED); 2]
        } else {
            [None; 2]
        };
        Self {
            address: Some(Ipv4Addr::UNSPECIFIED),
            dns,
            peer_address: None,
        }
    }
}

impl Policy for IpcpHost {
    fn our_options(&self) -> Vec<ConfigOption> {
        let mut options = Vec::new();
        if let Some(a) = self.address {
            options.push(codec::ipv4_option(codec::IPCP_OPT_IP_ADDRESS, a));
        }
        if let Some(d) = self.dns[0] {
            options.push(codec::ipv4_option(codec::IPCP_OPT_PRIMARY_DNS, d));
        }
        if let Some(d) = self.dns[1] {
            options.push(codec::ipv4_option(codec::IPCP_OPT_SECONDARY_DNS, d));
        }
        options
    }

    fn judge(&mut self, options: &[ConfigOption], _exhausted: bool) -> Verdict {
        let mut j = Judgement::default();
        let mut peer = None;
        for option in options {
            match (
                option.option_type,
                codec::option_ipv4(&option.value).filter(|a| !a.is_unspecified()),
            ) {
                (codec::IPCP_OPT_IP_ADDRESS, Some(a)) => peer = Some(a),
                _ => j.rejects.push(option.clone()),
            }
        }
        let verdict = j.verdict();
        if verdict == Verdict::Ack {
            self.peer_address = peer;
        }
        verdict
    }

    fn naked(&mut self, options: &[ConfigOption]) -> Result<(), String> {
        for option in options {
            let value = codec::option_ipv4(&option.value);
            match option.option_type {
                codec::IPCP_OPT_IP_ADDRESS => self.address = value,
                codec::IPCP_OPT_PRIMARY_DNS => self.dns[0] = value,
                codec::IPCP_OPT_SECONDARY_DNS => self.dns[1] = value,
                _ => {}
            }
        }
        Ok(())
    }

    fn rejected(&mut self, options: &[ConfigOption]) -> Result<(), String> {
        for option in options {
            match option.option_type {
                codec::IPCP_OPT_IP_ADDRESS => {
                    return Err(
                        "the access concentrator rejected the IP-Address option, so \
                                this host has no address to use"
                            .into(),
                    )
                }
                codec::IPCP_OPT_PRIMARY_DNS => self.dns[0] = None,
                codec::IPCP_OPT_SECONDARY_DNS => self.dns[1] = None,
                _ => {}
            }
        }
        Ok(())
    }
}

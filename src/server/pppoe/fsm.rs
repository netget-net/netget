//! The RFC 1661 §4 option-negotiation automaton, shared by LCP and IPCP on both roles.
//!
//! The link is already up when a PPPoE session exists, so an automaton starts at the RFC's
//! "Open" event in the Starting state: it sends a Configure-Request and enters Req-Sent. What
//! it implements of the state table:
//!
//! | Event | Req-Sent | Ack-Rcvd | Ack-Sent | Opened |
//! |---|---|---|---|---|
//! | RCR+ (acceptable request) | sca → Ack-Sent | sca, tlu → Opened | sca | tld, scr, sca → Ack-Sent |
//! | RCR− (Nak/Reject) | scn | scn | scn → Req-Sent | tld, scr, scn → Req-Sent |
//! | RCA | irc → Ack-Rcvd | scr → Req-Sent | irc, tlu → Opened | tld, scr → Req-Sent |
//! | RCN (Nak/Reject) | irc, scr | scr → Req-Sent | irc, scr | tld, scr → Req-Sent |
//! | RTR | sta | sta → Req-Sent | sta → Req-Sent | tld, sta → finished |
//! | TO+ | scr | scr → Req-Sent | scr | — |
//! | TO− | finished | finished | finished | — |
//!
//! Two simplifications, both documented in `AGENTS.md`: a Terminate-Request received in Opened
//! ends the automaton at once instead of waiting out a restart timer in Stopping (a PPPoE
//! session has nothing to fall back to), and a peer that never acknowledges is given up on when
//! the Max-Configure transmissions have gone unanswered (TO− → finished).
//!
//! Max-Failure is honoured as RFC 1661 §4.6 says: after that many Configure-Naks in a row this
//! side converts its Naks to Configure-Rejects, so two implementations that disagree about an
//! option cannot Nak each other forever.

use super::codec::{self, ConfigOption, ControlPacket};
use crate::utils::clock::Instant;
use std::time::Duration;

/// RFC 1661 §4.6 defaults.
pub const RESTART_TIMER: Duration = Duration::from_secs(3);
pub const MAX_CONFIGURE: u32 = 10;
pub const MAX_TERMINATE: u32 = 2;
pub const MAX_FAILURE: u32 = 5;

#[derive(Debug, Clone, Copy)]
pub struct Timers {
    pub restart: Duration,
    pub max_configure: u32,
    pub max_terminate: u32,
    pub max_failure: u32,
}

impl Default for Timers {
    fn default() -> Self {
        Self {
            restart: RESTART_TIMER,
            max_configure: MAX_CONFIGURE,
            max_terminate: MAX_TERMINATE,
            max_failure: MAX_FAILURE,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    ReqSent,
    AckRcvd,
    AckSent,
    Opened,
    Closing,
    Finished,
}

/// What this side makes of the peer's Configure-Request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Ack,
    Nak(Vec<ConfigOption>),
    Reject(Vec<ConfigOption>),
}

/// The protocol-specific half: which options to ask for and how to judge the peer's.
pub trait Policy {
    /// The options this side requests now.
    fn our_options(&self) -> Vec<ConfigOption>;
    /// Judge the peer's request. With `naks_exhausted`, every option that would be Nak'd is to
    /// be Rejected instead (Max-Failure).
    fn judge(&mut self, options: &[ConfigOption], naks_exhausted: bool) -> Verdict;
    /// The peer acknowledged `options` (this side's request, verbatim).
    fn acked(&mut self, _options: &[ConfigOption]) {}
    /// The peer Nak'd: adopt its suggestions or give up with the reason.
    fn naked(&mut self, options: &[ConfigOption]) -> Result<(), String>;
    /// The peer rejected options: stop asking for them or give up with the reason.
    fn rejected(&mut self, options: &[ConfigOption]) -> Result<(), String>;
}

/// What the session must do after the automaton moved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Out {
    /// Transmit this control packet (code, identifier, length, data) under the automaton's
    /// protocol number.
    Send(Vec<u8>),
    /// This-Layer-Up.
    Up,
    /// This-Layer-Down: the layer left Opened (renegotiation).
    Down,
    /// The automaton has ended; the session should end with it.
    Finished(String),
}

pub struct Fsm {
    pub protocol: u16,
    pub state: State,
    timers: Timers,
    next_id: u8,
    /// Identifier and options of the Configure-Request outstanding.
    request: Option<(u8, Vec<u8>)>,
    sends_left: u32,
    naks_sent: u32,
    pub deadline: Option<Instant>,
    /// The peer's options as last acknowledged.
    pub peer_options: Vec<ConfigOption>,
}

impl Fsm {
    pub fn new(protocol: u16, timers: Timers) -> Self {
        Self {
            protocol,
            state: State::ReqSent,
            timers,
            next_id: 1,
            request: None,
            sends_left: 0,
            naks_sent: 0,
            deadline: None,
            peer_options: Vec::new(),
        }
    }

    pub fn is_opened(&self) -> bool {
        self.state == State::Opened
    }

    pub fn is_finished(&self) -> bool {
        self.state == State::Finished
    }

    fn take_id(&mut self) -> u8 {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        id
    }

    fn arm(&mut self) {
        self.deadline = Some(Instant::now() + self.timers.restart);
    }

    /// Send a fresh Configure-Request (scr), re-arming the restart counter.
    fn scr(&mut self, policy: &dyn Policy, out: &mut Vec<Out>) {
        self.sends_left = self.timers.max_configure;
        self.send_request(policy, out);
    }

    fn send_request(&mut self, policy: &dyn Policy, out: &mut Vec<Out>) {
        let data = match codec::encode_options(&policy.our_options()) {
            Ok(d) => d,
            Err(e) => {
                self.finish(format!("cannot encode our Configure-Request: {e}"), out);
                return;
            }
        };
        let id = self.take_id();
        match codec::encode_control(codec::CONFIGURE_REQUEST, id, &data) {
            Ok(packet) => {
                out.push(Out::Send(packet));
                self.request = Some((id, data));
                self.sends_left = self.sends_left.saturating_sub(1);
                self.arm();
            }
            Err(e) => self.finish(format!("cannot encode our Configure-Request: {e}"), out),
        }
    }

    fn finish(&mut self, reason: String, out: &mut Vec<Out>) {
        self.state = State::Finished;
        self.deadline = None;
        out.push(Out::Finished(reason));
    }

    /// The RFC's Open event with the lower layer up: send the first Configure-Request.
    pub fn open(&mut self, policy: &dyn Policy) -> Vec<Out> {
        let mut out = Vec::new();
        self.state = State::ReqSent;
        self.naks_sent = 0;
        self.scr(policy, &mut out);
        out
    }

    /// The RFC's Close event: send Terminate-Request and wait for the Ack.
    pub fn close(&mut self, reason: &str) -> Vec<Out> {
        let mut out = Vec::new();
        if matches!(self.state, State::Finished | State::Closing) {
            return out;
        }
        if self.state == State::Opened {
            out.push(Out::Down);
        }
        self.state = State::Closing;
        self.sends_left = self.timers.max_terminate;
        self.send_terminate(reason, &mut out);
        out
    }

    fn send_terminate(&mut self, reason: &str, out: &mut Vec<Out>) {
        let id = self.take_id();
        if let Ok(packet) = codec::encode_control(codec::TERMINATE_REQUEST, id, reason.as_bytes()) {
            out.push(Out::Send(packet));
        }
        self.sends_left = self.sends_left.saturating_sub(1);
        self.arm();
    }

    /// The restart timer expired.
    pub fn timeout(&mut self, policy: &dyn Policy) -> Vec<Out> {
        let mut out = Vec::new();
        self.deadline = None;
        match self.state {
            State::ReqSent | State::AckRcvd | State::AckSent => {
                if self.sends_left == 0 {
                    self.finish(
                        format!(
                            "no answer to {} Configure-Requests ({}, Max-Configure {})",
                            self.timers.max_configure,
                            codec::ppp_protocol_name(self.protocol),
                            self.timers.max_configure
                        ),
                        &mut out,
                    );
                } else {
                    if self.state == State::AckRcvd {
                        self.state = State::ReqSent;
                    }
                    self.send_request(policy, &mut out);
                }
            }
            State::Closing => {
                if self.sends_left == 0 {
                    self.finish("Terminate-Request unanswered".into(), &mut out);
                } else {
                    self.send_terminate("", &mut out);
                }
            }
            State::Opened | State::Finished => {}
        }
        out
    }

    /// A received control packet with code 1–7. Other codes are the session's business.
    pub fn input(&mut self, packet: &ControlPacket, policy: &mut dyn Policy) -> Vec<Out> {
        let mut out = Vec::new();
        if self.state == State::Finished {
            return out;
        }
        match packet.code {
            codec::CONFIGURE_REQUEST => self.rcr(packet, policy, &mut out),
            codec::CONFIGURE_ACK => self.rca(packet, policy, &mut out),
            codec::CONFIGURE_NAK | codec::CONFIGURE_REJECT => self.rcn(packet, policy, &mut out),
            codec::TERMINATE_REQUEST => {
                if let Ok(ack) = codec::encode_control(codec::TERMINATE_ACK, packet.identifier, &[])
                {
                    out.push(Out::Send(ack));
                }
                match self.state {
                    State::Opened => {
                        out.push(Out::Down);
                        self.finish("the peer sent Terminate-Request".into(), &mut out);
                    }
                    State::Closing => {}
                    _ => {
                        // RFC 1661: sta → Req-Sent from Ack-Rcvd/Ack-Sent. A peer that
                        // terminates during negotiation is leaving; finish rather than retry.
                        self.finish("the peer sent Terminate-Request".into(), &mut out);
                    }
                }
            }
            codec::TERMINATE_ACK => match self.state {
                State::Closing => self.finish("Terminate-Ack received".into(), &mut out),
                State::AckRcvd => self.state = State::ReqSent,
                State::Opened => {
                    out.push(Out::Down);
                    self.state = State::ReqSent;
                    self.scr(policy, &mut out);
                }
                _ => {}
            },
            _ => {}
        }
        out
    }

    fn rcr(&mut self, packet: &ControlPacket, policy: &mut dyn Policy, out: &mut Vec<Out>) {
        if self.state == State::Closing {
            return;
        }
        let options = match codec::parse_options(&packet.data) {
            Ok(o) => o,
            Err(e) => {
                tracing::debug!(
                    "{} Configure-Request with unparseable options dropped: {e}",
                    codec::ppp_protocol_name(self.protocol)
                );
                return;
            }
        };
        let verdict = policy.judge(&options, self.naks_sent >= self.timers.max_failure);
        if self.state == State::Opened {
            out.push(Out::Down);
            self.state = State::ReqSent;
            self.scr(policy, out);
        }
        let (code, reply) = match &verdict {
            Verdict::Ack => (codec::CONFIGURE_ACK, packet.data.clone()),
            Verdict::Nak(o) => (
                codec::CONFIGURE_NAK,
                codec::encode_options(o).unwrap_or_default(),
            ),
            Verdict::Reject(o) => (
                codec::CONFIGURE_REJECT,
                codec::encode_options(o).unwrap_or_default(),
            ),
        };
        if let Ok(p) = codec::encode_control(code, packet.identifier, &reply) {
            out.push(Out::Send(p));
        }
        match verdict {
            Verdict::Ack => {
                self.naks_sent = 0;
                self.peer_options = options;
                match self.state {
                    State::AckRcvd => {
                        self.state = State::Opened;
                        self.deadline = None;
                        out.push(Out::Up);
                    }
                    State::ReqSent => self.state = State::AckSent,
                    _ => {}
                }
            }
            Verdict::Nak(_) | Verdict::Reject(_) => {
                if matches!(verdict, Verdict::Nak(_)) {
                    self.naks_sent += 1;
                }
                if self.state == State::AckSent {
                    self.state = State::ReqSent;
                }
            }
        }
    }

    fn matches_request(&self, packet: &ControlPacket) -> bool {
        self.request
            .as_ref()
            .is_some_and(|(id, _)| *id == packet.identifier)
    }

    fn rca(&mut self, packet: &ControlPacket, policy: &mut dyn Policy, out: &mut Vec<Out>) {
        // RFC 1661 §5.2: an Ack whose identifier or options do not match the request
        // outstanding is invalid and silently discarded.
        let Some((id, data)) = self.request.as_ref() else {
            return;
        };
        if *id != packet.identifier || *data != packet.data {
            return;
        }
        let options = codec::parse_options(&packet.data).unwrap_or_default();
        match self.state {
            State::ReqSent => {
                // irc; the restart timer keeps running, so a peer that never sends its own
                // Configure-Request is asked again (TO+ → scr → Req-Sent).
                policy.acked(&options);
                self.state = State::AckRcvd;
                self.sends_left = self.timers.max_configure;
            }
            State::AckSent => {
                policy.acked(&options);
                self.state = State::Opened;
                self.deadline = None;
                out.push(Out::Up);
            }
            State::AckRcvd => {
                self.state = State::ReqSent;
                self.scr(policy, out);
            }
            State::Opened => {
                out.push(Out::Down);
                self.state = State::ReqSent;
                self.scr(policy, out);
            }
            State::Closing | State::Finished => {}
        }
    }

    fn rcn(&mut self, packet: &ControlPacket, policy: &mut dyn Policy, out: &mut Vec<Out>) {
        if !self.matches_request(packet) || self.state == State::Closing {
            return;
        }
        let options = match codec::parse_options(&packet.data) {
            Ok(o) => o,
            Err(_) => return,
        };
        let applied = if packet.code == codec::CONFIGURE_NAK {
            policy.naked(&options)
        } else {
            policy.rejected(&options)
        };
        if let Err(reason) = applied {
            if self.state == State::Opened {
                out.push(Out::Down);
            }
            self.finish(reason, out);
            return;
        }
        match self.state {
            State::ReqSent | State::AckSent => self.scr(policy, out),
            State::AckRcvd => {
                self.state = State::ReqSent;
                self.scr(policy, out);
            }
            State::Opened => {
                out.push(Out::Down);
                self.state = State::ReqSent;
                self.scr(policy, out);
            }
            State::Closing | State::Finished => {}
        }
    }
}

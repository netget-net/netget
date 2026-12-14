//! `netget::server::pppoe` — the PPPoE/PPP codec and the LCP/IPCP option judges.
//!
//! An access concentrator walks a broadcast PADI from anyone on the segment before any
//! authentication, and a session's LCP before its PAP/CHAP. Five layers carry a length the
//! sender chose (the frame, PPPoE LENGTH, each tag, a control packet's Length, each option),
//! plus PAP's two inner lengths and CHAP's Value-Size. None of the walkers recurses; this
//! target checks that every declared length is bounded before it is used and that the option
//! judges and the automaton never panic on what the walkers accept.
//!
//! The input is one whole Ethernet frame, as both transports deliver it. The same bytes are
//! also fed to every inner decoder directly, so a length lie at any layer is reachable.

#![no_main]

use libfuzzer_sys::fuzz_target;
use netget::server::pppoe::codec;
use netget::server::pppoe::fsm::{Fsm, Policy, Timers};
use netget::server::pppoe::negotiation::{IpcpConcentrator, IpcpHost, LcpPolicy};
use std::net::Ipv4Addr;

fn inner(data: &[u8]) {
    let _ = codec::parse_tags(data);
    let _ = codec::parse_pap_request(data);
    let _ = codec::parse_chap_value(data);
    let _ = codec::summarise_ipv4(data);
    if let Ok(packet) = codec::parse_control(data) {
        if let Ok(options) = codec::parse_options(&packet.data) {
            let mut lcp = LcpPolicy::concentrator(vec![codec::AuthProtocol::ChapMd5]);
            let _ = lcp.judge(&options, false);
            let _ = lcp.judge(&options, true);
            let _ = lcp.naked(&options);
            let _ = LcpPolicy::host(vec![codec::AuthProtocol::Pap]).rejected(&options);
            let mut ipcp = IpcpConcentrator {
                local: Some(Ipv4Addr::new(10, 64, 0, 1)),
                assigned: Ipv4Addr::new(10, 64, 0, 2),
                dns: [Some(Ipv4Addr::new(192, 0, 2, 53)), None],
            };
            let _ = ipcp.judge(&options, false);
            let _ = IpcpHost::new(true).naked(&options);
        }
        // Through the automaton, in whichever state the packet leaves it.
        let mut policy = LcpPolicy::concentrator(vec![codec::AuthProtocol::Pap]);
        let mut fsm = Fsm::new(codec::PPP_LCP, Timers::default());
        let _ = fsm.open(&policy);
        let _ = fsm.input(&packet, &mut policy);
        let _ = fsm.input(&packet, &mut policy);
    }
}

fuzz_target!(|data: &[u8]| {
    if let Ok(frame) = codec::parse_ethernet(data) {
        if let Ok(pppoe) = codec::parse_pppoe(&frame.payload) {
            inner(&pppoe.payload);
            if let Ok(ppp) = codec::parse_ppp(&pppoe.payload) {
                inner(&ppp.information);
            }
        }
    }
    let _ = codec::parse_pppoe(data);
    let _ = codec::parse_ppp(data);
    inner(data);
});

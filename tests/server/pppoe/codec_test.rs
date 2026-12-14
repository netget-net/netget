//! The PPPoE/PPP codec and the RFC 1661 automaton against literal frames.
//!
//! Every expected byte string is written out with its derivation, and both directions are
//! asserted against the literal: decoding it must give the fields, encoding the fields must
//! give it. Three of the PPP literals are copied from a real pppd 2.5 trace (`debug` output of
//! the run in `tests/server/pppoe/AGENTS.md`), not derived from this codec.

use netget::server::pppoe::codec::{self, AuthProtocol, ConfigOption, Tag};
use netget::server::pppoe::fsm::{Fsm, Out, Policy, State, Timers, Verdict};
use netget::server::pppoe::negotiation::{IpcpConcentrator, IpcpHost, LcpPolicy};
use std::net::Ipv4Addr;
use std::time::Duration;

fn hex(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

const HOST: [u8; 6] = [0x02, 0, 0, 0, 0, 0x01];
const AC: [u8; 6] = [0x02, 0, 0, 0, 0, 0xac];

// ---------------------------------------------------------------------------
// Discovery
// ---------------------------------------------------------------------------

/// A PADI (RFC 2516 §5.1): broadcast, EtherType 8863, VER/TYPE 0x11, CODE 0x09, SESSION_ID 0,
/// LENGTH 12 = Service-Name (0101, length 0) + Host-Uniq (0103, length 4, de ad be ef),
/// padded to the 60-octet Ethernet minimum.
const PADI: &str = "ffffffffffff 020000000001 8863 11 09 0000 000c 0101 0000 0103 0004 deadbeef";

#[test]
fn padi_encodes_and_decodes_against_the_literal() {
    let tags = vec![
        Tag::new(codec::TAG_SERVICE_NAME, Vec::new()),
        Tag::new(codec::TAG_HOST_UNIQ, hex("deadbeef")),
    ];
    let pppoe = codec::build_discovery(codec::CODE_PADI, 0, &tags).unwrap();
    let frame = codec::build_ethernet(
        codec::BROADCAST_MAC,
        HOST,
        None,
        codec::ETHERTYPE_PPPOE_DISCOVERY,
        &pppoe,
    )
    .unwrap();
    let mut expected = hex(PADI);
    expected.resize(60, 0);
    assert_eq!(frame, expected);

    let eth = codec::parse_ethernet(&expected).unwrap();
    assert_eq!(eth.destination, codec::BROADCAST_MAC);
    assert_eq!(eth.source, HOST);
    assert_eq!(eth.ethertype, codec::ETHERTYPE_PPPOE_DISCOVERY);
    let packet = codec::parse_pppoe(&eth.payload).unwrap();
    assert_eq!((packet.code, packet.session_id), (codec::CODE_PADI, 0));
    // The padding after LENGTH is not part of the packet.
    assert_eq!(packet.payload.len(), 12);
    assert_eq!(codec::parse_tags(&packet.payload).unwrap(), tags);
}

#[test]
fn pads_carries_the_session_id_in_network_order() {
    // PADS (CODE 0x65) for session 0x1234 with Service-Name "isp".
    let literal = hex("11 65 1234 0007 0101 0003 697370");
    let built = codec::build_discovery(
        codec::CODE_PADS,
        0x1234,
        &[Tag::new(codec::TAG_SERVICE_NAME, b"isp".to_vec())],
    )
    .unwrap();
    assert_eq!(built, literal);
    let p = codec::parse_pppoe(&literal).unwrap();
    assert_eq!((p.code, p.session_id), (codec::CODE_PADS, 0x1234));
}

#[test]
fn every_code_and_tag_number_matches_rfc_2516() {
    assert_eq!(
        [
            codec::CODE_PADI,
            codec::CODE_PADO,
            codec::CODE_PADR,
            codec::CODE_PADS,
            codec::CODE_PADT
        ],
        [0x09, 0x07, 0x19, 0x65, 0xa7]
    );
    assert_eq!(
        [
            codec::TAG_END_OF_LIST,
            codec::TAG_SERVICE_NAME,
            codec::TAG_AC_NAME,
            codec::TAG_HOST_UNIQ,
            codec::TAG_AC_COOKIE,
            codec::TAG_VENDOR_SPECIFIC,
            codec::TAG_RELAY_SESSION_ID,
            codec::TAG_SERVICE_NAME_ERROR,
            codec::TAG_AC_SYSTEM_ERROR,
            codec::TAG_GENERIC_ERROR,
        ],
        [0x0000, 0x0101, 0x0102, 0x0103, 0x0104, 0x0105, 0x0110, 0x0201, 0x0202, 0x0203]
    );
    assert_eq!(
        (
            codec::ETHERTYPE_PPPOE_DISCOVERY,
            codec::ETHERTYPE_PPPOE_SESSION
        ),
        (0x8863, 0x8864)
    );
    assert_eq!(codec::PPPOE_MRU, 1492);
}

#[test]
fn end_of_list_stops_the_tag_walk() {
    let tags = codec::parse_tags(&hex("0101 0000 0000 0000 0102 0002 4142")).unwrap();
    assert_eq!(tags, vec![Tag::new(codec::TAG_SERVICE_NAME, Vec::new())]);
}

#[test]
fn a_vlan_tagged_frame_is_read_and_answered_on_the_same_vlan() {
    // 802.1Q TCI 0x0007 (priority 0, VLAN 7) in front of the PPPoE EtherType.
    let literal = hex("020000000001 0200000000ac 8100 0007 8864 1100 0001 0002 c021");
    let eth = codec::parse_ethernet(&literal).unwrap();
    assert_eq!(eth.vlan_tci, Some(7));
    assert_eq!(eth.ethertype, codec::ETHERTYPE_PPPOE_SESSION);
    let built = codec::build_ethernet(
        HOST,
        AC,
        Some(7),
        codec::ETHERTYPE_PPPOE_SESSION,
        &hex("1100 0001 0002 c021"),
    )
    .unwrap();
    assert_eq!(&built[..literal.len()], literal.as_slice());
    assert_eq!(built.len(), 60);
}

#[test]
fn stacked_vlan_tags_are_refused() {
    assert!(codec::parse_ethernet(&hex(
        "020000000001 0200000000ac 88a8 0001 8100 0007 8864 0000"
    ))
    .is_err());
    assert!(codec::parse_ethernet(&hex(
        "020000000001 0200000000ac 8100 0001 8100 0007 8864 0000"
    ))
    .is_err());
}

// ---------------------------------------------------------------------------
// Every length a peer declares
// ---------------------------------------------------------------------------

#[test]
fn a_pppoe_length_past_the_frame_is_refused_and_the_bound_itself_is_accepted() {
    // LENGTH 3 with 3 octets present: fine. LENGTH 4 with 3 present: refused.
    assert_eq!(
        codec::parse_pppoe(&hex("11 09 0000 0003 010203"))
            .unwrap()
            .payload
            .len(),
        3
    );
    assert!(codec::parse_pppoe(&hex("11 09 0000 0004 010203")).is_err());
    assert!(codec::parse_pppoe(&hex("11 09 0000 ffff")).is_err());
    assert!(
        codec::parse_pppoe(&hex("11 09 0000 00")).is_err(),
        "truncated header"
    );
    assert!(
        codec::parse_pppoe(&hex("21 09 0000 0000")).is_err(),
        "VER/TYPE must be 0x11"
    );
}

#[test]
fn a_tag_length_past_the_packet_is_refused() {
    assert_eq!(codec::parse_tags(&hex("0102 0002 4142")).unwrap().len(), 1);
    assert!(codec::parse_tags(&hex("0102 0003 4142")).is_err());
    assert!(codec::parse_tags(&hex("0102 ffff")).is_err());
    assert!(
        codec::parse_tags(&hex("0102 00")).is_err(),
        "a tag header cut short"
    );
}

#[test]
fn a_control_length_outside_the_packet_or_below_the_header_is_refused() {
    assert_eq!(
        codec::parse_control(&hex("09 01 0008 11223344"))
            .unwrap()
            .data
            .len(),
        4
    );
    assert!(codec::parse_control(&hex("09 01 0009 11223344")).is_err());
    assert!(codec::parse_control(&hex("09 01 0003 11223344")).is_err());
    assert!(codec::parse_control(&hex("09 01 00")).is_err());
    // Padding after Length is ignored.
    assert_eq!(
        codec::parse_control(&hex("0a 01 0004 000000"))
            .unwrap()
            .data
            .len(),
        0
    );
}

#[test]
fn an_option_length_outside_the_packet_or_below_its_header_is_refused() {
    assert_eq!(codec::parse_options(&hex("0104 05d4")).unwrap().len(), 1);
    assert!(codec::parse_options(&hex("0105 05d4")).is_err());
    assert!(codec::parse_options(&hex("0101")).is_err());
    assert!(
        codec::parse_options(&hex("0100")).is_err(),
        "a zero Length would loop forever"
    );
    assert!(codec::parse_options(&hex("01")).is_err());
}

#[test]
fn pap_and_chap_inner_lengths_are_checked() {
    assert!(codec::parse_pap_request(&hex("05 616c696365 06 733363726574")).is_ok());
    assert!(codec::parse_pap_request(&hex("06 616c696365 06 733363726574")).is_err());
    assert!(codec::parse_pap_request(&hex("05 616c696365 07 733363726574")).is_err());
    assert!(
        codec::parse_pap_request(&hex("05 616c696365")).is_err(),
        "no Passwd-Length"
    );
    assert!(
        codec::parse_chap_value(&hex("10 000102030405060708090a0b0c0d0e0f 616c696365")).is_ok()
    );
    assert!(codec::parse_chap_value(&hex("11 000102030405060708090a0b0c0d0e0f")).is_err());
    assert!(codec::parse_chap_value(&[]).is_err());
}

#[test]
fn an_oversized_frame_is_refused_and_the_largest_is_accepted() {
    let mut largest = hex("020000000001 0200000000ac 8100 0007 8864");
    largest.resize(codec::MAX_ETHERNET_FRAME, 0);
    assert!(codec::parse_ethernet(&largest).is_ok());
    largest.push(0);
    assert!(codec::parse_ethernet(&largest).is_err());
    assert!(codec::encode_pppoe(0, 1, &vec![0; codec::MAX_PPPOE_PAYLOAD]).is_ok());
    assert!(codec::encode_pppoe(0, 1, &vec![0; codec::MAX_PPPOE_PAYLOAD + 1]).is_err());
}

// ---------------------------------------------------------------------------
// PPP: literals from a pppd 2.5 trace
// ---------------------------------------------------------------------------

/// `rcvd [LCP ConfReq id=0x1 <mru 1492> <magic 0xf62d0050>]` from pppd 2.5, as the session
/// payload: protocol c021, code 1, id 1, Length 14, MRU (01 04 05d4), Magic (05 06 f62d0050).
const PPPD_LCP_CONFREQ: &str = "c021 01 01 000e 0104 05d4 0506 f62d0050";

#[test]
fn pppd_lcp_configure_request_decodes() {
    let ppp = codec::parse_ppp(&hex(PPPD_LCP_CONFREQ)).unwrap();
    assert_eq!(ppp.protocol, codec::PPP_LCP);
    let packet = codec::parse_control(&ppp.information).unwrap();
    assert_eq!(
        (packet.code, packet.identifier),
        (codec::CONFIGURE_REQUEST, 1)
    );
    let options = codec::parse_options(&packet.data).unwrap();
    assert_eq!(codec::option_u16(&options[0].value), Some(1492));
    assert_eq!(codec::option_u32(&options[1].value), Some(0xf62d0050));
    let rebuilt = codec::encode_ppp(
        codec::PPP_LCP,
        &codec::encode_control(
            codec::CONFIGURE_REQUEST,
            1,
            &codec::encode_options(&options).unwrap(),
        )
        .unwrap(),
    );
    assert_eq!(rebuilt, hex(PPPD_LCP_CONFREQ));
}

#[test]
fn pap_request_and_ack_match_pppd() {
    // `rcvd [PAP AuthReq id=0x1 user="alice" password=<hidden>]` with password s3cret:
    // code 1, id 1, Length 17 = 4 + (1+5) + (1+6).
    let literal = hex("01 01 0011 05 616c696365 06 733363726574");
    assert_eq!(
        codec::encode_pap_request(1, b"alice", b"s3cret").unwrap(),
        literal
    );
    let req = codec::parse_pap_request(&codec::parse_control(&literal).unwrap().data).unwrap();
    assert_eq!(
        (req.peer_id.as_slice(), req.password.as_slice()),
        (&b"alice"[..], &b"s3cret"[..])
    );
    // `sent [PAP AuthAck id=0x1 "Login ok"]`: code 2, Length 13, Msg-Length 8.
    assert_eq!(
        codec::encode_pap_ack(1, b"Login ok").unwrap(),
        hex("02 01 000d 08 4c6f67696e206f6b")
    );
    assert_eq!(codec::encode_pap_nak(1, b"").unwrap(), hex("03 01 0005 00"));
}

#[test]
fn ipcp_request_with_dns_matches_pppd() {
    // `rcvd [IPCP ConfReq id=0x1 <addr 0.0.0.0> <ms-dns1 0.0.0.0> <ms-dns2 0.0.0.0>]`:
    // options 3, 129 and 131, each 6 octets; Length 22.
    let literal = hex("01 01 0016 0306 00000000 8106 00000000 8306 00000000");
    let host = IpcpHost::new(true);
    let data = codec::encode_options(&host.our_options()).unwrap();
    assert_eq!(
        codec::encode_control(codec::CONFIGURE_REQUEST, 1, &data).unwrap(),
        literal
    );
}

#[test]
fn chap_md5_follows_rfc_1994_identifier_secret_challenge_order() {
    // MD5(0x01 || "s3cret" || 00 01 … 0f), computed with Python's hashlib.
    let challenge: Vec<u8> = (0u8..16).collect();
    let expected = hex("063a71f27532a4d37c258c19b40c3b75");
    assert_eq!(
        codec::chap_md5_response(1, b"s3cret", &challenge).to_vec(),
        expected
    );
    assert!(codec::chap_md5_matches(1, b"s3cret", &challenge, &expected));
    assert!(
        !codec::chap_md5_matches(2, b"s3cret", &challenge, &expected),
        "identifier is hashed"
    );
    assert!(!codec::chap_md5_matches(
        1, b"s3creT", &challenge, &expected
    ));
    assert!(
        !codec::chap_md5_matches(1, b"s3cret", &challenge, &expected[..15]),
        "a short digest"
    );
    assert!(!codec::chap_md5_matches(1, b"s3cret", &challenge, &[]));
    // A second vector so a constant answer cannot pass: MD5(0x07 || "hunter2" || 0123…ef ×2).
    assert_eq!(
        codec::chap_md5_response(7, b"hunter2", &hex("0123456789abcdef0123456789abcdef")).to_vec(),
        hex("5006162da8cf14c7d448970a12b30336")
    );
}

#[test]
fn chap_challenge_and_success_frames() {
    // Challenge: code 1, id 9, Length 4+1+4+6 = 15, Value-Size 4, value, name "netget".
    assert_eq!(
        codec::encode_chap_challenge(9, &hex("01020304"), b"netget").unwrap(),
        hex("01 09 000f 04 01020304 6e6574676574")
    );
    // Success carries the message without a length octet (RFC 1994 §4.2).
    assert_eq!(
        codec::encode_chap_success(9, b"ok").unwrap(),
        hex("03 09 0006 6f6b")
    );
    assert_eq!(
        codec::encode_chap_failure(9, b"").unwrap(),
        hex("04 09 0004")
    );
}

#[test]
fn ppp_protocol_field_tolerates_address_control_and_compression() {
    assert_eq!(
        codec::parse_ppp(&hex("ff03 c021 0101")).unwrap().protocol,
        codec::PPP_LCP
    );
    assert_eq!(
        codec::parse_ppp(&hex("21 4500")).unwrap().protocol,
        codec::PPP_IPV4
    );
    assert!(
        codec::parse_ppp(&hex("c020 00")).is_err(),
        "an even protocol number"
    );
    assert!(codec::parse_ppp(&[]).is_err());
}

#[test]
fn auth_option_values() {
    assert_eq!(AuthProtocol::Pap.option_value(), hex("c023"));
    assert_eq!(AuthProtocol::ChapMd5.option_value(), hex("c223 05"));
    assert_eq!(
        AuthProtocol::from_option(&hex("c223 81")),
        None,
        "MS-CHAPv2 is not implemented"
    );
    assert_eq!(
        AuthProtocol::from_option(&hex("c227")),
        None,
        "EAP is not implemented"
    );
}

#[test]
fn ipv4_summary_reads_the_header_and_refuses_a_short_one() {
    let header = hex("4500 0054 0000 4000 4001 0000 0a400002 c0000235");
    let s = codec::summarise_ipv4(&header).unwrap();
    assert_eq!(s.source, Ipv4Addr::new(10, 64, 0, 2));
    assert_eq!(s.destination, Ipv4Addr::new(192, 0, 2, 53));
    assert_eq!((s.protocol, s.total_length), (1, 0x54));
    assert!(codec::summarise_ipv4(&header[..19]).is_err());
    assert!(codec::summarise_ipv4(&hex("6000000000000000000000000000000000000000")).is_err());
}

// ---------------------------------------------------------------------------
// The automaton and the policies
// ---------------------------------------------------------------------------

fn sent(outs: &[Out]) -> Vec<Vec<u8>> {
    outs.iter()
        .filter_map(|o| match o {
            Out::Send(p) => Some(p.clone()),
            _ => None,
        })
        .collect()
}

#[test]
fn the_concentrator_acks_pppds_request_verbatim() {
    let mut policy = LcpPolicy::concentrator(vec![AuthProtocol::Pap]);
    let mut lcp = Fsm::new(codec::PPP_LCP, Timers::default());
    let opened = lcp.open(&policy);
    // Its own request: MRU 1492, auth PAP, magic.
    let ours = codec::parse_control(&sent(&opened)[0]).unwrap();
    let options = codec::parse_options(&ours.data).unwrap();
    assert_eq!(
        options[0],
        ConfigOption::new(codec::LCP_OPT_MRU, hex("05d4"))
    );
    assert_eq!(
        options[1],
        ConfigOption::new(codec::LCP_OPT_AUTH_PROTOCOL, hex("c023"))
    );
    assert_eq!(options[2].option_type, codec::LCP_OPT_MAGIC_NUMBER);

    let request = codec::parse_control(
        &codec::parse_ppp(&hex(PPPD_LCP_CONFREQ))
            .unwrap()
            .information,
    )
    .unwrap();
    let outs = lcp.input(&request, &mut policy);
    // `sent [LCP ConfAck id=0x1 <mru 1492> <magic 0xf62d0050>]`
    assert_eq!(sent(&outs), vec![hex("02 01 000e 0104 05d4 0506 f62d0050")]);
    assert_eq!(lcp.state, State::AckSent);
    assert_eq!(policy.peer_magic, Some(0xf62d0050));

    // The peer acks ours: Opened, This-Layer-Up.
    let ack = codec::ControlPacket {
        code: codec::CONFIGURE_ACK,
        identifier: ours.identifier,
        data: ours.data.clone(),
    };
    let outs = lcp.input(&ack, &mut policy);
    assert!(outs.contains(&Out::Up));
    assert!(lcp.is_opened());
}

#[test]
fn rfc_2516_forbidden_options_are_rejected_and_only_they_are_listed() {
    let mut policy = LcpPolicy::concentrator(vec![AuthProtocol::ChapMd5]);
    // MRU 1492, ACCM 0, PFC, ACFC: the last three must come back in a Configure-Reject.
    let request = hex("0104 05d4 0206 00000000 0702 0802");
    let verdict = policy.judge(&codec::parse_options(&request).unwrap(), false);
    assert_eq!(
        verdict,
        Verdict::Reject(codec::parse_options(&hex("0206 00000000 0702 0802")).unwrap())
    );
}

#[test]
fn an_mru_above_1492_is_naked_down_and_max_failure_turns_naks_into_rejects() {
    let mut policy = LcpPolicy::concentrator(vec![AuthProtocol::Pap]);
    let big = codec::parse_options(&hex("0104 05dc")).unwrap(); // 1500
    assert_eq!(
        policy.judge(&big, false),
        Verdict::Nak(codec::parse_options(&hex("0104 05d4")).unwrap())
    );
    assert_eq!(policy.judge(&big, true), Verdict::Reject(big.clone()));

    // Through the automaton: Max-Failure 2 means the third Nak is a Reject.
    let timers = Timers {
        max_failure: 2,
        ..Timers::default()
    };
    let mut lcp = Fsm::new(codec::PPP_LCP, timers);
    lcp.open(&policy);
    let req = codec::ControlPacket {
        code: codec::CONFIGURE_REQUEST,
        identifier: 7,
        data: hex("0104 05dc"),
    };
    let codes: Vec<u8> = (0..3)
        .map(|_| sent(&lcp.input(&req, &mut policy))[0][0])
        .collect();
    assert_eq!(
        codes,
        vec![
            codec::CONFIGURE_NAK,
            codec::CONFIGURE_NAK,
            codec::CONFIGURE_REJECT
        ]
    );
}

#[test]
fn a_looped_back_magic_number_is_naked() {
    let mut policy = LcpPolicy::concentrator(vec![]);
    let ours = policy.our_magic.unwrap();
    let looped = vec![ConfigOption::new(
        codec::LCP_OPT_MAGIC_NUMBER,
        ours.to_be_bytes().to_vec(),
    )];
    match policy.judge(&looped, false) {
        Verdict::Nak(o) => assert_ne!(codec::option_u32(&o[0].value), Some(ours)),
        other => panic!("expected a Nak, got {other:?}"),
    }
    let zero = vec![ConfigOption::new(codec::LCP_OPT_MAGIC_NUMBER, vec![0; 4])];
    assert!(matches!(policy.judge(&zero, false), Verdict::Nak(_)));
}

#[test]
fn a_peer_that_rejects_authentication_ends_negotiation() {
    let mut policy = LcpPolicy::concentrator(vec![AuthProtocol::ChapMd5]);
    let mut lcp = Fsm::new(codec::PPP_LCP, Timers::default());
    let ours = codec::parse_control(&sent(&lcp.open(&policy))[0]).unwrap();
    let reject = codec::ControlPacket {
        code: codec::CONFIGURE_REJECT,
        identifier: ours.identifier,
        data: hex("0305 c22305"),
    };
    let outs = lcp.input(&reject, &mut policy);
    assert!(matches!(outs.last(), Some(Out::Finished(_))), "{outs:?}");
    assert!(lcp.is_finished());
}

#[test]
fn a_nak_of_chap_falls_back_to_pap_only_when_allowed() {
    let nak = codec::parse_options(&hex("0304 c023")).unwrap();
    let mut both = LcpPolicy::concentrator(vec![AuthProtocol::ChapMd5, AuthProtocol::Pap]);
    assert!(both.naked(&nak).is_ok());
    assert_eq!(both.request_auth, Some(AuthProtocol::Pap));
    let mut chap_only = LcpPolicy::concentrator(vec![AuthProtocol::ChapMd5]);
    assert!(chap_only.naked(&nak).is_err());
}

#[test]
fn max_configure_requests_go_unanswered_then_the_automaton_finishes() {
    let policy = LcpPolicy::concentrator(vec![]);
    let timers = Timers {
        max_configure: 3,
        restart: Duration::from_millis(1),
        ..Timers::default()
    };
    let mut lcp = Fsm::new(codec::PPP_LCP, timers);
    let mut requests = sent(&lcp.open(&policy)).len();
    let mut finished = false;
    for _ in 0..10 {
        let outs = lcp.timeout(&policy);
        requests += sent(&outs).len();
        if outs.iter().any(|o| matches!(o, Out::Finished(_))) {
            finished = true;
            break;
        }
    }
    assert!(finished);
    assert_eq!(requests, 3, "exactly Max-Configure Configure-Requests");
}

#[test]
fn a_stale_ack_is_ignored() {
    let mut policy = LcpPolicy::concentrator(vec![]);
    let mut lcp = Fsm::new(codec::PPP_LCP, Timers::default());
    let ours = codec::parse_control(&sent(&lcp.open(&policy))[0]).unwrap();
    let wrong_id = codec::ControlPacket {
        code: codec::CONFIGURE_ACK,
        identifier: ours.identifier.wrapping_add(1),
        data: ours.data.clone(),
    };
    assert!(lcp.input(&wrong_id, &mut policy).is_empty());
    let wrong_data = codec::ControlPacket {
        code: codec::CONFIGURE_ACK,
        identifier: ours.identifier,
        data: hex("0104 0500"),
    };
    assert!(lcp.input(&wrong_data, &mut policy).is_empty());
    assert_eq!(lcp.state, State::ReqSent);
}

#[test]
fn terminate_request_is_acked_and_ends_an_open_layer() {
    let mut policy = LcpPolicy::concentrator(vec![]);
    let mut lcp = Fsm::new(codec::PPP_LCP, Timers::default());
    let ours = codec::parse_control(&sent(&lcp.open(&policy))[0]).unwrap();
    lcp.input(
        &codec::ControlPacket {
            code: codec::CONFIGURE_ACK,
            identifier: ours.identifier,
            data: ours.data,
        },
        &mut policy,
    );
    lcp.input(
        &codec::ControlPacket {
            code: codec::CONFIGURE_REQUEST,
            identifier: 3,
            data: hex("0104 05d4"),
        },
        &mut policy,
    );
    assert!(lcp.is_opened());
    let outs = lcp.input(
        &codec::ControlPacket {
            code: codec::TERMINATE_REQUEST,
            identifier: 4,
            data: vec![],
        },
        &mut policy,
    );
    assert_eq!(sent(&outs), vec![hex("06 04 0004")]);
    assert!(outs.contains(&Out::Down));
    assert!(lcp.is_finished());
}

#[test]
fn ipcp_naks_the_host_into_its_assigned_address_and_dns() {
    let mut ac = IpcpConcentrator {
        local: Some(Ipv4Addr::new(10, 64, 0, 1)),
        assigned: Ipv4Addr::new(10, 64, 0, 2),
        dns: [Some(Ipv4Addr::new(192, 0, 2, 53)), None],
    };
    let request = codec::parse_options(&hex("0306 00000000 8106 00000000 8306 00000000")).unwrap();
    // No secondary DNS to hand out: that option is rejected first.
    assert_eq!(
        ac.judge(&request, false),
        Verdict::Reject(codec::parse_options(&hex("8306 00000000")).unwrap())
    );
    let request = codec::parse_options(&hex("0306 00000000 8106 00000000")).unwrap();
    assert_eq!(
        ac.judge(&request, false),
        Verdict::Nak(codec::parse_options(&hex("0306 0a400002 8106 c0000235")).unwrap())
    );
    assert_eq!(
        ac.judge(
            &codec::parse_options(&hex("0306 0a400002 8106 c0000235")).unwrap(),
            false
        ),
        Verdict::Ack
    );

    // The host side adopts the Nak.
    let mut host = IpcpHost::new(true);
    host.naked(&codec::parse_options(&hex("0306 0a400002 8106 c0000235")).unwrap())
        .unwrap();
    host.rejected(&codec::parse_options(&hex("8306 00000000")).unwrap())
        .unwrap();
    assert_eq!(
        codec::encode_options(&host.our_options()).unwrap(),
        hex("0306 0a400002 8106 c0000235")
    );
}

//! Protocol name resolution must be deterministic and specificity-ordered.
//!
//! Both registries resolve a user- or LLM-supplied string to a protocol by
//! substring-matching a keyword map. That map is a `HashMap`, whose iteration
//! order is unspecified, and the matchers used to return the *first* hit — so an
//! input matching two protocols' keywords resolved to whichever the hash order
//! happened to yield, and could differ between runs, between feature sets, and
//! between builds.
//!
//! The live case: `"ssh_agent"` contains both SSH's `"ssh"` keyword and SSH
//! Agent's `"agent"` keyword. Creating an ssh_agent client through the dashboard
//! or MCP could therefore silently produce an **SSH** client instead. It surfaced
//! as `tests/client/ssh_agent/command_channel_test.rs` passing under
//! `--features bgp,ssh-agent,torrent-peer,tor` and failing under
//! `--features all-protocols` with "Missing required startup parameters for SSH
//! client" — the SSH client's error, raised for an ssh_agent request.
//!
//! The server registry had grown a hand-maintained ladder of special cases for
//! exactly this (mDNS before DNS, SNMP before SSH-Agent, PostgreSQL before MySQL,
//! the AWS services before HTTP), several of whose comments name hash order as
//! the reason. Resolution is now longest-matching-keyword-wins with a name
//! tie-break, which is specificity-ordered and identical on every run.

#![cfg(unix)]

use netget::protocol::client_registry::CLIENT_REGISTRY;

/// The exact collision that broke ssh_agent: a longer, more specific keyword must
/// beat a shorter one that happens to be a substring of the same input.
#[test]
fn ssh_agent_never_resolves_to_the_ssh_client() {
    for input in ["ssh_agent", "ssh-agent", "SSH Agent", "SSH_AGENT"] {
        let resolved = CLIENT_REGISTRY
            .resolve(input)
            .unwrap_or_else(|e| panic!("{input:?} did not resolve: {e}"));
        assert_eq!(
            resolved.protocol_name(),
            "SSH Agent",
            "{input:?} resolved to {:?}; \"ssh\" is a substring of it, and resolving \
             to the SSH client would create the wrong protocol",
            resolved.protocol_name()
        );
    }
}

/// Plain "ssh" must still reach the SSH client — the fix must not over-correct.
#[test]
fn plain_ssh_still_resolves_to_the_ssh_client() {
    let resolved = CLIENT_REGISTRY.resolve("ssh").expect("resolve ssh");
    assert_eq!(resolved.protocol_name(), "SSH");
}

/// Resolution must not depend on hash order. A `HashMap` is reseeded per process,
/// so repeating the lookup within one process cannot prove determinism on its own;
/// what this pins is that every colliding input has exactly one stable answer, and
/// the CI job running it across many processes is what samples the seeds.
#[test]
fn colliding_inputs_resolve_consistently() {
    let registry = &*CLIENT_REGISTRY;
    for input in ["ssh_agent", "ssh", "ssh keys", "secure shell"] {
        let first = registry.parse_from_str(input);
        for _ in 0..64 {
            assert_eq!(
                registry.parse_from_str(input),
                first,
                "{input:?} resolved inconsistently within a single process"
            );
        }
        assert!(first.is_some(), "{input:?} resolved to nothing");
    }
}

// ---------------------------------------------------------------------------
// Exact-name resolution (`resolve_name`) and whole-word keyword matching
// ---------------------------------------------------------------------------
//
// `get_protocol_docs` with "mptcp" used to return TCP's page headed "`mptcp` — MCP reference":
// the client registry matched keywords as raw substrings ("mptcp" contains "tcp") and the
// server registry ended with "anything containing tcp is TCP". A caller naming a protocol now
// gets that protocol, an alias reported as one, or an error with suggestions.

use netget::protocol::name_match::{contains_words, NameMatch};
use netget::protocol::server_registry::registry;

#[test]
fn keywords_match_only_as_whole_words() {
    assert!(contains_words("tcp", "tcp"));
    assert!(contains_words("a tcp server", "tcp"));
    assert!(
        contains_words("tcpx tcp", "tcp"),
        "every occurrence is tried"
    );
    assert!(!contains_words("mptcp", "tcp"));
    assert!(!contains_words("tcp_client", "tcp"));
    assert!(!contains_words("email server", "mail server"));
    assert!(contains_words("a mail server here", "mail server"));
}

#[test]
fn free_text_parsing_no_longer_finds_tcp_inside_other_words() {
    for input in ["zztcpzz", "xtcp", "tcpish"] {
        assert_eq!(registry().parse_from_str(input), None, "server: {input:?}");
        assert_eq!(
            CLIENT_REGISTRY.parse_from_str(input),
            None,
            "client: {input:?}"
        );
    }
    // Free text that names tcp as a word still resolves.
    assert_eq!(
        registry().parse_from_str("a raw tcp server").as_deref(),
        Some("TCP")
    );
    assert_eq!(
        CLIENT_REGISTRY
            .parse_from_str("connect over tcp please")
            .as_deref(),
        Some("TCP")
    );
}

#[test]
fn explicitly_named_server_protocols_win_over_their_transports() {
    for (input, expected) in [
        ("start a JSON-RPC HTTP server", "JSON-RPC"),
        ("start a jsonrpc HTTP server", "JSON-RPC"),
        ("start an XML RPC HTTP server", "XML-RPC"),
        ("start an xmlrpc HTTP server", "XML-RPC"),
        ("start a Tor Relay over TCP", "Tor Relay"),
        ("start a tor-relay over TCP", "Tor Relay"),
        ("start an Apache Thrift RPC server", "Thrift"),
        ("start an HTTP server that logs on exit", "HTTP"),
    ] {
        assert_eq!(
            registry().parse_from_str(input).as_deref(),
            Some(expected),
            "{input:?}"
        );
    }
}

#[test]
fn exact_names_resolve_canonically_and_aliases_say_so() {
    for input in ["tcp", "TCP", " Tcp "] {
        let (p, how) = registry().resolve_name(input).expect(input);
        assert_eq!((p.protocol_name(), how), ("TCP", NameMatch::Canonical));
        let (c, how) = CLIENT_REGISTRY.resolve_name(input).expect(input);
        assert_eq!((c.protocol_name(), how), ("TCP", NameMatch::Canonical));
    }
    let (p, how) = registry().resolve_name("eth>ip>tcp").expect("stack name");
    assert_eq!((p.protocol_name(), how), ("TCP", NameMatch::StackName));

    for input in ["mptcp", "MPTCP", "multipath tcp", "multipath-tcp"] {
        let (p, how) = registry().resolve_name(input).expect(input);
        assert_eq!(p.protocol_name(), "TCP");
        assert!(
            matches!(how, NameMatch::Alias(_)),
            "{input:?} is an alias: {how:?}"
        );
        let (c, how) = CLIENT_REGISTRY.resolve_name(input).expect(input);
        assert_eq!(c.protocol_name(), "TCP");
        assert!(
            matches!(how, NameMatch::Alias(_)),
            "{input:?} is an alias: {how:?}"
        );
    }
    // Multi-word canonical names fold spaces, hyphens and underscores.
    let (c, _) = CLIENT_REGISTRY
        .resolve_name("ssh-agent")
        .expect("ssh-agent");
    assert_eq!(c.protocol_name(), "SSH Agent");
}

#[test]
fn a_near_miss_is_an_error_with_suggestions_not_a_guess() {
    // Free-text parsing would map "a tcp server" to TCP; a name lookup must not.
    let err = registry()
        .resolve_name("a tcp server")
        .err()
        .expect("not a name")
        .to_string();
    assert!(
        err.contains("Unknown protocol") && err.contains("'tcp'"),
        "{err}"
    );
    let err = CLIENT_REGISTRY
        .resolve_name("a tcp client")
        .err()
        .expect("not a name")
        .to_string();
    assert!(err.contains("'tcp'"), "{err}");

    // A typo gets an edit-distance suggestion.
    let err = registry()
        .resolve_name("tccp")
        .err()
        .expect("typo")
        .to_string();
    assert!(err.contains("Did you mean"), "{err}");

    // Nothing close: no suggestion, still an error.
    let err = registry()
        .resolve_name("definitely_not_a_protocol")
        .err()
        .expect("unknown")
        .to_string();
    assert!(err.starts_with("Unknown protocol"), "{err}");
}

/// Every name a protocol was registered under before the names were made to follow their
/// standards' own spelling, with the name it has now. `true` is the server registry.
///
/// A former name is how a saved `/load` script, a shell history line or an MCP caller written
/// against an earlier release spells the protocol, so each must keep reaching the same
/// protocol through every entry point: `resolve` (CLI, `/load`, the dashboard form),
/// `resolve_name` (MCP `start_server`, `read_documentation`) and, for clients,
/// `resolve_client_protocol`. `H323-Gatekeeper` is the case
/// that broke: its keyword `h323 gatekeeper` matched by exact lookup only, and the free-text
/// matcher counts `-` as part of a word, so `resolve` refused it.
const FORMER_NAMES: &[(bool, &str, &str)] = &[
    (true, "AMQP1", "AMQP 1.0"),
    (false, "AMQP1", "AMQP 1.0"),
    (true, "Chargen", "CHARGEN"),
    (false, "Chargen", "CHARGEN"),
    (true, "DC", "NMDC"),
    (false, "DC", "NMDC"),
    (true, "DIAMETER", "Diameter"),
    (false, "DIAMETER", "Diameter"),
    (true, "DataLink", "Ethernet"),
    (false, "DataLink", "Ethernet"),
    (true, "FluentForward", "Fluent Forward"),
    (false, "FluentForward", "Fluent Forward"),
    (true, "H323", "H.323"),
    (false, "H323", "H.323"),
    (true, "HTTP2", "HTTP/2"),
    (false, "HTTP2", "HTTP/2"),
    (true, "HTTP3", "HTTP/3"),
    (false, "HTTP3", "HTTP/3"),
    (true, "ISO8583", "ISO 8583"),
    (false, "ISO8583", "ISO 8583"),
    (true, "NPM", "npm"),
    (false, "NPM", "npm"),
    (true, "NVMe-TCP", "NVMe/TCP"),
    (false, "NVMe-TCP", "NVMe/TCP"),
    (true, "NetFlowV9", "NetFlow v9"),
    (false, "NetFlowV9", "NetFlow v9"),
    (true, "PrometheusRemoteWrite", "Prometheus Remote Write"),
    (false, "PrometheusRemoteWrite", "Prometheus Remote Write"),
    (true, "nfc", "NFC"),
    (false, "nfc", "NFC"),
    (false, "BitTorrent Peer Wire", "BitTorrent Peer"),
    (false, "Bluetooth (BLE)", "Bluetooth LE"),
    (false, "DNS-over-HTTPS", "DoH"),
    (false, "OpenIDConnect", "OpenID Connect"),
    (false, "SocketFile", "Unix Socket"),
    (false, "TACACS", "TACACS+"),
    (false, "bolt", "Bolt"),
    (false, "igmp", "IGMP"),
    (false, "oci-registry", "OCI Registry"),
    (false, "ospf", "OSPF"),
    (false, "wireguard", "WireGuard"),
    (true, "BLUETOOTH_BLE", "Bluetooth LE"),
    (true, "BLUETOOTH_BLE_BATTERY", "Bluetooth LE Battery"),
    (true, "BLUETOOTH_BLE_BEACON", "Bluetooth LE Beacon"),
    (true, "BLUETOOTH_BLE_CYCLING", "Bluetooth LE Cycling"),
    (
        true,
        "BLUETOOTH_BLE_DATA_STREAM",
        "Bluetooth LE Data Stream",
    ),
    (
        true,
        "BLUETOOTH_BLE_ENVIRONMENTAL",
        "Bluetooth LE Environmental",
    ),
    (
        true,
        "BLUETOOTH_BLE_FILE_TRANSFER",
        "Bluetooth LE File Transfer",
    ),
    (true, "BLUETOOTH_BLE_GAMEPAD", "Bluetooth LE Gamepad"),
    (true, "BLUETOOTH_BLE_HEART_RATE", "Bluetooth LE Heart Rate"),
    (true, "BLUETOOTH_BLE_KEYBOARD", "Bluetooth LE Keyboard"),
    (true, "BLUETOOTH_BLE_MOUSE", "Bluetooth LE Mouse"),
    (true, "BLUETOOTH_BLE_PRESENTER", "Bluetooth LE Presenter"),
    (true, "BLUETOOTH_BLE_PROXIMITY", "Bluetooth LE Proximity"),
    (true, "BLUETOOTH_BLE_REMOTE", "Bluetooth LE Remote"),
    (true, "BLUETOOTH_BLE_RUNNING", "Bluetooth LE Running"),
    (
        true,
        "BLUETOOTH_BLE_THERMOMETER",
        "Bluetooth LE Thermometer",
    ),
    (
        true,
        "BLUETOOTH_BLE_WEIGHT_SCALE",
        "Bluetooth LE Weight Scale",
    ),
    (true, "FINGER", "Finger"),
    (true, "H323-Gatekeeper", "H.323 Gatekeeper"),
    (true, "IPSec/IKEv2", "IPsec/IKEv2"),
    (true, "ISIS", "IS-IS"),
    (true, "KAFKA", "Kafka"),
    (true, "NAMED_PIPE", "Named Pipe"),
    (true, "OCI-Registry", "OCI Registry"),
    (true, "OpenID", "OpenID Connect"),
    (true, "Proxy", "HTTP Proxy"),
    (true, "Raw IP", "IP"),
    (true, "SOCKET_FILE", "Unix Socket"),
    (true, "SamlIdp", "SAML IdP"),
    (true, "SamlSp", "SAML SP"),
    (true, "TACACS", "TACACS+"),
    (true, "Torrent-DHT", "BitTorrent DHT"),
    (true, "Torrent-Peer", "BitTorrent Peer"),
    (true, "Torrent-Tracker", "BitTorrent Tracker"),
    (true, "USB-Keyboard", "USB Keyboard"),
    (true, "USB-MassStorage", "USB Mass Storage"),
    (true, "USB-Mouse", "USB Mouse"),
    (true, "USB-Serial", "USB Serial"),
    (true, "usb-fido2", "USB FIDO2"),
    (true, "usb-smartcard", "USB Smart Card"),
];

#[test]
fn every_former_protocol_name_still_resolves_to_the_renamed_protocol() {
    use netget::protocol::server_registry::registry;
    let mut checked = 0;
    let mut failures = Vec::new();
    for &(server, old, new) in FORMER_NAMES {
        let (by_resolve, by_name) = if server {
            if registry().get(new).is_none() {
                continue; // not built on this platform
            }
            (
                registry()
                    .resolve(old)
                    .map(|p| p.protocol_name().to_string())
                    .map_err(|e| e.to_string()),
                registry()
                    .resolve_name(old)
                    .map(|(p, _)| p.protocol_name().to_string())
                    .map_err(|e| e.to_string()),
            )
        } else {
            if CLIENT_REGISTRY.get(new).is_none() {
                continue;
            }
            (
                CLIENT_REGISTRY
                    .resolve(old)
                    .map(|p| p.protocol_name().to_string())
                    .map_err(|e| e.to_string()),
                CLIENT_REGISTRY
                    .resolve_name(old)
                    .map(|(p, _)| p.protocol_name().to_string())
                    .map_err(|e| e.to_string()),
            )
        };
        let role = if server { "server" } else { "client" };
        if !server {
            // The client start path (dashboard, MCP `start_client`, `open_client`) has its
            // own lookup in front of the registry's.
            let got = netget::cli::client_startup::resolve_client_protocol(old);
            if got.as_deref() != Some(new) {
                failures.push(format!(
                    "client resolve_client_protocol({old:?}) = {got:?}, want {new:?}"
                ));
            }
        }
        for (entry, got) in [("resolve", by_resolve), ("resolve_name", by_name)] {
            if got.as_deref() != Ok(new) {
                failures.push(format!("{role} {entry}({old:?}) = {got:?}, want {new:?}"));
            }
        }
        checked += 1;
    }
    assert!(
        checked >= 40,
        "only {checked} former names had their protocol compiled in; the table is stale"
    );
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

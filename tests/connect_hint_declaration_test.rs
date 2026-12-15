//! Every server says how an operator reaches it with a real client, or why nothing can.
//!
//! `ProtocolMetadataV2::connect_hint` is the command the dashboard card, MCP `start_server` /
//! `server_status`, a non-interactive run and `--ready-file` show once a server is running
//! (`netget::protocol::connect_hint`): `redis-cli -h 127.0.0.1 -p 6380`, `curl
//! http://127.0.0.1:8080/`. A wrong command is worse than none — it sends the operator after a
//! fault that is not there — so each was checked against the tool's own `--help` or manual and
//! the server's own routing when it was declared.
//!
//! Four checks, over the registry of this build:
//!
//! 1. every server declares `.connect_hint(…)` or `.no_connect_hint(reason)`, or is in
//!    [`UNDECLARED`] — which may only shrink: an entry that has since declared one fails, so
//!    the list cannot keep a name nobody needs to look at any more;
//! 2. every command is a valid template (`connect_hint::validate`: only `{host}`, `{port}`
//!    and `{addr}`, and it names the port);
//! 3. every "no standard client" reason is a sentence a person can act on;
//! 4. rendering dials loopback for an unspecified bind, brackets an IPv6 host in `{addr}`, and
//!    a server whose command depends on a startup parameter (`tls_enabled`) changes it.
//!
//! Run with:
//!   ./cargo-isolated.sh test --no-default-features --features mcp-stdio \
//!       --test ratchets -- connect_hint_declaration_test::

use netget::protocol::connect_hint::{dial_address, render, validate};
use netget::protocol::metadata::ConnectHint;

/// Servers that declare neither a command nor a reason yet, by `protocol_name()`.
///
/// **This list may only shrink.** It is the work queue the connect hint was introduced with:
/// each of these speaks something a client could reach, but nobody has yet checked which
/// client and what it must say. A new server declares one or the other.
const UNDECLARED: &[&str] = &[
    "9P",
    "A2A",
    "A2S",
    "ACME",
    "ActivityPub",
    "ADB",
    "ADC",
    "ADC Peer",
    "AFP",
    "AMQP",
    "AMQP1",
    "Apache Pulsar",
    "ARP",
    "BACnet/IP",
    "BFD",
    "BGP",
    "Bitcoin P2P",
    "BLUETOOTH_BLE",
    "BLUETOOTH_BLE_BATTERY",
    "BLUETOOTH_BLE_BEACON",
    "BLUETOOTH_BLE_CYCLING",
    "BLUETOOTH_BLE_DATA_STREAM",
    "BLUETOOTH_BLE_ENVIRONMENTAL",
    "BLUETOOTH_BLE_FILE_TRANSFER",
    "BLUETOOTH_BLE_GAMEPAD",
    "BLUETOOTH_BLE_HEART_RATE",
    "BLUETOOTH_BLE_KEYBOARD",
    "BLUETOOTH_BLE_MOUSE",
    "BLUETOOTH_BLE_PRESENTER",
    "BLUETOOTH_BLE_PROXIMITY",
    "BLUETOOTH_BLE_REMOTE",
    "BLUETOOTH_BLE_RUNNING",
    "BLUETOOTH_BLE_THERMOMETER",
    "BLUETOOTH_BLE_WEIGHT_SCALE",
    "BMP",
    "CAN",
    "Cap'n Proto RPC",
    "Cassandra",
    "CDP",
    "Chrome DevTools",
    "ConnectRPC",
    "D-Bus",
    "DAP",
    "DataLink",
    "Db2",
    "DC",
    "devp2p",
    "DHCPv6",
    "DIAMETER",
    "DICOM",
    "DNP3",
    "EAPOL",
    "EPP",
    "EST",
    "EtherCAT",
    "EtherNet/IP",
    "FastCGI",
    "FIX",
    "FluentForward",
    "FUSE",
    "GDB",
    "gNMI",
    "Gnutella",
    "GRE",
    "GTP",
    "Guacamole",
    "H323",
    "H323-Gatekeeper",
    "HL7",
    "HSRP",
    "ICAP",
    "ICMP",
    "IEC 60870-5-104",
    "IGMP",
    "IPFIX",
    "IPSec/IKEv2",
    "iSCSI",
    "ISIS",
    "KAFKA",
    "Kerberos",
    "KNX/IP",
    "libp2p",
    "LLDP",
    "LoRaWAN",
    "LPD",
    "LSP",
    "LwM2M",
    "M-Bus",
    "M3UA",
    "ManageSieve",
    "Maven",
    "MCP",
    "MessagePack-RPC",
    "Milter",
    "Minecraft",
    "MQTT-SN",
    "MSSQL",
    "NAMED_PIPE",
    "NBD",
    "NDP",
    "NetFlowV9",
    "nfc",
    "NFS",
    "NGAP",
    "NIS",
    "NMDC Peer",
    "Nostr",
    "NSQ",
    "NTP",
    "NVMe-TCP",
    "OCPP",
    "OCSP",
    "ONVIF",
    "OPC UA",
    "OpenAPI",
    "OpenFlow",
    "OpenVPN",
    "OSPF",
    "PFCP",
    "PPPoE",
    "PROFINET",
    "PrometheusRemoteWrite",
    "PTY",
    "QUIC",
    "RADIUS",
    "RadSec",
    "Raw IP",
    "RCON",
    "RDAP",
    "Reverse Shell",
    "REXEC",
    "RIP",
    "RLOGIN",
    "RPKI-RTR",
    "RSH",
    "RSS",
    "RTMP",
    "S7comm",
    "SamlIdp",
    "SamlSp",
    "sFlow",
    "SMPP",
    "Snowflake",
    "Socket.IO",
    "SOCKET_FILE",
    "Soulseek",
    "Soulseek Peer",
    "SPICE",
    "SRT",
    "SSH Agent",
    "STDIO",
    "STP",
    "Stratum",
    "Stratum V2",
    "SunRPC",
    "TACACS",
    "Thrift",
    "Time",
    "Tor Relay",
    "Torrent-DHT",
    "Torrent-Peer",
    "Torrent-Tracker",
    "TR-069",
    "TSA",
    "TUN/TAP",
    "TURN",
    "usb-fido2",
    "USB-Keyboard",
    "USB-MassStorage",
    "USB-Mouse",
    "USB-Serial",
    "usb-smartcard",
    "VNC",
    "VRRP",
    "VXLAN",
    "Wake-on-LAN",
    "WAMP",
    "WebRTC",
    "WebRTC Signaling",
    "WebTransport",
    "WireGuard",
    "WS-Discovery",
    "XMPP",
    "Zenoh",
    "ZeroMQ",
    "Zigbee",
    "ZooKeeper",
];

#[test]
fn every_server_declares_a_connect_hint_or_why_it_has_none() {
    let mut missing = Vec::new();
    let mut stale = Vec::new();
    let mut invalid = Vec::new();
    for (_, protocol) in netget::protocol::server_registry::registry().all_protocols() {
        let name = protocol.protocol_name();
        let listed = UNDECLARED.contains(&name);
        match protocol.metadata().connect_hint {
            ConnectHint::Undeclared if !listed => missing.push(name),
            ConnectHint::Undeclared => {}
            ConnectHint::Command(template) => {
                if listed {
                    stale.push(name);
                }
                if let Err(why) = validate(template) {
                    invalid.push(format!("{name}: `{template}`: {why}"));
                }
            }
            ConnectHint::NoStandardClient(reason) => {
                if listed {
                    stale.push(name);
                }
                if reason.trim().len() < 25 || !reason.contains(' ') {
                    invalid.push(format!(
                        "{name}: no_connect_hint({reason:?}) says too little"
                    ));
                }
            }
        }
    }
    assert!(
        missing.is_empty(),
        "These servers declare no connect hint. Add `.connect_hint(\"<client> … {{host}} … \
         {{port}}\")` to metadata() — checked against the client's --help and the server's own \
         routing — or `.no_connect_hint(\"<why no standard client reaches it>\")`:\n  {}",
        missing.join("\n  ")
    );
    assert!(
        stale.is_empty(),
        "These servers now declare a connect hint; remove them from UNDECLARED:\n  {}",
        stale.join("\n  ")
    );
    assert!(invalid.is_empty(), "{}", invalid.join("\n"));
}

#[test]
fn the_undeclared_baseline_has_no_duplicates() {
    let mut seen = std::collections::BTreeSet::new();
    for name in UNDECLARED {
        assert!(seen.insert(name), "{name} is listed twice in UNDECLARED");
    }
}

#[test]
fn rendering_dials_the_address_a_client_on_this_host_uses() {
    let v4: std::net::SocketAddr = "0.0.0.0:6380".parse().unwrap();
    assert_eq!(
        render("redis-cli -h {host} -p {port}", v4),
        "redis-cli -h 127.0.0.1 -p 6380"
    );
    let bound: std::net::SocketAddr = "192.0.2.7:8080".parse().unwrap();
    assert_eq!(
        render("curl http://{addr}/", bound),
        "curl http://192.0.2.7:8080/",
        "an explicit address is dialled as bound"
    );
    let v6: std::net::SocketAddr = "[::]:8080".parse().unwrap();
    assert_eq!(dial_address(v6).to_string(), "[::1]:8080");
    assert_eq!(
        render("curl http://{addr}/ # {host}", v6),
        "curl http://[::1]:8080/ # ::1"
    );
}

/// What `protocol.connect_hint(params)` says for `name` under `params`, after validation.
fn hint_under(name: &str, params: serde_json::Value) -> ConnectHint {
    let protocol = netget::protocol::server_registry::registry()
        .get(name)
        .unwrap_or_else(|| panic!("{name} is not registered"));
    let hint = protocol.connect_hint(Some(&params));
    if let ConnectHint::Command(template) = hint {
        validate(template).unwrap_or_else(|why| panic!("{name} under {params}: {why}"));
    }
    hint
}

#[test]
fn a_command_that_depends_on_a_startup_parameter_follows_it() {
    use serde_json::json;
    let cmd = |name: &str, params| match hint_under(name, params) {
        ConnectHint::Command(template) => Some(template),
        _ => None,
    };
    // Each pair: the parameter off (the metadata's command) and on (another, or none).
    assert_eq!(
        cmd("HTTP", json!({"tls_enabled": false})),
        Some("curl http://{addr}/")
    );
    assert_eq!(
        cmd("HTTP", json!({"tls_enabled": true})),
        Some("curl -k https://{addr}/")
    );
    assert!(cmd("HTTP2", json!({})).is_some());
    assert!(
        matches!(
            hint_under("HTTP2", json!({"tls_enabled": true})),
            ConnectHint::NoStandardClient(_)
        ),
        "h2 over TLS without ALPN has no standard client"
    );
    assert_eq!(cmd("FTP", json!({})), Some("curl ftp://{addr}/"));
    assert_eq!(
        cmd("FTP", json!({"implicit_tls": true})),
        Some("curl -k ftps://{addr}/")
    );
    assert_eq!(
        cmd("FTP", json!({"require_tls": true})),
        Some("curl -k --ssl-reqd ftp://{addr}/")
    );
    assert_eq!(
        cmd("JMAP", json!({})),
        Some("curl -k https://{addr}/jmap/session")
    );
    assert_eq!(
        cmd("JMAP", json!({"tls": false})),
        Some("curl http://{addr}/jmap/session")
    );
    assert!(
        cmd("SMTP", json!({"enable_tls": true})).is_some_and(|c| c.contains("--tls-on-connect"))
    );
    assert!(cmd("NNTP", json!({"use_tls": true})).is_some_and(|c| c.contains("s_client")));
    assert_eq!(
        cmd("POP3", json!({})),
        Some("curl -u alice:secret pop3://{addr}/")
    );
    assert_eq!(
        cmd("POP3", json!({"tls_enabled": true})),
        Some("curl -k -u alice:secret pop3s://{addr}/")
    );
    assert!(cmd("Kubernetes", json!({"tls_enabled": true})).is_some_and(|c| c.contains("https://")));
    // A path the template cannot name gets no command rather than one that 404s.
    assert!(cmd("WebSocket", json!({"path": "/"})).is_some());
    assert!(cmd("WebSocket", json!({"path": "/chat"})).is_none());
    assert!(cmd("GraphQL", json!({"endpoint": "/graphql"})).is_some());
    assert!(cmd("GraphQL", json!({"endpoint": "/api"})).is_none());
    assert!(cmd("Echo", json!({"transport": "both"})).is_some());
    assert!(cmd("Echo", json!({"transport": "udp"})).is_none());
}

#[test]
fn validation_refuses_a_typo_and_a_command_without_the_port() {
    assert!(validate("nc {host} {port}").is_ok());
    assert!(validate("curl http://{addr}/").is_ok());
    assert!(
        validate("curl -d '{\"a\":1}' http://{addr}/").is_ok(),
        "JSON is not a placeholder"
    );
    assert!(validate("nc {hostname} {port}").is_err(), "a typo");
    assert!(validate("redis-cli -h {host}").is_err(), "no port");
    assert!(validate("").is_err());
}

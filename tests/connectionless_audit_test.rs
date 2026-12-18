//! Audit the idle-sweep policy of every registered server that uses UDP sockets.
//!
//! `AppState::cleanup_old_connections` — the 10-second idle sweep ticked by the TUI
//! and the MCP loop — only reaps connection entries for servers whose
//! `ProtocolMetadataV2::connectionless` is set. That is deliberate: UDP/raw servers
//! track one bookkeeping entry per remote address and nothing ever closes them, so
//! the sweep is the only thing standing between an idle UDP server and an
//! ever-growing connection map. (The old behaviour — sweeping *every* server — was
//! the dangerous direction: it evicted live TCP-style connections mid-conversation.)
//!
//! A new UDP protocol that forgets the flag therefore leaks idle entries until its
//! server stops, and nothing at runtime says so. This audit closes that gap the
//! same way `event_action_declarations_test` closes its own: walk the registry and
//! check every registered protocol at build time.
//!
//! The UDP-ness of a protocol is read from its **source on disk**: if any `.rs`
//! file under `src/server/<dir>/` mentions `UdpSocket` (the `tokio::net` one and
//! the `std::net` one both mean datagram handling; `create_reusable_udp_socket`
//! from `socket_helpers` is matched too, in case a protocol adopts the helper
//! without naming the type), the protocol must either declare `.connectionless()`
//! or justify why it owns its connection lifetimes. The registered Rust type
//! determines the source directory, including engines shared by several protocols.
//!
//! Like every registry-walking audit, this covers only the protocols compiled into
//! the current feature set; the `registry-audit` CI job runs the audits at
//! `--all-features` for that reason.

use std::path::{Path, PathBuf};

use netget::llm::actions::protocol_trait::Protocol;
use netget::protocol::server_registry::registry;

/// UDP-using protocols whose connection lifetimes are owned by the server.
/// Each exception explains why the generic idle sweep would be inappropriate.
const CONNECTIONLESS_EXCEPTIONS: &[&str] = &[
    // A transfer: block N+1 only means anything against block N's ACK, and the whole of it is
    // idle while the model is deciding what the next block contains.
    "TFTP",
    // A TLS session carried inside P_CONTROL_V1 packets, then the key-method-2 exchange.
    // Reaping mid-handshake would drop a peer that is behaving correctly.
    "OpenVPN",
    // 802.1X is a session machine — EAP identity, challenge, then the admission decision.
    // The gap between request and response is exactly where the model sits.
    "EAPOL",
    // A BFD session is exactly a connection: discriminators, a state machine, timers, and an
    // entry that lives as long as the session and is closed when it ends (Down and silent for
    // a minute). Each packet is interpreted against the last; a quiet spell is the Detection
    // Time's to judge, never a 10-second sweep's.
    "BFD",
    // A KNXnet/IP tunnel is a connection: CONNECT_REQUEST assigns a channel, every tunnelling
    // request carries a sequence number checked against the last, and the specification's
    // heartbeat (CONNECTIONSTATE_REQUEST) keeps it alive; a tunnel silent for 120 s is dropped
    // by the server itself. A 10-second sweep would cut a tunnel that is behaving correctly.
    "KNX/IP",
    // A PPPoE session is a connection: PADS assigns a session id, LCP, PAP/CHAP and IPCP are
    // each interpreted against the last packet, and the row is closed when the session ends
    // (Terminate, PADT, the automaton giving up, or `idle_timeout_secs`). The UdpSocket is the
    // test transport carrying Ethernet frames; discovery creates no row. A 10-second sweep
    // would cut a session that is waiting on the model to decide its authentication.
    "PPPoE",
    // A LoRaWAN gateway is a session: its PULL_DATA keepalive holds the only downlink path,
    // and the devices behind it have counters and queued downlinks. The server drops a
    // gateway silent for 90 s itself; a 10-second sweep would cut one between keepalives.
    "LoRaWAN",
    // NGAP is SCTP associations; its UdpSocket is the GTP-U user plane, a side channel that
    // registers no connection entries at all (its tunnels live and die with the UE contexts of
    // an association). Sweeping would reap the N2 associations, which are idle by design
    // between UE procedures.
    "NGAP",
    // GELF also serves live TCP sessions, which must survive a slow handler. Its UDP
    // path creates only a temporary entry for one decoded message and explicitly
    // removes it after dispatch on success or error. Chunk reassembly is bounded and
    // expired by its own 1-second timer; no per-remote UDP entries await the idle sweep.
    "GELF",
    // IPFIX creates one temporary row for each decoded message while its common handler
    // runs, then removes that row after success, error or default collection. Reaping a
    // parked manual/model handler would hide a live request. No per-remote rows await
    // the idle sweep; template/session state has a separate owned 1-second expiry timer.
    "IPFIX",
    // sFlow also removes each temporary datagram row when its common handler ends.
    // Reaping it while manual/model work is parked would hide a live request;
    // diagnostic sequence state expires independently on its owned 1-second timer.
    "sFlow",
    // NetFlow v9 owns the same temporary datagram row lifecycle: each common
    // handler removes its row on completion. The idle sweep must leave a parked
    // request visible; its template/session cache expires on a separate owned timer.
    "NetFlow v9",
    // The portmapper serves TCP connections (tracked, and closed when they end) and UDP calls
    // on the same port. A UDP call creates no per-remote row at all — each datagram is one
    // call, answered and forgotten — so the idle sweep has nothing to reap there, and must not
    // reap the TCP rows a slow handler is answering on.
    "SunRPC",
    // ypserv is the same shape as the portmapper whose RPC layer it shares: tracked TCP
    // connections (an ALL can take the whole of an LLM call) and UDP calls that create no row,
    // each answered and forgotten. The sweep has nothing to reap on UDP and must not reap TCP.
    "NIS",
    // SRT is a connection protocol over UDP: a handshake, then ARQ and timestamped delivery
    // owned by srt-tokio. Its row is closed when that connection ends; a quiet publisher
    // between frames is still a live session.
    "SRT",
    // An MQTT-SN client session: CONNECT, registered topic ids, subscriptions and sleep.
    // The row closes on DISCONNECT, a lost keep-alive, or a will; a sleeping client is idle
    // by design and must keep its session.
    "MQTT-SN",
    // An LwM2M registration lives for its declared lifetime and is closed on deregistration or
    // expiry by the server's own timer; reaping it after ten quiet seconds would drop every
    // registered device between updates.
    "LwM2M",
    // The H.323 endpoint is TCP call signalling: one connection per call, closed when the call
    // ends, and a connected call is legitimately silent on it for minutes while the parties
    // talk. Its UdpSocket use is the per-call RTP/RTCP pair (owned by the call and dropped with
    // it), plus the gatekeeper sharing its directory — which does declare .connectionless().
    // A 10-second sweep would evict live calls.
    "H.323",
    // PROFINET's connections are application relationships: a row is added when a Connect is
    // accepted and removed on Release, the watchdog, or an abort — and a device-access AR is
    // legitimately silent between record reads. DCP and the RPC datagrams outside an AR create
    // no row, so the sweep would have nothing of its own to reap and live ARs to lose.
    "PROFINET",
    // EtherCAT's rows are the masters driving the segment: one is added on a master's first
    // frame and the engine closes it after 30 s without one. A master is legitimately quiet for
    // longer than 10 s between configuration steps (and polls nothing while a person answers a
    // parked state change), and what it configured — station addresses, SyncManagers, the AL
    // state — lives in the slave, not in a row the sweep could usefully reap.
    "EtherCAT",
    // An RMCP+ session is a connection: Open Session creates the row, RAKP 1-4 and every
    // command are interpreted against the session's keys and sequence window, and the row is
    // closed by Close Session or by the server's own `session_timeout_secs`. The gap between
    // RAKP 1 and RAKP 2 is exactly where the model decides the session; a 10-second sweep
    // would cut sessions mid-handshake and between a console's commands.
    "IPMI",
    // NTS's UdpSocket is the NTS-protected NTP it negotiates, which creates no rows at all;
    // its rows are NTS-KE sessions over TLS on TCP, each closed when the key establishment
    // ends. Declaring it connectionless would let the sweep reap a TLS session while the model
    // decides whether to accept it.
    "NTS",
    // The shared inetd engine tracks TCP connections until the stream handler ends. Its UDP
    // loop handles each request independently and creates no connection entries.
    "CHARGEN",
    "Daytime",
    "Discard",
    "Echo",
    "QOTD",
    "Time",
    // TCP carries the tracked encapsulation sessions. The UDP socket answers ListIdentity
    // directly and leaves no peer entry for the sweep.
    "EtherNet/IP",
];

/// Find the deepest enclosing source directory for a registered server type.
/// For example, `netget::server::inetd::actions::EchoProtocol` lives in `inetd`,
/// and a USB type in `server::usb::msc::actions` lives in `usb/msc`.
fn source_dir(server_root: &Path, implementation: &str) -> Option<PathBuf> {
    let implementation = implementation.split('<').next()?;
    let (module, _) = implementation
        .strip_prefix("netget::server::")?
        .rsplit_once("::")?;
    let mut dir = server_root.to_path_buf();
    for segment in module.split("::") {
        let child = dir.join(segment);
        if !child.is_dir() {
            break;
        }
        dir = child;
    }
    (dir != server_root).then_some(dir)
}

/// Whether any `.rs` file in `dir` (recursively — `radius` and `syslog` touch
/// their socket from `actions.rs`, the USB family nests submodules) mentions a
/// UDP socket.
fn mentions_udp_socket(dir: &Path) -> bool {
    const MARKERS: [&str; 2] = ["UdpSocket", "create_reusable_udp_socket"];

    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(_) => return false,
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if mentions_udp_socket(&path) {
                return true;
            }
            continue;
        }
        if path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        if let Ok(source) = std::fs::read_to_string(&path) {
            if MARKERS.iter().any(|marker| source.contains(marker)) {
                return true;
            }
        }
    }
    false
}

/// The audit: every registered protocol whose source serves UDP datagrams must
/// declare `.connectionless()`, or the idle sweep never reaps its per-remote
/// entries and an idle server leaks them until it stops.
#[test]
fn every_udp_serving_protocol_declares_connectionless() {
    // Tests run with CWD = the crate root, but don't depend on it.
    let server_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/server");
    assert!(
        server_root.is_dir(),
        "src/server not found at {} — the audit cannot read protocol sources",
        server_root.display()
    );

    let mut findings: Vec<String> = Vec::new();
    let mut udp_checked = 0usize;
    let mut excepted_seen = 0usize;

    let all = registry().all_protocols();
    for (name, protocol) in &all {
        let implementation = protocol.implementation_type_name();
        let dir = source_dir(&server_root, implementation)
            .unwrap_or_else(|| panic!("{name} ({implementation}) has no server source directory"));
        if !mentions_udp_socket(&dir) {
            continue;
        }
        udp_checked += 1;

        if protocol.metadata().connectionless {
            continue;
        }
        if CONNECTIONLESS_EXCEPTIONS.contains(&name.as_str()) {
            excepted_seen += 1;
            continue;
        }
        findings.push(format!(
            "[{}] {} uses a UdpSocket but its metadata() does not declare \
             .connectionless() — the 10s idle sweep will never reap its per-remote \
             connection entries, so an idle server leaks them until it stops. Add \
             .connectionless() to the ProtocolMetadataV2 builder in its actions.rs \
             (or, if the socket is genuinely a side channel of a connection-oriented \
             server, add the protocol to CONNECTIONLESS_EXCEPTIONS with a comment \
             saying why).",
            name,
            dir.strip_prefix(env!("CARGO_MANIFEST_DIR"))
                .unwrap_or(&dir)
                .display(),
        ));
    }

    if excepted_seen > 0 {
        eprintln!(
            "note: {} UDP-using protocol(s) are quarantined in CONNECTIONLESS_EXCEPTIONS",
            excepted_seen
        );
    }
    eprintln!(
        "connectionless audit coverage: {} registered protocol(s) in this build, {} of \
         them UDP-serving and checked. Protocols behind uncompiled features are \
         invisible here — the registry-audit CI job runs this at --all-features.",
        all.len(),
        udp_checked
    );

    assert!(
        findings.is_empty(),
        "{} UDP-serving protocol(s) do not declare .connectionless():\n\n{}",
        findings.len(),
        findings.join("\n\n")
    );
}

/// Exercise the source scan with a pure UDP server and the mixed TCP/UDP servers
/// whose names differ from their source directories.
#[test]
fn the_audit_recognises_udp_in_pure_and_mixed_transports() {
    let server_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/server");
    for (name, expected_dir, connectionless) in [
        ("UDP", "udp", true),
        ("CHARGEN", "inetd", false),
        ("Daytime", "inetd", false),
        ("Discard", "inetd", false),
        ("Echo", "inetd", false),
        ("QOTD", "inetd", false),
        ("Time", "inetd", false),
        ("EtherNet/IP", "ethernet_ip", false),
    ] {
        let protocol = registry().get(name).expect(name);
        let dir = source_dir(&server_root, protocol.implementation_type_name()).expect(name);
        assert_eq!(dir, server_root.join(expected_dir), "{name}");
        assert!(mentions_udp_socket(&dir), "{name} must read as UDP-serving");
        assert_eq!(protocol.metadata().connectionless, connectionless, "{name}");
    }
}

/// The registry sweep is only as wide as the compiled feature set; make an
/// empty registry a failure rather than a vacuous pass, like the other audits.
#[test]
fn the_audit_has_something_to_inspect() {
    assert!(
        !registry().all_protocols().is_empty(),
        "no protocol is registered in this build; the audit above inspected nothing"
    );
}

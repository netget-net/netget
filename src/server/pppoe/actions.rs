//! The PPPoE access concentrator's vocabulary: four decisions the model (or a rule) makes, and
//! two actions an operator can push into a live session.
//!
//! Every action is validated here and handed back to the session as
//! [`ActionResult::Custom`]; no action builds a frame. The session in `mod.rs` owns every
//! identifier, cookie, challenge and magic number, so no answer can produce a frame that does
//! not belong to the exchange it answers. In particular **no action carries an accept for
//! authentication**: `authenticate_peer` names the secret the peer should hold, and NetGet
//! checks the peer's PAP password or CHAP-MD5 response against it itself.

use super::{codec, fsm, link};
use crate::llm::actions::{
    protocol_trait::{ActionResult, Protocol, Server},
    ActionDefinition, Parameter, ParameterDefinition,
};
use crate::protocol::EventType;
use crate::state::app_state::AppState;
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::net::Ipv4Addr;
use std::sync::LazyLock;

#[derive(Default, Clone)]
pub struct PppoeProtocol;

impl PppoeProtocol {
    pub fn new() -> Self {
        Self
    }
}

// ---------------------------------------------------------------------------
// Declarations
// ---------------------------------------------------------------------------

pub(crate) fn param(name: &str, type_hint: &str, description: &str, required: bool) -> Parameter {
    Parameter {
        name: name.to_string(),
        type_hint: type_hint.to_string(),
        description: description.to_string(),
        required,
    }
}

pub(crate) fn action(
    name: &str,
    description: &str,
    parameters: Vec<Parameter>,
    example: Value,
) -> ActionDefinition {
    ActionDefinition {
        name: name.to_string(),
        description: description.to_string(),
        parameters,
        example,
        log_template: Some(crate::protocol::LogTemplate::new().with_info(log_line(name))),
    }
}

/// What the log says when an action runs. `authenticate_peer` names no parameter: its one
/// parameter is a secret.
fn log_line(name: &str) -> &'static str {
    match name {
        "offer_pppoe_service" => "PPPoE PADO offered",
        "ignore_pppoe_discovery" => "PPPoE PADI ignored: {reason}",
        "accept_pppoe_session" => "PPPoE session granted",
        "refuse_pppoe_session" => "PPPoE session refused: {reason}",
        "authenticate_peer" => "PPPoE peer secret supplied for verification",
        "reject_peer" => "PPPoE peer rejected: {message}",
        "assign_ip_address" => "PPPoE IPCP assigns {address}",
        "refuse_ip_address" => "PPPoE IPCP address refused: {reason}",
        "send_lcp_echo_request" => "PPPoE LCP Echo-Request",
        "terminate_pppoe_session" => "PPPoE session terminate: {reason}",
        "choose_access_concentrator" => "PPPoE dial offer {index}",
        "disconnect" => "PPPoE client disconnect",
        _ => "PPPoE action",
    }
}

fn offer_action() -> ActionDefinition {
    action(
        "offer_pppoe_service",
        "Answer the PADI with a PADO: this access concentrator is willing to serve the host. \
         service_names lists the services offered; the one the host asked for must be among \
         them (an empty string offers whatever name the host asks for).",
        vec![
            param(
                "service_names",
                "array",
                "Service-Name strings this access concentrator offers, e.g. [\"internet\"]; \
                 \"\" means any service",
                true,
            ),
            param(
                "ac_name",
                "string",
                "AC-Name to announce (default: the ac_name startup parameter)",
                false,
            ),
        ],
        json!({"type": "offer_pppoe_service", "service_names": ["internet"]}),
    )
}

fn ignore_action() -> ActionDefinition {
    action(
        "ignore_pppoe_discovery",
        "Do not answer this PADI. RFC 2516 says an access concentrator that will not serve a \
         host sends nothing, so nothing is sent.",
        vec![param("reason", "string", "Why, for the log", false)],
        json!({"type": "ignore_pppoe_discovery", "reason": "unknown host"}),
    )
}

fn accept_session_action() -> ActionDefinition {
    action(
        "accept_pppoe_session",
        "Answer the PADR with a PADS that assigns a session: the host may start PPP. It still \
         has to authenticate and be given an address afterwards.",
        vec![],
        json!({"type": "accept_pppoe_session"}),
    )
}

fn refuse_session_action() -> ActionDefinition {
    action(
        "refuse_pppoe_session",
        "Answer the PADR with a PADS carrying a Generic-Error tag and no session.",
        vec![param(
            "reason",
            "string",
            "Text for the Generic-Error tag (default 'session refused')",
            false,
        )],
        json!({"type": "refuse_pppoe_session", "reason": "no service for this host"}),
    )
}

fn authenticate_action() -> ActionDefinition {
    action(
        "authenticate_peer",
        "Name the secret this peer should hold. NetGet compares it with the PAP password or \
         checks the CHAP-MD5 response against it, and sends PAP Authenticate-Ack / CHAP Success \
         only when it matches; otherwise the peer gets Authenticate-Nak / CHAP Failure and the \
         session ends.",
        vec![param(
            "secret",
            "string",
            "The password (PAP) or CHAP secret configured for this peer name",
            true,
        )],
        json!({"type": "authenticate_peer", "secret": "s3cret"}),
    )
}

fn reject_peer_action() -> ActionDefinition {
    action(
        "reject_peer",
        "Refuse this peer: PAP Authenticate-Nak or CHAP Failure, then the session ends.",
        vec![param(
            "message",
            "string",
            "Text for the Nak/Failure message (default 'authentication failed')",
            false,
        )],
        json!({"type": "reject_peer", "message": "account disabled"}),
    )
}

fn assign_address_action() -> ActionDefinition {
    action(
        "assign_ip_address",
        "Give the peer an IPv4 address (and optionally DNS servers) through IPCP. NetGet Naks \
         whatever the peer asked for with these values until it accepts them.",
        vec![
            param(
                "address",
                "string",
                "The peer's IPv4 address, e.g. 10.64.0.2",
                true,
            ),
            param(
                "primary_dns",
                "string",
                "Primary DNS server (RFC 1877)",
                false,
            ),
            param(
                "secondary_dns",
                "string",
                "Secondary DNS server (RFC 1877)",
                false,
            ),
        ],
        json!({"type": "assign_ip_address", "address": "10.64.0.2", "primary_dns": "192.0.2.53"}),
    )
}

fn refuse_address_action() -> ActionDefinition {
    action(
        "refuse_ip_address",
        "Give the peer no address: the session is terminated.",
        vec![param(
            "reason",
            "string",
            "Why, for the log and the Terminate-Request",
            false,
        )],
        json!({"type": "refuse_ip_address", "reason": "pool exhausted"}),
    )
}

pub(crate) fn echo_action() -> ActionDefinition {
    action(
        "send_lcp_echo_request",
        "Send an LCP Echo-Request on an open session (a keepalive). The Echo-Reply is logged.",
        vec![param(
            "data",
            "string",
            "Optional text (UTF-8, at most 64 octets) carried after the magic number",
            false,
        )],
        json!({"type": "send_lcp_echo_request"}),
    )
}

pub(crate) fn terminate_action() -> ActionDefinition {
    action(
        "terminate_pppoe_session",
        "End the session: LCP Terminate-Request, then PADT.",
        vec![param(
            "reason",
            "string",
            "Text carried in the Terminate-Request",
            false,
        )],
        json!({"type": "terminate_pppoe_session", "reason": "administrative"}),
    )
}

pub static PPPOE_PADI_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "pppoe_padi",
        "A host broadcast a PADI looking for an access concentrator. Answer offer_pppoe_service \
         to send a PADO, or ignore_pppoe_discovery to stay silent. No answer is silence.",
        offer_action().example,
    )
    .with_parameters(vec![
        param("source_mac", "string", "The host's MAC address", true),
        param(
            "vlan_id",
            "number",
            "802.1Q VLAN ID the PADI arrived on (absent if untagged)",
            false,
        ),
        param(
            "service_name",
            "string",
            "Service-Name the host asked for; empty means any",
            true,
        ),
        param(
            "host_uniq_present",
            "boolean",
            "Whether the host sent a Host-Uniq tag",
            true,
        ),
        param(
            "relay_session_id_present",
            "boolean",
            "Whether a relay added a Relay-Session-Id",
            true,
        ),
        param(
            "active_sessions",
            "number",
            "Sessions open on this server now",
            true,
        ),
        param("max_sessions", "number", "The session cap", true),
    ])
    .with_actions(vec![offer_action(), ignore_action()])
    .decision_only()
});

pub static PPPOE_PADR_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "pppoe_padr",
        "A host that received this server's PADO asks for a session (PADR). Answer \
         accept_pppoe_session to assign one, or refuse_pppoe_session. No answer refuses with \
         a Generic-Error PADS.",
        accept_session_action().example,
    )
    .with_parameters(vec![
        param("source_mac", "string", "The host's MAC address", true),
        param(
            "vlan_id",
            "number",
            "802.1Q VLAN ID (absent if untagged)",
            false,
        ),
        param(
            "service_name",
            "string",
            "Service-Name the host chose",
            true,
        ),
        param(
            "active_sessions",
            "number",
            "Sessions open on this server now",
            true,
        ),
        param("max_sessions", "number", "The session cap", true),
    ])
    .with_actions(vec![accept_session_action(), refuse_session_action()])
    .decision_only()
});

pub static PPPOE_AUTH_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "pppoe_auth_request",
        "THIS IS AN ADMISSION DECISION. The peer authenticated with PAP or CHAP-MD5 under \
         peer_name. Answer authenticate_peer with the secret that name should hold (NetGet \
         verifies it), or reject_peer. No answer rejects.",
        authenticate_action().example,
    )
    .with_parameters(vec![
        param("source_mac", "string", "The host's MAC address", true),
        param("session_id", "number", "The PPPoE session id", true),
        param("method", "string", "\"pap\" or \"chap\"", true),
        param(
            "peer_name",
            "string",
            "The name the peer authenticated as",
            true,
        ),
    ])
    .with_actions(vec![authenticate_action(), reject_peer_action()])
    .decision_only()
});

pub static PPPOE_IPCP_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "pppoe_ipcp_request",
        "The peer authenticated and IPCP is starting. Answer assign_ip_address with the \
         peer's address and DNS servers, or refuse_ip_address. No answer terminates the \
         session.",
        assign_address_action().example,
    )
    .with_parameters(vec![
        param("source_mac", "string", "The host's MAC address", true),
        param("session_id", "number", "The PPPoE session id", true),
        param(
            "peer_name",
            "string",
            "The authenticated name; empty when auth is none",
            true,
        ),
        param(
            "local_address",
            "string",
            "This server's own IPCP address",
            true,
        ),
    ])
    .with_actions(vec![assign_address_action(), refuse_address_action()])
    .decision_only()
});

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

fn optional_text(action: &Value, key: &str, max: usize) -> Result<Option<String>> {
    match action.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            if s.len() > max {
                bail!("'{key}' is {} octets; at most {max} fit", s.len());
            }
            if crate::utils::sanitize::has_controls(s) {
                bail!("'{key}' must not contain control characters");
            }
            Ok(Some(s.clone()))
        }
        Some(_) => bail!("'{key}' must be a string"),
    }
}

pub(crate) fn unicast_ipv4(action: &Value, key: &str, required: bool) -> Result<Option<Ipv4Addr>> {
    let Some(raw) = action.get(key).filter(|v| !v.is_null()) else {
        if required {
            bail!("'{key}' is required (an IPv4 address such as 10.64.0.2)");
        }
        return Ok(None);
    };
    let text = raw
        .as_str()
        .with_context(|| format!("'{key}' must be a string"))?;
    let address: Ipv4Addr = text
        .parse()
        .with_context(|| format!("'{key}' is not an IPv4 address: {text:?}"))?;
    if address.is_unspecified() || address.is_broadcast() || address.is_multicast() {
        bail!("'{key}' must be a unicast address, not {address}");
    }
    Ok(Some(address))
}

/// Check one action's parameters. The session reads them again from the same JSON.
pub(crate) fn validate(action: &Value) -> Result<&str> {
    let name = action
        .get("type")
        .and_then(Value::as_str)
        .context("Missing 'type' field in action")?;
    match name {
        "offer_pppoe_service" => {
            let names = action
                .get("service_names")
                .and_then(Value::as_array)
                .context("offer_pppoe_service requires 'service_names', an array of strings")?;
            if names.is_empty() {
                bail!("'service_names' must name at least one service (\"\" offers any)");
            }
            for n in names {
                let s = n.as_str().context("every service name must be a string")?;
                if s.len() > 255 || crate::utils::sanitize::has_controls(s) {
                    bail!("service name {s:?} is too long or holds control characters");
                }
            }
            optional_text(action, "ac_name", 255)?;
        }
        "ignore_pppoe_discovery" | "refuse_ip_address" => {
            optional_text(action, "reason", 255)?;
        }
        "refuse_pppoe_session" => {
            optional_text(action, "reason", 255)?;
        }
        "accept_pppoe_session" => {}
        "authenticate_peer" => {
            let secret = action
                .get("secret")
                .and_then(Value::as_str)
                .context("authenticate_peer requires 'secret', a string")?;
            if secret.is_empty() || secret.len() > 255 {
                bail!("'secret' must be 1 to 255 octets");
            }
        }
        "reject_peer" => {
            optional_text(action, "message", codec::MAX_MESSAGE_LEN)?;
        }
        "assign_ip_address" => {
            unicast_ipv4(action, "address", true)?;
            unicast_ipv4(action, "primary_dns", false)?;
            unicast_ipv4(action, "secondary_dns", false)?;
        }
        "send_lcp_echo_request" => {
            optional_text(action, "data", 64)?;
        }
        "terminate_pppoe_session" => {
            optional_text(action, "reason", 255)?;
        }
        other => bail!("Unknown PPPoE action: {other}"),
    }
    Ok(name)
}

// ---------------------------------------------------------------------------
// Protocol / Server
// ---------------------------------------------------------------------------

impl Protocol for PppoeProtocol {
    fn get_async_actions(&self, _state: &AppState) -> Vec<ActionDefinition> {
        Vec::new()
    }

    fn get_sync_actions(&self) -> Vec<ActionDefinition> {
        vec![
            offer_action(),
            ignore_action(),
            accept_session_action(),
            refuse_session_action(),
            authenticate_action(),
            reject_peer_action(),
            assign_address_action(),
            refuse_address_action(),
            echo_action(),
            terminate_action(),
        ]
    }

    fn protocol_name(&self) -> &'static str {
        "PPPoE"
    }

    fn get_event_types(&self) -> Vec<EventType> {
        vec![
            PPPOE_PADI_EVENT.clone(),
            PPPOE_PADR_EVENT.clone(),
            PPPOE_AUTH_EVENT.clone(),
            PPPOE_IPCP_EVENT.clone(),
        ]
    }

    fn stack_name(&self) -> &'static str {
        "ETH>PPPoE>PPP"
    }

    fn keywords(&self) -> Vec<&'static str> {
        vec![
            "pppoe",
            "pppoe server",
            "access concentrator",
            "bras",
            "ppp over ethernet",
        ]
    }

    fn default_binding(&self) -> Option<crate::protocol::BindingDefaults> {
        // `transport: "raw"` uses the interface, `transport: "udp"` the host and port.
        Some(crate::protocol::BindingDefaults {
            mac_address: None,
            interface: None,
            host: Some("127.0.0.1".to_string()),
            port: Some(0),
        })
    }

    fn startup_privilege_requirement(
        &self,
        startup_params: Option<&Value>,
    ) -> crate::protocol::metadata::PrivilegeRequirement {
        crate::llm::actions::protocol_trait::unless_udp_transport(
            self.metadata().privilege_requirement,
            startup_params,
        )
    }

    fn metadata(&self) -> crate::protocol::metadata::ProtocolMetadataV2 {
        use crate::protocol::metadata::{
            BatchingMode, DevelopmentState, HistoryMode, PrivilegeRequirement, ProtocolMetadataV2,
        };
        ProtocolMetadataV2::builder()
            .state(DevelopmentState::Experimental)
            // Layer-2 capture and injection (AF_PACKET / BPF), never a SOCK_RAW.
            .privilege_requirement(PrivilegeRequirement::PacketCapture)
            .answers_on_failure()
            .implementation(
                "Access concentrator (RFC 2516) on a hand-written codec (src/server/pppoe/codec.rs): \
                 PADI/PADO/PADR/PADS/PADT with AC-Name, Service-Name, Host-Uniq and \
                 Relay-Session-Id echoed and an AC-Cookie (MD5 of a per-server key and the host's \
                 MAC) required on PADR; then PPP in Rust — LCP (RFC 1661 automaton with Restart \
                 timer, Max-Configure, Max-Terminate, Max-Failure; MRU 1492, Magic-Number, \
                 Authentication-Protocol; ACCM/ACFC/PFC/FCS-Alternatives rejected per RFC 2516 \
                 §7; Echo-Request/Reply, Terminate, Code-Reject, Protocol-Reject), PAP (RFC \
                 1334), CHAP-MD5 (RFC 1994, challenge generated and response verified by NetGet) \
                 and IPCP with the RFC 1877 DNS options. Session data (IPv4 after IPCP) is \
                 counted and summarised in the log, not routed. Two transports: raw Ethernet \
                 (EtherTypes 0x8863/0x8864) through a packet socket, and a udp test transport \
                 carrying whole Ethernet frames.",
            )
            .llm_control(
                "Four decisions: whether to answer a PADI and with which Service-Names, whether \
                 to grant a session on PADR, the secret a peer name should hold (NetGet checks \
                 PAP/CHAP against it), and the address and DNS servers IPCP hands out. Every \
                 one fails closed. send_lcp_echo_request and terminate_pppoe_session can be \
                 pushed into a live session with send_to_peer.",
            )
            .e2e_testing(
                "tests/server/pppoe: the codec against literal RFC 2516/1661/1334/1994/1332/1877 \
                 frames; the whole PADI → session → PAP/CHAP → IPCP path in-process over the \
                 udp transport with a mocked model, including every fail-closed exit and the \
                 bounds; and real third-party hosts in a container joined to the udp transport \
                 by an Ethernet relay: pppd 2.5 with the Linux kernel PPPoE driver (CHAP) and \
                 pppd over rp-pppoe 4's user-space pppoe (PAP).",
            )
            .notes(
                "Experimental until the real-host evidence has run in CI; the raw transport has \
                 not been run against a real interface. No IPv6CP, CCP, multilink or LCP \
                 renegotiation after authentication beyond restarting the session's phases. \
                 FAILS CLOSED: no answer or an LLM error means no PADO, a Generic-Error (or \
                 AC-System-Error when the backend is overloaded) PADS, PAP Nak / CHAP Failure, \
                 or a terminated session, logged decision=fail_closed_* and never \
                 decision=model_reject.",
            )
            .max_inbound_bytes(codec::MAX_ETHERNET_FRAME)
            .history(HistoryMode::Off)
            .batching(BatchingMode::Unsupported)
            .build()
    }

    fn description(&self) -> &'static str {
        "PPPoE access concentrator (BRAS): PPPoE discovery, LCP, PAP/CHAP and IPCP (RFC 2516)"
    }

    fn example_prompt(&self) -> &'static str {
        "run a PPPoE access concentrator on eth1 offering service 'internet'; admit alice with \
         password s3cret and give her 10.64.0.2 with DNS 192.0.2.53"
    }

    fn group_name(&self) -> &'static str {
        "Network"
    }

    fn get_startup_parameters(&self) -> Vec<ParameterDefinition> {
        fn p(
            name: &str,
            type_hint: &str,
            description: &str,
            example: Value,
            default: Option<Value>,
        ) -> ParameterDefinition {
            ParameterDefinition {
                name: name.to_string(),
                type_hint: type_hint.to_string(),
                description: description.to_string(),
                required: false,
                example,
                default,
            }
        }
        vec![
            p(
                "transport",
                "string",
                "'raw' (default): real PPPoE on the server's interface (needs packet-capture \
                 privilege). 'udp': a test transport carrying one whole Ethernet frame per UDP \
                 datagram on host:port; no PPPoE device speaks it natively",
                json!("raw"),
                Some(json!(link::TRANSPORT_RAW)),
            ),
            p(
                "local_mac",
                "string",
                "This server's MAC address on the udp transport (default: a locally \
                 administered address derived from the server id)",
                json!("02:4e:47:00:00:01"),
                None,
            ),
            p(
                "ac_name",
                "string",
                "AC-Name tag in every PADO and the CHAP name",
                json!("netget"),
                Some(json!(super::DEFAULT_AC_NAME)),
            ),
            p(
                "auth",
                "string",
                "Authentication demanded in LCP, in order of preference: 'chap', 'pap', \
                 'chap,pap' (the second is offered when the peer Naks the first) or 'none'",
                json!("pap"),
                Some(json!(super::DEFAULT_AUTH)),
            ),
            p(
                "local_ip",
                "string",
                "This server's own IPCP address",
                json!("10.64.0.1"),
                Some(json!(super::DEFAULT_LOCAL_IP)),
            ),
            p(
                "max_sessions",
                "number",
                "Sessions open at once; past it PADIs go unanswered and PADRs get an \
                 AC-System-Error PADS",
                json!(16),
                Some(json!(super::MAX_SESSIONS)),
            ),
            p(
                "discovery_per_mac",
                "number",
                "Discovery packets accepted from one MAC address per discovery_window_secs; \
                 the rest are dropped",
                json!(10),
                Some(json!(super::DISCOVERY_PER_MAC)),
            ),
            p(
                "discovery_window_secs",
                "number",
                "The window discovery_per_mac counts over",
                json!(10),
                Some(json!(super::DISCOVERY_WINDOW.as_secs())),
            ),
            p(
                "restart_timer_secs",
                "number",
                "RFC 1661 Restart timer: seconds before a Configure-Request, Terminate-Request \
                 or CHAP Challenge is sent again",
                json!(3),
                Some(json!(fsm::RESTART_TIMER.as_secs())),
            ),
            p(
                "max_configure",
                "number",
                "RFC 1661 Max-Configure: Configure-Requests (and CHAP Challenges) sent before \
                 giving up",
                json!(10),
                Some(json!(fsm::MAX_CONFIGURE)),
            ),
            p(
                "max_terminate",
                "number",
                "RFC 1661 Max-Terminate: Terminate-Requests sent before giving up",
                json!(2),
                Some(json!(fsm::MAX_TERMINATE)),
            ),
            p(
                "max_failure",
                "number",
                "RFC 1661 Max-Failure: Configure-Naks sent before Naks become Rejects",
                json!(5),
                Some(json!(fsm::MAX_FAILURE)),
            ),
            p(
                "auth_timeout_secs",
                "number",
                "Seconds from LCP opening to a completed authentication before the session is \
                 terminated",
                json!(30),
                Some(json!(super::AUTH_TIMEOUT.as_secs())),
            ),
            p(
                "idle_timeout_secs",
                "number",
                "Seconds without a frame from the peer before an open session is terminated",
                json!(300),
                Some(json!(super::IDLE_TIMEOUT.as_secs())),
            ),
        ]
    }

    fn get_startup_examples(&self) -> crate::llm::actions::StartupExamples {
        let llm = json!({
            "type": "open_server",
            "base_stack": "pppoe",
            "interface": "eth1",
            "startup_params": {"transport": "raw", "auth": "chap"},
            "instruction": "Offer service 'internet'. Admit alice with secret s3cret and give \
                            her 10.64.0.2 with DNS 192.0.2.53. Refuse everyone else."
        });
        let script = json!({
            "type": "open_server",
            "base_stack": "pppoe",
            "interface": "eth1",
            "event_handlers": [
                {"event_pattern": "pppoe_padi", "handler": {"type": "static",
                    "actions": [{"type": "offer_pppoe_service", "service_names": ["internet"]}]}},
                {"event_pattern": "pppoe_padr", "handler": {"type": "static",
                    "actions": [{"type": "accept_pppoe_session"}]}},
                {"event_pattern": "pppoe_auth_request", "handler": {"type": "script",
                    "language": "python",
                    "code": "respond([{'type': 'authenticate_peer', 'secret': 's3cret'}] if event['peer_name'] == 'alice' else [{'type': 'reject_peer'}])"}},
                {"event_pattern": "pppoe_ipcp_request", "handler": {"type": "static",
                    "actions": [{"type": "assign_ip_address", "address": "10.64.0.2",
                                 "primary_dns": "192.0.2.53"}]}}
            ]
        });
        let static_mode = json!({
            "type": "open_server",
            "base_stack": "pppoe",
            "interface": "eth1",
            "event_handlers": [
                {"event_pattern": "pppoe_padi", "handler": {"type": "static",
                    "actions": [{"type": "ignore_pppoe_discovery"}]}}
            ]
        });
        crate::llm::actions::StartupExamples::new(llm, script, static_mode)
    }
}

impl Server for PppoeProtocol {
    fn spawn(
        &self,
        ctx: crate::protocol::SpawnContext,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<std::net::SocketAddr>> + Send>>
    {
        Box::pin(super::spawn(ctx))
    }

    /// Validate the action and hand it back to the session, which owns everything a frame
    /// needs. Nothing here builds a frame.
    fn execute_action(&self, action: Value) -> Result<ActionResult> {
        let name = validate(&action)?.to_string();
        Ok(ActionResult::Custom { name, data: action })
    }
}

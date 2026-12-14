//! The PPPoE host's vocabulary: which access concentrator to dial, and what to do with an
//! open session (keepalive, hang up).

use crate::llm::actions::{
    client_trait::{Client, ClientActionResult},
    protocol_trait::Protocol,
    ActionDefinition, ParameterDefinition, StartupExamples,
};
use crate::protocol::{ConnectContext, EventType};
use crate::server::pppoe::actions::{action, echo_action, param, terminate_action};
use crate::server::pppoe::{codec, fsm, link};
use crate::state::app_state::AppState;
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::sync::LazyLock;

#[derive(Default, Clone)]
pub struct PppoeClientProtocol;

impl PppoeClientProtocol {
    pub fn new() -> Self {
        Self
    }
}

fn choose_action() -> ActionDefinition {
    action(
        "choose_access_concentrator",
        "Dial one of the access concentrators that answered: send it a PADR. index is the \
         offer's index in the event; service_name (optional) picks one of the services it \
         offered, default the one this host asked for.",
        vec![
            param(
                "index",
                "number",
                "Index of the offer in the offers list",
                true,
            ),
            param(
                "service_name",
                "string",
                "One of that offer's service_names",
                false,
            ),
        ],
        json!({"type": "choose_access_concentrator", "index": 0}),
    )
}

fn disconnect_action() -> ActionDefinition {
    action(
        "disconnect",
        "Stop: hang up the session if there is one (PADT) and end the client.",
        vec![],
        json!({"type": "disconnect"}),
    )
}

fn session_actions() -> Vec<ActionDefinition> {
    vec![echo_action(), terminate_action(), disconnect_action()]
}

pub static PPPOE_OFFERS_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "pppoe_offers_received",
        "Access concentrators answered this host's PADI with PADOs. Answer \
         choose_access_concentrator with the index of the one to dial, or disconnect. No \
         answer dials nothing and ends the client.",
        choose_action().example,
    )
    .with_parameters(vec![
        param(
            "offers",
            "array",
            "One entry per PADO: {index, ac_name, ac_mac, service_names}",
            true,
        ),
        param(
            "requested_service",
            "string",
            "The Service-Name this host asked for",
            true,
        ),
    ])
    .with_actions(vec![choose_action(), disconnect_action()])
    .decision_only()
});

pub static PPPOE_SESSION_UP_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "pppoe_session_up",
        "The PPPoE session is open: LCP, authentication and IPCP completed. Optionally send an \
         LCP Echo-Request, terminate the session, or answer nothing to keep it up.",
        echo_action().example,
    )
    .with_parameters(vec![
        param(
            "session_id",
            "number",
            "PPPoE session id the access concentrator assigned",
            true,
        ),
        param(
            "ac_mac",
            "string",
            "The access concentrator's MAC address",
            true,
        ),
        param(
            "ac_name",
            "string",
            "The AC-Name the access concentrator announced in its PADO",
            true,
        ),
        param(
            "local_ip",
            "string",
            "The address IPCP gave this host",
            true,
        ),
        param(
            "peer_ip",
            "string",
            "The access concentrator's own address",
            false,
        ),
        param(
            "primary_dns",
            "string",
            "Primary DNS server, if one was given",
            false,
        ),
        param(
            "secondary_dns",
            "string",
            "Secondary DNS server, if one was given",
            false,
        ),
        param("auth", "string", "\"pap\", \"chap\" or \"none\"", true),
    ])
    .with_actions(session_actions())
});

pub static PPPOE_ECHO_REPLY_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "pppoe_echo_reply",
        "The access concentrator answered an LCP Echo-Request. Optionally send another, \
         terminate the session, or answer nothing.",
        terminate_action().example,
    )
    .with_parameters(vec![
        param("session_id", "number", "PPPoE session id", true),
        param("identifier", "number", "The Echo-Reply's identifier", true),
        param(
            "data",
            "string",
            "Text carried after the magic number (lossy UTF-8)",
            false,
        ),
    ])
    .with_actions(session_actions())
});

impl Protocol for PppoeClientProtocol {
    fn protocol_name(&self) -> &'static str {
        "PPPoE"
    }
    fn stack_name(&self) -> &'static str {
        "ETH>PPPoE>PPP"
    }
    fn keywords(&self) -> Vec<&'static str> {
        vec!["pppoe", "pppoe client", "ppp over ethernet", "dsl dialer"]
    }
    fn description(&self) -> &'static str {
        "PPPoE host: discovers access concentrators, dials one, authenticates (PAP/CHAP-MD5) and \
         obtains an address with IPCP (RFC 2516)"
    }
    fn get_async_actions(&self, _: &AppState) -> Vec<ActionDefinition> {
        Vec::new()
    }
    fn get_sync_actions(&self) -> Vec<ActionDefinition> {
        vec![
            choose_action(),
            echo_action(),
            terminate_action(),
            disconnect_action(),
        ]
    }
    fn get_event_types(&self) -> Vec<EventType> {
        vec![
            PPPOE_OFFERS_EVENT.clone(),
            PPPOE_SESSION_UP_EVENT.clone(),
            PPPOE_ECHO_REPLY_EVENT.clone(),
        ]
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
                name: name.into(),
                type_hint: type_hint.into(),
                description: description.into(),
                required: false,
                example,
                default,
            }
        }
        vec![
            p(
                "transport",
                "string",
                "'raw' (default): remote_addr is the Ethernet interface to dial on (needs \
                 packet-capture privilege). 'udp': remote_addr is HOST:PORT of a link carrying \
                 one whole Ethernet frame per UDP datagram (NetGet's PPPoE server's udp \
                 transport, or the test relay)",
                json!("raw"),
                Some(json!(link::TRANSPORT_RAW)),
            ),
            p(
                "local_mac",
                "string",
                "This host's MAC address on the udp transport (default: locally administered, \
                 from the client id)",
                json!("02:48:00:00:00:01"),
                None,
            ),
            p(
                "username",
                "string",
                "PAP Peer-ID / CHAP name",
                json!("alice"),
                None,
            ),
            p(
                "password",
                "string",
                "PAP password / CHAP secret. Without it this host refuses to authenticate",
                json!("s3cret"),
                None,
            ),
            p(
                "service_name",
                "string",
                "Service-Name to ask for in the PADI; empty asks for any",
                json!("internet"),
                Some(json!(super::DEFAULT_SERVICE_NAME)),
            ),
            p(
                "request_dns",
                "boolean",
                "Ask IPCP for primary and secondary DNS servers (RFC 1877)",
                json!(true),
                Some(json!(super::REQUEST_DNS)),
            ),
            p(
                "discovery_attempts",
                "number",
                "PADIs (and PADRs) sent before giving up; the wait doubles each time from \
                 restart_timer_secs",
                json!(4),
                Some(json!(super::DISCOVERY_ATTEMPTS)),
            ),
            p(
                "offer_window_ms",
                "number",
                "After the first PADO, how long to wait for others before choosing",
                json!(1000),
                Some(json!(super::OFFER_WINDOW.as_millis() as u64)),
            ),
            p(
                "restart_timer_secs",
                "number",
                "RFC 1661 Restart timer, and the first discovery wait",
                json!(3),
                Some(json!(fsm::RESTART_TIMER.as_secs())),
            ),
            p(
                "max_configure",
                "number",
                "RFC 1661 Max-Configure (also PAP Authenticate-Requests sent)",
                json!(10),
                Some(json!(fsm::MAX_CONFIGURE)),
            ),
            p(
                "max_terminate",
                "number",
                "RFC 1661 Max-Terminate",
                json!(2),
                Some(json!(fsm::MAX_TERMINATE)),
            ),
            p(
                "max_failure",
                "number",
                "RFC 1661 Max-Failure",
                json!(5),
                Some(json!(fsm::MAX_FAILURE)),
            ),
        ]
    }
    fn metadata(&self) -> crate::protocol::metadata::ProtocolMetadataV2 {
        use crate::protocol::metadata::*;
        ProtocolMetadataV2::builder()
            .state(DevelopmentState::Experimental)
            .privilege_requirement(PrivilegeRequirement::PacketCapture)
            .implementation(
                "RFC 2516 host on the server's codec and RFC 1661 automaton \
                 (src/server/pppoe/): PADI with Host-Uniq and backoff, PADO collection, PADR \
                 echoing AC-Cookie and Relay-Session-Id, PADS, PADT both ways; LCP (MRU 1492, \
                 Magic-Number), PAP and CHAP-MD5 with startup-parameter credentials, IPCP with \
                 the RFC 1877 DNS options; LCP Echo both ways. Session data is not carried.",
            )
            .llm_control(
                "Which access concentrator (and service) to dial, and what to do once the \
                 session is up or an Echo-Reply arrives: keepalive, terminate, disconnect",
            )
            .e2e_testing(
                "tests/client/pppoe: against rp-pppoe 4's pppoe-server with pppd 2.5 in a \
                 container joined by an Ethernet relay (PAP), asserted from pppd's own log; and \
                 in-process against NetGet's own access concentrator",
            )
            .notes(
                "Experimental until the real-server evidence has run in CI; the raw transport \
                 has not been run on a real interface. One session per client. No IPv6CP; \
                 IPv4 packets the access concentrator sends are counted and dropped.",
            )
            .max_inbound_bytes(codec::MAX_ETHERNET_FRAME)
            .history(HistoryMode::Off)
            .batching(BatchingMode::Unsupported)
            .build()
    }
    fn example_prompt(&self) -> &'static str {
        "Dial PPPoE on eth0 as alice with password s3cret, pick the access concentrator named \
         'isp', and hang up once you have an address"
    }
    fn get_startup_examples(&self) -> StartupExamples {
        let llm = json!({"type": "open_client", "protocol": "pppoe", "remote_addr": "eth0",
            "startup_params": {"username": "alice", "password": "s3cret"},
            "instruction": "Dial the access concentrator named isp; once the session is up, send one LCP echo"});
        let mut scripted = llm.clone();
        scripted["event_handlers"] = json!([{"event_pattern": "pppoe_offers_received",
            "handler": {"type": "script", "language": "python",
                "code": "offers = event['offers']\nidx = next((o['index'] for o in offers if o['ac_name'] == 'isp'), None)\nrespond([{'type': 'choose_access_concentrator', 'index': idx}] if idx is not None else [{'type': 'disconnect'}])"}}]);
        let mut static_mode = llm.clone();
        static_mode["event_handlers"] = json!([
            {"event_pattern": "pppoe_offers_received", "handler": {"type": "static",
                "actions": [{"type": "choose_access_concentrator", "index": 0}]}},
            {"event_pattern": "pppoe_session_up", "handler": {"type": "static", "actions": []}}
        ]);
        StartupExamples::new(llm, scripted, static_mode)
    }
    fn group_name(&self) -> &'static str {
        "Network"
    }
}

impl Client for PppoeClientProtocol {
    fn connect(
        &self,
        ctx: ConnectContext,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<std::net::SocketAddr>> + Send>>
    {
        Box::pin(super::connect(ctx))
    }

    fn execute_action(&self, v: Value) -> Result<ClientActionResult> {
        let name = v
            .get("type")
            .and_then(Value::as_str)
            .context("Missing 'type' field in action")?;
        match name {
            "disconnect" => return Ok(ClientActionResult::Disconnect),
            "choose_access_concentrator" => {
                let index = v
                    .get("index")
                    .and_then(Value::as_u64)
                    .context("choose_access_concentrator requires 'index', a number")?;
                if index >= super::MAX_OFFERS as u64 {
                    bail!(
                        "'index' {index} is past the {} offers kept",
                        super::MAX_OFFERS
                    );
                }
                if let Some(s) = v.get("service_name").filter(|s| !s.is_null()) {
                    let s = s.as_str().context("'service_name' must be a string")?;
                    if s.len() > 255 || crate::utils::sanitize::has_controls(s) {
                        bail!("'service_name' is too long or holds control characters");
                    }
                }
            }
            "send_lcp_echo_request" | "terminate_pppoe_session" => {
                crate::server::pppoe::actions::validate(&v)?;
            }
            other => bail!("Unknown PPPoE client action: {other}"),
        }
        Ok(ClientActionResult::Custom {
            name: name.to_string(),
            data: v,
        })
    }
}

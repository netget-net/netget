use crate::llm::actions::{
    protocol_trait::{ActionResult, Protocol, Server},
    ActionDefinition, Parameter, ParameterDefinition,
};
use crate::protocol::log_template::LogTemplate;
use crate::protocol::{EventType, SpawnContext};
use crate::server::ntp::actions::NtpProtocol;
use crate::server::ntp::actions::{ignore_request_action, send_ntp_time_response_action};
use crate::state::app_state::AppState;
use anyhow::{bail, ensure, Context, Result};
use serde_json::{json, Value};
use std::sync::LazyLock;

#[derive(Default)]
pub struct NtsProtocol;
impl NtsProtocol {
    pub fn new() -> Self {
        Self
    }
}

pub fn parameter(name: &str, kind: &str, description: &str, required: bool) -> Parameter {
    Parameter {
        name: name.into(),
        type_hint: kind.into(),
        description: description.into(),
        required,
    }
}

pub fn ke_accept_action() -> ActionDefinition {
    ActionDefinition {
        name: "nts_ke_accept".into(),
        description: "Complete key establishment: hand the client cookies for NTS-protected NTP on this server's NTP port".into(),
        parameters: vec![
            parameter("cookies", "number", "How many cookies to issue, 1-8. Default 8", false),
            parameter("ntp_server", "string", "Host name or address the client should send NTP to instead of this server (NTPv4 Server Negotiation). Default: this server", false),
            parameter("ntp_port", "number", "UDP port the client should send NTP to instead of this server's (NTPv4 Port Negotiation). Default: this server's NTP port", false),
        ],
        example: json!({"type":"nts_ke_accept","cookies":8}),
        log_template: Some(LogTemplate::new().with_info("-> NTS-KE accepted")),
    }
}

pub fn ke_reject_action() -> ActionDefinition {
    ActionDefinition {
        name: "nts_ke_reject".into(),
        description: "Refuse key establishment with an NTS-KE Error record".into(),
        parameters: vec![parameter(
            "error",
            "string",
            "bad_request (the default) or internal_server_error",
            false,
        )],
        example: json!({"type":"nts_ke_reject","error":"bad_request"}),
        log_template: Some(LogTemplate::new().with_info("-> NTS-KE refused: {error}")),
    }
}

pub fn nak_action() -> ActionDefinition {
    ActionDefinition {
        name: "nts_nak".into(),
        description: "Answer with an NTS NAK (Kiss-o'-Death NTSN): the client discards its cookies and runs key establishment again".into(),
        parameters: vec![],
        example: json!({"type":"nts_nak"}),
        log_template: Some(LogTemplate::new().with_info("-> NTS NAK")),
    }
}

pub static KE_REQUEST_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "nts_ke_request",
        "A client finished the TLS handshake on the NTS-KE port and asks for NTS keys and cookies for NTPv4 with AEAD_AES_SIV_CMAC_256.",
        json!({"type":"nts_ke_accept","cookies":8}),
    )
    .with_parameters(vec![
        parameter("next_protocols", "array", "Protocol ids the client offered (0 is NTPv4)", true),
        parameter("aead_algorithms", "array", "AEAD algorithm ids the client offered (15 is AEAD_AES_SIV_CMAC_256, the one this server speaks)", true),
        parameter("server_name", "string", "The TLS server name the client asked for, when it sent one", false),
    ])
    .with_actions(vec![ke_accept_action(), ke_reject_action()])
});

pub static NTP_REQUEST_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "nts_ntp_request",
        "An NTS-authenticated NTP time request: its cookie opened and its authenticator verified. Answer with the time (the reply is authenticated and carries fresh cookies), an NTS NAK, or nothing.",
        json!({"type":"send_ntp_time_response","stratum":2}),
    )
    .with_parameters(vec![
        parameter("current_time", "number", "The server's current time as a Unix timestamp", true),
        parameter("client_transmit_timestamp", "number", "The client's raw 64-bit NTP transmit timestamp; copied into the reply for you", true),
        parameter("client_version", "number", "NTP version of the request (4)", true),
        parameter("cookies_requested", "number", "Fresh cookies the reply will carry (one plus each placeholder)", true),
    ])
    .with_actions(vec![
        send_ntp_time_response_action(),
        nak_action(),
        ignore_request_action(),
    ])
});

/// The cookie count and negotiation records an `nts_ke_accept` asks for.
pub fn ke_accept(v: &Value) -> Result<(usize, Option<String>, Option<u16>)> {
    let cookies = match &v["cookies"] {
        Value::Null => super::codec::MAX_COOKIES,
        c => c
            .as_u64()
            .filter(|c| (1..=super::codec::MAX_COOKIES as u64).contains(c))
            .context("cookies must be 1-8")? as usize,
    };
    let server = match &v["ntp_server"] {
        Value::Null => None,
        s => {
            let s = s.as_str().context("ntp_server must be a string")?;
            ensure!(
                !s.is_empty() && s.len() <= 255 && s.bytes().all(|b| b.is_ascii_graphic()),
                "ntp_server must be a host name or address"
            );
            Some(s.to_string())
        }
    };
    let port = match &v["ntp_port"] {
        Value::Null => None,
        p => Some(
            p.as_u64()
                .filter(|p| (1..=65535).contains(p))
                .context("ntp_port must be 1-65535")? as u16,
        ),
    };
    Ok((cookies, server, port))
}

pub fn ke_error_code(v: &Value) -> Result<u16> {
    Ok(match v["error"].as_str().unwrap_or("bad_request") {
        "bad_request" => super::codec::ke_error::BAD_REQUEST,
        "internal_server_error" => super::codec::ke_error::INTERNAL_SERVER_ERROR,
        other => bail!("error must be bad_request or internal_server_error, not {other}"),
    })
}

impl Protocol for NtsProtocol {
    fn protocol_name(&self) -> &'static str {
        "NTS"
    }
    fn stack_name(&self) -> &'static str {
        "ETH>IP>TCP>TLS>NTS-KE"
    }
    fn description(&self) -> &'static str {
        "Network Time Security server (RFC 8915): NTS-KE over TLS 1.3 and the NTS-authenticated NTP it negotiates"
    }
    fn keywords(&self) -> Vec<&'static str> {
        vec![
            "nts",
            "nts-ke",
            "network time security",
            "secure ntp",
            "authenticated ntp",
        ]
    }
    fn get_async_actions(&self, _: &AppState) -> Vec<ActionDefinition> {
        vec![]
    }
    fn get_sync_actions(&self) -> Vec<ActionDefinition> {
        vec![
            ke_accept_action(),
            ke_reject_action(),
            send_ntp_time_response_action(),
            nak_action(),
            ignore_request_action(),
        ]
    }
    fn get_event_types(&self) -> Vec<EventType> {
        vec![KE_REQUEST_EVENT.clone(), NTP_REQUEST_EVENT.clone()]
    }
    fn get_startup_parameters(&self) -> Vec<ParameterDefinition> {
        vec![
            ParameterDefinition {
                name: "ntp_port".into(),
                type_hint: "number".into(),
                description: "UDP port of the NTS-protected NTP service; clients learn it from NTS-KE. Default: the same number as the NTS-KE port (an OS-assigned one if that is taken); 123 needs privilege".into(),
                required: false,
                example: json!(123),
                default: None,
            },
            ParameterDefinition {
                name: "cert_path".into(),
                type_hint: "string".into(),
                description: "TLS certificate (PEM) for NTS-KE. Default: a self-signed certificate for localhost".into(),
                required: false,
                example: json!("/etc/nts/cert.pem"),
                default: None,
            },
            ParameterDefinition {
                name: "key_path".into(),
                type_hint: "string".into(),
                description: "TLS private key (PEM) for cert_path".into(),
                required: false,
                example: json!("/etc/nts/key.pem"),
                default: None,
            },
            ParameterDefinition {
                name: "handshake_timeout_secs".into(),
                type_hint: "number".into(),
                description: "Seconds an NTS-KE client has for the TLS handshake and its request (1..=300)".into(),
                required: false,
                example: json!(10),
                default: Some(json!(super::KE_TIMEOUT.as_secs())),
            },
        ]
    }
    fn metadata(&self) -> crate::protocol::metadata::ProtocolMetadataV2 {
        use crate::protocol::metadata::*;
        ProtocolMetadataV2::builder()
            .state(DevelopmentState::Beta)
            .privilege_requirement(PrivilegeRequirement::None)
            .well_known_port(4460)
            .no_connect_hint("chrony, the standard NTS client, must trust the server's certificate, and by default this server makes a fresh self-signed one nobody holds: start it with cert_path and key_path for a certificate naming the address chrony dials, then give chronyd -Q the directives 'server <host> nts ntsport <port>' and 'ntstrustedcerts <cert_path>', as tests/server/nts/real_client_test.rs does")
            // NTS-KE refusals are Error records; a failed time decision is an authenticated
            // Kiss-o'-Death (RATE when overloaded, INIT otherwise).
            .answers_on_failure()
            .max_inbound_bytes(super::codec::MAX_NTP_DATAGRAM)
            .implementation("NTS-KE over tokio-rustls (TLS 1.3, ALPN ntske/1, keys from the TLS exporter) and NTS-protected NTPv4 over Tokio UDP, hand-written: KE records with NTPv4 server and port negotiation, AEAD_AES_SIV_CMAC_256 (RFC 5297) over the lorawan module's AES-CMAC, server-sealed cookies, unique identifier, cookie placeholders, authenticated replies and NTS NAK. The NTP header is built by the ntp protocol's own send_ntp_time_response")
            .llm_control("Whether each key establishment is accepted (and how many cookies, which NTP server and port it names) and what time each authenticated request is told, or whether it is refused")
            .e2e_testing("tests/server/nts: a hand-driven NTS client for KE, cookies, authentication, NAK and the bounds, with a mocked model; chrony (GnuTLS, its own NTS code) as the independent real client completing KE and an authenticated time exchange")
            .notes("Only NTPv4 and AEAD_AES_SIV_CMAC_256 (the mandatory pair). Cookies are sealed under a key made when the server starts, so they do not survive a restart (clients get an NTS NAK and run KE again). No key rotation, no NTS-KE Warning records, no server-to-server (symmetric) mode. An undecryptable cookie is answered NTS NAK; a bad authenticator is dropped.")
            .request_only("NTS-KE and NTP both answer requests; the server never speaks first")
            .history(HistoryMode::Off)
            .batching(BatchingMode::Unsupported)
            .build()
    }
    fn example_prompt(&self) -> &'static str {
        "NTS server on port 4460 that tells authenticated clients the correct time"
    }
    fn get_startup_examples(&self) -> crate::llm::actions::StartupExamples {
        let llm = json!({"type":"open_server","base_stack":"nts","port":4460,"instruction":"Accept every key establishment and answer the correct time as stratum 2"});
        let mut static_example = llm.clone();
        static_example["event_handlers"] = json!([
            {"event_pattern":"nts_ke_request","handler":{"type":"static","actions":[{"type":"nts_ke_accept"}]}},
            {"event_pattern":"nts_ntp_request","handler":{"type":"static","actions":[{"type":"send_ntp_time_response","stratum":2,"reference_id":"LOCL"}]}}
        ]);
        let mut scripted = static_example.clone();
        scripted["event_handlers"][1]["handler"] = json!({"type":"script","language":"python","code":"import json\nprint(json.dumps({'actions':[{'type':'send_ntp_time_response','stratum':1,'reference_id':'GPS'}]}))"});
        crate::llm::actions::StartupExamples::new(llm, scripted, static_example)
    }
    fn group_name(&self) -> &'static str {
        "Core"
    }
}

impl Server for NtsProtocol {
    fn spawn(
        &self,
        ctx: SpawnContext,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<std::net::SocketAddr>> + Send>>
    {
        Box::pin(super::spawn(ctx))
    }
    fn execute_action(&self, v: Value) -> Result<ActionResult> {
        let name = v["type"].as_str().unwrap_or_default().to_string();
        match name.as_str() {
            "nts_ke_accept" => {
                ke_accept(&v)?;
            }
            "nts_ke_reject" => {
                ke_error_code(&v)?;
            }
            "send_ntp_time_response" => {
                // The header is the ntp protocol's; checking it builds it.
                NtpProtocol::for_request(None, 4).execute_action(v.clone())?;
            }
            "nts_nak" | "ignore_request" => {}
            _ => bail!("Unknown NTS action"),
        }
        Ok(ActionResult::Custom { name, data: v })
    }
}

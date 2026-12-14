use crate::llm::actions::{
    client_trait::{Client, ClientActionResult},
    protocol_trait::Protocol,
    ActionDefinition, Parameter, ParameterDefinition,
};
use crate::protocol::log_template::LogTemplate;
use crate::protocol::{ConnectContext, EventType};
use crate::utils::pki;
use anyhow::{bail, ensure, Context, Result};
use serde_json::{json, Value};
use std::sync::LazyLock;

#[derive(Default)]
pub struct OcspClientProtocol;
impl OcspClientProtocol {
    pub fn new() -> Self {
        Self
    }
}

fn parameter(name: &str, kind: &str, description: &str, required: bool) -> Parameter {
    Parameter {
        name: name.into(),
        type_hint: kind.into(),
        description: description.into(),
        required,
    }
}

fn action(
    name: &str,
    description: &str,
    parameters: Vec<Parameter>,
    example: Value,
) -> ActionDefinition {
    ActionDefinition {
        name: name.into(),
        description: description.into(),
        parameters,
        example,
        log_template: Some(LogTemplate::new().with_info(format!("-> OCSP {name}"))),
    }
}

fn query() -> ActionDefinition {
    action(
        "ocsp_query",
        "Ask the responder for the status of one or more certificates of this client's issuer. NetGet builds the request, sends it and checks the response's signature, nonce and validity window.",
        vec![
            parameter("serials", "array", "Certificate serial numbers as hex strings, e.g. [\"1000\", \"0a1b2c\"]", false),
            parameter("cert_path", "string", "PEM file of a certificate to ask about (its serial number is read from it); an alternative to serials", false),
            parameter("nonce", "boolean", "Send a fresh nonce and check that the response echoes it (default true)", false),
            parameter("method", "string", "POST (default) or GET", false),
            parameter("hash_algorithm", "string", "Hash for the issuer name and key in the request: sha1 (default, what every responder accepts) or sha256", false),
            parameter("issuer_name_hash", "string", "Hex hash of the issuer's name; only when the client was started without issuer_cert_path", false),
            parameter("issuer_key_hash", "string", "Hex hash of the issuer's public key; only when the client was started without issuer_cert_path", false),
        ],
        json!({"type": "ocsp_query", "serials": ["1000"]}),
    )
}

fn disconnect() -> ActionDefinition {
    action(
        "disconnect",
        "Stop this client",
        vec![],
        json!({"type": "disconnect"}),
    )
}

fn actions() -> Vec<ActionDefinition> {
    vec![query(), disconnect()]
}

pub static CONNECTED_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "ocsp_connected",
        "The client is ready to query the responder (nothing has been sent yet)",
        query().example.clone(),
    )
    .with_parameters(vec![
        parameter("responder", "string", "The responder URL", true),
        parameter(
            "issuer",
            "string",
            "Subject of the issuer certificate responses are checked against, when the client has one",
            false,
        ),
    ])
    .with_actions(actions())
});

pub static RESPONSE_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "ocsp_response",
        "The responder's answer to the last query, or that none arrived",
        disconnect().example.clone(),
    )
    .with_parameters(vec![
        parameter("response_status", "string", "successful, malformed_request, internal_error, try_later, sig_required, unauthorized, or no_response when the responder could not be reached or its answer could not be read", true),
        parameter("responses", "array", "When successful: [{serial, status (good, revoked or unknown), revocation_time, revocation_reason, this_update, next_update, current (now is inside this_update..next_update), asked (the response is for a certificate this query named)}]", false),
        parameter("produced_at", "string", "When the responder signed the response (RFC 3339)", false),
        parameter("signature", "string", "valid (signed by the issuer or by a responder the issuer certified for OCSP signing), untrusted (signed by neither: do not rely on the statuses) or unverified (the client has no issuer_cert_path)", false),
        parameter("signed_by", "string", "issuer or delegated_responder, when the signature is valid", false),
        parameter("nonce", "string", "matched, missing (the responder did not echo it: the response may be a replay), mismatch or not_sent", false),
        parameter("error", "string", "Why there was no response, when response_status is no_response", false),
    ])
    .with_actions(actions())
});

impl Protocol for OcspClientProtocol {
    fn protocol_name(&self) -> &'static str {
        "OCSP"
    }
    fn stack_name(&self) -> &'static str {
        "ETH>IP>TCP>HTTP>OCSP"
    }
    fn keywords(&self) -> Vec<&'static str> {
        vec!["ocsp", "rfc 6960", "certificate status", "revocation"]
    }
    fn description(&self) -> &'static str {
        "OCSP (RFC 6960) client: asks a responder whether certificates are good, revoked or unknown and verifies the signed response"
    }
    fn get_async_actions(&self, _: &crate::state::app_state::AppState) -> Vec<ActionDefinition> {
        actions()
    }
    fn get_sync_actions(&self) -> Vec<ActionDefinition> {
        vec![]
    }
    fn get_event_types(&self) -> Vec<EventType> {
        vec![CONNECTED_EVENT.clone(), RESPONSE_EVENT.clone()]
    }
    fn get_startup_parameters(&self) -> Vec<ParameterDefinition> {
        let p =
            |name: &str, kind: &str, description: &str, example: Value, default: Option<Value>| {
                ParameterDefinition {
                    name: name.into(),
                    type_hint: kind.into(),
                    description: description.into(),
                    required: false,
                    example,
                    default,
                }
            };
        vec![
            p("issuer_cert_path", "string", "PEM certificate of the CA whose certificates are asked about: the request's issuer hashes are computed from it and each response's signature is checked against it. Without it every query must carry the hashes and responses are reported unverified.", json!("/etc/ssl/example-ca.pem"), None),
            p("scheme", "string", "http (default) or https", json!("http"), Some(json!(super::DEFAULT_SCHEME))),
            p("path", "string", "Path of the responder on the server", json!("/ocsp"), Some(json!(super::DEFAULT_PATH))),
            p("ca_file", "string", "PEM certificate(s) to trust for an https responder, in addition to the system roots", json!("/etc/ssl/tls-root.pem"), None),
        ]
    }
    fn metadata(&self) -> crate::protocol::metadata::ProtocolMetadataV2 {
        use crate::protocol::metadata::*;
        ProtocolMetadataV2::builder()
            .state(DevelopmentState::Experimental)
            .privilege_requirement(PrivilegeRequirement::None)
            .implementation("reqwest; RFC 6960 OCSPRequest (POST or GET, fresh nonce) and BasicOCSPResponse through RustCrypto x509-ocsp/der; the signature verified with ring against the issuer or a responder certificate the issuer issued with the OCSPSigning usage")
            .llm_control("Which serial numbers to ask about, and what to do with each status")
            .e2e_testing("tests/client/ocsp: OpenSSL's `openssl ocsp -port` responder (independent) with an index of good and revoked certificates and a delegated responder certificate; statuses, signature, nonce and a model-driven follow-up query counted in the responder's own log")
            .notes("The responder certificate's own validity period and revocation are not checked. Requests are unsigned. One issuer per client.")
            .max_inbound_bytes(super::MAX_RESPONSE)
            .history(HistoryMode::Last(SESSION_HISTORY_ENTRIES))
            .batching(BatchingMode::Unsupported)
            .build()
    }
    fn example_prompt(&self) -> &'static str {
        "Ask the OCSP responder at localhost:2560 whether certificate 1000 issued by /etc/ssl/example-ca.pem is revoked"
    }
    fn get_startup_examples(&self) -> crate::llm::actions::StartupExamples {
        let llm = json!({"type":"open_client","protocol":"ocsp","remote_addr":"localhost:2560","instruction":"Ask about serial 1000 and tell me whether it is revoked","startup_params":{"issuer_cert_path":"/etc/ssl/example-ca.pem"}});
        let mut static_example = llm.clone();
        static_example["event_handlers"] = json!([
            {"event_pattern":"ocsp_connected","handler":{"type":"static","actions":[query().example]}},
            {"event_pattern":"ocsp_response","handler":{"type":"static","actions":[]}}
        ]);
        let mut scripted = static_example.clone();
        scripted["event_handlers"][1]["handler"] = json!({"type":"script","language":"python","code":"import json,sys\nd=json.load(sys.stdin)['event']\nretry=d['response_status']=='try_later'\nprint(json.dumps({'actions':[{'type':'ocsp_query','serials':['1000']}] if retry else []}))"});
        crate::llm::actions::StartupExamples::new(llm, scripted, static_example)
    }
    fn group_name(&self) -> &'static str {
        "Security"
    }
}

impl Client for OcspClientProtocol {
    fn connect(
        &self,
        ctx: ConnectContext,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<std::net::SocketAddr>> + Send>>
    {
        Box::pin(super::connect(ctx))
    }
    fn execute_action(&self, v: Value) -> Result<ClientActionResult> {
        ensure!(
            crate::utils::json_budget::within_budget(&v, 16 * 1024, 200, 4),
            "action exceeds the OCSP bounds"
        );
        match v["type"].as_str() {
            Some("ocsp_query") => {
                let serials = match v.get("serials").filter(|s| !s.is_null()) {
                    None => 0,
                    Some(list) => {
                        let list = list.as_array().context("serials is an array")?;
                        for s in list {
                            pki::parse_serial(s.as_str().context("serials are hex strings")?)?;
                        }
                        list.len()
                    }
                };
                let cert = match v.get("cert_path").filter(|c| !c.is_null()) {
                    None => 0,
                    Some(c) => {
                        ensure!(
                            c.as_str().is_some_and(|c| !c.is_empty()
                                && c.len() <= 1024
                                && !crate::utils::sanitize::has_controls(c)),
                            "cert_path is a path"
                        );
                        1
                    }
                };
                ensure!(
                    (1..=super::MAX_SERIALS).contains(&(serials + cert)),
                    "a query names 1 to {} certificates (serials and/or cert_path)",
                    super::MAX_SERIALS
                );
                if let Some(n) = v.get("nonce").filter(|n| !n.is_null()) {
                    ensure!(n.is_boolean(), "nonce is true or false");
                }
                if let Some(m) = v.get("method").filter(|m| !m.is_null()) {
                    ensure!(
                        matches!(m.as_str(), Some("POST" | "GET")),
                        "method is POST or GET"
                    );
                }
                if let Some(h) = v.get("hash_algorithm").filter(|h| !h.is_null()) {
                    ensure!(
                        matches!(h.as_str(), Some("sha1" | "sha256")),
                        "hash_algorithm is sha1 or sha256"
                    );
                }
                for key in ["issuer_name_hash", "issuer_key_hash"] {
                    if let Some(h) = v.get(key).filter(|h| !h.is_null()) {
                        ensure!(
                            h.as_str().is_some_and(|h| matches!(h.len(), 40 | 64)
                                && h.bytes().all(|b| b.is_ascii_hexdigit())),
                            "{key} is a hex SHA-1 or SHA-256 hash"
                        );
                    }
                }
            }
            Some("disconnect") => return Ok(ClientActionResult::Disconnect),
            _ => bail!("Unknown OCSP client action"),
        }
        Ok(ClientActionResult::Custom {
            name: v["type"].as_str().unwrap_or_default().into(),
            data: v,
        })
    }
}

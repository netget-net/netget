use crate::llm::actions::{
    client_trait::{Client, ClientActionResult},
    protocol_trait::Protocol,
    ActionDefinition, Parameter, ParameterDefinition,
};
use crate::protocol::log_template::LogTemplate;
use crate::protocol::{ConnectContext, EventType};
use anyhow::{bail, ensure, Result};
use serde_json::{json, Value};
use std::sync::LazyLock;

#[derive(Default)]
pub struct TsaClientProtocol;
impl TsaClientProtocol {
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
        log_template: Some(LogTemplate::new().with_info(format!("-> TSA {name}"))),
    }
}

fn timestamp() -> ActionDefinition {
    action(
        "tsa_timestamp",
        "Ask the authority for a time-stamp token over one digest. Give exactly one of digest, text or file_path; NetGet builds the request, sends it and checks the token's signature, digest and nonce.",
        vec![
            parameter("digest", "string", "The digest to time-stamp, as hex, already computed with hash_algorithm", false),
            parameter("text", "string", "UTF-8 text to hash and time-stamp", false),
            parameter("file_path", "string", "A file to hash and time-stamp (only its digest leaves this machine)", false),
            parameter("hash_algorithm", "string", "sha256 (default), sha384, sha512 or sha1", false),
            parameter("nonce", "boolean", "Send a fresh nonce and check that the token carries it (default true)", false),
            parameter("cert_req", "boolean", "Ask for the TSA certificate inside the token (default true); without it the signature can only be checked against trust_cert_path when that is the TSA's own certificate", false),
            parameter("policy", "string", "Dotted object identifier of the policy to ask for; the TSA's default when omitted", false),
            parameter("response_path", "string", "Path to write the TSA's DER response to when a token was granted (what `openssl ts -verify -in` reads); an existing file is never overwritten", false),
        ],
        json!({"type": "tsa_timestamp", "text": "the quick brown fox"}),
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
    vec![timestamp(), disconnect()]
}

pub static CONNECTED_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "tsa_connected",
        "The client is ready to request time-stamps (nothing has been sent yet)",
        timestamp().example.clone(),
    )
    .with_parameters(vec![
        parameter("tsa", "string", "The authority's URL", true),
        parameter(
            "trusted",
            "string",
            "Subject of the certificate tokens are checked against, when the client has one",
            false,
        ),
    ])
    .with_actions(actions())
});

pub static RESPONSE_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "tsa_response",
        "The authority's answer to the last request, or that none arrived",
        disconnect().example.clone(),
    )
    .with_parameters(vec![
        parameter("status", "string", "granted, granted_with_mods, rejection, waiting, revocation_warning, revocation_notification, or no_response when the authority could not be reached or its answer could not be read", true),
        parameter("failures", "array", "PKIFailureInfo names on a rejection, e.g. [\"bad_alg\"]", false),
        parameter("status_text", "string", "The authority's free-text reason, when it gave one", false),
        parameter("time", "string", "The time the token asserts (RFC 3339)", false),
        parameter("serial", "string", "The token's serial number, hex", false),
        parameter("policy", "string", "The policy the token was issued under (dotted object identifier)", false),
        parameter("hash_algorithm", "string", "The digest algorithm the token names", false),
        parameter("imprint_matches", "boolean", "Whether the token is over the digest this client sent", false),
        parameter("nonce", "string", "matched, missing, mismatch or not_sent", false),
        parameter("signature", "string", "valid (the token's signature holds and its signer is the trusted certificate or one it issued, with the timeStamping usage), untrusted (the signature holds but the signer is not traced to a trusted certificate) or invalid", false),
        parameter("tsa", "string", "Subject of the certificate that signed the token", false),
        parameter("accuracy_secs", "number", "The accuracy the token states, in seconds", false),
        parameter("certificates", "number", "How many certificates the token carries", false),
        parameter("response_path", "string", "Where the response was written, when the action asked for it", false),
        parameter("error", "string", "Why there was no response, when status is no_response", false),
    ])
    .with_actions(actions())
});

impl Protocol for TsaClientProtocol {
    fn protocol_name(&self) -> &'static str {
        "TSA"
    }
    fn stack_name(&self) -> &'static str {
        "ETH>IP>TCP>HTTP>TSA"
    }
    fn keywords(&self) -> Vec<&'static str> {
        vec![
            "tsa",
            "tsp",
            "rfc 3161",
            "timestamp",
            "trusted timestamping",
        ]
    }
    fn description(&self) -> &'static str {
        "Time-stamp (RFC 3161) client: requests a signed time-stamp token over a digest and verifies it"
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
            p("trust_cert_path", "string", "PEM certificate each token's signer is checked against: the TSA's own certificate, or the CA that issued it. Without it a token whose signature holds is reported untrusted.", json!("/etc/ssl/example-ca.pem"), None),
            p("scheme", "string", "http (default) or https", json!("http"), Some(json!(super::DEFAULT_SCHEME))),
            p("path", "string", "Path of the time-stamping service on the server", json!("/tsr"), Some(json!(super::DEFAULT_PATH))),
            p("ca_file", "string", "PEM certificate(s) to trust for an https authority, in addition to the system roots", json!("/etc/ssl/tls-root.pem"), None),
        ]
    }
    fn metadata(&self) -> crate::protocol::metadata::ProtocolMetadataV2 {
        use crate::protocol::metadata::*;
        ProtocolMetadataV2::builder()
            .state(DevelopmentState::Experimental)
            .privilege_requirement(PrivilegeRequirement::None)
            .implementation("reqwest; RFC 3161 TimeStampReq/TimeStampResp as RustCrypto der types, the token's SignedData through the cms crate; signature over the signed attributes, message digest, digest and nonce checked with ring")
            .llm_control("What to time-stamp, and what to do with the token or the rejection")
            .e2e_testing("tests/client/tsa: OpenSSL's `openssl ts -reply` behind a test-written HTTP shim (the time-stamping is OpenSSL's; the HTTP transport is the test's) grants and rejects; `openssl ts -verify` accepts the response this client saved; a model-driven follow-up counted in the shim's log")
            .notes("Experimental: no TSA server that can be started locally speaks HTTP by itself, so the peer's transport is a shim. The signer's certificate chain is one level (the trusted certificate or its direct issue); validity periods, revocation and the ESS signing-certificate attribute are not checked.")
            .max_inbound_bytes(super::MAX_RESPONSE)
            .history(HistoryMode::Last(SESSION_HISTORY_ENTRIES))
            .batching(BatchingMode::Unsupported)
            .build()
    }
    fn example_prompt(&self) -> &'static str {
        "Get a time-stamp for /tmp/contract.pdf from the TSA at localhost:3180 and save the response to /tmp/contract.tsr"
    }
    fn get_startup_examples(&self) -> crate::llm::actions::StartupExamples {
        let llm = json!({"type":"open_client","protocol":"tsa","remote_addr":"localhost:3180","instruction":"Time-stamp the text 'release 1.2.3' and tell me the time the token asserts","startup_params":{"trust_cert_path":"/etc/ssl/example-ca.pem"}});
        let mut static_example = llm.clone();
        static_example["event_handlers"] = json!([
            {"event_pattern":"tsa_connected","handler":{"type":"static","actions":[timestamp().example]}},
            {"event_pattern":"tsa_response","handler":{"type":"static","actions":[]}}
        ]);
        let mut scripted = static_example.clone();
        scripted["event_handlers"][1]["handler"] = json!({"type":"script","language":"python","code":"import json,sys\nd=json.load(sys.stdin)['event']\nretry='bad_alg' in d.get('failures',[])\nprint(json.dumps({'actions':[{'type':'tsa_timestamp','text':'the quick brown fox','hash_algorithm':'sha512'}] if retry else []}))"});
        crate::llm::actions::StartupExamples::new(llm, scripted, static_example)
    }
    fn group_name(&self) -> &'static str {
        "Security"
    }
}

impl Client for TsaClientProtocol {
    fn connect(
        &self,
        ctx: ConnectContext,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<std::net::SocketAddr>> + Send>>
    {
        Box::pin(super::connect(ctx))
    }
    fn execute_action(&self, v: Value) -> Result<ClientActionResult> {
        ensure!(
            crate::utils::json_budget::within_budget(&v, 64 * 1024, 50, 3),
            "action exceeds the TSA bounds"
        );
        match v["type"].as_str() {
            Some("tsa_timestamp") => {
                let given = |key: &str| v.get(key).is_some_and(|x| !x.is_null());
                ensure!(
                    ["digest", "text", "file_path"]
                        .iter()
                        .filter(|k| given(k))
                        .count()
                        == 1,
                    "give exactly one of digest, text or file_path"
                );
                for key in [
                    "digest",
                    "text",
                    "file_path",
                    "hash_algorithm",
                    "policy",
                    "response_path",
                ] {
                    if given(key) {
                        ensure!(v[key].is_string(), "{key} is a string");
                    }
                }
                if given("digest") {
                    let d = v["digest"].as_str().unwrap_or_default();
                    ensure!(
                        matches!(d.len(), 40 | 64 | 96 | 128)
                            && d.bytes().all(|b| b.is_ascii_hexdigit()),
                        "digest is the hex of a SHA-1, SHA-256, SHA-384 or SHA-512 hash"
                    );
                }
                if given("hash_algorithm") {
                    ensure!(
                        crate::utils::pki::hash_by_name(
                            v["hash_algorithm"].as_str().unwrap_or_default()
                        )
                        .is_some(),
                        "hash_algorithm is sha256, sha384, sha512 or sha1"
                    );
                }
                for key in ["file_path", "response_path"] {
                    if given(key) {
                        let p = v[key].as_str().unwrap_or_default();
                        ensure!(
                            !p.is_empty()
                                && p.len() <= 1024
                                && !crate::utils::sanitize::has_controls(p),
                            "{key} is a path"
                        );
                    }
                }
                if given("policy") {
                    crate::server::tsa::actions::parse_policy(
                        v["policy"].as_str().unwrap_or_default(),
                    )?;
                }
                for key in ["nonce", "cert_req"] {
                    if given(key) {
                        ensure!(v[key].is_boolean(), "{key} is true or false");
                    }
                }
            }
            Some("disconnect") => return Ok(ClientActionResult::Disconnect),
            _ => bail!("Unknown TSA client action"),
        }
        Ok(ClientActionResult::Custom {
            name: v["type"].as_str().unwrap_or_default().into(),
            data: v,
        })
    }
}

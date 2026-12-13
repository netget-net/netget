use crate::llm::actions::{
    protocol_trait::{ActionResult, Protocol, Server},
    ActionDefinition, Parameter, ParameterDefinition,
};
use crate::protocol::log_template::LogTemplate;
use crate::protocol::{EventType, SpawnContext};
use crate::state::app_state::AppState;
use crate::utils::pki;
use anyhow::{bail, ensure, Context, Result};
use der::asn1::ObjectIdentifier;
use serde_json::{json, Value};
use std::sync::LazyLock;

#[derive(Default)]
pub struct TsaProtocol;
impl TsaProtocol {
    pub fn new() -> Self {
        Self
    }
}

/// A handler's answer to one time-stamp request.
#[derive(Debug)]
pub enum Answer {
    Grant {
        /// Seconds since the epoch; now when absent.
        time: Option<u64>,
        /// Big-endian serial number; random when absent.
        serial: Option<Vec<u8>>,
        /// The policy the token names; the request's, else the server's default, when absent.
        policy: Option<ObjectIdentifier>,
    },
    Reject {
        failure: &'static str,
        text: Option<String>,
    },
}

/// A dotted object identifier a handler or operator wrote.
pub fn parse_policy(text: &str) -> Result<ObjectIdentifier> {
    ensure!(
        text.len() <= 128 && text.bytes().all(|b| b.is_ascii_digit() || b == b'.'),
        "a policy is a dotted object identifier such as 1.2.3.4.1"
    );
    ObjectIdentifier::new(text)
        .map_err(|_| anyhow::anyhow!("{text:?} is not an object identifier such as 1.2.3.4.1"))
}

fn optional_text<'a>(v: &'a Value, key: &str) -> Result<Option<&'a str>> {
    match v.get(key).filter(|t| !t.is_null()) {
        None => Ok(None),
        Some(t) => Ok(Some(
            t.as_str().with_context(|| format!("{key} is a string"))?,
        )),
    }
}

/// Read a handler's action; every shape error is one the handler can fix.
pub fn parse_answer(v: &Value) -> Result<Answer> {
    ensure!(
        crate::utils::json_budget::within_budget(v, 4 * 1024, 50, 3),
        "action exceeds the TSA bounds"
    );
    let text = |key: &str| optional_text(v, key);
    match v["type"].as_str() {
        Some("tsa_grant") => Ok(Answer::Grant {
            time: text("time")?.map(pki::parse_rfc3339).transpose()?,
            serial: text("serial")?
                .map(|s| Ok::<_, anyhow::Error>(hex::decode(pki::parse_serial(s)?)?))
                .transpose()?,
            policy: text("policy")?.map(parse_policy).transpose()?,
        }),
        Some("tsa_reject") => {
            let name = text("failure")?.unwrap_or_default();
            let &(failure, _) = super::token::FAILURES
                .iter()
                .find(|(n, _)| *n == name)
                .with_context(|| format!("failure {name:?} is not a PKIFailureInfo name: bad_alg, bad_request, bad_data_format, time_not_available, unaccepted_policy, unaccepted_extension, add_info_not_available or system_failure"))?;
            let text = text("text")?;
            if let Some(t) = text {
                ensure!(
                    !t.is_empty() && t.len() <= 200 && !crate::utils::sanitize::has_controls(t),
                    "text is 1 to 200 printable characters"
                );
            }
            Ok(Answer::Reject {
                failure,
                text: text.map(str::to_owned),
            })
        }
        _ => bail!("Unknown TSA server action"),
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

fn grant() -> ActionDefinition {
    action(
        "tsa_grant",
        "Issue the time-stamp token. NetGet builds the TSTInfo over the request's digest, echoes the nonce and signs the token with the TSA certificate.",
        vec![
            parameter("time", "string", "RFC 3339 time the token asserts (whole seconds); the current time when omitted", false),
            parameter("serial", "string", "The token's serial number as hex, at most 20 bytes; random when omitted. A TSA must never issue the same serial twice.", false),
            parameter("policy", "string", "Dotted object identifier of the policy the token is issued under; the requested policy, else the server's default_policy, when omitted", false),
        ],
        json!({"type": "tsa_grant"}),
    )
}

fn reject() -> ActionDefinition {
    action(
        "tsa_reject",
        "Refuse the request: the response carries status rejection, one PKIFailureInfo bit and no token",
        vec![
            parameter("failure", "string", "bad_alg (hash algorithm not accepted), bad_request, bad_data_format, time_not_available, unaccepted_policy, unaccepted_extension, add_info_not_available or system_failure", true),
            parameter("text", "string", "Human-readable reason sent to the client, up to 200 characters", false),
        ],
        json!({"type": "tsa_reject", "failure": "unaccepted_policy", "text": "this authority does not issue under that policy"}),
    )
}

pub static REQUEST_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "tsa_request",
        "A client asks for a time-stamp over a digest. NetGet parsed the TimeStampReq and checked the digest's length against its algorithm.",
        grant().example.clone(),
    )
    .with_parameters(vec![
        parameter("hash_algorithm", "string", "sha1, sha256, sha384 or sha512", true),
        parameter("digest", "string", "The digest to be time-stamped, hex", true),
        parameter("policy", "string", "Dotted object identifier of the policy the client asks for, when it names one", false),
        parameter("nonce_present", "boolean", "Whether the request carries a nonce (NetGet echoes it)", true),
        parameter("cert_req", "boolean", "Whether the client asked for the TSA certificate in the token (NetGet honours it)", true),
    ])
    .with_actions(vec![grant(), reject()])
});

fn startup(
    name: &str,
    kind: &str,
    description: &str,
    example: Value,
    default: Option<Value>,
) -> ParameterDefinition {
    ParameterDefinition {
        name: name.into(),
        type_hint: kind.into(),
        description: description.into(),
        required: false,
        example,
        default,
    }
}

impl Protocol for TsaProtocol {
    fn protocol_name(&self) -> &'static str {
        "TSA"
    }
    fn stack_name(&self) -> &'static str {
        "ETH>IP>TCP>HTTP>TSA"
    }
    fn description(&self) -> &'static str {
        "Time-stamping authority (RFC 3161) over HTTP: signed time-stamp tokens over a client's digest, granted or rejected per request"
    }
    fn keywords(&self) -> Vec<&'static str> {
        vec![
            "tsa",
            "tsp",
            "rfc 3161",
            "timestamp authority",
            "time-stamp protocol",
            "trusted timestamping",
        ]
    }
    fn get_async_actions(&self, _: &AppState) -> Vec<ActionDefinition> {
        vec![]
    }
    fn get_sync_actions(&self) -> Vec<ActionDefinition> {
        vec![grant(), reject()]
    }
    fn get_event_types(&self) -> Vec<EventType> {
        vec![REQUEST_EVENT.clone()]
    }
    fn get_startup_parameters(&self) -> Vec<ParameterDefinition> {
        vec![
            startup("cert_path", "string", "PEM file with the TSA's signing certificate first, then any chain to attach when a client asks for certificates (with key_path). RFC 3161 requires the certificate's extended key usage to be timeStamping alone and critical. Without it a self-signed TSA certificate is generated at startup and served at GET /tsa.pem.", json!("/etc/netget/tsa.pem"), None),
            startup("key_path", "string", "PEM file with the unencrypted PKCS#8 private key of cert_path's first certificate (ECDSA P-256 or P-384, Ed25519 or RSA)", json!("/etc/netget/tsa.key"), None),
            startup("tsa_name", "string", "Common name of the generated TSA certificate (unused with cert_path)", json!("Example Time Stamping Authority"), Some(json!(super::DEFAULT_TSA_NAME))),
            startup("default_policy", "string", "Dotted object identifier of the policy tokens are issued under when neither the request nor the handler names one", json!("1.3.6.1.4.1.99999.1"), Some(json!(super::DEFAULT_POLICY))),
            startup("accuracy_secs", "integer", "Accuracy in seconds each token states; 0 states none", json!(1), Some(json!(super::DEFAULT_ACCURACY_SECS))),
        ]
    }
    fn metadata(&self) -> crate::protocol::metadata::ProtocolMetadataV2 {
        use crate::protocol::metadata::*;
        ProtocolMetadataV2::builder()
            .state(DevelopmentState::Experimental)
            .privilege_requirement(PrivilegeRequirement::None)
            .implementation("hyper HTTP/1.1; RFC 3161 TimeStampReq/TimeStampResp and TSTInfo as RustCrypto der types, the token an RFC 5652 SignedData (cms crate) with contentType, messageDigest, signingTime and ESS signingCertificateV2 attributes, signed through rcgen/ring (ECDSA P-256/P-384, Ed25519, RSA)")
            .llm_control("Whether to grant or reject each request (with a PKIFailureInfo), and optionally the token's time, serial number and policy")
            .e2e_testing("tests/server/tsa: `openssl ts -verify` and sigstore's rfc3161-client (independent) verify tokens against the CA, with and without certReq and a nonce; rejections read back by both; malformed requests, bounds and a model failure from the wire")
            .notes("Plain HTTP only (application/timestamp-query). No request extensions (any is refused unacceptedExtension), no TSTInfo extensions, tsa name or ordering; whole-second times. Serial numbers are random unless the handler supplies them: uniqueness across restarts is not tracked.")
            .answers_on_failure()
            .max_inbound_bytes(super::MAX_REQUEST_BYTES)
            .request_only("A TSA answers each HTTP request; it pushes nothing")
            .history(HistoryMode::Off)
            .batching(BatchingMode::Unsupported)
            .build()
    }
    fn example_prompt(&self) -> &'static str {
        "Time-stamping authority on port 3180 that grants SHA-256 and stronger digests and rejects SHA-1"
    }
    fn get_startup_examples(&self) -> crate::llm::actions::StartupExamples {
        let llm = json!({"type":"open_server","base_stack":"tsa","port":3180,"instruction":"Grant time-stamps for SHA-256 and stronger digests; reject SHA-1 with bad_alg","startup_params":{"accuracy_secs":1}});
        let mut static_example = llm.clone();
        static_example["event_handlers"] = json!([
            {"event_pattern":"tsa_request","handler":{"type":"static","actions":[{"type":"tsa_grant"}]}}
        ]);
        let mut scripted = llm.clone();
        scripted["event_handlers"] = json!([
            {"event_pattern":"tsa_request","handler":{"type":"script","language":"python","code":"import json,sys\nd=json.load(sys.stdin)['event']\nif d['hash_algorithm']=='sha1':\n    a={'type':'tsa_reject','failure':'bad_alg','text':'SHA-1 digests are not time-stamped'}\nelse:\n    a={'type':'tsa_grant'}\nprint(json.dumps({'actions':[a]}))"}}
        ]);
        crate::llm::actions::StartupExamples::new(llm, scripted, static_example)
    }
    fn group_name(&self) -> &'static str {
        "Security"
    }
}

impl Server for TsaProtocol {
    fn spawn(
        &self,
        ctx: SpawnContext,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<std::net::SocketAddr>> + Send>>
    {
        Box::pin(super::spawn(ctx))
    }
    fn execute_action(&self, v: Value) -> Result<ActionResult> {
        parse_answer(&v)?;
        Ok(ActionResult::Custom {
            name: v["type"].as_str().unwrap_or_default().into(),
            data: v,
        })
    }
}

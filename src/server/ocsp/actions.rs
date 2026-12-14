use crate::llm::actions::{
    protocol_trait::{ActionResult, Protocol, Server},
    ActionDefinition, Parameter, ParameterDefinition,
};
use crate::protocol::log_template::LogTemplate;
use crate::protocol::{EventType, SpawnContext};
use crate::state::app_state::AppState;
use crate::utils::pki;
use anyhow::{bail, ensure, Context, Result};
use serde_json::{json, Value};
use std::sync::LazyLock;
use x509_cert::ext::pkix::CrlReason;
use x509_ocsp::OcspResponseStatus;

#[derive(Default)]
pub struct OcspProtocol;
impl OcspProtocol {
    pub fn new() -> Self {
        Self
    }
}

/// RFC 5280 reason codes a revocation may carry, by the name a handler writes.
pub const REASONS: &[(&str, CrlReason)] = &[
    ("unspecified", CrlReason::Unspecified),
    ("key_compromise", CrlReason::KeyCompromise),
    ("ca_compromise", CrlReason::CaCompromise),
    ("affiliation_changed", CrlReason::AffiliationChanged),
    ("superseded", CrlReason::Superseded),
    ("cessation_of_operation", CrlReason::CessationOfOperation),
    ("certificate_hold", CrlReason::CertificateHold),
    ("remove_from_crl", CrlReason::RemoveFromCRL),
    ("privilege_withdrawn", CrlReason::PrivilegeWithdrawn),
    ("aa_compromise", CrlReason::AaCompromise),
];

/// The unsigned error responses a handler may refuse with (RFC 6960 §4.2.1).
pub const REFUSALS: &[(&str, OcspResponseStatus)] = &[
    ("try_later", OcspResponseStatus::TryLater),
    ("internal_error", OcspResponseStatus::InternalError),
    ("unauthorized", OcspResponseStatus::Unauthorized),
    ("sig_required", OcspResponseStatus::SigRequired),
    ("malformed_request", OcspResponseStatus::MalformedRequest),
];

/// What a handler said about one certificate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Good,
    Unknown,
    Revoked {
        time: u64,
        reason: Option<CrlReason>,
    },
}

/// One certificate's answer, with times in seconds since the epoch.
#[derive(Clone, Copy, Debug)]
pub struct Single {
    pub status: Status,
    pub this_update: Option<u64>,
    pub next_update: Option<u64>,
}

/// A handler's whole answer to one request.
#[derive(Debug)]
pub enum Answer {
    Respond {
        /// Per normalised serial ([`pki::parse_serial`]).
        by_serial: Vec<(String, Single)>,
        /// For a certificate the handler did not list: good, or unknown when it named neither.
        default: Status,
        this_update: Option<u64>,
        next_update: Option<u64>,
    },
    Refuse(OcspResponseStatus),
}

fn optional_time(v: &Value, key: &str) -> Result<Option<u64>> {
    match v.get(key).filter(|t| !t.is_null()) {
        None => Ok(None),
        Some(t) => pki::parse_rfc3339(t.as_str().with_context(|| format!("{key} is a string"))?)
            .map(Some)
            .with_context(|| key.to_owned()),
    }
}

fn status(v: &Value) -> Result<Status> {
    match v["status"].as_str() {
        Some("good") => Ok(Status::Good),
        Some("unknown") => Ok(Status::Unknown),
        Some("revoked") => {
            let time = optional_time(v, "revocation_time")?
                .context("a revoked certificate needs revocation_time")?;
            let reason = match v.get("revocation_reason").filter(|r| !r.is_null()) {
                None => None,
                Some(r) => Some(
                    REASONS
                        .iter()
                        .find(|(n, _)| Some(*n) == r.as_str())
                        .map(|(_, c)| *c)
                        .with_context(|| {
                            format!("revocation_reason {r} is not a reason code name")
                        })?,
                ),
            };
            Ok(Status::Revoked { time, reason })
        }
        _ => bail!("status is good, revoked or unknown"),
    }
}

fn ordered(this_update: Option<u64>, next_update: Option<u64>) -> Result<()> {
    if let (Some(t), Some(n)) = (this_update, next_update) {
        ensure!(n > t, "next_update must be after this_update");
    }
    Ok(())
}

/// Read a handler's action; every shape error is one the handler can fix.
pub fn parse_answer(v: &Value) -> Result<Answer> {
    ensure!(
        crate::utils::json_budget::within_budget(v, 64 * 1024, 2_000, 6),
        "action exceeds the OCSP bounds"
    );
    match v["type"].as_str() {
        Some("ocsp_refuse") => {
            let s = v["status"].as_str().unwrap_or_default();
            let (_, code) = REFUSALS
                .iter()
                .find(|(n, _)| *n == s)
                .with_context(|| format!("status {s:?} is not try_later, internal_error, unauthorized, sig_required or malformed_request"))?;
            Ok(Answer::Refuse(*code))
        }
        Some("send_ocsp_response") => {
            let default = match v.get("default_status").filter(|d| !d.is_null()) {
                None => None,
                Some(d) => Some(match d.as_str() {
                    Some("good") => Status::Good,
                    Some("unknown") => Status::Unknown,
                    _ => bail!("default_status is good or unknown"),
                }),
            };
            let mut by_serial = Vec::new();
            if let Some(list) = v.get("responses").filter(|r| !r.is_null()) {
                let list = list.as_array().context("responses is an array")?;
                ensure!(
                    list.len() <= super::MAX_CERTS_PER_REQUEST,
                    "responses holds at most {} entries",
                    super::MAX_CERTS_PER_REQUEST
                );
                for entry in list {
                    let serial = pki::parse_serial(
                        entry["serial"]
                            .as_str()
                            .context("each response names its serial as a hex string")?,
                    )?;
                    ensure!(
                        !by_serial.iter().any(|(s, _)| *s == serial),
                        "serial {serial} is answered twice"
                    );
                    let single = Single {
                        status: status(entry).with_context(|| format!("serial {serial}"))?,
                        this_update: optional_time(entry, "this_update")?,
                        next_update: optional_time(entry, "next_update")?,
                    };
                    ordered(single.this_update, single.next_update)?;
                    by_serial.push((serial, single));
                }
            }
            ensure!(
                default.is_some() || !by_serial.is_empty(),
                "answer with responses (one per serial) or a default_status"
            );
            let (this_update, next_update) = (
                optional_time(v, "this_update")?,
                optional_time(v, "next_update")?,
            );
            ordered(this_update, next_update)?;
            Ok(Answer::Respond {
                by_serial,
                default: default.unwrap_or(Status::Unknown),
                this_update,
                next_update,
            })
        }
        _ => bail!("Unknown OCSP server action"),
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

fn respond() -> ActionDefinition {
    action(
        "send_ocsp_response",
        "Answer the request with a signed response: one status per certificate asked about. NetGet builds and signs the BasicOCSPResponse and echoes the nonce. A certificate neither listed in responses nor covered by default_status is reported unknown, and naming a serial that was not asked about fails the request.",
        vec![
            parameter("responses", "array", "One object per certificate: {serial (hex, as in the event), status (good, revoked or unknown), revocation_time (RFC 3339, required when revoked), revocation_reason (unspecified, key_compromise, ca_compromise, affiliation_changed, superseded, cessation_of_operation, certificate_hold, remove_from_crl, privilege_withdrawn or aa_compromise), this_update, next_update (RFC 3339)}", false),
            parameter("default_status", "string", "Status for every certificate asked about that responses does not list: good or unknown", false),
            parameter("this_update", "string", "RFC 3339 time the statuses are known correct as of; now when omitted", false),
            parameter("next_update", "string", "RFC 3339 time newer information will be available; this_update plus the server's next_update_secs when omitted", false),
        ],
        json!({"type": "send_ocsp_response", "responses": [{"serial": "1000", "status": "revoked", "revocation_time": "2026-01-31T12:00:00Z", "revocation_reason": "key_compromise"}], "default_status": "good"}),
    )
}

fn refuse() -> ActionDefinition {
    action(
        "ocsp_refuse",
        "Answer with an unsigned OCSP error instead of any status",
        vec![parameter(
            "status",
            "string",
            "try_later, internal_error, unauthorized (this responder does not answer for that issuer), sig_required or malformed_request",
            true,
        )],
        json!({"type": "ocsp_refuse", "status": "unauthorized"}),
    )
}

pub static REQUEST_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "ocsp_request",
        "A client asks for the revocation status of one or more certificates. NetGet parsed the OCSPRequest.",
        json!({"type": "send_ocsp_response", "default_status": "unknown"}),
    )
    .with_parameters(vec![
        parameter("method", "string", "The HTTP method the request arrived with: POST (DER body) or GET (base64 in the path)", true),
        parameter("certificates", "array", "One object per certificate asked about: {serial (hex), hash_algorithm (sha1, sha256, ...), issuer_name_hash (hex), issuer_key_hash (hex)}", true),
        parameter("nonce_present", "boolean", "Whether the request carries a nonce (NetGet echoes it)", true),
        parameter("signed", "boolean", "Whether the request carries a signature (not verified)", true),
        parameter("requestor_name", "string", "The requestor's directory name, when the request gives one", false),
    ])
    .with_actions(vec![respond(), refuse()])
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

impl Protocol for OcspProtocol {
    fn protocol_name(&self) -> &'static str {
        "OCSP"
    }
    fn stack_name(&self) -> &'static str {
        "ETH>IP>TCP>HTTP>OCSP"
    }
    fn description(&self) -> &'static str {
        "OCSP responder (RFC 6960) over HTTP POST and GET: per-certificate good, revoked or unknown statuses in a response NetGet signs"
    }
    fn keywords(&self) -> Vec<&'static str> {
        vec![
            "ocsp",
            "rfc 6960",
            "certificate status",
            "revocation",
            "ocsp responder",
        ]
    }
    fn get_async_actions(&self, _: &AppState) -> Vec<ActionDefinition> {
        vec![]
    }
    fn get_sync_actions(&self) -> Vec<ActionDefinition> {
        vec![respond(), refuse()]
    }
    fn get_event_types(&self) -> Vec<EventType> {
        vec![REQUEST_EVENT.clone()]
    }
    fn get_startup_parameters(&self) -> Vec<ParameterDefinition> {
        vec![
            startup("cert_path", "string", "PEM file with the responder's signing certificate first, then any chain to send with each response (with key_path). The certificate is the CA itself or one the CA issued with the OCSPSigning extended key usage. Without it a self-signed responder certificate is generated at startup and served at GET /responder.pem.", json!("/etc/netget/ocsp-responder.pem"), None),
            startup("key_path", "string", "PEM file with the unencrypted PKCS#8 private key of cert_path's first certificate (ECDSA P-256 or P-384, Ed25519 or RSA)", json!("/etc/netget/ocsp-responder.key"), None),
            startup("responder_name", "string", "Common name of the generated responder certificate (unused with cert_path)", json!("Example OCSP Responder"), Some(json!(super::DEFAULT_RESPONDER_NAME))),
            startup("next_update_secs", "integer", "Seconds after this_update that nextUpdate is set to when the handler names none; 0 sends no nextUpdate", json!(600), Some(json!(super::DEFAULT_NEXT_UPDATE_SECS))),
        ]
    }
    fn metadata(&self) -> crate::protocol::metadata::ProtocolMetadataV2 {
        use crate::protocol::metadata::*;
        ProtocolMetadataV2::builder()
            .state(DevelopmentState::Experimental)
            .privilege_requirement(PrivilegeRequirement::None)
            .implementation("hyper HTTP/1.1; RFC 6960 OCSPRequest decoded and BasicOCSPResponse encoded with RustCrypto x509-ocsp/der, signed with the responder key through rcgen/ring (ECDSA P-256/P-384, Ed25519, RSA), responder identified by key hash, nonce echoed (RFC 9654 lengths)")
            .llm_control("The status of each certificate asked about (good, revoked with time and reason, unknown), thisUpdate/nextUpdate, or an unsigned refusal")
            .e2e_testing("tests/server/ocsp: OpenSSL's `openssl ocsp` and GnuTLS's `ocsptool` (independent) verify the signature against the CA and read good, revoked and unknown over POST, the nonce echoed; Python cryptography reads a GET response; malformed requests, bounds and a model failure from the wire")
            .notes("Plain HTTP only. Request signatures are reported, not verified. No response caching or pre-produced responses, no CRL references, archive cutoff or other single extensions; one responder identity per server.")
            .answers_on_failure()
            .max_inbound_bytes(super::MAX_REQUEST_BYTES)
            .request_only("OCSP answers each HTTP request; the responder pushes nothing")
            .history(HistoryMode::Off)
            .batching(BatchingMode::Unsupported)
            .build()
    }
    fn example_prompt(&self) -> &'static str {
        "OCSP responder on port 2560 that reports serial 1000 revoked for key compromise and every other certificate good"
    }
    fn get_startup_examples(&self) -> crate::llm::actions::StartupExamples {
        let llm = json!({"type":"open_server","base_stack":"ocsp","port":2560,"instruction":"Report serial 1000 as revoked on 2026-01-31 for key compromise and every other certificate as good","startup_params":{"next_update_secs":600}});
        let mut static_example = llm.clone();
        static_example["event_handlers"] = json!([
            {"event_pattern":"ocsp_request","handler":{"type":"static","actions":[{"type":"send_ocsp_response","responses":[],"default_status":"good"}]}}
        ]);
        let mut scripted = llm.clone();
        scripted["event_handlers"] = json!([
            {"event_pattern":"ocsp_request","handler":{"type":"script","language":"python","code":"import json,sys\nd=json.load(sys.stdin)\nrevoked={'1000'}\nout=[]\nfor c in d['event']['certificates']:\n    if c['serial'] in revoked:\n        out.append({'serial':c['serial'],'status':'revoked','revocation_time':'2026-01-31T12:00:00Z','revocation_reason':'key_compromise'})\n    else:\n        out.append({'serial':c['serial'],'status':'good'})\nprint(json.dumps({'actions':[{'type':'send_ocsp_response','responses':out}]}))"}}
        ]);
        crate::llm::actions::StartupExamples::new(llm, scripted, static_example)
    }
    fn group_name(&self) -> &'static str {
        "Security"
    }
}

impl Server for OcspProtocol {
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

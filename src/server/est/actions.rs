use crate::llm::actions::{
    protocol_trait::{ActionResult, Protocol, Server},
    ActionDefinition, Parameter, ParameterDefinition,
};
use crate::protocol::log_template::LogTemplate;
use crate::protocol::{EventType, SpawnContext};
use crate::state::app_state::AppState;
use anyhow::{bail, ensure, Context, Result};
use serde_json::{json, Value};
use std::sync::LazyLock;

#[derive(Default)]
pub struct EstProtocol;
impl EstProtocol {
    pub fn new() -> Self {
        Self
    }
}

/// The refusals a handler may answer with, and their HTTP status.
pub const REFUSALS: &[(&str, u16)] = &[
    ("bad_request", 400),
    ("unauthorized", 401),
    ("forbidden", 403),
];

/// A handler's answer to one enrollment.
#[derive(Debug)]
pub enum Answer {
    Issue { validity_days: Option<u32> },
    Reject { status: u16, text: String },
    Retry { after_secs: u64 },
}

/// Read a handler's action; every shape error is one the handler can fix.
pub fn parse_answer(v: &Value) -> Result<Answer> {
    ensure!(
        crate::utils::json_budget::within_budget(v, 4 * 1024, 50, 3),
        "action exceeds the EST bounds"
    );
    match v["type"].as_str() {
        Some("est_issue") => {
            let validity_days = match v.get("validity_days").filter(|d| !d.is_null()) {
                None => None,
                Some(d) => {
                    let days = d.as_u64().context("validity_days is a whole number")?;
                    ensure!(
                        (1..=u64::from(super::MAX_VALIDITY_DAYS)).contains(&days),
                        "validity_days is 1 to {}",
                        super::MAX_VALIDITY_DAYS
                    );
                    Some(u32::try_from(days)?)
                }
            };
            Ok(Answer::Issue { validity_days })
        }
        Some("est_reject") => {
            let name = v["reason"].as_str().unwrap_or_default();
            let &(_, status) = REFUSALS.iter().find(|(n, _)| *n == name).with_context(|| {
                format!("reason {name:?} is not bad_request, unauthorized or forbidden")
            })?;
            let text = v["text"].as_str().context("text explains the refusal")?;
            ensure!(
                !text.is_empty()
                    && text.len() <= 200
                    && !crate::utils::sanitize::has_controls(text),
                "text is 1 to 200 printable characters"
            );
            Ok(Answer::Reject {
                status,
                text: text.to_owned(),
            })
        }
        Some("est_retry") => {
            let after_secs = v["retry_after_secs"]
                .as_u64()
                .context("retry_after_secs is a whole number of seconds")?;
            ensure!(
                (1..=86_400).contains(&after_secs),
                "retry_after_secs is 1 to 86400"
            );
            Ok(Answer::Retry { after_secs })
        }
        _ => bail!("Unknown EST server action"),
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
        log_template: Some(LogTemplate::new().with_info(format!("-> EST {name}"))),
    }
}

fn issue() -> ActionDefinition {
    action(
        "est_issue",
        "Issue the certificate the request asks for: its subject and subject alternative names, signed by this server's CA",
        vec![parameter("validity_days", "number", "Lifetime of the certificate in days (1 to 825); the server's validity_days when omitted", false)],
        json!({"type": "est_issue"}),
    )
}

fn reject() -> ActionDefinition {
    action(
        "est_reject",
        "Refuse the enrollment. unauthorized asks the client to authenticate (HTTP Basic), forbidden refuses an authenticated client, bad_request refuses what the request asks for.",
        vec![
            parameter("reason", "string", "bad_request, unauthorized or forbidden", true),
            parameter("text", "string", "Human-readable reason sent to the client, up to 200 characters", true),
        ],
        json!({"type": "est_reject", "reason": "forbidden", "text": "this CA does not issue for that name"}),
    )
}

fn retry() -> ActionDefinition {
    action(
        "est_retry",
        "Accept the request for manual approval: the client is told to send it again after retry_after_secs (HTTP 202 with Retry-After), and is asked again then",
        vec![parameter("retry_after_secs", "number", "Seconds the client should wait, 1 to 86400", true)],
        json!({"type": "est_retry", "retry_after_secs": 60}),
    )
}

pub static ENROLL_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "est_enroll",
        "A client asks for a certificate (simpleenroll) or for its certificate to be renewed (simplereenroll). NetGet verified the request's signature; for simplereenroll it also checked that the TLS client certificate is one this CA issued and that the request names the same subject and subject alternative names.",
        issue().example.clone(),
    )
    .with_parameters(vec![
        parameter("operation", "string", "simpleenroll or simplereenroll", true),
        parameter("label", "string", "The CA label in the path (/.well-known/est/<label>/...), when the client used one", false),
        parameter("subject", "string", "The requested subject, e.g. CN=device-17,O=Example", true),
        parameter("sans", "array", "Requested subject alternative names: [{type: dns, ip, email or uri, value}]", true),
        parameter("key_type", "string", "P-256, P-384, RSA or Ed25519", true),
        parameter("other_extensions", "array", "Object identifiers of other extensions the request asks for (not copied into the certificate)", true),
        parameter("challenge_password", "string", "The request's challengePassword attribute, when it carries one", false),
        parameter("auth", "string", "How the client authenticated: none, basic, certificate or basic_and_certificate", true),
        parameter("username", "string", "HTTP Basic username, when given", false),
        parameter("password", "string", "HTTP Basic password, when given (compare it with what the instruction allows)", false),
        parameter("client_certificate", "object", "The TLS client certificate, when one was presented: {subject, serial (hex), issued_by_this_ca}", false),
    ])
    .with_actions(vec![issue(), reject(), retry()])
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

impl Protocol for EstProtocol {
    fn protocol_name(&self) -> &'static str {
        "EST"
    }
    fn stack_name(&self) -> &'static str {
        "ETH>IP>TCP>TLS>HTTP>EST"
    }
    fn description(&self) -> &'static str {
        "Enrollment over Secure Transport (RFC 7030) certificate authority: cacerts, simpleenroll, simplereenroll and csrattrs over HTTPS, with HTTP Basic or TLS client-certificate authentication judged by the handler"
    }
    fn keywords(&self) -> Vec<&'static str> {
        vec![
            "est",
            "rfc 7030",
            "enrollment over secure transport",
            "simpleenroll",
            "certificate enrollment",
        ]
    }
    fn get_async_actions(&self, _: &AppState) -> Vec<ActionDefinition> {
        vec![]
    }
    fn get_sync_actions(&self) -> Vec<ActionDefinition> {
        vec![issue(), reject(), retry()]
    }
    fn get_event_types(&self) -> Vec<EventType> {
        vec![ENROLL_EVENT.clone()]
    }
    fn get_startup_parameters(&self) -> Vec<ParameterDefinition> {
        vec![
            startup("ca_name", "string", "Common name of the CA generated at startup (unused with ca_cert_path)", json!("Example EST CA"), Some(json!(super::DEFAULT_CA_NAME))),
            startup("ca_cert_path", "string", "PEM file with the CA certificate first, then any chain above it, served by /cacerts (with ca_key_path). Without it a P-256 CA is generated at startup.", json!("/etc/netget/est-ca.pem"), None),
            startup("ca_key_path", "string", "PEM file with the CA's unencrypted PKCS#8 private key", json!("/etc/netget/est-ca.key"), None),
            startup("tls_cert_path", "string", "PEM certificate chain for the HTTPS listener (with tls_key_path). Without it the CA issues one for localhost, 127.0.0.1 and ::1 at startup, so a client that trusts the CA trusts the server.", json!("/etc/netget/est-tls.pem"), None),
            startup("tls_key_path", "string", "PEM private key for tls_cert_path", json!("/etc/netget/est-tls.key"), None),
            startup("client_ca_path", "string", "PEM certificates whose issued certificates are accepted as TLS client certificates, besides the CA's own", json!("/etc/netget/devices-ca.pem"), None),
            startup("validity_days", "integer", "Lifetime of issued certificates in days (1 to 825) when the handler names none", json!(365), Some(json!(super::DEFAULT_VALIDITY_DAYS))),
            startup("csr_attributes", "array", "Dotted object identifiers /csrattrs announces (RFC 7030 4.5); empty answers 204", json!(["1.2.840.113549.1.9.7"]), Some(json!(super::DEFAULT_CSR_ATTRIBUTES))),
        ]
    }
    fn metadata(&self) -> crate::protocol::metadata::ProtocolMetadataV2 {
        use crate::protocol::metadata::*;
        ProtocolMetadataV2::builder()
            .state(DevelopmentState::Experimental)
            .privilege_requirement(PrivilegeRequirement::None)
            // HTTPS only, under a certificate the startup CA issues, hence -k; Rust serves
            // cacerts without asking the handler (RFC 7030's own curl example).
            .connect_hint("curl -k https://{addr}/.well-known/est/cacerts")
            .implementation("hyper HTTP/1.1 over rustls with optional client certificates; PKCS#10 requests decoded with RustCrypto x509-cert and verified with ring; certificates issued with rcgen; PKCS#7 certs-only responses through the cms crate, base64 as RFC 7030 requires")
            .llm_control("Whether to issue, refuse (400, 401 or 403) or defer (202 Retry-After) each enrollment, judging the subject, names and the client's Basic credentials or certificate")
            .e2e_testing("tests/server/est: globalsign/est's estclient (Go, independent) fetches cacerts and csrattrs, enrolls with Basic credentials, is refused and deferred, and re-enrolls with its certificate; curl and openssl per RFC 7030's own examples; bounds, CSR checks and a model failure from the wire")
            .notes("No fullcmc, serverkeygen or TLS channel binding (tls-unique); the CA is one level; issued certificates carry digitalSignature, keyEncipherment, clientAuth and serverAuth whatever the request asks for. Basic credentials are judged by the handler, never by Rust.")
            .answers_on_failure()
            .max_inbound_bytes(super::MAX_BODY_BYTES)
            .request_only("EST answers each HTTP request; the CA pushes nothing")
            .history(HistoryMode::Off)
            .batching(BatchingMode::Unsupported)
            .build()
    }
    fn example_prompt(&self) -> &'static str {
        "EST server on port 8443 that issues certificates to user device / password s3cret for names under .devices.test"
    }
    fn get_startup_examples(&self) -> crate::llm::actions::StartupExamples {
        let llm = json!({"type":"open_server","base_stack":"est","port":8443,"instruction":"Issue to username device with password s3cret, only for names under .devices.test; answer anyone else unauthorized","startup_params":{"validity_days":90}});
        let mut static_example = llm.clone();
        static_example["event_handlers"] = json!([
            {"event_pattern":"est_enroll","handler":{"type":"static","actions":[{"type":"est_issue"}]}}
        ]);
        let mut scripted = llm.clone();
        scripted["event_handlers"] = json!([
            {"event_pattern":"est_enroll","handler":{"type":"script","language":"python","code":"import json,sys\ne=json.load(sys.stdin)['event']\nok=e.get('username')=='device' and e.get('password')=='s3cret' or e['auth']=='certificate'\nprint(json.dumps({'actions':[{'type':'est_issue'} if ok else {'type':'est_reject','reason':'unauthorized','text':'log in as the device'}]}))"}}
        ]);
        crate::llm::actions::StartupExamples::new(llm, scripted, static_example)
    }
    fn group_name(&self) -> &'static str {
        "Security"
    }
}

impl Server for EstProtocol {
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

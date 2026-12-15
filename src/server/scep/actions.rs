use super::message::FailInfo;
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
pub struct ScepProtocol;
impl ScepProtocol {
    pub fn new() -> Self {
        Self
    }
}

/// A handler's answer to one request.
#[derive(Debug)]
pub enum Answer {
    Issue {
        validity_days: Option<u32>,
    },
    Reject {
        fail_info: FailInfo,
        text: Option<String>,
    },
    Pending,
    SendCertificate {
        cert_path: String,
    },
}

/// Read a handler's action; every shape error is one the handler can fix.
pub fn parse_answer(v: &Value) -> Result<Answer> {
    ensure!(
        crate::utils::json_budget::within_budget(v, 4 * 1024, 50, 3),
        "action exceeds the SCEP bounds"
    );
    match v["type"].as_str() {
        Some("scep_issue") => {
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
        Some("scep_reject") => {
            let name = v["fail_info"].as_str().unwrap_or_default();
            let fail_info = FailInfo::from_name(name).with_context(|| {
                format!("fail_info {name:?} is not badAlg, badMessageCheck, badRequest, badTime or badCertId")
            })?;
            let text = match v.get("text").filter(|t| !t.is_null()) {
                None => None,
                Some(t) => {
                    let t = t.as_str().context("text is a string")?;
                    ensure!(
                        !t.is_empty()
                            && t.len() <= super::message::MAX_FAIL_TEXT
                            && !crate::utils::sanitize::has_controls(t),
                        "text is 1 to {} printable characters",
                        super::message::MAX_FAIL_TEXT
                    );
                    Some(t.to_owned())
                }
            };
            Ok(Answer::Reject { fail_info, text })
        }
        Some("scep_pending") => Ok(Answer::Pending),
        Some("scep_send_certificate") => {
            let path = v["cert_path"]
                .as_str()
                .context("cert_path names a PEM certificate file")?;
            ensure!(
                !path.is_empty()
                    && path.len() <= 1024
                    && !crate::utils::sanitize::has_controls(path),
                "cert_path is a path"
            );
            Ok(Answer::SendCertificate {
                cert_path: path.to_owned(),
            })
        }
        _ => bail!("Unknown SCEP server action"),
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
        log_template: Some(LogTemplate::new().with_info(format!("-> SCEP {name}"))),
    }
}

fn issue() -> ActionDefinition {
    action(
        "scep_issue",
        "Issue the certificate the request asks for: its subject and subject alternative names, signed by this server's CA, returned encrypted to the requester (CertRep SUCCESS)",
        vec![parameter("validity_days", "number", "Lifetime of the certificate in days (1 to 825); the server's validity_days when omitted", false)],
        json!({"type": "scep_issue"}),
    )
}

fn reject() -> ActionDefinition {
    action(
        "scep_reject",
        "Refuse the request (CertRep FAILURE). badRequest refuses what is asked for (a wrong challenge password, a name this CA does not issue); badCertId says the certificate asked about is not known; badAlg, badMessageCheck and badTime are for messages the instruction rules out on those grounds.",
        vec![
            parameter("fail_info", "string", "badRequest, badCertId, badAlg, badMessageCheck or badTime", true),
            parameter("text", "string", "Human-readable reason sent as failInfoText, up to 200 characters", false),
        ],
        json!({"type": "scep_reject", "fail_info": "badRequest", "text": "the challenge password is wrong"}),
    )
}

fn pending() -> ActionDefinition {
    action(
        "scep_pending",
        "Defer the enrollment for manual approval (CertRep PENDING): the client polls with CertPoll and the handler is asked again then",
        vec![],
        json!({"type": "scep_pending"}),
    )
}

fn send_certificate() -> ActionDefinition {
    action(
        "scep_send_certificate",
        "Answer a GetCert with a certificate this CA issued, read from a PEM file; it must carry the serial number asked for",
        vec![parameter("cert_path", "string", "PEM file holding the certificate", true)],
        json!({"type": "scep_send_certificate", "cert_path": "/var/lib/netget/issued/device-1.pem"}),
    )
}

fn enroll_parameters() -> Vec<Parameter> {
    vec![
        parameter("message_type", "string", "PKCSReq (a first enrollment), RenewalReq (signed with a certificate this CA issued) or CertPoll (the client asks again about a request that was left pending)", true),
        parameter("transaction_id", "string", "The client's transactionID", true),
        parameter("subject", "string", "The requested subject, e.g. CN=device-17,O=Example", true),
        parameter("sans", "array", "Requested subject alternative names: [{type: dns, ip, email or uri, value}]", true),
        parameter("key_type", "string", "P-256, P-384, RSA or Ed25519", true),
        parameter("other_extensions", "array", "Object identifiers of other extensions the request asks for (not copied into the certificate)", true),
        parameter("challenge_password", "string", "The request's challengePassword, when it carries one (compare it with what the instruction allows)", false),
        parameter("signer", "object", "The certificate the message was signed with: {subject, serial (hex), self_signed, issued_by_this_ca, same_key_as_request}", true),
        parameter("content_cipher", "string", "How the request was encrypted: aes128-cbc, aes192-cbc, aes256-cbc, des-ede3-cbc or des-cbc", true),
        parameter("digest", "string", "The digest the message was signed with (sha1, sha256, sha384 or sha512)", true),
    ]
}

pub static ENROLL_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "scep_enroll",
        "A client asks for a certificate. NetGet verified the message's signature, decrypted the request and verified the PKCS#10 signature; for RenewalReq it also checked that the signing certificate is one this CA issued, and for CertPoll that the poll is signed with the key of the pending request.",
        issue().example.clone(),
    )
    .with_parameters(enroll_parameters())
    .with_actions(vec![issue(), reject(), pending()])
});

pub static GET_CERT_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "scep_get_cert",
        "A client asks for a certificate this CA issued, by issuer and serial number (GetCert). NetGet verified the message's signature.",
        json!({"type": "scep_reject", "fail_info": "badCertId", "text": "no such certificate"}),
    )
    .with_parameters(vec![
        parameter("transaction_id", "string", "The client's transactionID", true),
        parameter("issuer", "string", "The issuer named, e.g. CN=NetGet SCEP CA", true),
        parameter("serial", "string", "The serial number asked for, hex", true),
        parameter("issuer_is_this_ca", "boolean", "Whether the issuer named is this CA", true),
        parameter("signer", "object", "The certificate the message was signed with: {subject, serial (hex), self_signed, issued_by_this_ca}", true),
    ])
    .with_actions(vec![send_certificate(), reject()])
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

impl Protocol for ScepProtocol {
    fn protocol_name(&self) -> &'static str {
        "SCEP"
    }
    fn stack_name(&self) -> &'static str {
        "ETH>IP>TCP>HTTP>SCEP"
    }
    fn description(&self) -> &'static str {
        "Simple Certificate Enrollment Protocol (RFC 8894) certificate authority: GetCACaps, GetCACert and PKIOperation (PKCSReq, RenewalReq, CertPoll, GetCert) with CMS SignedData and EnvelopedData, each enrollment judged by the handler"
    }
    fn keywords(&self) -> Vec<&'static str> {
        vec![
            "scep",
            "rfc 8894",
            "simple certificate enrollment protocol",
            "pkiclient.exe",
            "ndes",
        ]
    }
    fn get_async_actions(&self, _: &AppState) -> Vec<ActionDefinition> {
        vec![]
    }
    fn get_sync_actions(&self) -> Vec<ActionDefinition> {
        vec![issue(), reject(), pending(), send_certificate()]
    }
    fn get_event_types(&self) -> Vec<EventType> {
        vec![ENROLL_EVENT.clone(), GET_CERT_EVENT.clone()]
    }
    fn get_startup_parameters(&self) -> Vec<ParameterDefinition> {
        vec![
            startup("ca_name", "string", "Common name of the RSA CA generated at startup (unused with ca_cert_path)", json!("Example SCEP CA"), Some(json!(super::DEFAULT_CA_NAME))),
            startup("ca_cert_path", "string", "PEM file with the CA certificate first, then any chain above it (with ca_key_path). The CA key must be RSA: requests are encrypted to it. Without it a 2048-bit RSA CA is generated at startup.", json!("/etc/netget/scep-ca.pem"), None),
            startup("ca_key_path", "string", "PEM file with the CA's unencrypted RSA private key (PKCS#8 or PKCS#1)", json!("/etc/netget/scep-ca.key"), None),
            startup("validity_days", "integer", "Lifetime of issued certificates in days (1 to 825) when the handler names none", json!(365), Some(json!(super::DEFAULT_VALIDITY_DAYS))),
            startup("allow_single_des", "boolean", "Accept requests encrypted with single DES (des-cbc), which some clients still send by default; refused with badAlg otherwise", json!(false), Some(json!(false))),
            startup("max_pending", "integer", "How many requests left pending may wait for CertPoll at once (1 to 1024); a pending answer past it is refused", json!(64), Some(json!(super::DEFAULT_MAX_PENDING))),
            startup("pending_ttl_secs", "integer", "How long a pending request is remembered for CertPoll, in seconds (1 to 604800)", json!(86400), Some(json!(super::DEFAULT_PENDING_TTL.as_secs()))),
        ]
    }
    fn metadata(&self) -> crate::protocol::metadata::ProtocolMetadataV2 {
        use crate::protocol::metadata::*;
        ProtocolMetadataV2::builder()
            .state(DevelopmentState::Beta)
            .privilege_requirement(PrivilegeRequirement::None)
            // Any path serves SCEP; Rust answers GetCACaps without asking the handler. sscep
            // and scepclient need a key and a CSR before they send anything.
            .connect_hint("curl 'http://{addr}/cgi-bin/pkiclient.exe?operation=GetCACaps'")
            .implementation("hyper HTTP/1.1; the pkiMessage's SignedData walked field by field (requester certificates in x509-cert's Raw profile), the EnvelopedData and replies as RustCrypto cms types, signatures verified with ring over the signed attributes as sent; RSA key transport with the rsa crate, AES and Triple-DES CBC with RustCrypto ciphers; PKCS#10 checks and issuance shared with EST (x509-cert, rcgen)")
            .llm_control("Whether to issue, refuse (with an RFC 8894 failInfo) or defer each enrollment, judging the subject, names, challenge password and signing certificate; which certificate answers a GetCert")
            .e2e_testing("tests/server/scep: sscep 0.10.0 (C, OpenSSL) and micromdm/scep's scepclient 2.3.0 (Go, smallstep/pkcs7) enroll, renew, poll and fetch against it under a script policy, issued certificates checked by openssl verify; bounds, refusals and a model failure from the wire")
            .notes("Beta on GetCACaps, GetCACert, PKCSReq, RenewalReq, CertPoll and GetCert: sscep 0.10.0 drives all but RenewalReq and micromdm's scepclient 2.3.0 drives GetCACaps, GetCACert, PKCSReq and RenewalReq, in suites that fail without them. No GetCRL, GetNextCACert or RA certificates; the CA key is RSA (key transport). Pending requests live in a bounded in-memory table for CertPoll and are lost on restart. Single DES is refused unless allow_single_des.")
            .answers_on_failure()
            .max_inbound_bytes(super::message::MAX_MESSAGE_BYTES)
            .request_only("SCEP answers each HTTP request; the CA pushes nothing")
            .history(HistoryMode::Off)
            .batching(BatchingMode::Unsupported)
            .build()
    }
    fn example_prompt(&self) -> &'static str {
        "SCEP server on port 8080 that issues certificates to requests with challenge password s3cret"
    }
    fn get_startup_examples(&self) -> crate::llm::actions::StartupExamples {
        let llm = json!({"type":"open_server","base_stack":"scep","port":8080,"instruction":"Issue to requests whose challenge password is s3cret; refuse others with badRequest","startup_params":{"validity_days":90}});
        let mut static_example = llm.clone();
        static_example["event_handlers"] = json!([
            {"event_pattern":"scep_enroll","handler":{"type":"static","actions":[{"type":"scep_issue"}]}}
        ]);
        let mut scripted = llm.clone();
        scripted["event_handlers"] = json!([
            {"event_pattern":"scep_enroll","handler":{"type":"script","language":"python","code":"import json,sys\ne=json.load(sys.stdin)['event']\nok=e.get('challenge_password')=='s3cret' or e['message_type']!='PKCSReq'\nprint(json.dumps({'actions':[{'type':'scep_issue'} if ok else {'type':'scep_reject','fail_info':'badRequest','text':'wrong challenge password'}]}))"}}
        ]);
        crate::llm::actions::StartupExamples::new(llm, scripted, static_example)
    }
    fn group_name(&self) -> &'static str {
        "Security"
    }
}

impl Server for ScepProtocol {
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

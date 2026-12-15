use crate::llm::actions::{
    client_trait::{Client, ClientActionResult},
    protocol_trait::Protocol,
    ActionDefinition, Parameter, ParameterDefinition,
};
use crate::protocol::log_template::LogTemplate;
use crate::protocol::{ConnectContext, EventType};
use crate::server::scep::message::Cipher;
use anyhow::{bail, ensure, Context, Result};
use serde_json::{json, Value};
use std::sync::LazyLock;

#[derive(Default)]
pub struct ScepClientProtocol;
impl ScepClientProtocol {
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
        log_template: Some(LogTemplate::new().with_info(format!("-> SCEP {name}"))),
    }
}

fn get_ca_caps() -> ActionDefinition {
    action(
        "scep_get_ca_caps",
        "Ask the server which SCEP capabilities it has (GetCACaps)",
        vec![],
        json!({"type": "scep_get_ca_caps"}),
    )
}

fn get_ca_cert() -> ActionDefinition {
    action(
        "scep_get_ca_cert",
        "Fetch the CA certificate(s) (GetCACert); later requests are encrypted to the CA and its replies checked against it",
        vec![],
        json!({"type": "scep_get_ca_cert"}),
    )
}

fn enroll() -> ActionDefinition {
    action(
        "scep_enroll",
        "Ask for a certificate (PKCSReq, or RenewalReq with renew or renew_cert_path). NetGet builds the PKCS#10 request, signs the message with a self-signed certificate for the key (or the certificate being renewed), encrypts the request to the CA and reads the CertRep. Fetches the CA certificate first when the client has none. The issued certificate is reported as PEM and kept with its key for renew; a generated key stays in this client's memory and is returned only to whoever injected the action, never in an event.",
        vec![
            parameter("subject", "string", "The subject to request, RFC 4514, e.g. CN=device-17,O=Example", true),
            parameter("dns_names", "array", "DNS names for the subject alternative name extension", false),
            parameter("challenge_password", "string", "The challengePassword to put in the request; the client's challenge_password startup parameter when omitted", false),
            parameter("key_path", "string", "PEM file with an unencrypted RSA key to request for (PKCS#8 or PKCS#1); a 2048-bit key is generated when omitted", false),
            parameter("renew", "boolean", "true: send a RenewalReq for the certificate this client was issued last, signed with it and requested for its key", false),
            parameter("renew_cert_path", "string", "PEM certificate this CA issued for key_path's key: sends a RenewalReq signed with it", false),
            parameter("cipher", "string", "Encryption of the request: aes256-cbc (default), aes192-cbc, aes128-cbc or des-ede3-cbc", false),
        ],
        json!({"type": "scep_enroll", "subject": "CN=device-1", "dns_names": ["device-1.example.test"]}),
    )
}

fn poll() -> ActionDefinition {
    action(
        "scep_poll",
        "Ask again about a request the server left pending (CertPoll), by its transaction_id from the pending response",
        vec![parameter("transaction_id", "string", "The transaction_id of the pending response", true)],
        json!({"type": "scep_poll", "transaction_id": "3c1f9a"}),
    )
}

fn get_cert() -> ActionDefinition {
    action(
        "scep_get_cert",
        "Ask the CA for a certificate it issued, by serial number (GetCert); signed with the identity of the last enrollment (or a fresh one)",
        vec![parameter("serial", "string", "The serial number, hex", true)],
        json!({"type": "scep_get_cert", "serial": "4f2a01"}),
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
    vec![
        get_ca_caps(),
        get_ca_cert(),
        enroll(),
        poll(),
        get_cert(),
        disconnect(),
    ]
}

pub static CONNECTED_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "scep_connected",
        "The client is ready to talk to the SCEP server (nothing has been sent yet)",
        get_ca_cert().example.clone(),
    )
    .with_parameters(vec![
        parameter(
            "server",
            "string",
            "The SCEP service URL every operation is sent to: scheme, server address and path",
            true,
        ),
        parameter(
            "trusted",
            "string",
            "Subject of the CA certificate replies are checked against, when the client has one",
            false,
        ),
    ])
    .with_actions(actions())
});

pub static RESPONSE_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "scep_response",
        "The server's answer to the last operation, or that none arrived",
        disconnect().example.clone(),
    )
    .with_parameters(vec![
        parameter("operation", "string", "GetCACaps, GetCACert, PKCSReq, RenewalReq, CertPoll or GetCert", true),
        parameter("status", "string", "success, failure, pending, or no_response when the server could not be reached or its answer could not be read", true),
        parameter("capabilities", "array", "GetCACaps: the capabilities listed", false),
        parameter("ca_certificates", "array", "GetCACert: [{subject, serial, sha256_fingerprint, rsa, pem}] (pem absent for one over 16 KiB)", false),
        parameter("ca_trusted", "boolean", "Whether the CA in use is the client's ca_cert_path certificate or one it issued", false),
        parameter("transaction_id", "string", "The transactionID of a PKIOperation", false),
        parameter("fail_info", "string", "On failure: badAlg, badMessageCheck, badRequest, badTime or badCertId", false),
        parameter("fail_info_text", "string", "The server's failInfoText, when it sent one", false),
        parameter("signature", "string", "valid (the CertRep is signed by the CA in use or a certificate it issued), untrusted (it verifies with a certificate the CA did not issue) or invalid", false),
        parameter("nonce", "string", "matched (the recipientNonce is the senderNonce sent), mismatch or missing", false),
        parameter("transaction_matches", "boolean", "Whether the CertRep carries the transactionID sent", false),
        parameter("content_cipher", "string", "How the server encrypted a successful reply", false),
        parameter("certificate", "object", "On success: {subject, issuer, serial, not_before, not_after, dns_names, issued_by_ca, matches_key, pem} (pem_omitted instead of pem for one over 16 KiB). The private key is never in an event.", false),
        parameter("error", "string", "Why there was no response, when status is no_response", false),
    ])
    .with_actions(actions())
});

impl Protocol for ScepClientProtocol {
    fn protocol_name(&self) -> &'static str {
        "SCEP"
    }
    fn stack_name(&self) -> &'static str {
        "ETH>IP>TCP>HTTP>SCEP"
    }
    fn keywords(&self) -> Vec<&'static str> {
        vec![
            "scep",
            "rfc 8894",
            "simple certificate enrollment protocol",
            "pkiclient.exe",
        ]
    }
    fn description(&self) -> &'static str {
        "SCEP (RFC 8894) client: fetches the CA, enrolls, renews, polls a pending request and fetches certificates, verifying every CertRep"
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
            p("path", "string", "Path of the SCEP service on the server", json!("/scep"), Some(json!(super::DEFAULT_PATH))),
            p("scheme", "string", "http (default) or https", json!("http"), Some(json!(super::DEFAULT_SCHEME))),
            p("ca_file", "string", "PEM certificate(s) to trust for an https server, in addition to the system roots", json!("/etc/ssl/tls-root.pem"), None),
            p("ca_cert_path", "string", "PEM certificate of the CA (or the root above it): replies are checked against it and GetCACert's answer is reported trusted only when it matches", json!("/etc/ssl/scep-ca.pem"), None),
            p("challenge_password", "string", "challengePassword for enrollments that name none; never shown in events", json!("s3cret"), None),
        ]
    }
    fn metadata(&self) -> crate::protocol::metadata::ProtocolMetadataV2 {
        use crate::protocol::metadata::*;
        ProtocolMetadataV2::builder()
            .state(DevelopmentState::Experimental)
            .privilege_requirement(PrivilegeRequirement::None)
            .implementation("reqwest; pkiMessages as RustCrypto cms types shared with the SCEP server (src/server/scep/message.rs); PKCS#10 and the self-signed signer certificate from rcgen with an RSA key (rsa crate); CertRep signatures verified with ring")
            .llm_control("What to request, poll or fetch, and what to do with the CA's answer")
            .e2e_testing("tests/client/scep: micromdm/scep's scepserver 2.3.0 (Go, independent) answers GetCACaps, GetCACert, PKCSReq and RenewalReq, issuing into its depot and refusing a wrong challenge; a mocked model enrolls and disconnects; CertPoll and GetCert against NetGet's own server")
            .notes("Experimental until its real-peer suites have run green; they cover GetCACaps, GetCACert, PKCSReq and RenewalReq against micromdm/scep's scepserver; CertPoll and GetCert have been exercised only against NetGet's own server, since scepserver implements neither. Requests are RSA with SHA-256; certificate chains above the CA are not walked; validity periods and revocation are not checked.")
            .max_inbound_bytes(crate::server::scep::message::MAX_MESSAGE_BYTES)
            .history(HistoryMode::Last(SESSION_HISTORY_ENTRIES))
            .batching(BatchingMode::Unsupported)
            .build()
    }
    fn example_prompt(&self) -> &'static str {
        "Enroll CN=device-1 with the SCEP server at localhost:8080 using challenge password s3cret and tell me the certificate's serial"
    }
    fn get_startup_examples(&self) -> crate::llm::actions::StartupExamples {
        let llm = json!({"type":"open_client","protocol":"scep","remote_addr":"localhost:8080","instruction":"Enroll CN=device-1 and tell me the serial number of the certificate","startup_params":{"challenge_password":"s3cret"}});
        let mut static_example = llm.clone();
        static_example["event_handlers"] = json!([
            {"event_pattern":"scep_connected","handler":{"type":"static","actions":[enroll().example]}},
            {"event_pattern":"scep_response","handler":{"type":"static","actions":[]}}
        ]);
        let mut scripted = static_example.clone();
        scripted["event_handlers"][1]["handler"] = json!({"type":"script","language":"python","code":"import json,sys\nd=json.load(sys.stdin)['event']\nwait=d['status']=='pending'\nprint(json.dumps({'actions':[{'type':'scep_poll','transaction_id':d['transaction_id']}] if wait else []}))"});
        crate::llm::actions::StartupExamples::new(llm, scripted, static_example)
    }
    fn group_name(&self) -> &'static str {
        "Security"
    }
}

fn path_field(v: &Value, key: &str) -> Result<()> {
    if let Some(p) = v.get(key).filter(|p| !p.is_null()) {
        let p = p.as_str().with_context(|| format!("{key} is a path"))?;
        ensure!(
            !p.is_empty() && p.len() <= 1024 && !crate::utils::sanitize::has_controls(p),
            "{key} is a path"
        );
    }
    Ok(())
}

impl Client for ScepClientProtocol {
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
            "action exceeds the SCEP bounds"
        );
        match v["type"].as_str() {
            Some("scep_get_ca_caps" | "scep_get_ca_cert") => {}
            Some("scep_enroll") => {
                let subject = v["subject"]
                    .as_str()
                    .context("subject is an RFC 4514 name")?;
                super::parse_subject(subject)?;
                if let Some(names) = v.get("dns_names").filter(|n| !n.is_null()) {
                    let names = names.as_array().context("dns_names is an array")?;
                    ensure!(names.len() <= 32, "at most 32 dns_names");
                    for n in names {
                        let n = n.as_str().context("dns_names are strings")?;
                        ensure!(
                            !n.is_empty()
                                && n.len() <= 253
                                && n.bytes()
                                    .all(|b| b.is_ascii_alphanumeric() || b"-.*_".contains(&b)),
                            "{n:?} is not a DNS name"
                        );
                    }
                }
                if let Some(p) = v.get("challenge_password").filter(|p| !p.is_null()) {
                    let p = p.as_str().context("challenge_password is a string")?;
                    ensure!(
                        p.len() <= 255 && !crate::utils::sanitize::has_controls(p),
                        "challenge_password is at most 255 printable characters"
                    );
                }
                for key in ["key_path", "renew_cert_path"] {
                    path_field(&v, key)?;
                }
                if let Some(r) = v.get("renew").filter(|r| !r.is_null()) {
                    let r = r.as_bool().context("renew is a boolean")?;
                    ensure!(
                        !r || ["key_path", "renew_cert_path"]
                            .iter()
                            .all(|k| v.get(*k).is_none_or(|p| p.is_null())),
                        "renew renews this client's own certificate; key_path and renew_cert_path name another"
                    );
                }
                if v.get("renew_cert_path").is_some_and(|p| !p.is_null()) {
                    ensure!(
                        v.get("key_path").is_some_and(|p| !p.is_null()),
                        "renew_cert_path needs key_path, the key of the certificate being renewed"
                    );
                }
                if let Some(c) = v.get("cipher").filter(|c| !c.is_null()) {
                    let c = c.as_str().and_then(Cipher::from_name);
                    ensure!(
                        c.is_some_and(|c| c != Cipher::Des),
                        "cipher is aes256-cbc, aes192-cbc, aes128-cbc or des-ede3-cbc"
                    );
                }
            }
            Some("scep_poll") => {
                let t = v["transaction_id"]
                    .as_str()
                    .context("transaction_id is the pending response's")?;
                ensure!(
                    !t.is_empty() && t.len() <= crate::server::scep::message::MAX_TRANSACTION_ID,
                    "transaction_id is the pending response's"
                );
            }
            Some("scep_get_cert") => {
                crate::utils::pki::parse_serial(
                    v["serial"].as_str().context("serial is a hex string")?,
                )?;
            }
            Some("disconnect") => return Ok(ClientActionResult::Disconnect),
            _ => bail!("Unknown SCEP client action"),
        }
        Ok(ClientActionResult::Custom {
            name: v["type"].as_str().unwrap_or_default().into(),
            data: v,
        })
    }
}

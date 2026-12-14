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
pub struct EstClientProtocol;
impl EstClientProtocol {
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
        log_template: Some(LogTemplate::new().with_info(format!("-> EST {name}"))),
    }
}

fn label() -> Parameter {
    parameter(
        "label",
        "string",
        "CA label to address (/.well-known/est/<label>/...), 1 to 64 letters, digits, - or _; the startup label when omitted",
        false,
    )
}

fn get_cacerts() -> ActionDefinition {
    action(
        "est_get_cacerts",
        "Fetch the CA certificates (GET /cacerts) and report them, with whether the first one is a trusted certificate (ca_file) or was issued by one",
        vec![
            label(),
            parameter("cacerts_out_path", "string", "File to write the CA certificates to as PEM; an existing file is never overwritten", false),
        ],
        json!({"type": "est_get_cacerts"}),
    )
}

fn get_csrattrs() -> ActionDefinition {
    action(
        "est_get_csrattrs",
        "Ask which attributes the CA wants in a certificate request (GET /csrattrs)",
        vec![label()],
        json!({"type": "est_get_csrattrs"}),
    )
}

fn enroll() -> ActionDefinition {
    action(
        "est_enroll",
        "Request a new certificate (POST /simpleenroll). NetGet builds and signs the PKCS#10 request with a new key, or with key_path's, and sends the startup username and password as HTTP Basic credentials when there are any. The certificate is kept for est_reenroll.",
        vec![
            parameter("subject", "string", "The subject to request, RFC 4514, e.g. CN=device-17,O=Example", true),
            parameter("dns_names", "array", "DNS subject alternative names", false),
            parameter("ip_addresses", "array", "IP address subject alternative names", false),
            parameter("emails", "array", "Email subject alternative names", false),
            parameter("challenge_password", "string", "A challengePassword attribute for the request, when the CA asks for one", false),
            parameter("key_type", "string", "P-256 (default) or P-384, for a generated key", false),
            parameter("key_path", "string", "PEM file with an unencrypted PKCS#8 key to request for instead of generating one (e.g. to send a deferred request again)", false),
            parameter("key_out_path", "string", "File to write a generated key to (PEM, mode 0600) when the CA issues or defers; an existing file is never overwritten", false),
            parameter("cert_out_path", "string", "File to write the issued certificate to (PEM); an existing file is never overwritten", false),
            label(),
        ],
        json!({"type": "est_enroll", "subject": "CN=device-1", "dns_names": ["device-1.example.test"]}),
    )
}

fn reenroll() -> ActionDefinition {
    action(
        "est_reenroll",
        "Renew a certificate (POST /simplereenroll): the certificate being renewed is the TLS client certificate and the request repeats its subject and subject alternative names, signed with its key. Renews the certificate this client enrolled last unless cert_path and key_path name another.",
        vec![
            parameter("cert_path", "string", "PEM file with the certificate to renew (with key_path)", false),
            parameter("key_path", "string", "PEM file with that certificate's unencrypted PKCS#8 key", false),
            parameter("cert_out_path", "string", "File to write the renewed certificate to (PEM); an existing file is never overwritten", false),
            label(),
        ],
        json!({"type": "est_reenroll"}),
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
        get_cacerts(),
        get_csrattrs(),
        enroll(),
        reenroll(),
        disconnect(),
    ]
}

pub static CONNECTED_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "est_connected",
        "The client is ready to talk to the EST server (nothing has been sent yet)",
        get_cacerts().example.clone(),
    )
    .with_parameters(vec![
        parameter(
            "server",
            "string",
            "The EST base URL every operation is sent under: https://<server>/.well-known/est[/<label>]",
            true,
        ),
        parameter(
            "trusted",
            "array",
            "Subjects of the ca_file certificates the server is authenticated against (the explicit trust anchor); empty when only the system roots are trusted",
            true,
        ),
        parameter(
            "authentication",
            "string",
            "What the client presents: none, basic, certificate or basic_and_certificate",
            true,
        ),
    ])
    .with_actions(actions())
});

pub static RESPONSE_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "est_response",
        "The EST server's answer to the last operation, or that none arrived",
        disconnect().example.clone(),
    )
    .with_parameters(vec![
        parameter("operation", "string", "cacerts, csrattrs, simpleenroll or simplereenroll", true),
        parameter("status", "string", "success (cacerts, csrattrs), issued, pending (HTTP 202: send the request again after retry_after_secs), unauthorized (HTTP 401), rejected (any other HTTP error), or no_response when the server could not be reached or its answer could not be read", true),
        parameter("http_status", "number", "The HTTP status the server answered", false),
        parameter("text", "string", "The server's explanation of a refusal, at most 300 characters", false),
        parameter("retry_after_secs", "number", "Seconds the server asked the client to wait, on pending", false),
        parameter("ca_certificates", "array", "cacerts: the CA certificates, [{subject, serial (hex), not_after, sha256_fingerprint}]", false),
        parameter("ca_trusted", "boolean", "cacerts: whether the first CA certificate is a ca_file certificate or was issued by one", false),
        parameter("csr_attributes", "array", "csrattrs: [{oid, values}] where values are the object identifiers an attribute lists; an OID on its own has no values", false),
        parameter("certificate", "object", "simpleenroll, simplereenroll: the issued certificate {subject, serial (hex), not_after, sans, issued_by_ca, matches_key}", false),
        parameter("cert_out_path", "string", "Where the certificate was written, when the action asked for it", false),
        parameter("key_out_path", "string", "Where the generated key was written, when the action asked for it", false),
        parameter("cacerts_out_path", "string", "Where the CA certificates were written, when the action asked for it", false),
        parameter("error", "string", "Why there was no response, when status is no_response", false),
    ])
    .with_actions(actions())
});

/// A CA label as RFC 7030 §3.2.2 allows it in the path.
pub fn label_ok(l: &str) -> bool {
    !l.is_empty()
        && l.len() <= 64
        && l.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// A string field, when the action gives one.
fn optional_string<'a>(v: &'a Value, key: &str) -> Result<Option<&'a str>> {
    match v.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(x) => Ok(Some(
            x.as_str()
                .ok_or_else(|| anyhow::anyhow!("{key} is a string"))?,
        )),
    }
}

fn path_ok(p: &str) -> bool {
    !p.is_empty() && p.len() <= 1024 && !crate::utils::sanitize::has_controls(p)
}

impl Protocol for EstClientProtocol {
    fn protocol_name(&self) -> &'static str {
        "EST"
    }
    fn stack_name(&self) -> &'static str {
        "ETH>IP>TCP>TLS>HTTP>EST"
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
    fn description(&self) -> &'static str {
        "Enrollment over Secure Transport (RFC 7030) client: fetches CA certificates and CSR attributes, enrolls and re-enrolls certificates over HTTPS"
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
            p("ca_file", "string", "PEM certificate(s) the server's TLS certificate is checked against, besides the system roots: RFC 7030's explicit trust anchor. Issued certificates and /cacerts are judged against them too.", json!("/etc/netget/est-ca.pem"), None),
            p("label", "string", "CA label every operation addresses (/.well-known/est/<label>/...) unless an action names another", json!("devices"), None),
            p("username", "string", "HTTP Basic username sent with enrollments (with password)", json!("device"), None),
            p("password", "string", "HTTP Basic password sent with enrollments", json!("s3cret"), None),
            p("client_cert_path", "string", "PEM certificate (chain) presented as the TLS client certificate on every request (with client_key_path)", json!("/etc/netget/device.pem"), None),
            p("client_key_path", "string", "PEM file with client_cert_path's unencrypted PKCS#8 key", json!("/etc/netget/device.key"), None),
        ]
    }
    fn metadata(&self) -> crate::protocol::metadata::ProtocolMetadataV2 {
        use crate::protocol::metadata::*;
        ProtocolMetadataV2::builder()
            .state(DevelopmentState::Experimental)
            .privilege_requirement(PrivilegeRequirement::None)
            .implementation("reqwest over rustls (ca_file as the explicit trust anchor, an optional TLS client certificate); PKCS#10 requests built as RustCrypto x509-cert types and signed with an rcgen key; PKCS#7 certs-only answers read through the cms crate after an iterative depth screen")
            .llm_control("What to fetch, enroll or renew, with which subject, names and key, and what to do with the CA's answer")
            .e2e_testing("tests/client/est: globalsign/est's estserver 1.0.6 (Go, independent) serves cacerts and csrattrs, issues, refuses (403) and defers (202) through its mock CA's trigger label, and renews the issued certificate presented as the TLS client certificate; a mocked model enrolls and disconnects; response size and nesting bounds against a test-written TLS server")
            .notes("Experimental until its suite has run green against estserver. No fullcmc, serverkeygen or TLS channel binding (tls-unique); the issued certificate's chain is one level (a CA certificate or its direct issue); validity periods and revocation are not checked.")
            .max_inbound_bytes(super::MAX_RESPONSE)
            .history(HistoryMode::Last(SESSION_HISTORY_ENTRIES))
            .batching(BatchingMode::Unsupported)
            .build()
    }
    fn example_prompt(&self) -> &'static str {
        "Enroll CN=device-7 with the EST server at localhost:8443 trusting /tmp/ca.pem, user device password s3cret, and save the certificate to /tmp/device-7.pem"
    }
    fn get_startup_examples(&self) -> crate::llm::actions::StartupExamples {
        let llm = json!({"type":"open_client","protocol":"est","remote_addr":"localhost:8443","instruction":"Fetch the CA certificates, then enroll CN=device-1 for device-1.example.test and tell me the serial","startup_params":{"ca_file":"/etc/netget/est-ca.pem","username":"device","password":"s3cret"}});
        let mut static_example = llm.clone();
        static_example["event_handlers"] = json!([
            {"event_pattern":"est_connected","handler":{"type":"static","actions":[enroll().example]}},
            {"event_pattern":"est_response","handler":{"type":"static","actions":[]}}
        ]);
        let mut scripted = static_example.clone();
        scripted["event_handlers"][1]["handler"] = json!({"type":"script","language":"python","code":"import json,sys\nd=json.load(sys.stdin)['event']\nprint(json.dumps({'actions':[{'type':'disconnect'}] if d['status']=='issued' else []}))"});
        crate::llm::actions::StartupExamples::new(llm, scripted, static_example)
    }
    fn group_name(&self) -> &'static str {
        "Security"
    }
}

impl Client for EstClientProtocol {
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
            "action exceeds the EST bounds"
        );
        let given = |key: &str| v.get(key).is_some_and(|x| !x.is_null());
        let string = |key: &str| optional_string(&v, key);
        let paths = |keys: &[&str]| -> Result<()> {
            for key in keys {
                if let Some(p) = optional_string(&v, key)? {
                    ensure!(path_ok(p), "{key} is a path");
                }
            }
            Ok(())
        };
        match v["type"].as_str() {
            Some("disconnect") => return Ok(ClientActionResult::Disconnect),
            Some("est_get_cacerts") => paths(&["cacerts_out_path"])?,
            Some("est_get_csrattrs") => {}
            Some("est_enroll") => {
                let subject = string("subject")?.unwrap_or_default();
                crate::client::scep::parse_subject(subject)?;
                for key in ["dns_names", "ip_addresses", "emails"] {
                    if given(key) {
                        let list = v[key]
                            .as_array()
                            .ok_or_else(|| anyhow::anyhow!("{key} is an array"))?;
                        ensure!(list.len() <= 100, "{key} holds at most 100 names");
                        for item in list {
                            let text = item
                                .as_str()
                                .ok_or_else(|| anyhow::anyhow!("{key} holds strings"))?;
                            if key == "ip_addresses" {
                                text.parse::<std::net::IpAddr>().map_err(|_| {
                                    anyhow::anyhow!("{text:?} is not an IP address")
                                })?;
                            } else {
                                ensure!(
                                    !text.is_empty()
                                        && text.len() <= 253
                                        && text.is_ascii()
                                        && !crate::utils::sanitize::has_controls(text),
                                    "{key} holds ASCII names of at most 253 characters"
                                );
                            }
                        }
                    }
                }
                if let Some(p) = string("challenge_password")? {
                    ensure!(
                        p.len() <= 255 && !crate::utils::sanitize::has_controls(p),
                        "challenge_password is at most 255 printable characters"
                    );
                }
                if let Some(k) = string("key_type")? {
                    ensure!(k == "P-256" || k == "P-384", "key_type is P-256 or P-384");
                }
                ensure!(
                    !(given("key_path") && given("key_out_path")),
                    "key_out_path writes a generated key; with key_path nothing is generated"
                );
                paths(&["key_path", "key_out_path", "cert_out_path"])?;
            }
            Some("est_reenroll") => {
                ensure!(
                    given("cert_path") == given("key_path"),
                    "cert_path and key_path go together"
                );
                paths(&["cert_path", "key_path", "cert_out_path"])?;
            }
            _ => bail!("Unknown EST client action"),
        }
        if let Some(l) = string("label")? {
            ensure!(
                label_ok(l),
                "label is 1 to 64 letters, digits, - or _"
            );
        }
        Ok(ClientActionResult::Custom {
            name: v["type"].as_str().unwrap_or_default().into(),
            data: v,
        })
    }
}

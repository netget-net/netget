//! Enrollment over Secure Transport client (RFC 7030): cacerts, csrattrs, simpleenroll and
//! simplereenroll over HTTPS, the server checked against `ca_file` (the explicit trust anchor),
//! reporting what each answer says and whether an issued certificate traces to the CA.
pub mod actions;
use crate::client::llm_budget::call_llm_for_client;
use crate::llm::actions::client_trait::{Client, ClientActionResult};
use crate::logging::emit::Log;
use crate::protocol::{ConnectContext, Event};
use crate::server::est::csr::sans_of;
use crate::server::scep::message::{read_certs_only, screen};
use crate::state::client_handles::{ClientCommand, ClientSendOutcome};
use crate::state::{AccessLogOwner, ClientStatus};
use crate::utils::pki;
pub use actions::EstClientProtocol;
use anyhow::{anyhow, bail, ensure, Context, Result};
use base64::Engine;
use der::asn1::{Any, BitString, Ia5String, ObjectIdentifier, OctetString, SetOfVec};
use der::{Decode, Encode, Tag, Tagged};
use rcgen::{KeyPair, PublicKeyData, SigningKey};
use serde_json::{json, Value};
use spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
use std::net::SocketAddr;
use std::time::Duration;
use tokio::sync::mpsc;
use x509_cert::attr::Attribute;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::SubjectAltName;
use x509_cert::ext::Extension;
use x509_cert::name::Name;
use x509_cert::request::{CertReq, CertReqInfo, ExtensionReq, Version};
use x509_cert::Certificate;

/// The RFC 7030 path every operation lives under.
pub const PREFIX: &str = "/.well-known/est";
/// The largest response body read (base64 text; a certs-only answer with a three-certificate
/// chain is about 3 KiB). The DER inside is screened for depth before any typed decode
/// (`crate::server::scep::message::screen`, at most `MAX_DEPTH` levels).
pub const MAX_RESPONSE: usize = 64 * 1024;
/// How many operations the model may chain from one event before its further ones are dropped.
pub const MAX_FOLLOWUPS: usize = 4;
/// The most CSR attributes reported from one /csrattrs answer.
pub const MAX_CSR_ATTRIBUTES: usize = 64;
/// The longest Retry-After honoured in a report, in seconds.
const MAX_RETRY_AFTER: u64 = 7 * 86_400;
/// The longest certificate PEM an event or result carries; a longer one is summarised without it.
pub const MAX_CERT_PEM: usize = 16 * 1024;
/// How many deferred enrollments keep their generated key for the retry.
pub const MAX_PENDING: usize = 16;
const TIMEOUT: Duration = Duration::from_secs(30);
const ID_SUBJECT_ALT_NAME: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.17");
const ID_CHALLENGE_PASSWORD: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.7");

/// A key and the certificate issued for it: what a re-enrollment presents.
#[derive(Clone)]
struct Enrolled {
    key_pem: String,
    chain_pem: String,
    cert: Certificate,
}

struct Session {
    remote: String,
    /// The HTTP client for every request, presenting the startup client certificate if any.
    http: reqwest::Client,
    /// `ca_file`'s certificates: the TLS trust anchor and what CA certificates are judged against.
    roots: Vec<Certificate>,
    label: Option<String>,
    credentials: Option<(String, String)>,
    /// What /cacerts last returned.
    cacerts: Vec<Certificate>,
    /// The certificate this client enrolled last, for est_reenroll.
    last: Option<Enrolled>,
    /// Deferred (HTTP 202) enrollments: the subject and the key their retry must request for,
    /// at most `MAX_PENDING`, oldest dropped first. In memory only; gone when the client stops.
    pending: Vec<(String, String)>,
}

fn read_text(path: &str, what: &str) -> Result<String> {
    let meta = std::fs::metadata(path).with_context(|| format!("reading {what} {path}"))?;
    ensure!(meta.len() <= 256 * 1024, "{what} {path} is over 256 KiB");
    std::fs::read_to_string(path).with_context(|| format!("reading {what} {path}"))
}

/// An HTTPS client (`pki::http_client_builder`) over rustls, `roots` trusted beside the system
/// roots, and `identity` (certificate chain and key, PEM) as the TLS client certificate when
/// given.
fn http_client(
    remote: &str,
    roots: &[Certificate],
    identity: Option<&str>,
) -> Result<reqwest::Client> {
    let mut builder = pki::http_client_builder(remote, TIMEOUT, "netget-est").use_rustls_tls();
    for root in roots {
        builder = builder.add_root_certificate(reqwest::Certificate::from_der(&root.to_der()?)?);
    }
    if let Some(pem) = identity {
        builder = builder.identity(
            reqwest::Identity::from_pem(pem.as_bytes())
                .context("the client certificate and key do not form a TLS identity")?,
        );
    }
    Ok(builder.build()?)
}

/// A certificate chain file and its key file, checked to belong together: (chain PEM + key PEM,
/// the leaf, the key PEM).
fn identity_from_files(cert_path: &str, key_path: &str) -> Result<(String, Certificate, String)> {
    let chain = pki::load_certificates(cert_path, "cert_path")?;
    let key_pem = read_text(key_path, "key_path")?;
    let key = KeyPair::from_pem(&key_pem)
        .map_err(|_| anyhow!("key_path {key_path} must hold an unencrypted PKCS#8 key"))?;
    let leaf = chain[0].clone();
    ensure!(
        key.der_bytes()
            == leaf
                .tbs_certificate
                .subject_public_key_info
                .subject_public_key
                .raw_bytes(),
        "key_path does not belong to cert_path's first certificate"
    );
    let mut pem = String::new();
    for cert in &chain {
        pem.push_str(&pki::pem("CERTIFICATE", &cert.to_der()?));
    }
    Ok((pem, leaf, key_pem))
}

pub async fn connect(ctx: ConnectContext) -> Result<SocketAddr> {
    ensure!(
        !ctx.remote_addr.trim().is_empty(),
        "an EST client needs the server's address"
    );
    let p = ctx.startup_params.as_ref();
    let s = |k: &str| -> Result<Option<String>> {
        Ok(p.map(|p| p.get_optional_string(k)).transpose()?.flatten())
    };
    let roots = match s("ca_file")? {
        Some(file) => pki::load_certificates(&file, "ca_file")?,
        None => Vec::new(),
    };
    let label = s("label")?;
    if let Some(l) = &label {
        ensure!(
            actions::label_ok(l),
            "label is 1 to 64 letters, digits, - or _"
        );
    }
    let credentials = match (s("username")?, s("password")?) {
        (Some(user), Some(pass)) => {
            ensure!(
                !user.contains(':')
                    && user.chars().count() <= 256
                    && pass.chars().count() <= 256
                    && !crate::utils::sanitize::has_controls(&user)
                    && !crate::utils::sanitize::has_controls(&pass),
                "username (no colon) and password are at most 256 printable characters"
            );
            Some((user, pass))
        }
        (None, None) => None,
        _ => bail!("username and password go together"),
    };
    let identity = match (s("client_cert_path")?, s("client_key_path")?) {
        (Some(c), Some(k)) => {
            let (chain, _, key) = identity_from_files(&c, &k)?;
            Some(format!("{chain}{key}"))
        }
        (None, None) => None,
        _ => bail!("client_cert_path and client_key_path go together"),
    };
    let http = http_client(&ctx.remote_addr, &roots, identity.as_deref())?;
    let authentication = match (credentials.is_some(), identity.is_some()) {
        (false, false) => "none",
        (true, false) => "basic",
        (false, true) => "certificate",
        (true, true) => "basic_and_certificate",
    };
    let trusted: Vec<String> = roots
        .iter()
        .map(|c| crate::utils::sanitize::line_field(&c.tbs_certificate.subject.to_string()))
        .collect();
    let session = Session {
        remote: ctx.remote_addr.clone(),
        http,
        roots,
        label,
        credentials,
        cacerts: Vec::new(),
        last: None,
        pending: Vec::new(),
    };
    let server = session.base(None);
    ctx.state
        .update_client_status(ctx.client_id, ClientStatus::Connected)
        .await;
    let external =
        crate::client::command_support::register_command_channel(&ctx.state, ctx.client_id).await;
    let (internal_tx, internal_rx) = mpsc::channel::<(Value, usize)>(16);
    let (event_tx, mut event_rx) = mpsc::channel::<(Event, usize)>(16);
    event_tx.try_send((
        Event::new(
            &actions::CONNECTED_EVENT,
            json!({"server": server, "trusted": trusted, "authentication": authentication}),
        ),
        0,
    ))?;
    let events_ctx = ctx.clone();
    let dispatcher = tokio::spawn(async move {
        let protocol = EstClientProtocol;
        while let Some((event, depth)) = event_rx.recv().await {
            let instruction = events_ctx
                .state
                .get_instruction_for_client(events_ctx.client_id)
                .await
                .unwrap_or_default();
            let memory = events_ctx
                .state
                .get_memory_for_client(events_ctx.client_id)
                .await
                .unwrap_or_default();
            match call_llm_for_client(
                &events_ctx.llm_client,
                &events_ctx.state,
                events_ctx.client_id.to_string(),
                &instruction,
                &memory,
                Some(&event),
                &protocol,
                &events_ctx.status_tx,
            )
            .await
            {
                Ok(result) => {
                    if let Some(memory) = result.memory_updates {
                        events_ctx
                            .state
                            .set_memory_for_client(events_ctx.client_id, memory)
                            .await;
                    }
                    for action in result.actions {
                        if depth >= MAX_FOLLOWUPS && action["type"] != "disconnect" {
                            Log::new(Some(&events_ctx.status_tx)).warn(format!(
                                "EST client: follow-up limit ({MAX_FOLLOWUPS}) reached; {} not sent",
                                action["type"]
                            ));
                            continue;
                        }
                        if internal_tx.send((action, depth + 1)).await.is_err() {
                            return;
                        }
                    }
                }
                Err(e) => {
                    Log::new(Some(&events_ctx.status_tx)).warn(format!("EST client handler: {e}"))
                }
            }
        }
    });
    ctx.state
        .register_client_task(ctx.client_id, dispatcher)
        .await;
    let session_ctx = ctx.clone();
    let task = tokio::spawn(async move {
        run(&session_ctx, session, external, internal_rx, event_tx).await;
        session_ctx
            .state
            .update_client_status(session_ctx.client_id, ClientStatus::Disconnected)
            .await;
        session_ctx
            .state
            .remove_client_handle(session_ctx.client_id)
            .await;
        let _ = session_ctx.status_tx.send("__UPDATE_UI__".into());
    });
    ctx.state.register_client_task(ctx.client_id, task).await;
    Ok("0.0.0.0:0".parse()?)
}

fn reply(command: Option<ClientCommand>, outcome: Result<ClientSendOutcome>) {
    if let Some(c) = command {
        crate::client::command_support::reply(c, outcome);
    }
}

fn operation_name(action: &Value) -> &'static str {
    match action["type"].as_str() {
        Some("est_get_cacerts") => "cacerts",
        Some("est_get_csrattrs") => "csrattrs",
        Some("est_enroll") => "simpleenroll",
        _ => "simplereenroll",
    }
}

async fn run(
    ctx: &ConnectContext,
    mut s: Session,
    mut external: mpsc::Receiver<ClientCommand>,
    mut internal: mpsc::Receiver<(Value, usize)>,
    events: mpsc::Sender<(Event, usize)>,
) {
    loop {
        let (action, depth, command) = tokio::select! {
            c = external.recv() => match c { Some(c) => (c.action.clone(), 0, Some(c)), None => return },
            a = internal.recv() => match a { Some((a, depth)) => (a, depth, None), None => return },
        };
        match EstClientProtocol.execute_action(action.clone()) {
            Ok(ClientActionResult::Disconnect) => {
                reply(command, Ok(ClientSendOutcome::Disconnected));
                return;
            }
            Ok(_) => {}
            Err(e) => {
                reply(
                    command,
                    Ok(ClientSendOutcome::Rejected {
                        error: e.to_string(),
                    }),
                );
                continue;
            }
        }
        let operation = operation_name(&action);
        // An operation that cannot be built is the action's fault; one that was sent always
        // ends in an event, so a server that is down or answers nonsense is not silence.
        let (mut data, sent, key_pem) = match perform(&mut s, &action).await {
            Err(Failure::Unsent(e)) => {
                Log::new(Some(&ctx.status_tx)).warn(format!("EST {operation} not sent: {e:#}"));
                reply(
                    command,
                    Ok(ClientSendOutcome::Rejected {
                        error: format!("{e:#}"),
                    }),
                );
                continue;
            }
            Err(Failure::NoResponse(sent, e)) => {
                Log::new(Some(&ctx.status_tx))
                    .warn(format!("EST {operation} to {} failed", s.remote));
                Log::new(Some(&ctx.status_tx)).debug(format!("EST {operation}: {e:#}"));
                (
                    json!({
                        "status": "no_response",
                        "error": crate::utils::truncate_str(
                            &crate::utils::sanitize::line_field(&format!("{e:#}")),
                            300,
                        ),
                    }),
                    sent,
                    None,
                )
            }
            Ok(v) => v,
        };
        data["operation"] = json!(operation);
        Log::new(Some(&ctx.status_tx)).info(format!(
            "EST {operation}: {}",
            data["status"].as_str().unwrap_or_default()
        ));
        if command.is_some() {
            ctx.state
                .record_access_log(
                    AccessLogOwner::Client(ctx.client_id.as_u32()),
                    "EST",
                    None,
                    "injected_action",
                    json!({"type": action["type"]}),
                    vec![json!({"status": data["status"]})],
                )
                .await;
        }
        // A key generated for a model's request stays in the session (est_reenroll, a
        // deferred retry); only a caller who injected the request receives it.
        reply(command, Ok(result_for_caller(&data, sent, key_pem)));
        if events
            .send((Event::new(&actions::RESPONSE_EVENT, data), depth))
            .await
            .is_err()
        {
            return;
        }
    }
}

/// What `send_to_client` returns: the event data, plus a key NetGet generated for the request.
/// The key goes to the caller only: the event (what the model, the access log and the status
/// line see) never carries it.
fn result_for_caller(data: &Value, sent: usize, key_pem: Option<String>) -> ClientSendOutcome {
    let mut report = data.clone();
    let status = data["status"].as_str().unwrap_or_default();
    report["reply_count"] = json!(if status == "no_response" { 0 } else { 1 });
    report["summary"] = json!([format!(
        "EST {}: {status}",
        data["operation"].as_str().unwrap_or_default()
    )]);
    if let Some(key) = key_pem {
        report["private_key_pem"] = json!(key);
    }
    ClientSendOutcome::Probed {
        bytes_sent: sent,
        report,
    }
}

enum Failure {
    /// Nothing was sent.
    Unsent(anyhow::Error),
    /// Sent (this many bytes); no usable answer.
    NoResponse(usize, anyhow::Error),
}

fn unsent<T>(r: Result<T>) -> Result<T, Failure> {
    r.map_err(Failure::Unsent)
}

/// What came back: status, the Retry-After header, the body.
struct Answer {
    status: u16,
    retry_after: Option<u64>,
    body: Vec<u8>,
}

impl Session {
    /// `https://<server>/.well-known/est[/<label>]`.
    fn base(&self, label: Option<&str>) -> String {
        match label.or(self.label.as_deref()) {
            Some(l) => format!("https://{}{PREFIX}/{l}", self.remote),
            None => format!("https://{}{PREFIX}", self.remote),
        }
    }

    /// Whether `cert` is a trusted certificate, or was issued by one or by a /cacerts certificate.
    fn traced(&self, cert: &Certificate) -> bool {
        self.roots
            .iter()
            .chain(self.cacerts.iter())
            .any(|ca| ca == cert || pki::issued_by(cert, ca))
    }
}

async fn read_answer(resp: reqwest::Response) -> Result<Answer> {
    let mut resp = resp;
    let status = resp.status().as_u16();
    let retry_after = resp
        .headers()
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(|v| v.min(MAX_RETRY_AFTER));
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        ensure!(
            body.len() + chunk.len() <= MAX_RESPONSE,
            "response over {} KiB",
            MAX_RESPONSE / 1024
        );
        body.extend_from_slice(&chunk);
    }
    Ok(Answer {
        status,
        retry_after,
        body,
    })
}

/// RFC 7030 §4.1.3, §4.2.3, §4.5.2: base64 with any whitespace.
fn base64_body(body: &[u8]) -> Result<Vec<u8>> {
    let compact: Vec<u8> = body
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    base64::engine::general_purpose::STANDARD
        .decode(&compact)
        .map_err(|_| anyhow!("the answer is not base64"))
}

/// The server's explanation of an HTTP error, as a handler may see it.
fn refusal(answer: &Answer) -> Value {
    let status = match answer.status {
        202 => "pending",
        401 => "unauthorized",
        _ => "rejected",
    };
    let text = String::from_utf8_lossy(&answer.body);
    let mut data = json!({
        "status": status,
        "http_status": answer.status,
        "text": crate::utils::truncate_str(&crate::utils::sanitize::line_field(text.trim()), 300),
    });
    if let Some(secs) = answer.retry_after {
        data["retry_after_secs"] = json!(secs);
    }
    data
}

/// A certificate as events report it, its PEM included up to `MAX_CERT_PEM`.
fn certificate_summary(cert: &Certificate) -> Value {
    let tbs = &cert.tbs_certificate;
    let pem = certificate_pem(cert);
    let mut summary = json!({
        "subject": crate::utils::sanitize::line_field(&tbs.subject.to_string()),
        "serial": pki::serial_hex(tbs.serial_number.as_bytes()),
        "not_after": pki::rfc3339(tbs.validity.not_after.to_unix_duration().as_secs()),
        "sha256_fingerprint": cert
            .to_der()
            .map(|d| hex::encode(pki::hash_by_name("sha256").map(|h| h.digest(&d)).unwrap_or_default()))
            .unwrap_or_default(),
    });
    if pem.len() <= MAX_CERT_PEM {
        summary["pem"] = json!(pem);
    } else {
        summary["pem_omitted"] = json!(format!("the PEM is over {} KiB", MAX_CERT_PEM / 1024));
    }
    summary
}

fn certificate_sans(cert: &Certificate) -> Option<&Extension> {
    cert.tbs_certificate
        .extensions
        .iter()
        .flatten()
        .find(|e| e.extn_id == ID_SUBJECT_ALT_NAME)
}

async fn get(s: &Session, label: Option<&str>, operation: &str) -> Result<Answer> {
    let resp = s
        .http
        .get(format!("{}/{operation}", s.base(label)))
        .send()
        .await
        .context("sending the request")?;
    read_answer(resp).await
}

/// Send one operation: the event data, the bytes sent, and a generated key for the caller.
async fn perform(
    s: &mut Session,
    action: &Value,
) -> Result<(Value, usize, Option<String>), Failure> {
    let label = action["label"].as_str();
    match action["type"].as_str() {
        Some("est_get_cacerts") => {
            let answer = get(s, label, "cacerts")
                .await
                .map_err(|e| Failure::NoResponse(0, e))?;
            if answer.status != 200 {
                return Ok((refusal(&answer), 0, None));
            }
            let certs = base64_body(&answer.body)
                .and_then(|der| read_certs_only(&der))
                .map_err(|e| Failure::NoResponse(0, e))?;
            if certs.is_empty() {
                return Err(Failure::NoResponse(
                    0,
                    anyhow!("the answer holds no certificate"),
                ));
            }
            s.cacerts = certs.clone();
            let trusted = s
                .roots
                .iter()
                .any(|r| *r == certs[0] || pki::issued_by(&certs[0], r));
            Ok((
                json!({
                    "status": "success",
                    "http_status": 200,
                    "ca_certificates": certs.iter().map(certificate_summary).collect::<Vec<_>>(),
                    "ca_trusted": trusted,
                }),
                0,
                None,
            ))
        }
        Some("est_get_csrattrs") => {
            let answer = get(s, label, "csrattrs")
                .await
                .map_err(|e| Failure::NoResponse(0, e))?;
            match answer.status {
                // RFC 7030 §4.5.2: no attributes to ask for.
                204 => Ok((
                    json!({"status": "success", "http_status": 204, "csr_attributes": []}),
                    0,
                    None,
                )),
                200 if answer.body.iter().all(|b| b.is_ascii_whitespace()) => Ok((
                    json!({"status": "success", "http_status": 200, "csr_attributes": []}),
                    0,
                    None,
                )),
                200 => {
                    let attributes = base64_body(&answer.body)
                        .and_then(|der| read_csr_attributes(&der))
                        .map_err(|e| Failure::NoResponse(0, e))?;
                    Ok((
                        json!({"status": "success", "http_status": 200, "csr_attributes": attributes}),
                        0,
                        None,
                    ))
                }
                _ => Ok((refusal(&answer), 0, None)),
            }
        }
        Some("est_enroll") => enroll(s, action, label).await,
        _ => reenroll(s, action, label).await,
    }
}

/// /csrattrs (RFC 7030 §4.5.2): `SEQUENCE OF AttrOrOID`, each an OID or an attribute whose
/// values are reported when they are OIDs.
fn read_csr_attributes(der: &[u8]) -> Result<Vec<Value>> {
    screen(der)?;
    let items = Vec::<Any>::from_der(der).map_err(|e| anyhow!("not a CsrAttrs sequence: {e}"))?;
    ensure!(
        items.len() <= MAX_CSR_ATTRIBUTES,
        "more than {MAX_CSR_ATTRIBUTES} CSR attributes"
    );
    items
        .iter()
        .map(|item| match item.tag() {
            Tag::ObjectIdentifier => {
                let oid: ObjectIdentifier = item
                    .decode_as()
                    .map_err(|e| anyhow!("a CSR attribute OID: {e}"))?;
                Ok(json!({"oid": oid.to_string(), "values": []}))
            }
            Tag::Sequence => {
                let attribute = Attribute::from_der(&item.to_der()?)
                    .map_err(|e| anyhow!("a CSR attribute: {e}"))?;
                let values: Vec<String> = attribute
                    .values
                    .iter()
                    .filter_map(|v| v.decode_as::<ObjectIdentifier>().ok())
                    .map(|o| o.to_string())
                    .collect();
                Ok(json!({"oid": attribute.oid.to_string(), "values": values}))
            }
            other => bail!("a CSR attribute is neither an OID nor an attribute ({other})"),
        })
        .collect()
}

/// The signature algorithm a key signs a request with.
fn signature_algorithm(key: &KeyPair) -> Result<AlgorithmIdentifierOwned> {
    let alg = key.algorithm();
    let (oid, parameters) = if alg == &rcgen::PKCS_ECDSA_P256_SHA256 {
        (pki::oid::ECDSA_SHA256, None)
    } else if alg == &rcgen::PKCS_ECDSA_P384_SHA384 {
        (pki::oid::ECDSA_SHA384, None)
    } else if alg == &rcgen::PKCS_ED25519 {
        (pki::oid::ED25519, None)
    } else if alg == &rcgen::PKCS_RSA_SHA256 {
        (pki::oid::RSA_SHA256, Some(Any::null()))
    } else {
        bail!("the key is not ECDSA P-256 or P-384, Ed25519 or RSA")
    };
    Ok(AlgorithmIdentifierOwned { oid, parameters })
}

/// A PKCS#10 request for `subject`, signed with `key`, carrying a subjectAltName extension
/// request and a challengePassword when given.
fn build_csr(
    key: &KeyPair,
    subject: Name,
    sans: Option<Extension>,
    challenge_password: Option<&str>,
) -> Result<Vec<u8>> {
    let mut attributes = SetOfVec::new();
    if let Some(ext) = sans {
        attributes.insert(Attribute::try_from(ExtensionReq(vec![ext]))?)?;
    }
    if let Some(p) = challenge_password {
        let mut values = SetOfVec::new();
        values.insert(Any::encode_from(&der::asn1::Utf8StringRef::new(p)?)?)?;
        attributes.insert(Attribute {
            oid: ID_CHALLENGE_PASSWORD,
            values,
        })?;
    }
    let info = CertReqInfo {
        version: Version::V1,
        subject,
        public_key: SubjectPublicKeyInfoOwned::from_der(&key.subject_public_key_info())
            .map_err(|e| anyhow!("the key's public key: {e}"))?,
        attributes,
    };
    let signature = key
        .sign(&info.to_der()?)
        .map_err(|e| anyhow!("signing the request: {e}"))?;
    Ok(CertReq {
        info,
        algorithm: signature_algorithm(key)?,
        signature: BitString::from_bytes(&signature)?,
    }
    .to_der()?)
}

/// The subjectAltName extension for an enrollment's names, or none when it names none.
fn requested_sans(action: &Value) -> Result<Option<Extension>> {
    let list = |key: &str| -> Vec<String> {
        action[key]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect()
    };
    let mut names = Vec::new();
    for name in list("dns_names") {
        names.push(GeneralName::DnsName(Ia5String::new(&name)?));
    }
    for ip in list("ip_addresses") {
        let bytes = match ip.parse::<std::net::IpAddr>()? {
            std::net::IpAddr::V4(v) => v.octets().to_vec(),
            std::net::IpAddr::V6(v) => v.octets().to_vec(),
        };
        names.push(GeneralName::IpAddress(OctetString::new(bytes)?));
    }
    for email in list("emails") {
        names.push(GeneralName::Rfc822Name(Ia5String::new(&email)?));
    }
    if names.is_empty() {
        return Ok(None);
    }
    Ok(Some(Extension {
        extn_id: ID_SUBJECT_ALT_NAME,
        critical: false,
        extn_value: OctetString::new(SubjectAltName(names).to_der()?)?,
    }))
}

/// POST a PKCS#10 request (RFC 7030 §4.2.1): the event data, the bytes sent, and the issued
/// certificate when there is one.
async fn request(
    s: &Session,
    http: &reqwest::Client,
    label: Option<&str>,
    operation: &str,
    csr: &[u8],
    key: &KeyPair,
) -> Result<(Value, usize, Option<Certificate>), Failure> {
    let body = base64::engine::general_purpose::STANDARD.encode(csr);
    let sent = body.len();
    let mut req = http
        .post(format!("{}/{operation}", s.base(label)))
        .header("content-type", "application/pkcs10")
        .header("content-transfer-encoding", "base64")
        .body(body);
    if let Some((user, pass)) = &s.credentials {
        req = req.basic_auth(user, Some(pass));
    }
    let answer = match req.send().await {
        Ok(resp) => read_answer(resp)
            .await
            .map_err(|e| Failure::NoResponse(sent, e))?,
        Err(e) => {
            return Err(Failure::NoResponse(
                sent,
                anyhow!(e).context("sending the request"),
            ))
        }
    };
    if answer.status != 200 {
        return Ok((refusal(&answer), sent, None));
    }
    let certs = base64_body(&answer.body)
        .and_then(|der| read_certs_only(&der))
        .map_err(|e| Failure::NoResponse(sent, e))?;
    // §4.2.3 allows the chain beside the certificate: the issued one is the one for this key.
    let ours = |c: &&Certificate| {
        c.tbs_certificate
            .subject_public_key_info
            .subject_public_key
            .raw_bytes()
            == key.der_bytes()
    };
    let matches_key = certs.iter().any(|c| ours(&c));
    let issued = certs
        .iter()
        .find(ours)
        .or_else(|| certs.first())
        .cloned()
        .ok_or_else(|| Failure::NoResponse(sent, anyhow!("the answer holds no certificate")))?;
    let mut summary = certificate_summary(&issued);
    summary["sans"] = json!(certificate_sans(&issued)
        .and_then(|e| sans_of(e.extn_value.as_bytes()).ok())
        .unwrap_or_default()
        .iter()
        .map(|n| n.to_json())
        .collect::<Vec<_>>());
    summary["issued_by_ca"] = json!(s.traced(&issued));
    summary["matches_key"] = json!(matches_key);
    Ok((
        json!({"status": "issued", "http_status": 200, "certificate": summary}),
        sent,
        Some(issued),
    ))
}

async fn enroll(
    s: &mut Session,
    action: &Value,
    label: Option<&str>,
) -> Result<(Value, usize, Option<String>), Failure> {
    let (subject, _) = unsent(crate::client::scep::parse_subject(
        action["subject"].as_str().unwrap_or_default(),
    ))?;
    let subject_text = subject.to_string();
    let deferred = s.pending.iter().position(|(sub, _)| *sub == subject_text);
    // A deferred request is sent again for the key it was made with (RFC 7030 §4.2.3).
    let (key, source) = match (action["key_path"].as_str(), deferred) {
        (Some(path), _) => (
            unsent(read_text(path, "key_path").and_then(|pem| {
                KeyPair::from_pem(&pem)
                    .map_err(|_| anyhow!("key_path {path} must hold an unencrypted PKCS#8 key"))
            }))?,
            "key_path",
        ),
        (None, Some(i)) => (
            unsent(
                KeyPair::from_pem(&s.pending[i].1)
                    .map_err(|e| anyhow!("the deferred request's key: {e}")),
            )?,
            "deferred_request",
        ),
        (None, None) => {
            let alg = if action["key_type"] == "P-384" {
                &rcgen::PKCS_ECDSA_P384_SHA384
            } else {
                &rcgen::PKCS_ECDSA_P256_SHA256
            };
            (
                unsent(KeyPair::generate_for(alg).map_err(|e| anyhow!("generating a key: {e}")))?,
                "generated",
            )
        }
    };
    let csr = unsent(build_csr(
        &key,
        subject,
        unsent(requested_sans(action))?,
        action["challenge_password"].as_str(),
    ))?;
    let http = s.http.clone();
    let (mut data, sent, issued) = request(s, &http, label, "simpleenroll", &csr, &key).await?;
    data["key_source"] = json!(source);
    let key_pem = key.serialize_pem();
    let status = data["status"].as_str().unwrap_or_default().to_owned();
    s.pending.retain(|(sub, _)| *sub != subject_text);
    if status == "pending" && source != "key_path" {
        if s.pending.len() >= MAX_PENDING {
            s.pending.remove(0);
        }
        s.pending.push((subject_text, key_pem.clone()));
    }
    let for_caller = (source != "key_path" && (status == "issued" || status == "pending"))
        .then(|| key_pem.clone());
    if let Some(issued) = issued {
        s.last = Some(Enrolled {
            key_pem,
            chain_pem: certificate_pem(&issued),
            cert: issued,
        });
    }
    Ok((data, sent, for_caller))
}

fn certificate_pem(cert: &Certificate) -> String {
    cert.to_der()
        .map(|d| pki::pem("CERTIFICATE", &d))
        .unwrap_or_default()
}

async fn reenroll(
    s: &mut Session,
    action: &Value,
    label: Option<&str>,
) -> Result<(Value, usize, Option<String>), Failure> {
    let current = match (action["cert_path"].as_str(), action["key_path"].as_str()) {
        (Some(c), Some(k)) => {
            let (chain_pem, cert, key_pem) = unsent(identity_from_files(c, k))?;
            Enrolled {
                key_pem,
                chain_pem,
                cert,
            }
        }
        _ => unsent(
            s.last
                .clone()
                .context("nothing to re-enroll: enroll first, or name cert_path and key_path"),
        )?,
    };
    let key = unsent(
        KeyPair::from_pem(&current.key_pem).map_err(|e| anyhow!("the certificate's key: {e}")),
    )?;
    // RFC 7030 §4.2.2: the request repeats the certificate's subject and subjectAltName exactly.
    let csr = unsent(build_csr(
        &key,
        current.cert.tbs_certificate.subject.clone(),
        certificate_sans(&current.cert).cloned(),
        None,
    ))?;
    // §3.3.2: the certificate being renewed is the TLS client certificate. reqwest fixes a
    // client's TLS identity when it is built, so a renewal needs a client of its own.
    let identity = format!("{}{}", current.chain_pem, current.key_pem);
    let http = unsent(http_client(&s.remote, &s.roots, Some(identity.as_str())))?;
    let (mut data, sent, issued) = request(s, &http, label, "simplereenroll", &csr, &key).await?;
    data["key_source"] = json!("certificate");
    if let Some(issued) = issued {
        s.last = Some(Enrolled {
            key_pem: current.key_pem,
            chain_pem: certificate_pem(&issued),
            cert: issued,
        });
    }
    Ok((data, sent, None))
}

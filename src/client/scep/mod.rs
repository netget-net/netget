//! SCEP client (RFC 8894 over HTTP): GetCACaps, GetCACert and PKIOperation (PKCSReq,
//! RenewalReq, CertPoll, GetCert), building the pkiMessages with the server's own message code
//! (`crate::server::scep::message`) and reporting what each CertRep says and whether its
//! signature, nonce and transactionID hold.
pub mod actions;
use crate::client::llm_budget::call_llm_for_client;
use crate::llm::actions::client_trait::{Client, ClientActionResult};
use crate::logging::emit::Log;
use crate::protocol::{ConnectContext, Event};
use crate::server::scep::message::{
    self, Cipher, Fields, Identity, IssuerAndSubject, MessageType, PkiMessage, PkiStatus, Recipient,
};
use crate::state::client_handles::{ClientCommand, ClientSendOutcome};
use crate::state::{AccessLogOwner, ClientStatus};
use crate::utils::pki;
pub use actions::ScepClientProtocol;
use anyhow::{anyhow, ensure, Context, Result};
use base64::Engine;
use cms::cert::IssuerAndSerialNumber;
use der::{Decode, Encode};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;
use x509_cert::name::Name;
use x509_cert::Certificate;

pub const DEFAULT_SCHEME: &str = "http";
pub const DEFAULT_PATH: &str = "/cgi-bin/pkiclient.exe";
/// How many requests the model may chain from one event before its further ones are dropped.
pub const MAX_FOLLOWUPS: usize = 4;
/// How many pending requests the client remembers for scep_poll.
pub const MAX_PENDING: usize = 16;
/// The longest certificate PEM an event or result carries; a longer one is reported without it.
pub const MAX_CERT_PEM: usize = 16 * 1024;
/// The size of a generated key.
pub const KEY_BITS: usize = 2048;
const TIMEOUT: Duration = Duration::from_secs(30);

/// A requested subject: RFC 4514, plain values only (no `#` hex DER).
pub fn parse_subject(text: &str) -> Result<(Name, rcgen::DistinguishedName)> {
    ensure!(
        !text.is_empty()
            && text.len() <= 512
            && !text.contains('#')
            && !crate::utils::sanitize::has_controls(text),
        "subject is an RFC 4514 name such as CN=device-1,O=Example"
    );
    let name =
        Name::from_str(text).map_err(|_| anyhow!("subject {text:?} is not an RFC 4514 name"))?;
    ensure!(!name.0.is_empty(), "subject names at least one attribute");
    let dn = crate::server::est::csr::distinguished_name(&name)?;
    Ok((name, dn))
}

/// A request the server left pending: what a CertPoll is built from.
struct Requester {
    identity: Arc<Identity>,
    subject: Name,
    /// Whether NetGet generated the key, so the caller gets it with the certificate.
    generated: bool,
}

struct Session {
    http: reqwest::Client,
    url: String,
    trust: Option<Certificate>,
    ca: Option<Vec<Certificate>>,
    post: bool,
    challenge_password: Option<String>,
    pending: HashMap<String, Requester>,
    last: Option<Arc<Identity>>,
    /// The certificate this client was issued last and its key: what `renew` renews. In
    /// memory only; gone when the client stops.
    issued: Option<Arc<Identity>>,
}

pub async fn connect(ctx: ConnectContext) -> Result<SocketAddr> {
    ensure!(
        !ctx.remote_addr.trim().is_empty(),
        "a SCEP client needs the server's address"
    );
    let p = ctx.startup_params.as_ref();
    let s = |k: &str| -> Result<Option<String>> {
        Ok(p.map(|p| p.get_optional_string(k)).transpose()?.flatten())
    };
    let scheme = s("scheme")?.unwrap_or_else(|| DEFAULT_SCHEME.to_owned());
    ensure!(
        scheme == "https" || scheme == "http",
        "scheme is http or https"
    );
    let path = s("path")?.unwrap_or_else(|| DEFAULT_PATH.to_owned());
    ensure!(
        path.starts_with('/')
            && path.len() <= 256
            && !path.contains([' ', '?', '#'])
            && !crate::utils::sanitize::has_controls(&path),
        "path is an absolute path"
    );
    let trust = match s("ca_cert_path")? {
        Some(file) => Some(
            pki::load_certificates(&file, "ca_cert_path")?
                .into_iter()
                .next()
                .context("ca_cert_path holds no certificate")?,
        ),
        None => None,
    };
    let challenge_password = s("challenge_password")?;
    if let Some(p) = &challenge_password {
        ensure!(
            p.len() <= 255 && !crate::utils::sanitize::has_controls(p),
            "challenge_password is at most 255 printable characters"
        );
    }
    let http = pki::http_client(
        &ctx.remote_addr,
        TIMEOUT,
        "netget-scep",
        s("ca_file")?.as_deref(),
    )?;
    let url = format!("{scheme}://{}{path}", ctx.remote_addr);
    let trusted = trust
        .as_ref()
        .map(|c| crate::utils::sanitize::line_field(&c.tbs_certificate.subject.to_string()));
    let session = Session {
        http,
        url,
        ca: trust.clone().map(|c| vec![c]),
        trust,
        post: true,
        challenge_password,
        pending: HashMap::new(),
        last: None,
        issued: None,
    };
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
            json!({"server": session.url, "trusted": trusted}),
        ),
        0,
    ))?;
    let events_ctx = ctx.clone();
    let dispatcher = tokio::spawn(async move {
        let protocol = ScepClientProtocol;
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
                                "SCEP client: follow-up limit ({MAX_FOLLOWUPS}) reached; {} not sent",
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
                    Log::new(Some(&events_ctx.status_tx)).warn(format!("SCEP client handler: {e}"))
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
        Some("scep_get_ca_caps") => "GetCACaps",
        Some("scep_get_ca_cert") => "GetCACert",
        Some("scep_enroll")
            if action.get("renew_cert_path").is_some_and(|p| !p.is_null())
                || action["renew"] == true =>
        {
            "RenewalReq"
        }
        Some("scep_enroll") => "PKCSReq",
        Some("scep_poll") => "CertPoll",
        _ => "GetCert",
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
        match ScepClientProtocol.execute_action(action.clone()) {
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
        let (data, sent, key_pem) = match perform(&mut s, &action).await {
            Err(Failure::Unsent(e)) => {
                Log::new(Some(&ctx.status_tx)).warn(format!("SCEP {operation} not sent: {e:#}"));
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
                    .warn(format!("SCEP {operation} to {} failed: {e:#}", s.url));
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
        let mut data = data;
        data["operation"] = json!(operation);
        if command.is_some() {
            ctx.state
                .record_access_log(
                    AccessLogOwner::Client(ctx.client_id.as_u32()),
                    "SCEP",
                    None,
                    "injected_action",
                    json!({"type": action["type"]}),
                    vec![json!({"status": data["status"]})],
                )
                .await;
        }
        // A key generated for a model's request stays in the session (`renew`, GetCert); only
        // a caller who injected the request receives it.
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
        "SCEP {}: {status}",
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

async fn read_body(resp: reqwest::Response) -> Result<(String, Vec<u8>)> {
    let mut resp = resp;
    ensure!(
        resp.status().is_success(),
        "the server answered HTTP {}",
        resp.status().as_u16()
    );
    let content_type = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let mut raw = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        ensure!(
            raw.len() + chunk.len() <= message::MAX_MESSAGE_BYTES,
            "response over {} KiB",
            message::MAX_MESSAGE_BYTES / 1024
        );
        raw.extend_from_slice(&chunk);
    }
    Ok((content_type, raw))
}

async fn get(s: &Session, operation: &str) -> Result<(String, Vec<u8>)> {
    let resp = s
        .http
        .get(format!("{}?operation={operation}", s.url))
        .send()
        .await
        .context("sending the request")?;
    read_body(resp).await
}

fn certificate_summary(cert: &Certificate) -> Value {
    let tbs = &cert.tbs_certificate;
    let mut summary = json!({
        "subject": crate::utils::sanitize::line_field(&tbs.subject.to_string()),
        "serial": pki::serial_hex(tbs.serial_number.as_bytes()),
        "sha256_fingerprint": cert.to_der().map(|d| hex::encode(pki::hash_by_name("sha256").map(|h| h.digest(&d)).unwrap_or_default())).unwrap_or_default(),
        "rsa": message::rsa_public_key(cert).is_ok(),
    });
    let pem = cert
        .to_der()
        .map(|d| pki::pem("CERTIFICATE", &d))
        .unwrap_or_default();
    if pem.len() <= MAX_CERT_PEM {
        summary["pem"] = json!(pem);
    }
    summary
}

/// Read GetCACert's answer: one DER certificate, or a certs-only SignedData.
fn read_ca_certs(raw: &[u8]) -> Result<Vec<Certificate>> {
    message::screen(raw)?;
    match Certificate::from_der(raw) {
        Ok(c) => Ok(vec![c]),
        Err(_) => message::read_certs_only(raw),
    }
}

impl Session {
    fn ca_trusted(&self) -> bool {
        match (&self.trust, self.ca.as_ref().and_then(|c| c.first())) {
            (Some(t), Some(ca)) => ca == t || pki::issued_by(ca, t),
            _ => false,
        }
    }

    /// The CA certificate requests are encrypted to: the first RSA certificate.
    fn recipient(&self) -> Option<&Certificate> {
        self.ca
            .as_ref()?
            .iter()
            .find(|c| message::rsa_public_key(c).is_ok())
    }

    async fn fetch_ca(&mut self) -> Result<Vec<Certificate>> {
        let (_, raw) = get(self, "GetCACert").await?;
        let certs = read_ca_certs(&raw)?;
        self.ca = Some(certs.clone());
        Ok(certs)
    }
}

/// Send one operation: the event data, the bytes sent, and a generated key for the caller.
async fn perform(
    s: &mut Session,
    action: &Value,
) -> Result<(Value, usize, Option<String>), Failure> {
    match action["type"].as_str() {
        Some("scep_get_ca_caps") => {
            let (_, raw) = get(s, "GetCACaps")
                .await
                .map_err(|e| Failure::NoResponse(0, e))?;
            let text = String::from_utf8_lossy(&raw);
            let caps: Vec<String> = text
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .take(64)
                .map(|l| {
                    crate::utils::truncate_str(&crate::utils::sanitize::line_field(l), 64)
                        .to_owned()
                })
                .collect();
            s.post = caps
                .iter()
                .any(|c| c == "POSTPKIOperation" || c == "SCEPStandard");
            Ok((json!({"status": "success", "capabilities": caps}), 0, None))
        }
        Some("scep_get_ca_cert") => {
            let certs = s.fetch_ca().await.map_err(|e| Failure::NoResponse(0, e))?;
            Ok((
                json!({
                    "status": "success",
                    "ca_certificates": certs.iter().map(certificate_summary).collect::<Vec<_>>(),
                    "ca_trusted": s.ca_trusted(),
                }),
                0,
                None,
            ))
        }
        Some("scep_enroll") => enroll(s, action).await,
        Some("scep_poll") => {
            let id = action["transaction_id"]
                .as_str()
                .unwrap_or_default()
                .to_owned();
            let Some(requester) = s.pending.remove(&id) else {
                return Err(Failure::Unsent(anyhow!(
                    "no pending request has transaction_id {id}"
                )));
            };
            let polled = poll(s, &id, &requester).await;
            match polled {
                Ok((mut data, sent, cert)) => {
                    let key = settle(s, &id, requester, &mut data, cert);
                    Ok((data, sent, key))
                }
                Err(e) => {
                    s.pending.insert(id, requester);
                    Err(e)
                }
            }
        }
        _ => {
            let serial = unsent(pki::parse_serial(
                action["serial"].as_str().unwrap_or_default(),
            ))?;
            if s.ca.is_none() {
                s.fetch_ca().await.map_err(|e| Failure::NoResponse(0, e))?;
            }
            let recipient = unsent(
                s.recipient()
                    .cloned()
                    .context("the CA has no RSA certificate"),
            )?;
            let mut bytes = unsent(hex::decode(&serial).map_err(|e| anyhow!("{e}")))?;
            if bytes.first().is_some_and(|b| b & 0x80 != 0) {
                bytes.insert(0, 0);
            }
            let content = unsent(
                IssuerAndSerialNumber {
                    issuer: recipient.tbs_certificate.subject.clone(),
                    serial_number: unsent(
                        x509_cert::serial_number::SerialNumber::new(&bytes)
                            .map_err(|e| anyhow!("{e}")),
                    )?,
                }
                .to_der()
                .map_err(|e| anyhow!("{e}")),
            )?;
            let identity = match &s.last {
                Some(i) => i.clone(),
                None => {
                    let (_, dn) = unsent(parse_subject("CN=netget-scep-client"))?;
                    let key = unsent(
                        tokio::task::spawn_blocking(|| message::generate_rsa(KEY_BITS))
                            .await
                            .map_err(|e| anyhow!("{e}"))
                            .and_then(|k| k),
                    )?;
                    let identity = Arc::new(unsent(Identity::self_signed(dn, key))?);
                    s.last = Some(identity.clone());
                    identity
                }
            };
            let id = transaction_id(identity.leaf());
            let (data, sent, _) = exchange(
                s,
                MessageType::GetCert,
                id,
                &content,
                &identity,
                Cipher::Aes256,
            )
            .await?;
            Ok((data, sent, None))
        }
    }
}

async fn poll(
    s: &mut Session,
    id: &str,
    requester: &Requester,
) -> Result<(Value, usize, Option<Certificate>), Failure> {
    let recipient = unsent(s.recipient().cloned().context("no CA certificate"))?;
    let content = unsent(
        IssuerAndSubject {
            issuer: recipient.tbs_certificate.subject.clone(),
            subject: requester.subject.clone(),
        }
        .to_der()
        .map_err(|e| anyhow!("{e}")),
    )?;
    let identity = requester.identity.clone();
    exchange(
        s,
        MessageType::CertPoll,
        id.to_owned(),
        &content,
        &identity,
        Cipher::Aes256,
    )
    .await
}

/// RFC 8894 §3.2.1.1: a hash of the public key, as hex.
fn transaction_id(cert: &Certificate) -> String {
    let spki = cert
        .tbs_certificate
        .subject_public_key_info
        .to_der()
        .unwrap_or_default();
    hex::encode(
        pki::hash_by_name("sha256")
            .map(|h| h.digest(&spki))
            .unwrap_or_default(),
    )
}

fn read_file(path: &str, what: &str) -> Result<String> {
    let meta = std::fs::metadata(path).with_context(|| format!("reading {what} {path}"))?;
    ensure!(meta.len() <= 256 * 1024, "{what} {path} is over 256 KiB");
    std::fs::read_to_string(path).with_context(|| format!("reading {what} {path}"))
}

async fn enroll(
    s: &mut Session,
    action: &Value,
) -> Result<(Value, usize, Option<String>), Failure> {
    let (subject, dn) = unsent(parse_subject(
        action["subject"].as_str().unwrap_or_default(),
    ))?;
    let renew_issued = action["renew"].as_bool().unwrap_or(false);
    let issued = if renew_issued {
        Some(unsent(s.issued.clone().context(
            "nothing to renew: this client has not been issued a certificate",
        ))?)
    } else {
        None
    };
    let (key, generated) = match (&issued, action["key_path"].as_str()) {
        (Some(identity), _) => (identity.key.clone(), false),
        (None, Some(path)) => (
            unsent(read_file(path, "key_path").and_then(|pem| message::rsa_key_from_pem(&pem)))?,
            false,
        ),
        (None, None) => (
            unsent(
                tokio::task::spawn_blocking(|| message::generate_rsa(KEY_BITS))
                    .await
                    .map_err(|e| anyhow!("{e}"))
                    .and_then(|k| k),
            )?,
            true,
        ),
    };
    let renewing = action["renew_cert_path"].as_str();
    let identity = match (issued, renewing) {
        (Some(identity), _) => identity,
        (None, Some(path)) => {
            let chain = unsent(pki::load_certificates(path, "renew_cert_path"))?;
            Arc::new(unsent(Identity::new(chain, key.clone()))?)
        }
        (None, None) => Arc::new(unsent(Identity::self_signed(dn.clone(), key.clone()))?),
    };
    let renewing = renewing.is_some() || renew_issued;
    let pair = unsent(message::key_pair(&key))?;
    let mut params =
        unsent(rcgen::CertificateParams::new(Vec::<String>::new()).map_err(|e| anyhow!("{e}")))?;
    params.distinguished_name = dn;
    for name in action["dns_names"].as_array().into_iter().flatten() {
        let name = name.as_str().unwrap_or_default();
        params
            .subject_alt_names
            .push(rcgen::SanType::DnsName(unsent(
                rcgen::string::Ia5String::try_from(name).map_err(|e| anyhow!("{e}")),
            )?));
    }
    let password = action["challenge_password"]
        .as_str()
        .map(str::to_owned)
        .or_else(|| s.challenge_password.clone());
    let mut attributes = Vec::new();
    if let Some(p) = &password {
        let value = unsent(
            der::asn1::Utf8StringRef::new(p)
                .and_then(|v| v.to_der())
                .map_err(|e| anyhow!("{e}")),
        )?;
        let mut set = vec![0x31];
        unsent(
            der::Length::try_from(value.len())
                .and_then(|l| l.encode_to_vec(&mut set))
                .map_err(|e| anyhow!("{e}")),
        )?;
        set.extend_from_slice(&value);
        attributes.push(rcgen::Attribute {
            oid: &[1, 2, 840, 113549, 1, 9, 7],
            values: set,
        });
    }
    let csr = unsent(
        params
            .serialize_request_with_attributes(&pair, attributes)
            .map_err(|e| anyhow!("the PKCS#10 request: {e}")),
    )?;
    let cipher = action["cipher"]
        .as_str()
        .and_then(Cipher::from_name)
        .unwrap_or(Cipher::Aes256);
    if s.ca.is_none() {
        s.fetch_ca().await.map_err(|e| Failure::NoResponse(0, e))?;
    }
    let kind = if renewing {
        MessageType::RenewalReq
    } else {
        MessageType::PkcsReq
    };
    let id = transaction_id(identity.leaf());
    let (mut data, sent, cert) =
        exchange(s, kind, id.clone(), csr.der(), &identity, cipher).await?;
    s.last = Some(identity.clone());
    let requester = Requester {
        identity,
        subject,
        generated,
    };
    let key = settle(s, &id, requester, &mut data, cert);
    Ok((data, sent, key))
}

/// After an enrollment's or a poll's CertRep: remember a pending request; on success keep the
/// certificate and its key for `renew`, and hand a generated key back for the caller.
fn settle(
    s: &mut Session,
    id: &str,
    requester: Requester,
    data: &mut Value,
    cert: Option<Certificate>,
) -> Option<String> {
    match data["status"].as_str() {
        Some("pending") => {
            if s.pending.len() >= MAX_PENDING && !s.pending.contains_key(id) {
                data["error"] = json!(format!(
                    "the client remembers at most {MAX_PENDING} pending requests; this one cannot be polled"
                ));
            } else {
                s.pending.insert(id.to_owned(), requester);
            }
            None
        }
        Some("success") if data["signature"] == "valid" => {
            s.pending.remove(id);
            let cert = cert?;
            if data["certificate"]["matches_key"] == true {
                match Identity::new(vec![cert], requester.identity.key.clone()) {
                    Ok(identity) => s.issued = Some(Arc::new(identity)),
                    Err(e) => data["error"] = json!(format!("{e:#}")),
                }
            }
            if !requester.generated {
                return None;
            }
            rsa::pkcs8::EncodePrivateKey::to_pkcs8_pem(
                &requester.identity.key,
                rsa::pkcs8::LineEnding::LF,
            )
            .ok()
            .map(|pem| pem.to_string())
        }
        _ => {
            s.pending.remove(id);
            None
        }
    }
}

/// Send one PKIOperation and read the CertRep.
async fn exchange(
    s: &mut Session,
    kind: MessageType,
    id: String,
    content: &[u8],
    identity: &Identity,
    cipher: Cipher,
) -> Result<(Value, usize, Option<Certificate>), Failure> {
    let recipient = unsent(
        s.recipient()
            .cloned()
            .context("the CA has no RSA certificate to encrypt to"),
    )?;
    let envelope = unsent(message::seal(content, &Recipient::of(&recipient), cipher))?;
    let nonce = unsent(message::nonce())?;
    let der = unsent(message::sign(
        &identity.signer,
        Some(&envelope),
        Fields {
            message_type: kind,
            transaction_id: unsent(message::printable(&id))?,
            sender_nonce: &nonce,
            recipient_nonce: None,
            pki_status: None,
            fail_info: None,
            fail_info_text: None,
        },
        std::slice::from_ref(identity.leaf()),
    ))?;
    let sent = der.len();
    let request = if s.post {
        s.http
            .post(format!("{}?operation=PKIOperation", s.url))
            .header("content-type", "application/x-pki-message")
            .body(der)
    } else {
        let encoded = base64::engine::general_purpose::STANDARD.encode(&der);
        s.http.get(format!(
            "{}?operation=PKIOperation&message={}",
            s.url,
            urlencoding::encode(&encoded)
        ))
    };
    let (_, raw) = match request.send().await {
        Ok(resp) => read_body(resp)
            .await
            .map_err(|e| Failure::NoResponse(sent, e))?,
        Err(e) => {
            return Err(Failure::NoResponse(
                sent,
                anyhow!(e).context("sending the request"),
            ))
        }
    };
    let (data, cert) =
        read_cert_rep(s, &raw, &id, &nonce, identity).map_err(|e| Failure::NoResponse(sent, e))?;
    Ok((data, sent, cert))
}

fn read_cert_rep(
    s: &Session,
    raw: &[u8],
    id: &str,
    nonce: &[u8],
    identity: &Identity,
) -> Result<(Value, Option<Certificate>)> {
    let rep = PkiMessage::decode(raw)?;
    ensure!(
        rep.message_type == Some(MessageType::CertRep),
        "the answer is not a CertRep"
    );
    let status = rep.pki_status.context("the CertRep has no pkiStatus")?;
    let ca = s.ca.as_deref().unwrap_or_default();
    // The signer: a certificate GetCACert returned, or one the CertRep carries.
    let signature = match (
        ca.iter().find(|c| rep.names_signer_cert(c)),
        rep.signer_certificate(),
    ) {
        (Some(cert), _)
            if rep
                .verify(&cert.tbs_certificate.subject_public_key_info)
                .is_ok() =>
        {
            "valid"
        }
        (Some(_), _) | (None, None) => "invalid",
        (None, Some(cert))
            if rep
                .verify(&cert.tbs_certificate.subject_public_key_info)
                .is_err() =>
        {
            "invalid"
        }
        (None, Some(cert)) if ca.iter().any(|c| message::peer_issued_by(cert, c)) => "valid",
        (None, Some(_)) => "untrusted",
    };
    let mut data = json!({
        "status": status.name(),
        "transaction_id": id,
        "signature": signature,
        "ca_trusted": s.ca_trusted(),
        "nonce": match &rep.recipient_nonce {
            None => "missing",
            Some(n) if n == nonce => "matched",
            Some(_) => "mismatch",
        },
        "transaction_matches": rep.transaction_id.as_ref().is_some_and(|(_, t)| t == id),
    });
    if let Some(f) = rep.fail_info {
        data["fail_info"] = json!(f.name());
    }
    if let Some(t) = &rep.fail_info_text {
        data["fail_info_text"] = json!(t);
    }
    if status != PkiStatus::Success {
        return Ok((data, None));
    }
    let content = rep
        .content
        .as_deref()
        .filter(|c| !c.is_empty())
        .context("a SUCCESS CertRep with no envelope")?;
    let envelope = message::read_envelope(content)?;
    let (inner, cipher) = message::open(&envelope, identity.leaf(), &identity.key, true)
        .map_err(|r| anyhow!("the reply envelope: {r}"))?;
    data["content_cipher"] = json!(cipher.name());
    let certs = message::read_certs_only(&inner)?;
    let ours = identity
        .leaf()
        .tbs_certificate
        .subject_public_key_info
        .clone();
    let cert = certs
        .iter()
        .find(|c| c.tbs_certificate.subject_public_key_info == ours)
        .or_else(|| certs.first())
        .context("the reply carries no certificate")?;
    let tbs = &cert.tbs_certificate;
    let validity = &tbs.validity;
    let dns_names: Vec<String> = tbs
        .extensions
        .iter()
        .flatten()
        .filter(|e| e.extn_id == der::asn1::ObjectIdentifier::new_unwrap("2.5.29.17"))
        .filter_map(|e| crate::server::est::csr::sans_of(e.extn_value.as_bytes()).ok())
        .flatten()
        .filter_map(|n| match n {
            crate::server::est::csr::San::Dns(d) => Some(d),
            _ => None,
        })
        .collect();
    let pem = pki::pem("CERTIFICATE", &cert.to_der()?);
    data["certificate"] = json!({
        "subject": crate::utils::sanitize::line_field(&tbs.subject.to_string()),
        "issuer": crate::utils::sanitize::line_field(&tbs.issuer.to_string()),
        "serial": pki::serial_hex(tbs.serial_number.as_bytes()),
        "not_before": pki::rfc3339(validity.not_before.to_unix_duration().as_secs()),
        "not_after": pki::rfc3339(validity.not_after.to_unix_duration().as_secs()),
        "dns_names": dns_names,
        "issued_by_ca": ca.iter().any(|c| pki::issued_by(cert, c)),
        "matches_key": tbs.subject_public_key_info == ours,
    });
    if pem.len() <= MAX_CERT_PEM {
        data["certificate"]["pem"] = json!(pem);
    } else {
        data["certificate"]["pem_omitted"] =
            json!(format!("the PEM is over {} KiB", MAX_CERT_PEM / 1024));
    }
    Ok((data, Some(cert.clone())))
}

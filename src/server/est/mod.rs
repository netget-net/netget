//! Enrollment over Secure Transport (RFC 7030) over HTTPS. Rust owns TLS (with optional client
//! certificates), the routes under /.well-known/est/, base64 and PKCS#7 framing, the PKCS#10
//! checks and issuance; the handler decides each enrollment from the request's subject and
//! names and the client's Basic credentials or certificate.
pub mod actions;
pub mod ca;
pub mod csr;

use crate::llm::action_helper::call_llm;
use crate::llm::actions::protocol_trait::ActionResult;
use crate::logging::emit::Log;
use crate::protocol::{Event, SpawnContext};
use crate::server::accept_bounded::{accept_bounded, ConnectionLimiter, DEFAULT_MAX_CONNECTIONS};
use crate::server::connection::ConnectionId;
use crate::state::server::{ConnectionState, ConnectionStatus, ProtocolConnectionInfo};
use crate::utils::clock::Instant;
use crate::utils::pki;
use actions::Answer;
use base64::Engine;
use bytes::Bytes;
use csr::Csr;
use der::asn1::ObjectIdentifier;
use der::{Decode, Encode};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    body::Incoming, header, server::conn::http1, service::service_fn, Method, Request, Response,
    StatusCode,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::{json, Value};
use std::{convert::Infallible, net::SocketAddr, sync::Arc, time::Duration};
use x509_cert::Certificate;

pub const DEFAULT_CA_NAME: &str = "NetGet EST CA";
pub const DEFAULT_VALIDITY_DAYS: u32 = 365;
pub const MAX_VALIDITY_DAYS: u32 = 825;
pub const DEFAULT_CSR_ATTRIBUTES: &[&str] = &[];
/// The largest request body read (a base64 PKCS#10 request is a few KiB).
pub const MAX_BODY_BYTES: usize = 64 * 1024;
const MAX_CREDENTIAL_CHARS: usize = 256;
const HEADER_TIMEOUT: Duration = Duration::from_secs(30);
const BODY_TIMEOUT: Duration = Duration::from_secs(30);
const TLS_TIMEOUT: Duration = Duration::from_secs(10);
const PKCS7: &str = "application/pkcs7-mime; smime-type=certs-only";
const PREFIX: &str = "/.well-known/est/";

struct Shared {
    ctx: SpawnContext,
    ca: ca::Ca,
    validity_days: u32,
    csr_attributes: Vec<ObjectIdentifier>,
}

/// What the TLS layer established about the client.
#[derive(Clone)]
struct Peer {
    certificate: Option<Certificate>,
}

fn pem_certificates(path: &str, what: &str) -> anyhow::Result<Vec<CertificateDer<'static>>> {
    pki::load_certificates(path, what)?
        .iter()
        .map(|c| Ok(CertificateDer::from(c.to_der()?)))
        .collect()
}

fn tls_config(
    shared_ca: &ca::Ca,
    tls: Option<(String, String)>,
    client_ca: Option<String>,
) -> anyhow::Result<Arc<rustls::ServerConfig>> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let (chain, key): (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) = match tls {
        Some((cert, key)) => {
            let chain = pem_certificates(&cert, "tls_cert_path")?;
            let pem = std::fs::read(&key)
                .map_err(|e| anyhow::anyhow!("reading tls_key_path {key}: {e}"))?;
            let key = rustls_pemfile::private_key(&mut pem.as_slice())?
                .ok_or_else(|| anyhow::anyhow!("tls_key_path holds no private key"))?;
            (chain, key)
        }
        None => {
            let (chain, key) = shared_ca.tls_identity(vec![
                "localhost".into(),
                "127.0.0.1".into(),
                "::1".into(),
            ])?;
            (
                chain.into_iter().map(CertificateDer::from).collect(),
                PrivatePkcs8KeyDer::from(key).into(),
            )
        }
    };
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(shared_ca.cert().to_der()?))?;
    if let Some(path) = client_ca {
        for cert in pem_certificates(&path, "client_ca_path")? {
            roots.add(cert)?;
        }
    }
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        provider.clone(),
    )
    .allow_unauthenticated()
    .build()
    .map_err(|e| anyhow::anyhow!("client certificate verifier: {e}"))?;
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_client_cert_verifier(verifier)
        .with_single_cert(chain, key)
        .map_err(|e| anyhow::anyhow!("the TLS certificate and key do not match: {e}"))?;
    Ok(Arc::new(config))
}

pub async fn spawn(ctx: SpawnContext) -> anyhow::Result<SocketAddr> {
    let p = ctx.startup_params.as_ref();
    let s = |k: &str| -> anyhow::Result<Option<String>> {
        Ok(p.map(|p| p.get_optional_string(k)).transpose()?.flatten())
    };
    let ca = match (s("ca_cert_path")?, s("ca_key_path")?) {
        (Some(c), Some(k)) => ca::Ca::load(&c, &k)?,
        (None, None) => {
            let name = s("ca_name")?.unwrap_or_else(|| DEFAULT_CA_NAME.to_owned());
            anyhow::ensure!(
                !name.is_empty()
                    && name.len() <= 64
                    && !crate::utils::sanitize::has_controls(&name),
                "ca_name is 1 to 64 printable characters"
            );
            ca::Ca::generate(&name)?
        }
        _ => anyhow::bail!("ca_cert_path and ca_key_path go together"),
    };
    let validity_days = p
        .map(|p| p.get_optional_u64("validity_days"))
        .transpose()?
        .flatten()
        .unwrap_or(u64::from(DEFAULT_VALIDITY_DAYS));
    anyhow::ensure!(
        (1..=u64::from(MAX_VALIDITY_DAYS)).contains(&validity_days),
        "validity_days is 1 to {MAX_VALIDITY_DAYS}"
    );
    let csr_attributes = match p
        .map(|p| p.get_optional_array("csr_attributes"))
        .transpose()?
        .flatten()
    {
        None => Vec::new(),
        Some(list) => {
            anyhow::ensure!(
                list.len() <= 32,
                "csr_attributes holds at most 32 identifiers"
            );
            list.iter()
                .map(|o| {
                    o.as_str()
                        .and_then(|o| ObjectIdentifier::new(o).ok())
                        .ok_or_else(|| {
                            anyhow::anyhow!("csr_attributes holds dotted object identifiers")
                        })
                })
                .collect::<anyhow::Result<_>>()?
        }
    };
    let tls = match (s("tls_cert_path")?, s("tls_key_path")?) {
        (Some(c), Some(k)) => Some((c, k)),
        (None, None) => None,
        _ => anyhow::bail!("tls_cert_path and tls_key_path go together"),
    };
    let acceptor = tokio_rustls::TlsAcceptor::from(tls_config(&ca, tls, s("client_ca_path")?)?);
    let listener = tokio::net::TcpListener::bind(ctx.legacy_listen_addr()).await?;
    let local = listener.local_addr()?;
    let subject =
        crate::utils::sanitize::line_field(&ca.cert().tbs_certificate.subject.to_string());
    Log::new(Some(&ctx.status_tx))
        .info(format!("EST at https://{local}{PREFIX} (CA \"{subject}\")"));
    let shared = Arc::new(Shared {
        ctx: ctx.clone(),
        ca,
        validity_days: u32::try_from(validity_days)?,
        csr_attributes,
    });
    let server_id = ctx.server_id;
    let accept = tokio::spawn(async move {
        let limiter = ConnectionLimiter::new(DEFAULT_MAX_CONNECTIONS);
        loop {
            let (stream, peer_addr, permit) =
                match accept_bounded(&listener, &limiter, b"", "EST", Some(&shared.ctx.status_tx))
                    .await
                {
                    Ok(v) => v,
                    Err(_) => break,
                };
            let id = ConnectionId::new(shared.ctx.state.get_next_unified_id().await);
            let now = Instant::now();
            shared
                .ctx
                .state
                .add_connection_to_server(
                    server_id,
                    ConnectionState {
                        id,
                        remote_addr: peer_addr,
                        local_addr: local,
                        bytes_sent: 0,
                        bytes_received: 0,
                        packets_sent: 0,
                        packets_received: 0,
                        last_activity: now,
                        status: ConnectionStatus::Active,
                        status_changed_at: now,
                        protocol_info: ProtocolConnectionInfo::empty(),
                    },
                )
                .await;
            let child = shared.clone();
            let acceptor = acceptor.clone();
            shared
                .ctx
                .state
                .spawn_server_task(server_id, async move {
                    let _permit = permit;
                    let served = match tokio::time::timeout(TLS_TIMEOUT, acceptor.accept(stream)).await {
                        Ok(Ok(tls)) => {
                            let certificate = tls
                                .get_ref()
                                .1
                                .peer_certificates()
                                .and_then(|c| c.first())
                                .and_then(|c| Certificate::from_der(c).ok());
                            let peer = Peer { certificate };
                            let svc_shared = child.clone();
                            let service = service_fn(move |req| {
                                let shared = svc_shared.clone();
                                let peer = peer.clone();
                                async move { Ok::<_, Infallible>(handle(&shared, id, &peer, req).await) }
                            });
                            let mut builder = http1::Builder::new();
                            builder
                                .timer(TokioTimer::new())
                                .header_read_timeout(HEADER_TIMEOUT)
                                .max_headers(64)
                                .max_buf_size(2 * MAX_BODY_BYTES);
                            builder
                                .serve_connection(TokioIo::new(tls), service)
                                .await
                                .map_err(|e| e.to_string())
                        }
                        Ok(Err(e)) => Err(format!("TLS handshake: {e}")),
                        Err(_) => Err("TLS handshake timed out".into()),
                    };
                    if let Err(e) = served {
                        Log::new(Some(&child.ctx.status_tx)).debug(format!("EST connection {id}: {e}"));
                    }
                    child
                        .ctx
                        .state
                        .update_connection_status(server_id, id, ConnectionStatus::Closed)
                        .await;
                    let _ = child.ctx.status_tx.send("__UPDATE_UI__".into());
                })
                .await;
        }
    });
    ctx.state.register_server_task(server_id, accept).await;
    Ok(local)
}

type Reply = Response<Full<Bytes>>;

fn text(status: u16, body: &str) -> Reply {
    let mut r = Response::new(Full::new(Bytes::from(format!("{body}\n"))));
    *r.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    r
}

/// A base64 body with its RFC 7030 headers.
fn base64_reply(content_type: &'static str, der: &[u8]) -> Reply {
    let mut r = Response::new(Full::new(Bytes::from(
        base64::engine::general_purpose::STANDARD.encode(der),
    )));
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static(content_type),
    );
    h.insert(
        header::HeaderName::from_static("content-transfer-encoding"),
        header::HeaderValue::from_static("base64"),
    );
    r
}

fn outcome(ctx: &SpawnContext, id: ConnectionId, decision: &str, detail: &str) {
    let summary = format!("EST connection {id} decision={decision}{detail}");
    let log = Log::new(Some(&ctx.status_tx));
    if decision.starts_with("fail_closed_") || decision == "model_silent" {
        log.error(summary);
    } else {
        log.info(summary);
    }
}

/// A PKCS#7 certs-only SignedData (RFC 7030 4.1.3, 4.2.3) carrying these certificates.
fn certs_only(certs: Vec<Certificate>) -> anyhow::Result<Vec<u8>> {
    Ok(cms::content_info::ContentInfo::try_from(certs)?.to_der()?)
}

async fn handle(
    shared: &Arc<Shared>,
    id: ConnectionId,
    peer: &Peer,
    req: Request<Incoming>,
) -> Reply {
    let ctx = &shared.ctx;
    ctx.state
        .update_connection_stats(
            ctx.server_id,
            id,
            Some(req.uri().to_string().len() as u64),
            None,
            Some(1),
            None,
        )
        .await;
    let response = route(shared, id, peer, req).await;
    let sent = hyper::body::Body::size_hint(response.body())
        .exact()
        .unwrap_or(0);
    ctx.state
        .update_connection_stats(ctx.server_id, id, None, Some(sent), None, Some(1))
        .await;
    response
}

/// `/.well-known/est/[label/]operation` → (label, operation).
fn split_path(path: &str) -> Option<(Option<&str>, &str)> {
    let rest = path.strip_prefix(PREFIX)?;
    let label_ok = |l: &str| {
        !l.is_empty()
            && l.len() <= 64
            && l.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    match rest.split('/').collect::<Vec<_>>().as_slice() {
        [op] => Some((None, op)),
        [label, op] if label_ok(label) => Some((Some(label), op)),
        _ => None,
    }
}

/// HTTP Basic credentials, when the request carries well-formed ones.
fn basic_credentials(req: &Request<Incoming>) -> Result<Option<(String, String)>, &'static str> {
    let Some(value) = req.headers().get(header::AUTHORIZATION) else {
        return Ok(None);
    };
    let value = value
        .to_str()
        .map_err(|_| "the Authorization header is not text")?;
    let Some(encoded) = value
        .strip_prefix("Basic ")
        .or_else(|| value.strip_prefix("basic "))
    else {
        return Err("only HTTP Basic authentication is understood");
    };
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(encoded.trim())
        .map_err(|_| "the Basic credentials are not base64")?;
    let decoded = String::from_utf8(decoded).map_err(|_| "the Basic credentials are not UTF-8")?;
    let (user, pass) = decoded
        .split_once(':')
        .ok_or("the Basic credentials have no colon")?;
    if user.chars().count() > MAX_CREDENTIAL_CHARS
        || pass.chars().count() > MAX_CREDENTIAL_CHARS
        || crate::utils::sanitize::has_controls(user)
        || crate::utils::sanitize::has_controls(pass)
    {
        return Err("the Basic credentials are too long or contain control characters");
    }
    Ok(Some((user.to_owned(), pass.to_owned())))
}

async fn route(
    shared: &Arc<Shared>,
    id: ConnectionId,
    peer: &Peer,
    req: Request<Incoming>,
) -> Reply {
    let path = req.uri().path().to_owned();
    let Some((label, op)) = split_path(&path) else {
        return text(404, "not an EST resource");
    };
    let label = label.map(str::to_owned);
    match (req.method().clone(), op) {
        (Method::GET, "cacerts") => match certs_only(shared.ca.chain.clone()) {
            Ok(der) => base64_reply(PKCS7, &der),
            Err(_) => text(500, "the CA certificates could not be encoded"),
        },
        (Method::GET, "csrattrs") => {
            if shared.csr_attributes.is_empty() {
                let mut r = Response::new(Full::new(Bytes::new()));
                *r.status_mut() = StatusCode::NO_CONTENT;
                return r;
            }
            match shared.csr_attributes.to_der() {
                Ok(der) => base64_reply("application/csrattrs", &der),
                Err(_) => text(500, "the CSR attributes could not be encoded"),
            }
        }
        (Method::POST, op @ ("simpleenroll" | "simplereenroll")) => {
            let op = op.to_owned();
            enroll(shared, id, peer, label, &op, req).await
        }
        (_, "cacerts" | "csrattrs" | "simpleenroll" | "simplereenroll") => {
            text(405, "method not allowed for this EST operation")
        }
        _ => text(
            404,
            "this EST operation is not supported (fullcmc, serverkeygen)",
        ),
    }
}

async fn enroll(
    shared: &Arc<Shared>,
    id: ConnectionId,
    peer: &Peer,
    label: Option<String>,
    op: &str,
    req: Request<Incoming>,
) -> Reply {
    let ctx = &shared.ctx;
    let content_type = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_ascii_lowercase();
    if content_type.split(';').next().map(str::trim) != Some("application/pkcs10") {
        return text(415, "an enrollment request is application/pkcs10");
    }
    let credentials = match basic_credentials(&req) {
        Ok(c) => c,
        Err(why) => {
            outcome(ctx, id, "malformed_request", &format!(" reason=\"{why}\""));
            return text(400, why);
        }
    };
    let body = match tokio::time::timeout(
        BODY_TIMEOUT,
        Limited::new(req.into_body(), MAX_BODY_BYTES).collect(),
    )
    .await
    {
        Ok(Ok(b)) => b.to_bytes(),
        Ok(Err(_)) => {
            outcome(ctx, id, "fail_closed_oversize", "");
            return text(
                413,
                &format!("an enrollment request is at most {MAX_BODY_BYTES} bytes"),
            );
        }
        Err(_) => return text(408, "request body timed out"),
    };
    // RFC 7030 4.2.1: base64 with line breaks; any whitespace is ignored.
    let compact: Vec<u8> = body
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    let Ok(der) = base64::engine::general_purpose::STANDARD.decode(&compact) else {
        outcome(ctx, id, "malformed_request", " reason=\"not base64\"");
        return text(400, "the request body is not base64");
    };
    let csr = match Csr::parse(&der) {
        Ok(c) => c,
        Err(e) => {
            outcome(ctx, id, "malformed_request", " reason=\"bad PKCS#10\"");
            let why = crate::utils::sanitize::line_field(&format!("{e:#}"));
            return text(
                400,
                &format!(
                    "the PKCS#10 request was refused: {}",
                    crate::utils::truncate_str(&why, 200)
                ),
            );
        }
    };
    let client_certificate = peer
        .certificate
        .as_ref()
        .map(|c| (c, pki::issued_by(c, shared.ca.cert())));
    if op == "simplereenroll" {
        // RFC 7030 4.2.2: the certificate being renewed is the TLS client certificate, and the
        // request repeats its subject and subject alternative names.
        let Some((cert, true)) = client_certificate else {
            outcome(ctx, id, "fail_closed_unauthenticated", "");
            return text(
                403,
                "simplereenroll needs the certificate being renewed as the TLS client certificate",
            );
        };
        if cert.tbs_certificate.subject != csr.subject || certificate_sans(cert) != csr.sans {
            outcome(
                ctx,
                id,
                "malformed_request",
                " reason=\"reenroll names differ\"",
            );
            return text(400, "a re-enrollment must name the same subject and subject alternative names as the certificate");
        }
    }
    let auth = match (&credentials, client_certificate.is_some()) {
        (None, false) => "none",
        (Some(_), false) => "basic",
        (None, true) => "certificate",
        (Some(_), true) => "basic_and_certificate",
    };
    let mut data = json!({
        "operation": op,
        "subject": csr.subject_text,
        "sans": csr.sans_json(),
        "key_type": csr.key_type,
        "other_extensions": csr.other_extensions,
        "auth": auth,
    });
    if let Some(l) = &label {
        data["label"] = json!(l);
    }
    if let Some(p) = &csr.challenge_password {
        data["challenge_password"] = json!(p);
    }
    if let Some((user, pass)) = &credentials {
        data["username"] = json!(user);
        data["password"] = json!(pass);
    }
    if let Some((cert, ours)) = client_certificate {
        data["client_certificate"] = json!({
            "subject": crate::utils::sanitize::line_field(&cert.tbs_certificate.subject.to_string()),
            "serial": pki::serial_hex(cert.tbs_certificate.serial_number.as_bytes()),
            "issued_by_this_ca": ours,
        });
    }
    let answer = match ask(shared, id, Event::new(&actions::ENROLL_EVENT, data)).await {
        Ok(a) => a,
        Err(reply) => return reply,
    };
    match answer {
        Answer::Reject { status, text: why } => {
            outcome(ctx, id, "model_reject", &format!(" status={status}"));
            let mut r = text(status, &why);
            if status == 401 {
                r.headers_mut().insert(
                    header::WWW_AUTHENTICATE,
                    header::HeaderValue::from_static("Basic realm=\"EST\""),
                );
            }
            r
        }
        Answer::Retry { after_secs } => {
            outcome(
                ctx,
                id,
                "model_defer",
                &format!(" retry_after={after_secs}"),
            );
            let mut r = text(202, "the request is pending manual approval");
            if let Ok(v) = header::HeaderValue::from_str(&after_secs.to_string()) {
                r.headers_mut().insert(header::RETRY_AFTER, v);
            }
            r
        }
        Answer::Issue { validity_days } => {
            let issued = shared
                .ca
                .issue(&csr, validity_days.unwrap_or(shared.validity_days))
                .and_then(|i| Ok((certs_only(vec![i.cert.clone()])?, i)));
            match issued {
                Ok((der, i)) => {
                    outcome(
                        ctx,
                        id,
                        "model_answer",
                        &format!(" issued serial={} not_after={}", i.serial, i.not_after),
                    );
                    base64_reply(PKCS7, &der)
                }
                Err(e) => {
                    outcome(ctx, id, "fail_closed_invalid_reply", "");
                    Log::new(Some(&ctx.status_tx))
                        .debug(format!("EST connection {id}: not issued: {e:#}"));
                    text(500, "the certificate could not be issued")
                }
            }
        }
    }
}

/// A certificate's subject alternative names, as a request would list them.
fn certificate_sans(cert: &Certificate) -> Vec<csr::San> {
    cert.tbs_certificate
        .extensions
        .iter()
        .flatten()
        .find(|e| e.extn_id == ObjectIdentifier::new_unwrap("2.5.29.17"))
        .and_then(|e| csr::sans_of(e.extn_value.as_bytes()).ok())
        .unwrap_or_default()
}

/// Ask the handler. `Err` is the reply a failure is answered with: never a certificate.
async fn ask(shared: &Shared, id: ConnectionId, event: Event) -> Result<Answer, Reply> {
    let ctx = &shared.ctx;
    let undecided = || text(500, "the CA could not decide this request");
    let result = match call_llm(
        &ctx.llm_client,
        &ctx.state,
        ctx.server_id,
        Some(id),
        &event,
        &actions::EstProtocol,
    )
    .await
    {
        Ok(r) => r,
        Err(e) => {
            outcome(ctx, id, "fail_closed_llm_error", "");
            Log::new(Some(&ctx.status_tx)).debug(format!("EST connection {id}: {e:#}"));
            let failure = crate::utils::WireFailure::classify(&e);
            let mut r = text(
                if failure.is_overloaded() { 503 } else { 500 },
                failure.text(),
            );
            if failure.is_overloaded() {
                r.headers_mut()
                    .insert(header::RETRY_AFTER, header::HeaderValue::from_static("30"));
            }
            return Err(r);
        }
    };
    if !result.failures.is_empty() {
        outcome(ctx, id, "fail_closed_invalid_reply", "");
        return Err(undecided());
    }
    let mut answers: Vec<Value> = Vec::new();
    let mut pending = result.protocol_results;
    while let Some(r) = pending.pop() {
        match r {
            ActionResult::Custom { data, .. } => answers.push(data),
            ActionResult::Multiple(items) => pending.extend(items),
            _ => {}
        }
    }
    match answers.len() {
        1 => actions::parse_answer(&answers[0]).map_err(|_| {
            outcome(ctx, id, "fail_closed_invalid_reply", "");
            undecided()
        }),
        0 => {
            outcome(ctx, id, "model_silent", "");
            Err(undecided())
        }
        _ => {
            outcome(ctx, id, "fail_closed_invalid_reply", "");
            Err(undecided())
        }
    }
}

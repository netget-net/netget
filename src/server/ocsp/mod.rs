//! OCSP responder (RFC 6960) over HTTP POST and GET. Rust decodes the OCSPRequest, bounds it,
//! builds and signs the BasicOCSPResponse and echoes the nonce; the handler says what each
//! certificate's status is. No answer is never `good`: a model failure is `tryLater` or
//! `internalError`, unsigned.
pub mod actions;

use crate::llm::action_helper::call_llm;
use crate::llm::actions::protocol_trait::ActionResult;
use crate::logging::emit::Log;
use crate::protocol::{Event, SpawnContext};
use crate::server::accept_bounded::{accept_bounded, ConnectionLimiter, DEFAULT_MAX_CONNECTIONS};
use crate::server::connection::ConnectionId;
use crate::state::server::{ConnectionState, ConnectionStatus, ProtocolConnectionInfo};
use crate::utils::clock::Instant;
use crate::utils::pki::{self, Signer};
use actions::{Answer, Status};
use bytes::Bytes;
use der::asn1::{BitString, ObjectIdentifier, OctetString};
use der::{Decode, Encode};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    body::Incoming, header, server::conn::http1, service::service_fn, Method, Request, Response,
    StatusCode,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use serde_json::{json, Value};
use std::{convert::Infallible, net::SocketAddr, sync::Arc, time::Duration};
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::Extension;
use x509_ocsp::{
    BasicOcspResponse, CertId, CertStatus, OcspGeneralizedTime, OcspRequest, OcspResponse,
    OcspResponseStatus, ResponderId, ResponseData, RevokedInfo, SingleResponse, Version,
};

pub const DEFAULT_RESPONDER_NAME: &str = "NetGet OCSP Responder";
pub const DEFAULT_NEXT_UPDATE_SECS: u64 = 3600;
/// The longest `next_update_secs`: a response valid for more than a year is a CRL, not a status.
pub const MAX_NEXT_UPDATE_SECS: u64 = 366 * 24 * 3600;
/// The largest OCSPRequest read, POST body or decoded GET path.
pub const MAX_REQUEST_BYTES: usize = 16 * 1024;
/// The most certificates one request may ask about.
pub const MAX_CERTS_PER_REQUEST: usize = 32;
/// The longest nonce echoed (RFC 9654 §2.1).
pub const MAX_NONCE_BYTES: usize = 128;
/// The longest issuer hash accepted in a CertID (SHA-512).
const MAX_HASH_BYTES: usize = 64;
const HEADER_TIMEOUT: Duration = Duration::from_secs(30);
const BODY_TIMEOUT: Duration = Duration::from_secs(30);
const NONCE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1.2");

struct Shared {
    ctx: SpawnContext,
    signer: Signer,
    responder_pem: String,
    next_update_secs: u64,
}

/// A self-signed responder certificate with the OCSPSigning extended key usage.
fn generate(name: &str) -> anyhow::Result<Signer> {
    use rcgen::{CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyUsagePurpose};
    let key = rcgen::KeyPair::generate()?;
    let mut params = CertificateParams::new(Vec::<String>::new())?;
    params.distinguished_name.push(DnType::CommonName, name);
    params.is_ca = IsCa::NoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::OcspSigning];
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now - time::Duration::hours(1);
    params.not_after = now + time::Duration::days(3650);
    let cert = params.self_signed(&key)?;
    Signer::from_der(cert.der(), key)
}

pub async fn spawn(ctx: SpawnContext) -> anyhow::Result<SocketAddr> {
    let p = ctx.startup_params.as_ref();
    let s = |k: &str| -> anyhow::Result<Option<String>> {
        Ok(p.map(|p| p.get_optional_string(k)).transpose()?.flatten())
    };
    let name = s("responder_name")?.unwrap_or_else(|| DEFAULT_RESPONDER_NAME.to_owned());
    anyhow::ensure!(
        !name.is_empty() && name.len() <= 64 && !crate::utils::sanitize::has_controls(&name),
        "responder_name is 1 to 64 printable characters"
    );
    let next_update_secs = p
        .map(|p| p.get_optional_u64("next_update_secs"))
        .transpose()?
        .flatten()
        .unwrap_or(DEFAULT_NEXT_UPDATE_SECS);
    anyhow::ensure!(
        next_update_secs <= MAX_NEXT_UPDATE_SECS,
        "next_update_secs is at most {MAX_NEXT_UPDATE_SECS}"
    );
    let (signer, source) = match (s("cert_path")?, s("key_path")?) {
        (Some(c), Some(k)) => (Signer::from_pem_files(&c, &k)?, "cert_path"),
        (None, None) => (generate(&name)?, "generated, self-signed"),
        _ => anyhow::bail!("cert_path and key_path go together"),
    };
    let responder_pem = signer.leaf_pem()?;
    let subject =
        crate::utils::sanitize::line_field(&signer.leaf().tbs_certificate.subject.to_string());
    let listener = tokio::net::TcpListener::bind(ctx.legacy_listen_addr()).await?;
    let local = listener.local_addr()?;
    Log::new(Some(&ctx.status_tx)).info(format!(
        "OCSP responder at http://{local}/ signing as \"{subject}\" ({source}); its certificate is at http://{local}/responder.pem"
    ));
    let shared = Arc::new(Shared {
        ctx: ctx.clone(),
        signer,
        responder_pem,
        next_update_secs,
    });
    let server_id = ctx.server_id;
    let accept = tokio::spawn(async move {
        let limiter = ConnectionLimiter::new(DEFAULT_MAX_CONNECTIONS);
        loop {
            let (stream, peer, permit) = match accept_bounded(
                &listener,
                &limiter,
                b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                "OCSP",
                Some(&shared.ctx.status_tx),
            )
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
                        remote_addr: peer,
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
            shared
                .ctx
                .state
                .spawn_server_task(server_id, async move {
                    let _permit = permit;
                    let svc_shared = child.clone();
                    let service = service_fn(move |req| {
                        let shared = svc_shared.clone();
                        async move { Ok::<_, Infallible>(handle(&shared, id, req).await) }
                    });
                    let mut builder = http1::Builder::new();
                    builder
                        .timer(TokioTimer::new())
                        .header_read_timeout(HEADER_TIMEOUT)
                        .max_headers(64)
                        .max_buf_size(2 * MAX_REQUEST_BYTES);
                    if let Err(e) = builder
                        .serve_connection(TokioIo::new(stream), service)
                        .await
                    {
                        Log::new(Some(&child.ctx.status_tx))
                            .debug(format!("OCSP connection {id}: {e}"));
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

fn reply(status: u16, content_type: &'static str, body: impl Into<Bytes>) -> Reply {
    let mut r = Response::new(Full::new(body.into()));
    *r.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static(content_type),
    );
    r
}

fn outcome(ctx: &SpawnContext, id: ConnectionId, decision: &str, detail: &str) {
    let summary = format!("OCSP connection {id} decision={decision}{detail}");
    let log = Log::new(Some(&ctx.status_tx));
    if decision.starts_with("fail_closed_") || decision == "model_silent" {
        log.error(summary);
    } else {
        log.info(summary);
    }
}

/// An unsigned error response (RFC 6960 §4.2.1: no responseBytes).
fn status_only(status: OcspResponseStatus) -> Vec<u8> {
    OcspResponse {
        response_status: status,
        response_bytes: None,
    }
    .to_der()
    // OCSPResponse { internalError }, should an ENUMERATED ever fail to encode.
    .unwrap_or_else(|_| vec![0x30, 0x03, 0x0a, 0x01, 0x02])
}

/// The OCSPRequest of a GET: the path is the base64 of the DER, URL-encoded (RFC 6960 A.1).
fn decode_get(path: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    let encoded = urlencoding::decode(path.strip_prefix('/')?).ok()?;
    if encoded.is_empty() || encoded.len() > MAX_REQUEST_BYTES * 2 {
        return None;
    }
    base64::engine::general_purpose::STANDARD
        .decode(encoded.as_bytes())
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(encoded.as_bytes()))
        .ok()
}

async fn handle(shared: &Arc<Shared>, id: ConnectionId, req: Request<Incoming>) -> Reply {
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
    let response = answer(shared, id, req).await;
    let sent = hyper::body::Body::size_hint(response.body())
        .exact()
        .unwrap_or(0);
    ctx.state
        .update_connection_stats(ctx.server_id, id, None, Some(sent), None, Some(1))
        .await;
    response
}

async fn answer(shared: &Arc<Shared>, id: ConnectionId, req: Request<Incoming>) -> Reply {
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let ocsp = |der: Vec<u8>| reply(200, "application/ocsp-response", der);
    let der = if method == Method::GET {
        if path == "/responder.pem" {
            return reply(200, "application/x-pem-file", shared.responder_pem.clone());
        }
        match decode_get(&path) {
            Some(der) => der,
            None => {
                outcome(
                    &shared.ctx,
                    id,
                    "malformed_request",
                    " reason=\"GET path is not base64\"",
                );
                return ocsp(status_only(OcspResponseStatus::MalformedRequest));
            }
        }
    } else if method == Method::POST {
        match tokio::time::timeout(
            BODY_TIMEOUT,
            Limited::new(req.into_body(), MAX_REQUEST_BYTES).collect(),
        )
        .await
        {
            Ok(Ok(b)) => b.to_bytes().to_vec(),
            Ok(Err(_)) => {
                outcome(&shared.ctx, id, "fail_closed_oversize", "");
                return reply(
                    413,
                    "text/plain",
                    format!("an OCSP request is at most {MAX_REQUEST_BYTES} bytes\n"),
                );
            }
            Err(_) => return reply(408, "text/plain", "request body timed out\n"),
        }
    } else {
        let mut r = reply(405, "text/plain", "OCSP is POST or GET\n");
        r.headers_mut()
            .insert(header::ALLOW, header::HeaderValue::from_static("GET, POST"));
        return r;
    };
    if der.len() > MAX_REQUEST_BYTES {
        outcome(&shared.ctx, id, "fail_closed_oversize", "");
        return reply(
            413,
            "text/plain",
            format!("an OCSP request is at most {MAX_REQUEST_BYTES} bytes\n"),
        );
    }
    ocsp(respond(shared, id, &der, method.as_str()).await)
}

/// What Rust took from an OCSPRequest.
struct Parsed {
    ids: Vec<CertId>,
    nonce: Option<Extension>,
    signed: bool,
    requestor: Option<String>,
}

fn parse(der: &[u8]) -> Result<Parsed, &'static str> {
    let request = OcspRequest::from_der(der).map_err(|_| "not a DER OCSPRequest")?;
    let tbs = request.tbs_request;
    if tbs.request_list.is_empty() {
        return Err("no certificate asked about");
    }
    if tbs.request_list.len() > MAX_CERTS_PER_REQUEST {
        return Err("too many certificates in one request");
    }
    let ids: Vec<CertId> = tbs.request_list.into_iter().map(|r| r.req_cert).collect();
    for id in &ids {
        let (name, key) = (
            id.issuer_name_hash.as_bytes(),
            id.issuer_key_hash.as_bytes(),
        );
        if name.is_empty()
            || key.is_empty()
            || name.len() > MAX_HASH_BYTES
            || key.len() > MAX_HASH_BYTES
        {
            return Err("an issuer hash of impossible length");
        }
    }
    let mut nonces = tbs
        .request_extensions
        .into_iter()
        .flatten()
        .filter(|e| e.extn_id == NONCE);
    let nonce = nonces.next();
    if nonces.next().is_some() {
        return Err("more than one nonce");
    }
    if let Some(n) = &nonce {
        // The extension value is an OCTET STRING holding the nonce; clients older than RFC 8954
        // put the bytes there bare. Either way the value is echoed as it came.
        let raw = n.extn_value.as_bytes();
        let len = OctetString::from_der(raw).map_or(raw.len(), |inner| inner.as_bytes().len());
        if len == 0 || len > MAX_NONCE_BYTES {
            return Err("a nonce of 0 or more than 128 octets");
        }
    }
    let requestor = match tbs.requestor_name {
        Some(GeneralName::DirectoryName(name)) => Some(
            crate::utils::truncate_str(&crate::utils::sanitize::line_field(&name.to_string()), 256)
                .to_owned(),
        ),
        _ => None,
    };
    Ok(Parsed {
        ids,
        nonce,
        signed: request.optional_signature.is_some(),
        requestor,
    })
}

/// The DER OCSPResponse for one request.
async fn respond(shared: &Shared, id: ConnectionId, der: &[u8], method: &str) -> Vec<u8> {
    let ctx = &shared.ctx;
    let parsed = match parse(der) {
        Ok(p) => p,
        Err(reason) => {
            outcome(
                ctx,
                id,
                "malformed_request",
                &format!(" reason=\"{reason}\""),
            );
            return status_only(OcspResponseStatus::MalformedRequest);
        }
    };
    let certificates: Vec<Value> = parsed
        .ids
        .iter()
        .map(|c| {
            json!({
                "serial": pki::serial_hex(c.serial_number.as_bytes()),
                "hash_algorithm": pki::hash_name(&c.hash_algorithm.oid),
                "issuer_name_hash": hex::encode(c.issuer_name_hash.as_bytes()),
                "issuer_key_hash": hex::encode(c.issuer_key_hash.as_bytes()),
            })
        })
        .collect();
    let mut data = json!({
        "method": method,
        "certificates": certificates,
        "nonce_present": parsed.nonce.is_some(),
        "signed": parsed.signed,
    });
    if let Some(name) = &parsed.requestor {
        data["requestor_name"] = json!(name);
    }
    let answer = match ask(shared, id, Event::new(&actions::REQUEST_EVENT, data)).await {
        Ok(a) => a,
        Err(status) => return status_only(status),
    };
    match answer {
        Answer::Refuse(status) => {
            outcome(ctx, id, "model_reject", &format!(" status={status:?}"));
            status_only(status)
        }
        a @ Answer::Respond { .. } => match build(shared, &parsed, &a, pki::now_unix()) {
            Ok((der, summary)) => {
                outcome(ctx, id, "model_answer", &format!(" {summary}"));
                der
            }
            Err(e) => {
                outcome(ctx, id, "fail_closed_invalid_reply", "");
                Log::new(Some(&ctx.status_tx))
                    .debug(format!("OCSP connection {id}: answer not usable: {e:#}"));
                status_only(OcspResponseStatus::InternalError)
            }
        },
    }
}

/// Ask the handler. `Err` is the unsigned status a failure is answered with: never a status
/// about a certificate.
async fn ask(
    shared: &Shared,
    id: ConnectionId,
    event: Event,
) -> Result<Answer, OcspResponseStatus> {
    let ctx = &shared.ctx;
    let result = match call_llm(
        &ctx.llm_client,
        &ctx.state,
        ctx.server_id,
        Some(id),
        &event,
        &actions::OcspProtocol,
    )
    .await
    {
        Ok(r) => r,
        Err(e) => {
            outcome(ctx, id, "fail_closed_llm_error", "");
            Log::new(Some(&ctx.status_tx)).debug(format!("OCSP connection {id}: {e:#}"));
            return Err(if crate::utils::WireFailure::classify(&e).is_overloaded() {
                OcspResponseStatus::TryLater
            } else {
                OcspResponseStatus::InternalError
            });
        }
    };
    if !result.failures.is_empty() {
        outcome(ctx, id, "fail_closed_invalid_reply", "");
        return Err(OcspResponseStatus::InternalError);
    }
    let mut answers = Vec::new();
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
            OcspResponseStatus::InternalError
        }),
        0 => {
            outcome(ctx, id, "model_silent", "");
            Err(OcspResponseStatus::InternalError)
        }
        _ => {
            outcome(ctx, id, "fail_closed_invalid_reply", "");
            Err(OcspResponseStatus::InternalError)
        }
    }
}

/// The signed response and a log summary (`good=1 revoked=0 unknown=0`).
fn build(
    shared: &Shared,
    parsed: &Parsed,
    answer: &Answer,
    now: u64,
) -> anyhow::Result<(Vec<u8>, String)> {
    let Answer::Respond {
        by_serial,
        default,
        this_update,
        next_update,
    } = answer
    else {
        anyhow::bail!("not a response");
    };
    let asked: Vec<String> = parsed
        .ids
        .iter()
        .map(|c| pki::serial_hex(c.serial_number.as_bytes()))
        .collect();
    for (serial, _) in by_serial {
        anyhow::ensure!(
            asked.contains(serial),
            "the answer names serial {serial}, which was not asked about"
        );
    }
    let (mut good, mut revoked, mut unknown) = (0, 0, 0);
    let mut responses = Vec::with_capacity(parsed.ids.len());
    for (cert_id, serial) in parsed.ids.iter().zip(&asked) {
        let single = by_serial.iter().find(|(s, _)| s == serial).map(|(_, a)| *a);
        let status = single.map_or(*default, |s| s.status);
        let this = single
            .and_then(|s| s.this_update)
            .or(*this_update)
            .unwrap_or(now);
        let next = single
            .and_then(|s| s.next_update)
            .or(*next_update)
            .or((shared.next_update_secs > 0).then(|| this + shared.next_update_secs));
        if let Some(next) = next {
            anyhow::ensure!(next > this, "next_update must be after this_update");
        }
        let cert_status = match status {
            Status::Good => {
                good += 1;
                CertStatus::good()
            }
            Status::Unknown => {
                unknown += 1;
                CertStatus::unknown()
            }
            Status::Revoked { time, reason } => {
                revoked += 1;
                CertStatus::revoked(RevokedInfo {
                    revocation_time: OcspGeneralizedTime(pki::generalized_time(time)?),
                    revocation_reason: reason,
                })
            }
        };
        responses.push(SingleResponse {
            cert_id: cert_id.clone(),
            cert_status,
            this_update: OcspGeneralizedTime(pki::generalized_time(this)?),
            next_update: next
                .map(|n| pki::generalized_time(n).map(OcspGeneralizedTime))
                .transpose()?,
            single_extensions: None,
        });
    }
    // RFC 6960 §4.2.2.3: the responder is named by the SHA-1 of its public key.
    let key_hash = ring::digest::digest(
        &ring::digest::SHA1_FOR_LEGACY_USE_ONLY,
        shared.signer.public_key(),
    );
    let tbs = ResponseData {
        version: Version::V1,
        responder_id: ResponderId::ByKey(OctetString::new(key_hash.as_ref().to_vec())?),
        produced_at: OcspGeneralizedTime(pki::generalized_time(now)?),
        responses,
        response_extensions: parsed.nonce.clone().map(|n| vec![n]),
    };
    let signature = shared.signer.sign(&tbs.to_der()?)?;
    let basic = BasicOcspResponse {
        tbs_response_data: tbs,
        signature_algorithm: shared.signer.algorithm()?,
        signature: BitString::from_bytes(&signature)?,
        certs: Some(shared.signer.chain().to_vec()),
    };
    Ok((
        OcspResponse::successful(basic)?.to_der()?,
        format!("good={good} revoked={revoked} unknown={unknown}"),
    ))
}

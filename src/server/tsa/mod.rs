//! Time-stamping authority (RFC 3161) over HTTP. Rust decodes the TimeStampReq, checks the
//! digest against its algorithm, builds the TSTInfo and signs the CMS token; the handler
//! grants or rejects each request and may choose the time, the serial number and the policy.
//! No answer is never a token: a model failure is a rejection with `systemFailure`.
pub mod actions;
pub mod token;

use crate::llm::action_helper::call_llm;
use crate::llm::actions::protocol_trait::ActionResult;
use crate::logging::emit::Log;
use crate::protocol::{Event, SpawnContext};
use crate::server::accept_bounded::{accept_bounded, ConnectionLimiter, DEFAULT_MAX_CONNECTIONS};
use crate::server::connection::ConnectionId;
use crate::state::server::{ConnectionState, ConnectionStatus, ProtocolConnectionInfo};
use crate::utils::clock::Instant;
use crate::utils::pki::{self, Signer};
use actions::Answer;
use bytes::Bytes;
use der::asn1::ObjectIdentifier;
use der::Decode;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    body::Incoming, header, server::conn::http1, service::service_fn, Method, Request, Response,
    StatusCode,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use ring::rand::SecureRandom;
use serde_json::json;
use std::{convert::Infallible, net::SocketAddr, sync::Arc, time::Duration};
use token::{Grant, TimeStampReq};

pub const DEFAULT_TSA_NAME: &str = "NetGet Time Stamping Authority";
/// The placeholder policy OpenSSL's sample TSA configuration uses.
pub const DEFAULT_POLICY: &str = "1.2.3.4.1";
pub const DEFAULT_ACCURACY_SECS: u64 = 1;
/// The largest TimeStampReq read (a real one is under 200 bytes).
pub const MAX_REQUEST_BYTES: usize = 16 * 1024;
/// The longest nonce echoed, in octets.
pub const MAX_NONCE_BYTES: usize = 64;
/// The largest accuracy a token may state.
pub const MAX_ACCURACY_SECS: u64 = 3600;
const HEADER_TIMEOUT: Duration = Duration::from_secs(30);
const BODY_TIMEOUT: Duration = Duration::from_secs(30);
const REPLY: &str = "application/timestamp-reply";

struct Shared {
    ctx: SpawnContext,
    signer: Signer,
    tsa_pem: String,
    default_policy: ObjectIdentifier,
    accuracy_secs: u64,
}

/// A self-signed TSA certificate: digitalSignature, and timeStamping as its only, critical,
/// extended key usage (RFC 3161 §2.3).
fn generate(name: &str) -> anyhow::Result<Signer> {
    use rcgen::{CertificateParams, DnType, IsCa, KeyUsagePurpose};
    let key = rcgen::KeyPair::generate()?;
    let mut params = CertificateParams::new(Vec::<String>::new())?;
    params.distinguished_name.push(DnType::CommonName, name);
    params.is_ca = IsCa::NoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params
        .custom_extensions
        .push(pki::critical_extended_key_usage(
            pki::oid::KP_TIME_STAMPING,
        )?);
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
    let name = s("tsa_name")?.unwrap_or_else(|| DEFAULT_TSA_NAME.to_owned());
    anyhow::ensure!(
        !name.is_empty() && name.len() <= 64 && !crate::utils::sanitize::has_controls(&name),
        "tsa_name is 1 to 64 printable characters"
    );
    let default_policy =
        actions::parse_policy(&s("default_policy")?.unwrap_or_else(|| DEFAULT_POLICY.to_owned()))?;
    let accuracy_secs = p
        .map(|p| p.get_optional_u64("accuracy_secs"))
        .transpose()?
        .flatten()
        .unwrap_or(DEFAULT_ACCURACY_SECS);
    anyhow::ensure!(
        accuracy_secs <= MAX_ACCURACY_SECS,
        "accuracy_secs is at most {MAX_ACCURACY_SECS}"
    );
    let (signer, source) = match (s("cert_path")?, s("key_path")?) {
        (Some(c), Some(k)) => (Signer::from_pem_files(&c, &k)?, "cert_path"),
        (None, None) => (generate(&name)?, "generated, self-signed"),
        _ => anyhow::bail!("cert_path and key_path go together"),
    };
    if !pki::has_extended_key_usage(signer.leaf(), &pki::oid::KP_TIME_STAMPING) {
        Log::new(Some(&ctx.status_tx)).warn("TSA certificate has no timeStamping extended key usage: verifiers will refuse its tokens (RFC 3161 §2.3)".to_owned());
    }
    let tsa_pem = signer.leaf_pem()?;
    let subject =
        crate::utils::sanitize::line_field(&signer.leaf().tbs_certificate.subject.to_string());
    let listener = tokio::net::TcpListener::bind(ctx.legacy_listen_addr()).await?;
    let local = listener.local_addr()?;
    Log::new(Some(&ctx.status_tx)).info(format!(
        "TSA at http://{local}/ signing as \"{subject}\" ({source}); its certificate is at http://{local}/tsa.pem"
    ));
    let shared = Arc::new(Shared {
        ctx: ctx.clone(),
        signer,
        tsa_pem,
        default_policy,
        accuracy_secs,
    });
    let server_id = ctx.server_id;
    let accept = tokio::spawn(async move {
        let limiter = ConnectionLimiter::new(DEFAULT_MAX_CONNECTIONS);
        loop {
            let (stream, peer, permit) = match accept_bounded(
                &listener,
                &limiter,
                b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                "TSA",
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
                            .debug(format!("TSA connection {id}: {e}"));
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
    let summary = format!("TSA connection {id} decision={decision}{detail}");
    let log = Log::new(Some(&ctx.status_tx));
    if decision.starts_with("fail_closed_") || decision == "model_silent" {
        log.error(summary);
    } else {
        log.info(summary);
    }
}

/// A rejection, or the bare `rejection, systemFailure` should even that fail to encode.
fn rejection(failure: &str, text: Option<&str>) -> Vec<u8> {
    token::rejection(failure, text).unwrap_or_else(|_| {
        vec![
            0x30, 0x0c, 0x30, 0x0a, 0x02, 0x01, 0x02, 0x03, 0x05, 0x06, 0x00, 0x00, 0x00, 0x40,
        ]
    })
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
    if req.method() == Method::GET && req.uri().path() == "/tsa.pem" {
        return reply(200, "application/x-pem-file", shared.tsa_pem.clone());
    }
    if req.method() != Method::POST {
        let mut r = reply(405, "text/plain", "a time-stamp request is a POST\n");
        r.headers_mut()
            .insert(header::ALLOW, header::HeaderValue::from_static("POST"));
        return r;
    }
    let der = match tokio::time::timeout(
        BODY_TIMEOUT,
        Limited::new(req.into_body(), MAX_REQUEST_BYTES).collect(),
    )
    .await
    {
        Ok(Ok(b)) => b.to_bytes(),
        Ok(Err(_)) => {
            outcome(&shared.ctx, id, "fail_closed_oversize", "");
            return reply(
                413,
                "text/plain",
                format!("a time-stamp request is at most {MAX_REQUEST_BYTES} bytes\n"),
            );
        }
        Err(_) => return reply(408, "text/plain", "request body timed out\n"),
    };
    reply(200, REPLY, respond(shared, id, &der).await)
}

/// What Rust refuses without asking: (PKIFailureInfo name, text for the client).
fn check(req: &TimeStampReq) -> Result<&'static pki::Hash, (&'static str, &'static str)> {
    if req.version != 1 {
        return Err(("bad_data_format", "only version 1 requests are understood"));
    }
    let imprint = &req.message_imprint;
    let Some(hash) = pki::hash_by_oid(&imprint.hash_algorithm.oid) else {
        return Err(("bad_alg", "the hash algorithm is not recognised"));
    };
    if imprint.hashed_message.as_bytes().len() != hash.algorithm.output_len() {
        return Err((
            "bad_data_format",
            "the digest is not the length of its algorithm's output",
        ));
    }
    if req
        .nonce
        .as_ref()
        .is_some_and(|n| n.as_bytes().len() > MAX_NONCE_BYTES)
    {
        return Err(("bad_data_format", "the nonce is longer than 64 octets"));
    }
    // RFC 3161 §2.4.1: an extension the server does not recognise, critical or not, is refused.
    if req.extensions.as_ref().is_some_and(|e| !e.is_empty()) {
        return Err((
            "unaccepted_extension",
            "request extensions are not supported",
        ));
    }
    Ok(hash)
}

/// The DER TimeStampResp for one request.
async fn respond(shared: &Shared, id: ConnectionId, der: &[u8]) -> Vec<u8> {
    let ctx = &shared.ctx;
    let Ok(req) = TimeStampReq::from_der(der) else {
        outcome(
            ctx,
            id,
            "malformed_request",
            " reason=\"not a DER TimeStampReq\"",
        );
        return rejection("bad_data_format", Some("the request is not a TimeStampReq"));
    };
    let hash = match check(&req) {
        Ok(h) => h,
        Err((failure, text)) => {
            outcome(ctx, id, "malformed_request", &format!(" failure={failure}"));
            return rejection(failure, Some(text));
        }
    };
    let mut data = json!({
        "hash_algorithm": hash.name,
        "digest": hex::encode(req.message_imprint.hashed_message.as_bytes()),
        "nonce_present": req.nonce.is_some(),
        "cert_req": req.cert_req,
    });
    if let Some(policy) = &req.req_policy {
        data["policy"] = json!(policy.to_string());
    }
    let answer = match ask(shared, id, Event::new(&actions::REQUEST_EVENT, data)).await {
        Ok(a) => a,
        Err(text) => return rejection("system_failure", Some(text)),
    };
    match answer {
        Answer::Reject { failure, text } => {
            outcome(ctx, id, "model_reject", &format!(" failure={failure}"));
            rejection(failure, text.as_deref())
        }
        Answer::Grant {
            time,
            serial,
            policy,
        } => {
            let serial = serial.unwrap_or_else(|| {
                let mut random = [0u8; 8];
                let _ = ring::rand::SystemRandom::new().fill(&mut random);
                // Positive, and canonical as a DER INTEGER (no leading zero octet).
                random[0] = (random[0] & 0x7f) | 0x40;
                random.to_vec()
            });
            let time = time.unwrap_or_else(pki::now_unix);
            let grant = Grant {
                imprint: req.message_imprint,
                policy: policy.or(req.req_policy).unwrap_or(shared.default_policy),
                serial: serial.clone(),
                time,
                accuracy_secs: shared.accuracy_secs,
                nonce: req.nonce,
                include_certs: req.cert_req,
            };
            match token::granted(&shared.signer, grant) {
                Ok(der) => {
                    outcome(
                        ctx,
                        id,
                        "model_answer",
                        &format!(
                            " granted serial={} time={}",
                            pki::serial_hex(&serial),
                            pki::rfc3339(time)
                        ),
                    );
                    der
                }
                Err(e) => {
                    outcome(ctx, id, "fail_closed_invalid_reply", "");
                    Log::new(Some(&ctx.status_tx))
                        .debug(format!("TSA connection {id}: token not built: {e:#}"));
                    rejection("system_failure", Some("the token could not be issued"))
                }
            }
        }
    }
}

/// Ask the handler. `Err` is the text of the `systemFailure` rejection a failure is answered
/// with: a category, never the error.
async fn ask(shared: &Shared, id: ConnectionId, event: Event) -> Result<Answer, &'static str> {
    let ctx = &shared.ctx;
    const UNDECIDED: &str = "the authority could not decide this request";
    let result = match call_llm(
        &ctx.llm_client,
        &ctx.state,
        ctx.server_id,
        Some(id),
        &event,
        &actions::TsaProtocol,
    )
    .await
    {
        Ok(r) => r,
        Err(e) => {
            outcome(ctx, id, "fail_closed_llm_error", "");
            Log::new(Some(&ctx.status_tx)).debug(format!("TSA connection {id}: {e:#}"));
            return Err(crate::utils::WireFailure::classify(&e).text());
        }
    };
    if !result.failures.is_empty() {
        outcome(ctx, id, "fail_closed_invalid_reply", "");
        return Err(UNDECIDED);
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
            UNDECIDED
        }),
        0 => {
            outcome(ctx, id, "model_silent", "");
            Err(UNDECIDED)
        }
        _ => {
            outcome(ctx, id, "fail_closed_invalid_reply", "");
            Err(UNDECIDED)
        }
    }
}

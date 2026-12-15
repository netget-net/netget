//! Simple Certificate Enrollment Protocol (RFC 8894) over HTTP. Rust owns the HTTP operations,
//! the CMS layers (verifying the requester's SignedData, opening the EnvelopedData addressed
//! to the CA, signing the CertRep and encrypting what it carries back), the PKCS#10 checks and
//! issuance; the handler decides each enrollment and each GetCert.
pub mod actions;
pub mod message;

use crate::llm::action_helper::call_llm;
use crate::llm::actions::protocol_trait::ActionResult;
use crate::logging::emit::Log;
use crate::protocol::{Event, SpawnContext};
use crate::server::accept_bounded::{accept_bounded, ConnectionLimiter, DEFAULT_MAX_CONNECTIONS};
use crate::server::connection::ConnectionId;
use crate::server::est::ca::Ca;
use crate::server::est::csr::Csr;
use crate::state::server::{ConnectionState, ConnectionStatus, ProtocolConnectionInfo};
use crate::utils::clock::Instant;
use crate::utils::pki;
use actions::Answer;
use base64::Engine;
use bytes::Bytes;
use der::asn1::Any;
use der::Encode;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    body::Incoming, header, server::conn::http1, service::service_fn, Method, Request, Response,
    StatusCode,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use message::{
    Cipher, FailInfo, Fields, MessageType, PeerCertificate, PkiMessage, PkiStatus, Recipient,
    Refusal,
};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::{convert::Infallible, net::SocketAddr, sync::Arc, time::Duration};
use x509_cert::Certificate;

pub const DEFAULT_CA_NAME: &str = "NetGet SCEP CA";
pub const DEFAULT_VALIDITY_DAYS: u32 = 365;
pub const MAX_VALIDITY_DAYS: u32 = 825;
pub const DEFAULT_MAX_PENDING: u64 = 64;
pub const MAX_PENDING_LIMIT: u64 = 1024;
pub const DEFAULT_PENDING_TTL: Duration = Duration::from_secs(86_400);
pub const MAX_PENDING_TTL_SECS: u64 = 604_800;
/// The size of the RSA key of a CA generated at startup.
pub const CA_KEY_BITS: usize = 2048;
/// What GetCACaps answers (RFC 8894 §3.5.2).
pub const CAPABILITIES: &[&str] = &[
    "POSTPKIOperation",
    "Renewal",
    "SHA-1",
    "SHA-256",
    "SHA-512",
    "AES",
    "DES3",
    "SCEPStandard",
];
const HEADER_TIMEOUT: Duration = Duration::from_secs(30);
const BODY_TIMEOUT: Duration = Duration::from_secs(30);
const PKI_MESSAGE: &str = "application/x-pki-message";

/// Requests left pending, remembered so a CertPoll can be answered. Bounded in count and in
/// age; nothing outlives the server.
struct Pending {
    entries: HashMap<String, PendingRequest>,
    max: usize,
    ttl: Duration,
}

#[derive(Clone)]
struct PendingRequest {
    csr: Vec<u8>,
    /// The SubjectPublicKeyInfo of the certificate the request was signed with: a poll must be
    /// signed with the same key.
    signer_key: Vec<u8>,
    created: Instant,
}

impl Pending {
    fn prune(&mut self) {
        let ttl = self.ttl;
        self.entries.retain(|_, p| p.created.elapsed() < ttl);
    }
    fn get(&mut self, id: &str) -> Option<PendingRequest> {
        self.prune();
        self.entries.get(id).cloned()
    }
    /// False when the table is full and `id` is not already in it.
    fn insert(&mut self, id: &str, request: PendingRequest) -> bool {
        self.prune();
        if !self.entries.contains_key(id) && self.entries.len() >= self.max {
            return false;
        }
        self.entries.insert(id.to_owned(), request);
        true
    }
    fn remove(&mut self, id: &str) {
        self.entries.remove(id);
    }
}

struct Shared {
    ctx: SpawnContext,
    ca: Ca,
    identity: message::Identity,
    validity_days: u32,
    allow_single_des: bool,
    pending: std::sync::Mutex<Pending>,
}

fn read_text(path: &str, what: &str) -> anyhow::Result<String> {
    let meta =
        std::fs::metadata(path).map_err(|e| anyhow::anyhow!("reading {what} {path}: {e}"))?;
    anyhow::ensure!(meta.len() <= 256 * 1024, "{what} {path} is over 256 KiB");
    std::fs::read_to_string(path).map_err(|e| anyhow::anyhow!("reading {what} {path}: {e}"))
}

pub async fn spawn(ctx: SpawnContext) -> anyhow::Result<SocketAddr> {
    let p = ctx.startup_params.as_ref();
    let s = |k: &str| -> anyhow::Result<Option<String>> {
        Ok(p.map(|p| p.get_optional_string(k)).transpose()?.flatten())
    };
    let u = |k: &str| -> anyhow::Result<Option<u64>> {
        Ok(p.map(|p| p.get_optional_u64(k)).transpose()?.flatten())
    };
    let (ca, identity) = match (s("ca_cert_path")?, s("ca_key_path")?) {
        (Some(cert), Some(key)) => {
            let rsa = message::rsa_key_from_pem(&read_text(&key, "ca_key_path")?)
                .map_err(|e| anyhow::anyhow!("ca_key_path: {e}"))?;
            let ca = Ca::load_with_key(&cert, message::key_pair(&rsa)?)?;
            let identity = message::Identity::new(ca.chain.clone(), rsa)?;
            (ca, identity)
        }
        (None, None) => {
            let name = s("ca_name")?.unwrap_or_else(|| DEFAULT_CA_NAME.to_owned());
            anyhow::ensure!(
                !name.is_empty()
                    && name.len() <= 64
                    && !crate::utils::sanitize::has_controls(&name),
                "ca_name is 1 to 64 printable characters"
            );
            let rsa = tokio::task::spawn_blocking(|| message::generate_rsa(CA_KEY_BITS)).await??;
            let ca = Ca::generate_with_key(&name, message::key_pair(&rsa)?, true)?;
            let identity = message::Identity::new(ca.chain.clone(), rsa)?;
            (ca, identity)
        }
        _ => anyhow::bail!("ca_cert_path and ca_key_path go together"),
    };
    let validity_days = u("validity_days")?.unwrap_or(u64::from(DEFAULT_VALIDITY_DAYS));
    anyhow::ensure!(
        (1..=u64::from(MAX_VALIDITY_DAYS)).contains(&validity_days),
        "validity_days is 1 to {MAX_VALIDITY_DAYS}"
    );
    let max_pending = u("max_pending")?.unwrap_or(DEFAULT_MAX_PENDING);
    anyhow::ensure!(
        (1..=MAX_PENDING_LIMIT).contains(&max_pending),
        "max_pending is 1 to {MAX_PENDING_LIMIT}"
    );
    let ttl = u("pending_ttl_secs")?.unwrap_or(DEFAULT_PENDING_TTL.as_secs());
    anyhow::ensure!(
        (1..=MAX_PENDING_TTL_SECS).contains(&ttl),
        "pending_ttl_secs is 1 to {MAX_PENDING_TTL_SECS}"
    );
    let allow_single_des = p
        .map(|p| p.get_optional_bool("allow_single_des"))
        .transpose()?
        .flatten()
        .unwrap_or(false);
    let listener = tokio::net::TcpListener::bind(ctx.legacy_listen_addr()).await?;
    let local = listener.local_addr()?;
    let subject =
        crate::utils::sanitize::line_field(&ca.cert().tbs_certificate.subject.to_string());
    Log::new(Some(&ctx.status_tx)).info(format!("SCEP at http://{local}/ (CA \"{subject}\")"));
    let shared = Arc::new(Shared {
        ctx: ctx.clone(),
        ca,
        identity,
        validity_days: u32::try_from(validity_days)?,
        allow_single_des,
        pending: std::sync::Mutex::new(Pending {
            entries: HashMap::new(),
            max: usize::try_from(max_pending)?,
            ttl: Duration::from_secs(ttl),
        }),
    });
    let server_id = ctx.server_id;
    let accept = tokio::spawn(async move {
        let limiter = ConnectionLimiter::new(DEFAULT_MAX_CONNECTIONS);
        loop {
            let (stream, peer_addr, permit) = match accept_bounded(
                &listener,
                &limiter,
                b"",
                "SCEP",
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
                        .max_buf_size(4 * message::MAX_MESSAGE_BYTES + 16 * 1024);
                    if let Err(e) = builder
                        .serve_connection(TokioIo::new(stream), service)
                        .await
                    {
                        Log::new(Some(&child.ctx.status_tx))
                            .debug(format!("SCEP connection {id}: {e}"));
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

fn binary(content_type: &'static str, body: Vec<u8>) -> Reply {
    let mut r = Response::new(Full::new(Bytes::from(body)));
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static(content_type),
    );
    r
}

fn outcome(ctx: &SpawnContext, id: ConnectionId, decision: &str, detail: &str) {
    let summary = format!("SCEP connection {id} decision={decision}{detail}");
    let log = Log::new(Some(&ctx.status_tx));
    if decision.starts_with("fail_closed_") || decision == "model_silent" {
        log.error(summary);
    } else {
        log.info(summary);
    }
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
    let response = route(shared, id, req).await;
    let sent = hyper::body::Body::size_hint(response.body())
        .exact()
        .unwrap_or(0);
    ctx.state
        .update_connection_stats(ctx.server_id, id, None, Some(sent), None, Some(1))
        .await;
    response
}

/// The longest base64 a GET PKIOperation's message may be (48 384 bytes decoded). A request
/// URI is at most 65 534 bytes (the `http` crate's `Uri`), so the base64 of a full
/// [`message::MAX_MESSAGE_BYTES`] message cannot arrive by GET at all; this bound sits under
/// that limit with room for the path and the rest of the query, so it is the one a client
/// meets. A larger message goes by POST (`POSTPKIOperation` is advertised).
pub const MAX_GET_MESSAGE_CHARS: usize = 64 * 1024 - 1024;

async fn route(shared: &Arc<Shared>, id: ConnectionId, req: Request<Incoming>) -> Reply {
    let ctx = &shared.ctx;
    let query: Vec<(String, String)> =
        form_urlencoded::parse(req.uri().query().unwrap_or_default().as_bytes())
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
    let param = |name: &str| {
        query
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    };
    let Some(operation) = param("operation").map(str::to_owned) else {
        return text(400, "a SCEP request names an operation (?operation=...)");
    };
    match (req.method().clone(), operation.as_str()) {
        (Method::GET, "GetCACaps") => text(200, &CAPABILITIES.join("\n")),
        (Method::GET, "GetCACert") => {
            let chain = &shared.ca.chain;
            if chain.len() == 1 {
                match chain[0].to_der() {
                    Ok(der) => binary("application/x-x509-ca-cert", der),
                    Err(_) => text(500, "the CA certificate could not be encoded"),
                }
            } else {
                match message::certs_only(chain.clone()) {
                    Ok(der) => binary("application/x-x509-ca-ra-cert", der),
                    Err(_) => text(500, "the CA certificates could not be encoded"),
                }
            }
        }
        (Method::GET, "PKIOperation") => {
            let Some(encoded) = param("message") else {
                return text(400, "a GET PKIOperation carries ?message=");
            };
            // A client that does not escape '+' has it read back as a space.
            let compact: String = encoded
                .chars()
                .filter(|c| *c != '\r' && *c != '\n')
                .map(|c| if c == ' ' { '+' } else { c })
                .collect();
            if compact.len() > MAX_GET_MESSAGE_CHARS {
                outcome(ctx, id, "fail_closed_oversize", "");
                return text(
                    413,
                    &format!(
                        "a pkiMessage is at most {} bytes",
                        message::MAX_MESSAGE_BYTES
                    ),
                );
            }
            // RFC 8894 §4.1 says base64; micromdm's client writes the URL-safe alphabet.
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(compact.as_bytes())
                .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(compact.as_bytes()));
            match decoded {
                Ok(der) => pki_operation(shared, id, &der).await,
                Err(_) => {
                    outcome(ctx, id, "malformed_request", " reason=\"not base64\"");
                    text(400, "the message is not base64")
                }
            }
        }
        (Method::POST, "PKIOperation") => {
            let body = match tokio::time::timeout(
                BODY_TIMEOUT,
                Limited::new(req.into_body(), message::MAX_MESSAGE_BYTES).collect(),
            )
            .await
            {
                Ok(Ok(b)) => b.to_bytes(),
                Ok(Err(_)) => {
                    outcome(ctx, id, "fail_closed_oversize", "");
                    return text(
                        413,
                        &format!(
                            "a pkiMessage is at most {} bytes",
                            message::MAX_MESSAGE_BYTES
                        ),
                    );
                }
                Err(_) => return text(408, "request body timed out"),
            };
            pki_operation(shared, id, &body).await
        }
        (_, "GetCACaps" | "GetCACert" | "PKIOperation") => {
            text(405, "method not allowed for this SCEP operation")
        }
        (_, "GetNextCACert") => text(
            404,
            "GetNextCACert is not supported: there is no rollover CA",
        ),
        _ => text(400, "unknown SCEP operation"),
    }
}

/// What every CertRep to one request shares.
struct Answering<'a> {
    shared: &'a Shared,
    id: ConnectionId,
    transaction_id: Any,
    recipient_nonce: Vec<u8>,
}

impl Answering<'_> {
    fn cert_rep(
        &self,
        status: PkiStatus,
        fail_info: Option<FailInfo>,
        fail_text: Option<&str>,
        content: Option<Vec<u8>>,
    ) -> Reply {
        let built = message::nonce().and_then(|sender_nonce| {
            message::sign(
                &self.shared.identity.signer,
                content.as_deref(),
                Fields {
                    message_type: MessageType::CertRep,
                    transaction_id: self.transaction_id.clone(),
                    sender_nonce: &sender_nonce,
                    recipient_nonce: Some(&self.recipient_nonce),
                    pki_status: Some(status),
                    fail_info,
                    fail_info_text: fail_text,
                },
                self.shared.identity.signer.chain(),
            )
        });
        match built {
            Ok(der) => binary(PKI_MESSAGE, der),
            Err(e) => {
                Log::new(Some(&self.shared.ctx.status_tx)).debug(format!(
                    "SCEP connection {}: CertRep not built: {e:#}",
                    self.id
                ));
                text(500, "the CertRep could not be built")
            }
        }
    }

    /// A FAILURE CertRep, logged under `decision`.
    fn refuse(&self, refusal: Refusal, decision: &str) -> Reply {
        outcome(
            &self.shared.ctx,
            self.id,
            decision,
            &format!(" fail_info={}", refusal.fail_info.name()),
        );
        Log::new(Some(&self.shared.ctx.status_tx)).debug(format!(
            "SCEP connection {}: refused: {}",
            self.id, refusal.reason
        ));
        let text = crate::utils::sanitize::line_field(&refusal.reason);
        self.cert_rep(
            PkiStatus::Failure,
            Some(refusal.fail_info),
            Some(&text),
            None,
        )
    }

    /// A SUCCESS CertRep carrying `certs`, encrypted to `recipient` with `cipher`.
    fn deliver(
        &self,
        certs: Vec<Certificate>,
        recipient: &PeerCertificate,
        cipher: Cipher,
    ) -> Reply {
        let sealed = message::certs_only(certs).and_then(|degenerate| {
            message::seal(&degenerate, &Recipient::of_peer(recipient), cipher)
        });
        match sealed {
            Ok(envelope) => self.cert_rep(PkiStatus::Success, None, None, Some(envelope)),
            Err(e) => {
                Log::new(Some(&self.shared.ctx.status_tx))
                    .debug(format!("SCEP connection {}: not sealed: {e:#}", self.id));
                self.refuse(
                    Refusal::new(FailInfo::BadRequest, "the reply could not be encrypted"),
                    "fail_closed_invalid_reply",
                )
            }
        }
    }
}

fn signer_json(shared: &Shared, cert: &PeerCertificate) -> Value {
    let tbs = &cert.tbs_certificate;
    json!({
        "subject": crate::utils::sanitize::line_field(&tbs.subject.to_string()),
        "serial": pki::serial_hex(tbs.serial_number.as_bytes()),
        "self_signed": message::self_signed(cert),
        "issued_by_this_ca": message::peer_issued_by(cert, shared.ca.cert()),
    })
}

fn spki_der(cert: &PeerCertificate) -> Vec<u8> {
    cert.tbs_certificate
        .subject_public_key_info
        .to_der()
        .unwrap_or_default()
}

async fn pki_operation(shared: &Arc<Shared>, id: ConnectionId, der: &[u8]) -> Reply {
    let ctx = &shared.ctx;
    let msg = match PkiMessage::decode(der) {
        Ok(m) => m,
        Err(e) => {
            outcome(ctx, id, "malformed_request", " reason=\"not a pkiMessage\"");
            Log::new(Some(&ctx.status_tx)).debug(format!("SCEP connection {id}: {e:#}"));
            return text(400, "the body is not a SCEP pkiMessage");
        }
    };
    let (Some((transaction_id, transaction_text)), Some(nonce)) =
        (msg.transaction_id.clone(), msg.sender_nonce.clone())
    else {
        outcome(
            ctx,
            id,
            "malformed_request",
            " reason=\"no transactionID or senderNonce\"",
        );
        return text(
            400,
            "a pkiMessage carries a transactionID and a senderNonce",
        );
    };
    if nonce.is_empty() || nonce.len() > 64 {
        outcome(
            ctx,
            id,
            "malformed_request",
            " reason=\"senderNonce length\"",
        );
        return text(400, "the senderNonce is 1 to 64 octets");
    }
    let answer = Answering {
        shared,
        id,
        transaction_id,
        recipient_nonce: nonce,
    };
    let Some(signer) = msg.signer_certificate().cloned() else {
        return answer.refuse(
            Refusal::new(
                FailInfo::BadMessageCheck,
                "the message does not carry its signer's certificate",
            ),
            "fail_closed_bad_signature",
        );
    };
    if let Err(r) = msg.verify(&signer.tbs_certificate.subject_public_key_info) {
        return answer.refuse(r, "fail_closed_bad_signature");
    }
    let kind = match msg.message_type {
        Some(
            k @ (MessageType::PkcsReq
            | MessageType::RenewalReq
            | MessageType::CertPoll
            | MessageType::GetCert),
        ) => k,
        Some(MessageType::GetCrl) => {
            return answer.refuse(
                Refusal::new(FailInfo::BadRequest, "GetCRL is not supported"),
                "malformed_request",
            )
        }
        _ => {
            return answer.refuse(
                Refusal::new(FailInfo::BadRequest, "the messageType is not a request"),
                "malformed_request",
            )
        }
    };
    if message::rsa_key_of(&signer.tbs_certificate.subject_public_key_info).is_err() {
        return answer.refuse(
            Refusal::new(
                FailInfo::BadAlg,
                "the signer's key is not RSA, so no reply can be encrypted to it",
            ),
            "malformed_request",
        );
    }
    let opened = msg
        .content
        .as_deref()
        .ok_or_else(|| Refusal::new(FailInfo::BadMessageCheck, "the message has no envelope"))
        .and_then(|content| {
            message::read_envelope(content).map_err(|_| {
                Refusal::new(FailInfo::BadMessageCheck, "the envelope does not decode")
            })
        })
        .and_then(|envelope| {
            message::open(
                &envelope,
                shared.identity.leaf(),
                &shared.identity.key,
                shared.allow_single_des,
            )
        });
    let (inner, cipher) = match opened {
        Ok(v) => v,
        Err(r) => return answer.refuse(r, "malformed_request"),
    };
    let common = json!({
        "transaction_id": transaction_text,
        "signer": signer_json(shared, &signer),
        "content_cipher": cipher.name(),
        "digest": msg.digest_name(),
    });
    match kind {
        MessageType::PkcsReq | MessageType::RenewalReq => {
            let csr = match message::screen(&inner).and_then(|_| Csr::parse(&inner)) {
                Ok(c) => c,
                Err(e) => {
                    let why = crate::utils::sanitize::line_field(&format!("{e:#}"));
                    return answer.refuse(
                        Refusal::new(
                            FailInfo::BadRequest,
                            format!(
                                "the PKCS#10 request was refused: {}",
                                crate::utils::truncate_str(&why, 150)
                            ),
                        ),
                        "malformed_request",
                    );
                }
            };
            if kind == MessageType::RenewalReq
                && !message::peer_issued_by(&signer, shared.ca.cert())
            {
                return answer.refuse(
                    Refusal::new(
                        FailInfo::BadMessageCheck,
                        "a RenewalReq is signed with a certificate this CA issued",
                    ),
                    "fail_closed_unauthenticated",
                );
            }
            enroll(shared, &answer, kind, common, csr, inner, &signer, cipher).await
        }
        MessageType::CertPoll => {
            if message::read_issuer_and_subject(&inner).is_err() {
                return answer.refuse(
                    Refusal::new(
                        FailInfo::BadRequest,
                        "the CertPoll content is not an IssuerAndSubject",
                    ),
                    "malformed_request",
                );
            }
            let found = shared
                .pending
                .lock()
                .map(|mut p| p.get(&transaction_text))
                .unwrap_or(None);
            let Some(pending) = found else {
                return answer.refuse(
                    Refusal::new(
                        FailInfo::BadCertId,
                        "no pending request has this transactionID",
                    ),
                    "unknown_transaction",
                );
            };
            if pending.signer_key != spki_der(&signer) {
                return answer.refuse(
                    Refusal::new(
                        FailInfo::BadMessageCheck,
                        "the poll is not signed with the pending request's key",
                    ),
                    "fail_closed_unauthenticated",
                );
            }
            let csr = match Csr::parse(&pending.csr) {
                Ok(c) => c,
                Err(_) => {
                    return answer.refuse(
                        Refusal::new(FailInfo::BadRequest, "the pending request is unreadable"),
                        "fail_closed_invalid_reply",
                    )
                }
            };
            enroll(
                shared,
                &answer,
                kind,
                common,
                csr,
                pending.csr,
                &signer,
                cipher,
            )
            .await
        }
        _ => get_cert(shared, &answer, common, &inner, &signer, cipher).await,
    }
}

#[allow(clippy::too_many_arguments)]
async fn enroll(
    shared: &Shared,
    answer: &Answering<'_>,
    kind: MessageType,
    mut data: Value,
    csr: Csr,
    csr_der: Vec<u8>,
    signer: &PeerCertificate,
    cipher: Cipher,
) -> Reply {
    let ctx = &shared.ctx;
    let transaction = data["transaction_id"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    data["message_type"] = json!(kind.name());
    data["subject"] = json!(csr.subject_text);
    data["sans"] = json!(csr.sans_json());
    data["key_type"] = json!(csr.key_type);
    data["other_extensions"] = json!(csr.other_extensions);
    data["signer"]["same_key_as_request"] = json!(csr.public_key_der() == spki_der(signer));
    if let Some(p) = &csr.challenge_password {
        data["challenge_password"] = json!(p);
    }
    let decided = match ask(shared, answer, Event::new(&actions::ENROLL_EVENT, data)).await {
        Ok(a) => a,
        Err(reply) => return reply,
    };
    let forget = || {
        if let Ok(mut p) = shared.pending.lock() {
            p.remove(&transaction);
        }
    };
    match decided {
        Answer::Issue { validity_days } => {
            forget();
            match shared
                .ca
                .issue(&csr, validity_days.unwrap_or(shared.validity_days))
            {
                Ok(issued) => {
                    outcome(
                        ctx,
                        answer.id,
                        "model_answer",
                        &format!(
                            " issued serial={} not_after={}",
                            issued.serial, issued.not_after
                        ),
                    );
                    answer.deliver(vec![issued.cert], signer, cipher)
                }
                Err(e) => {
                    Log::new(Some(&ctx.status_tx))
                        .debug(format!("SCEP connection {}: not issued: {e:#}", answer.id));
                    answer.refuse(
                        Refusal::new(FailInfo::BadRequest, "the certificate could not be issued"),
                        "fail_closed_invalid_reply",
                    )
                }
            }
        }
        Answer::Reject { fail_info, text } => {
            forget();
            outcome(
                ctx,
                answer.id,
                "model_reject",
                &format!(" fail_info={}", fail_info.name()),
            );
            answer.cert_rep(PkiStatus::Failure, Some(fail_info), text.as_deref(), None)
        }
        Answer::Pending => {
            let request = PendingRequest {
                csr: csr_der,
                signer_key: spki_der(signer),
                created: Instant::now(),
            };
            let kept = shared
                .pending
                .lock()
                .map(|mut p| {
                    // A poll's entry keeps its first creation time: pending_ttl_secs bounds
                    // the whole wait, not each poll.
                    match p.get(&transaction) {
                        Some(_) => true,
                        None => p.insert(&transaction, request),
                    }
                })
                .unwrap_or(false);
            if !kept {
                return answer.refuse(
                    Refusal::new(FailInfo::BadRequest, "too many requests are pending"),
                    "fail_closed_pending_full",
                );
            }
            outcome(ctx, answer.id, "model_defer", "");
            answer.cert_rep(PkiStatus::Pending, None, None, None)
        }
        Answer::SendCertificate { .. } => answer.refuse(
            Refusal::new(FailInfo::BadRequest, "the CA could not decide this request"),
            "fail_closed_invalid_reply",
        ),
    }
}

async fn get_cert(
    shared: &Shared,
    answer: &Answering<'_>,
    mut data: Value,
    inner: &[u8],
    signer: &PeerCertificate,
    cipher: Cipher,
) -> Reply {
    let wanted = match message::read_issuer_and_serial(inner) {
        Ok(w) => w,
        Err(_) => {
            return answer.refuse(
                Refusal::new(
                    FailInfo::BadRequest,
                    "the GetCert content is not an IssuerAndSerialNumber",
                ),
                "malformed_request",
            )
        }
    };
    data["issuer"] = json!(crate::utils::sanitize::line_field(
        &wanted.issuer.to_string()
    ));
    data["serial"] = json!(pki::serial_hex(wanted.serial_number.as_bytes()));
    data["issuer_is_this_ca"] = json!(wanted.issuer == shared.ca.cert().tbs_certificate.subject);
    let decided = match ask(shared, answer, Event::new(&actions::GET_CERT_EVENT, data)).await {
        Ok(a) => a,
        Err(reply) => return reply,
    };
    match decided {
        Answer::SendCertificate { cert_path } => {
            let ca = shared.ca.cert().clone();
            let path = cert_path.clone();
            let found = tokio::task::spawn_blocking(move || {
                pki::load_certificates(&path, "cert_path")
                    .ok()
                    .and_then(|chain| chain.into_iter().next())
                    .filter(|cert| {
                        cert.tbs_certificate.serial_number == wanted.serial_number
                            && cert.tbs_certificate.issuer == wanted.issuer
                            && pki::issued_by(cert, &ca)
                    })
            })
            .await
            .ok()
            .flatten();
            match found {
                Some(cert) => {
                    outcome(
                        &shared.ctx,
                        answer.id,
                        "model_answer",
                        &format!(
                            " certificate serial={}",
                            pki::serial_hex(cert.tbs_certificate.serial_number.as_bytes())
                        ),
                    );
                    answer.deliver(vec![cert], signer, cipher)
                }
                None => answer.refuse(
                    Refusal::new(FailInfo::BadCertId, "the certificate could not be returned"),
                    "fail_closed_invalid_reply",
                ),
            }
        }
        Answer::Reject { fail_info, text } => {
            outcome(
                &shared.ctx,
                answer.id,
                "model_reject",
                &format!(" fail_info={}", fail_info.name()),
            );
            answer.cert_rep(PkiStatus::Failure, Some(fail_info), text.as_deref(), None)
        }
        Answer::Issue { .. } | Answer::Pending => answer.refuse(
            Refusal::new(FailInfo::BadRequest, "the CA could not decide this request"),
            "fail_closed_invalid_reply",
        ),
    }
}

/// Ask the handler. `Err` is the reply a failure is answered with: never a certificate.
async fn ask(shared: &Shared, answer: &Answering<'_>, event: Event) -> Result<Answer, Reply> {
    let ctx = &shared.ctx;
    let undecided = |decision: &str| {
        answer.refuse(
            Refusal::new(FailInfo::BadRequest, "the CA could not decide this request"),
            decision,
        )
    };
    let result = match call_llm(
        &ctx.llm_client,
        &ctx.state,
        ctx.server_id,
        Some(answer.id),
        &event,
        &actions::ScepProtocol,
    )
    .await
    {
        Ok(r) => r,
        Err(e) => {
            Log::new(Some(&ctx.status_tx)).debug(format!("SCEP connection {}: {e:#}", answer.id));
            let failure = crate::utils::WireFailure::classify(&e);
            return Err(answer.refuse(
                Refusal::new(FailInfo::BadRequest, failure.text()),
                "fail_closed_llm_error",
            ));
        }
    };
    if !result.failures.is_empty() {
        return Err(undecided("fail_closed_invalid_reply"));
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
        1 => actions::parse_answer(&answers[0]).map_err(|_| undecided("fail_closed_invalid_reply")),
        0 => Err(undecided("model_silent")),
        _ => Err(undecided("fail_closed_invalid_reply")),
    }
}

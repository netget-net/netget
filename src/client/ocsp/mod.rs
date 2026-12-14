//! OCSP client (RFC 6960): asks a responder about certificates by serial number and reports
//! each status with whether the response's signature, nonce and validity window held.
pub mod actions;
use crate::client::llm_budget::call_llm_for_client;
use crate::llm::actions::client_trait::{Client, ClientActionResult};
use crate::logging::emit::Log;
use crate::protocol::{ConnectContext, Event};
use crate::state::client_handles::{ClientCommand, ClientSendOutcome};
use crate::state::{AccessLogOwner, ClientStatus};
use crate::utils::pki;
pub use actions::OcspClientProtocol;
use anyhow::{bail, ensure, Context, Result};
use der::asn1::{ObjectIdentifier, OctetString};
use der::{Decode, Encode};
use ring::rand::SecureRandom;
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::time::Duration;
use tokio::sync::mpsc;
use x509_cert::ext::Extension;
use x509_cert::serial_number::SerialNumber;
use x509_cert::Certificate;
use x509_ocsp::{
    BasicOcspResponse, CertId, CertStatus, OcspRequest, OcspResponse, OcspResponseStatus, Request,
    TbsRequest, Version,
};

pub const DEFAULT_SCHEME: &str = "http";
pub const DEFAULT_PATH: &str = "/";
/// The largest OCSP response read.
pub const MAX_RESPONSE: usize = 64 * 1024;
/// The most certificates one query asks about.
pub const MAX_SERIALS: usize = 32;
/// How many queries the model may chain from one event before its further ones are dropped.
pub const MAX_FOLLOWUPS: usize = 4;
/// Clock skew tolerated when judging thisUpdate / nextUpdate.
const SKEW_SECS: u64 = 300;
const NONCE_BYTES: usize = 16;
const TIMEOUT: Duration = Duration::from_secs(30);
const NONCE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1.2");
const BASIC: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1.1");

struct Session {
    http: reqwest::Client,
    url: String,
    issuer: Option<Certificate>,
}

pub async fn connect(ctx: ConnectContext) -> Result<SocketAddr> {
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
            && !path.contains(' ')
            && !crate::utils::sanitize::has_controls(&path),
        "path is an absolute path"
    );
    let issuer = match s("issuer_cert_path")? {
        Some(file) => Some(
            pki::load_certificates(&file, "issuer_cert_path")?
                .into_iter()
                .next()
                .context("issuer_cert_path holds no certificate")?,
        ),
        None => None,
    };
    let http = pki::http_client(
        &ctx.remote_addr,
        TIMEOUT,
        "netget-ocsp",
        s("ca_file")?.as_deref(),
    )?;
    let url = format!("{scheme}://{}{path}", ctx.remote_addr);
    let issuer_name = issuer
        .as_ref()
        .map(|c| crate::utils::sanitize::line_field(&c.tbs_certificate.subject.to_string()));
    let session = Session { http, url, issuer };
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
            json!({"responder": session.url, "issuer": issuer_name}),
        ),
        0,
    ))?;
    let events_ctx = ctx.clone();
    let dispatcher = tokio::spawn(async move {
        let protocol = OcspClientProtocol;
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
                                "OCSP client: follow-up limit ({MAX_FOLLOWUPS}) reached; {} not sent",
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
                    Log::new(Some(&events_ctx.status_tx)).warn(format!("OCSP client handler: {e}"))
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

async fn run(
    ctx: &ConnectContext,
    s: Session,
    mut external: mpsc::Receiver<ClientCommand>,
    mut internal: mpsc::Receiver<(Value, usize)>,
    events: mpsc::Sender<(Event, usize)>,
) {
    loop {
        let (action, depth, command) = tokio::select! {
            c = external.recv() => match c { Some(c) => (c.action.clone(), 0, Some(c)), None => return },
            a = internal.recv() => match a { Some((a, depth)) => (a, depth, None), None => return },
        };
        match OcspClientProtocol.execute_action(action.clone()) {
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
        // A query that cannot be built is the action's fault; one that was sent always ends in
        // an event, so a responder that is down or answers nonsense is not silence.
        let (data, sent) = match prepare(&s, &action) {
            Err(e) => {
                Log::new(Some(&ctx.status_tx)).warn(format!("OCSP query not sent: {e:#}"));
                reply(
                    command,
                    Ok(ClientSendOutcome::Rejected {
                        error: format!("{e:#}"),
                    }),
                );
                continue;
            }
            Ok(query) => {
                let sent = query.der.len();
                match exchange(&s, &query).await {
                    Ok(data) => (data, sent),
                    Err(e) => {
                        Log::new(Some(&ctx.status_tx))
                            .warn(format!("OCSP query to {} failed: {e:#}", s.url));
                        (
                            json!({
                                "response_status": "no_response",
                                "error": crate::utils::truncate_str(
                                    &crate::utils::sanitize::line_field(&format!("{e:#}")),
                                    300,
                                ),
                            }),
                            sent,
                        )
                    }
                }
            }
        };
        if command.is_some() {
            ctx.state
                .record_access_log(
                    AccessLogOwner::Client(ctx.client_id.as_u32()),
                    "OCSP",
                    None,
                    "injected_action",
                    json!({"type": action["type"]}),
                    vec![json!({"response_status": data["response_status"]})],
                )
                .await;
        }
        reply(command, Ok(ClientSendOutcome::Sent { bytes_sent: sent }));
        if events
            .send((Event::new(&actions::RESPONSE_EVENT, data), depth))
            .await
            .is_err()
        {
            return;
        }
    }
}

/// A request ready to send, and what a response is checked against.
struct Query {
    der: Vec<u8>,
    get: bool,
    ids: Vec<CertId>,
    nonce: Option<Vec<u8>>,
}

fn hash_hex(action: &Value, key: &str, len: usize) -> Result<Vec<u8>> {
    let text = action[key].as_str().with_context(|| {
        format!("{key} is needed: this client has no issuer_cert_path to compute it from")
    })?;
    let bytes = hex::decode(text).with_context(|| format!("{key} is hex"))?;
    ensure!(
        bytes.len() == len,
        "{key} is {} bytes, the hash is {len}",
        bytes.len()
    );
    Ok(bytes)
}

fn prepare(s: &Session, action: &Value) -> Result<Query> {
    let hash = pki::hash_by_name(action["hash_algorithm"].as_str().unwrap_or("sha1"))
        .context("hash_algorithm is sha1 or sha256")?;
    let (name_hash, key_hash) = match &s.issuer {
        Some(issuer) => (
            hash.digest(&issuer.tbs_certificate.subject.to_der()?),
            hash.digest(
                issuer
                    .tbs_certificate
                    .subject_public_key_info
                    .subject_public_key
                    .raw_bytes(),
            ),
        ),
        None => {
            let len = hash.algorithm.output_len();
            (
                hash_hex(action, "issuer_name_hash", len)?,
                hash_hex(action, "issuer_key_hash", len)?,
            )
        }
    };
    let mut serials: Vec<SerialNumber> = Vec::new();
    for text in action["serials"].as_array().into_iter().flatten() {
        let normal = pki::parse_serial(text.as_str().context("serials are hex strings")?)?;
        serials.push(SerialNumber::new(&hex::decode(normal)?)?);
    }
    if let Some(file) = action["cert_path"].as_str() {
        let cert = pki::load_certificates(file, "cert_path")?
            .into_iter()
            .next()
            .context("cert_path holds no certificate")?;
        if let Some(issuer) = &s.issuer {
            ensure!(
                cert.tbs_certificate.issuer == issuer.tbs_certificate.subject,
                "the certificate in cert_path was not issued by this client's issuer"
            );
        }
        serials.push(cert.tbs_certificate.serial_number);
    }
    ensure!(
        !serials.is_empty() && serials.len() <= MAX_SERIALS,
        "a query names 1 to {MAX_SERIALS} certificates (serials and/or cert_path)"
    );
    let ids: Vec<CertId> = serials
        .into_iter()
        .map(|serial_number| {
            Ok(CertId {
                hash_algorithm: hash.identifier(),
                issuer_name_hash: OctetString::new(name_hash.clone())?,
                issuer_key_hash: OctetString::new(key_hash.clone())?,
                serial_number,
            })
        })
        .collect::<Result<_>>()?;
    let nonce = if action["nonce"].as_bool().unwrap_or(true) {
        let mut bytes = [0u8; NONCE_BYTES];
        ring::rand::SystemRandom::new()
            .fill(&mut bytes)
            .ok()
            .context("no randomness")?;
        // The extension value is the DER of an OCTET STRING holding the nonce (RFC 8954).
        Some(OctetString::new(bytes.to_vec())?.to_der()?)
    } else {
        None
    };
    let request = OcspRequest {
        tbs_request: TbsRequest {
            version: Version::V1,
            requestor_name: None,
            request_list: ids
                .iter()
                .map(|id| Request {
                    req_cert: id.clone(),
                    single_request_extensions: None,
                })
                .collect(),
            request_extensions: match &nonce {
                Some(value) => Some(vec![Extension {
                    extn_id: NONCE,
                    critical: false,
                    extn_value: OctetString::new(value.clone())?,
                }]),
                None => None,
            },
        },
        optional_signature: None,
    };
    Ok(Query {
        der: request.to_der()?,
        get: action["method"].as_str() == Some("GET"),
        ids,
        nonce,
    })
}

async fn exchange(s: &Session, query: &Query) -> Result<Value> {
    let request = if query.get {
        use base64::Engine;
        let encoded = base64::engine::general_purpose::STANDARD.encode(&query.der);
        s.http.get(format!(
            "{}/{}",
            s.url.trim_end_matches('/'),
            urlencoding::encode(&encoded)
        ))
    } else {
        s.http
            .post(&s.url)
            .header("content-type", "application/ocsp-request")
            .body(query.der.clone())
    };
    let mut resp = request.send().await.context("sending the request")?;
    let http_status = resp.status().as_u16();
    ensure!(
        resp.status().is_success(),
        "the responder answered HTTP {http_status}"
    );
    let mut raw = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        ensure!(
            raw.len() + chunk.len() <= MAX_RESPONSE,
            "response over {} KiB",
            MAX_RESPONSE / 1024
        );
        raw.extend_from_slice(&chunk);
    }
    read_response(s, query, &raw, pki::now_unix())
}

fn status_name(status: OcspResponseStatus) -> &'static str {
    match status {
        OcspResponseStatus::Successful => "successful",
        OcspResponseStatus::MalformedRequest => "malformed_request",
        OcspResponseStatus::InternalError => "internal_error",
        OcspResponseStatus::TryLater => "try_later",
        OcspResponseStatus::SigRequired => "sig_required",
        OcspResponseStatus::Unauthorized => "unauthorized",
    }
}

/// Who signed a response, as far as this client can tell.
fn check_signature(
    issuer: Option<&Certificate>,
    basic: &BasicOcspResponse,
    tbs: &[u8],
) -> (&'static str, Option<&'static str>) {
    let Some(issuer) = issuer else {
        return ("unverified", None);
    };
    let signature = basic.signature.raw_bytes();
    let signed_by = |cert: &Certificate| {
        pki::verify(
            &cert.tbs_certificate.subject_public_key_info,
            &basic.signature_algorithm,
            tbs,
            signature,
        )
        .is_ok()
    };
    if signed_by(issuer) {
        return ("valid", Some("issuer"));
    }
    // RFC 6960 §4.2.2.2: otherwise a certificate the issuer itself issued for OCSP signing.
    let delegated = basic.certs.iter().flatten().any(|cert| {
        pki::has_extended_key_usage(cert, &pki::oid::KP_OCSP_SIGNING)
            && pki::issued_by(cert, issuer)
            && signed_by(cert)
    });
    if delegated {
        ("valid", Some("delegated_responder"))
    } else {
        ("untrusted", None)
    }
}

fn read_response(s: &Session, query: &Query, raw: &[u8], now: u64) -> Result<Value> {
    let response = OcspResponse::from_der(raw)
        .map_err(|e| anyhow::anyhow!("the answer is not an OCSPResponse: {e}"))?;
    if response.response_status != OcspResponseStatus::Successful {
        return Ok(json!({"response_status": status_name(response.response_status)}));
    }
    let bytes = response
        .response_bytes
        .context("a successful response without responseBytes")?;
    ensure!(
        bytes.response_type == BASIC,
        "response type {} is not id-pkix-ocsp-basic",
        bytes.response_type
    );
    let basic_der = bytes.response.as_bytes();
    let basic = BasicOcspResponse::from_der(basic_der)
        .map_err(|e| anyhow::anyhow!("the BasicOCSPResponse does not parse: {e}"))?;
    let (signature, signed_by) =
        check_signature(s.issuer.as_ref(), &basic, pki::first_element(basic_der)?);
    let echoed = basic
        .tbs_response_data
        .response_extensions
        .iter()
        .flatten()
        .find(|e| e.extn_id == NONCE)
        .map(|e| e.extn_value.as_bytes());
    let nonce = match (&query.nonce, echoed) {
        (None, _) => "not_sent",
        (Some(_), None) => "missing",
        (Some(sent), Some(got)) if sent.as_slice() == got => "matched",
        _ => "mismatch",
    };
    let unix = |t: &x509_ocsp::OcspGeneralizedTime| t.0.to_unix_duration().as_secs();
    let mut responses = Vec::new();
    for single in &basic.tbs_response_data.responses {
        let this_update = unix(&single.this_update);
        let next_update = single.next_update.as_ref().map(unix);
        let mut entry = json!({
            "serial": pki::serial_hex(single.cert_id.serial_number.as_bytes()),
            "asked": query.ids.contains(&single.cert_id),
            "this_update": pki::rfc3339(this_update),
            "current": this_update <= now + SKEW_SECS
                && next_update.is_none_or(|n| n + SKEW_SECS >= now),
        });
        if let Some(n) = next_update {
            entry["next_update"] = json!(pki::rfc3339(n));
        }
        let status = match &single.cert_status {
            CertStatus::Good(_) => "good",
            CertStatus::Unknown(_) => "unknown",
            CertStatus::Revoked(info) => {
                entry["revocation_time"] = json!(pki::rfc3339(unix(&info.revocation_time)));
                if let Some(reason) = info.revocation_reason {
                    let name = crate::server::ocsp::actions::REASONS
                        .iter()
                        .find(|(_, c)| *c == reason)
                        .map_or("unspecified", |(n, _)| *n);
                    entry["revocation_reason"] = json!(name);
                }
                "revoked"
            }
        };
        entry["status"] = json!(status);
        responses.push(entry);
    }
    if responses.is_empty() {
        bail!("a successful response with no status in it");
    }
    Ok(json!({
        "response_status": "successful",
        "responses": responses,
        "produced_at": pki::rfc3339(unix(&basic.tbs_response_data.produced_at)),
        "signature": signature,
        "signed_by": signed_by,
        "nonce": nonce,
    }))
}

//! Time-stamp client (RFC 3161 over HTTP): asks a TSA for a token over a digest and reports
//! what the token says and whether its signature, digest and nonce hold.
pub mod actions;
use crate::client::llm_budget::call_llm_for_client;
use crate::llm::actions::client_trait::{Client, ClientActionResult};
use crate::logging::emit::Log;
use crate::protocol::{ConnectContext, Event};
use crate::server::tsa::token::{
    self, MessageImprint, TimeStampReq, TimeStampResp, TstInfo, ID_CONTENT_TYPE, ID_CT_TST_INFO,
    ID_MESSAGE_DIGEST, ID_SIGNED_DATA,
};
use crate::state::client_handles::{ClientCommand, ClientSendOutcome};
use crate::state::{AccessLogOwner, ClientStatus};
use crate::utils::pki;
pub use actions::TsaClientProtocol;
use anyhow::{bail, ensure, Context, Result};
use cms::cert::CertificateChoices;
use cms::signed_data::{SignedData, SignerIdentifier, SignerInfo};
use der::asn1::{Int, ObjectIdentifier, OctetString};
use der::{Decode, Encode};
use ring::rand::SecureRandom;
use serde_json::{json, Value};
use spki::AlgorithmIdentifierOwned;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::sync::mpsc;
use x509_cert::Certificate;

pub const DEFAULT_SCHEME: &str = "http";
pub const DEFAULT_PATH: &str = "/";
/// The largest TimeStampResp read (a token with a three-certificate chain is about 4 KiB).
pub const MAX_RESPONSE: usize = 64 * 1024;
/// The largest file `file_path` hashes.
pub const MAX_FILE_BYTES: u64 = 256 * 1024 * 1024;
/// How many requests the model may chain from one event before its further ones are dropped.
pub const MAX_FOLLOWUPS: usize = 4;
const NONCE_BYTES: usize = 8;
const TIMEOUT: Duration = Duration::from_secs(30);

struct Session {
    http: reqwest::Client,
    url: String,
    trust: Option<Certificate>,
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
    let trust = match s("trust_cert_path")? {
        Some(file) => Some(
            pki::load_certificates(&file, "trust_cert_path")?
                .into_iter()
                .next()
                .context("trust_cert_path holds no certificate")?,
        ),
        None => None,
    };
    let http = pki::http_client(
        &ctx.remote_addr,
        TIMEOUT,
        "netget-tsa",
        s("ca_file")?.as_deref(),
    )?;
    let url = format!("{scheme}://{}{path}", ctx.remote_addr);
    let trusted = trust
        .as_ref()
        .map(|c| crate::utils::sanitize::line_field(&c.tbs_certificate.subject.to_string()));
    let session = Session { http, url, trust };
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
            json!({"tsa": session.url, "trusted": trusted}),
        ),
        0,
    ))?;
    let events_ctx = ctx.clone();
    let dispatcher = tokio::spawn(async move {
        let protocol = TsaClientProtocol;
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
                                "TSA client: follow-up limit ({MAX_FOLLOWUPS}) reached; {} not sent",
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
                    Log::new(Some(&events_ctx.status_tx)).warn(format!("TSA client handler: {e}"))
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
        match TsaClientProtocol.execute_action(action.clone()) {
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
        // A request that cannot be built is the action's fault; one that was sent always ends
        // in an event, so a TSA that is down or answers nonsense is not silence.
        let (data, sent) = match prepare(&action).await {
            Err(e) => {
                Log::new(Some(&ctx.status_tx)).warn(format!("time-stamp request not sent: {e:#}"));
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
                match exchange(&s, &query, &action).await {
                    Ok(data) => (data, sent),
                    Err(e) => {
                        Log::new(Some(&ctx.status_tx))
                            .warn(format!("time-stamp request to {} failed: {e:#}", s.url));
                        (
                            json!({
                                "status": "no_response",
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
                    "TSA",
                    None,
                    "injected_action",
                    json!({"type": action["type"]}),
                    vec![json!({"status": data["status"]})],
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

/// A request ready to send, and what the token is checked against.
struct Query {
    der: Vec<u8>,
    imprint: MessageImprint,
    nonce: Option<Int>,
}

/// SHA of a file, read in pieces off the async runtime.
async fn hash_file(path: String, hash: &'static pki::Hash) -> Result<Vec<u8>> {
    tokio::task::spawn_blocking(move || {
        use std::io::Read;
        let mut file =
            std::fs::File::open(&path).with_context(|| format!("opening file_path {path}"))?;
        ensure!(
            file.metadata()?.len() <= MAX_FILE_BYTES,
            "file_path is over {} MiB",
            MAX_FILE_BYTES / (1024 * 1024)
        );
        let mut context = ring::digest::Context::new(hash.algorithm);
        let mut buffer = vec![0u8; 64 * 1024];
        loop {
            let n = file.read(&mut buffer)?;
            if n == 0 {
                break;
            }
            context.update(&buffer[..n]);
        }
        Ok(context.finish().as_ref().to_vec())
    })
    .await?
}

async fn prepare(action: &Value) -> Result<Query> {
    if let Some(path) = action["response_path"].as_str() {
        ensure!(
            !std::path::Path::new(path).exists(),
            "response_path {path} exists; an existing file is never overwritten"
        );
    }
    let hash = pki::hash_by_name(action["hash_algorithm"].as_str().unwrap_or("sha256"))
        .context("hash_algorithm is sha1, sha256, sha384 or sha512")?;
    let digest = if let Some(text) = action["digest"].as_str() {
        let bytes = hex::decode(text).context("digest is hex")?;
        ensure!(
            bytes.len() == hash.algorithm.output_len(),
            "digest is {} bytes; a {} digest is {}",
            bytes.len(),
            hash.name,
            hash.algorithm.output_len()
        );
        bytes
    } else if let Some(text) = action["text"].as_str() {
        hash.digest(text.as_bytes())
    } else if let Some(path) = action["file_path"].as_str() {
        hash_file(path.to_owned(), hash).await?
    } else {
        bail!("give digest, text or file_path")
    };
    let nonce = if action["nonce"].as_bool().unwrap_or(true) {
        let mut bytes = [0u8; NONCE_BYTES];
        ring::rand::SystemRandom::new()
            .fill(&mut bytes)
            .ok()
            .context("no randomness")?;
        // Positive and never zero-length once leading zeros are dropped.
        bytes[0] = (bytes[0] & 0x7f) | 0x40;
        Some(Int::new(&bytes)?)
    } else {
        None
    };
    let imprint = MessageImprint {
        hash_algorithm: hash.identifier(),
        hashed_message: OctetString::new(digest)?,
    };
    let request = TimeStampReq {
        version: 1,
        message_imprint: imprint.clone(),
        req_policy: action["policy"]
            .as_str()
            .map(crate::server::tsa::actions::parse_policy)
            .transpose()?,
        nonce: nonce.clone(),
        cert_req: action["cert_req"].as_bool().unwrap_or(true),
        extensions: None,
    };
    Ok(Query {
        der: request.to_der()?,
        imprint,
        nonce,
    })
}

async fn exchange(s: &Session, query: &Query, action: &Value) -> Result<Value> {
    let mut resp = s
        .http
        .post(&s.url)
        .header("content-type", "application/timestamp-query")
        .body(query.der.clone())
        .send()
        .await
        .context("sending the request")?;
    ensure!(
        resp.status().is_success(),
        "the TSA answered HTTP {}",
        resp.status().as_u16()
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
    let mut data = read_response(s, query, &raw)?;
    if let Some(path) = action["response_path"].as_str() {
        if data["status"] == "granted" || data["status"] == "granted_with_mods" {
            let (path, bytes) = (path.to_owned(), raw);
            let written = path.clone();
            tokio::task::spawn_blocking(move || {
                use std::io::Write;
                std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&path)
                    .and_then(|mut f| f.write_all(&bytes))
                    .with_context(|| {
                        format!(
                            "writing response_path {path} (an existing file is never overwritten)"
                        )
                    })
            })
            .await??;
            data["response_path"] = json!(written);
        }
    }
    Ok(data)
}

/// The signature algorithm to verify with: CMS signers using RSA often name plain
/// rsaEncryption and leave the hash to the digest algorithm.
fn signature_algorithm(info: &SignerInfo) -> AlgorithmIdentifierOwned {
    let mut alg = info.signature_algorithm.clone();
    if alg.oid == pki::oid::RSA_ENCRYPTION {
        let digest = info.digest_alg.oid;
        alg.oid = if digest == pki::oid::SHA384 {
            pki::oid::RSA_SHA384
        } else if digest == pki::oid::SHA512 {
            pki::oid::RSA_SHA512
        } else if digest == pki::oid::SHA1 {
            pki::oid::RSA_SHA1
        } else {
            pki::oid::RSA_SHA256
        };
    }
    alg
}

fn attribute_value(info: &SignerInfo, oid: ObjectIdentifier) -> Option<Vec<u8>> {
    info.signed_attrs
        .as_ref()?
        .iter()
        .find(|a| a.oid == oid)
        .and_then(|a| a.values.get(0))
        .and_then(|v| v.to_der().ok())
}

/// (verdict, signer subject): `valid` when the token's signature holds and its signer is the
/// trusted certificate or one that certificate issued, with the timeStamping usage;
/// `untrusted` when the signature holds but the signer is not traced to it; `invalid` when the
/// signature, the message digest or the content type does not hold.
fn check_token(
    trust: Option<&Certificate>,
    signed: &SignedData,
    tst_der: &[u8],
) -> (&'static str, Option<String>) {
    let infos = signed.signer_infos.0.as_slice();
    let [info] = infos else {
        return ("invalid", None);
    };
    let embedded = signed
        .certificates
        .iter()
        .flat_map(|set| set.0.iter())
        .filter_map(|c| match c {
            CertificateChoices::Certificate(cert) => Some(cert),
            _ => None,
        });
    let is_signer = |cert: &&Certificate| match &info.sid {
        SignerIdentifier::IssuerAndSerialNumber(id) => {
            cert.tbs_certificate.issuer == id.issuer
                && cert.tbs_certificate.serial_number == id.serial_number
        }
        SignerIdentifier::SubjectKeyIdentifier(_) => false,
    };
    let Some(signer) = embedded.chain(trust).find(is_signer) else {
        return ("untrusted", None);
    };
    let subject = Some(crate::utils::sanitize::line_field(
        &signer.tbs_certificate.subject.to_string(),
    ));
    let Some(hash) = pki::hash_by_oid(&info.digest_alg.oid) else {
        return ("invalid", subject);
    };
    let digest_ok = attribute_value(info, ID_MESSAGE_DIGEST)
        .and_then(|der| OctetString::from_der(&der).ok())
        .is_some_and(|d| d.as_bytes() == hash.digest(tst_der));
    let type_ok = attribute_value(info, ID_CONTENT_TYPE)
        .and_then(|der| ObjectIdentifier::from_der(&der).ok())
        .is_some_and(|oid| oid == ID_CT_TST_INFO);
    // RFC 5652 §5.4: the signature is over the signed attributes as a DER SET OF.
    let signature_ok = info
        .signed_attrs
        .as_ref()
        .and_then(|attrs| attrs.to_der().ok())
        .is_some_and(|attrs| {
            pki::verify(
                &signer.tbs_certificate.subject_public_key_info,
                &signature_algorithm(info),
                &attrs,
                info.signature.as_bytes(),
            )
            .is_ok()
        });
    if !(digest_ok && type_ok && signature_ok) {
        return ("invalid", subject);
    }
    let trusted = trust.is_some_and(|t| {
        (t == signer || pki::issued_by(signer, t))
            && pki::has_extended_key_usage(signer, &pki::oid::KP_TIME_STAMPING)
    });
    (if trusted { "valid" } else { "untrusted" }, subject)
}

fn read_response(s: &Session, query: &Query, raw: &[u8]) -> Result<Value> {
    let response = TimeStampResp::from_der(raw)
        .map_err(|e| anyhow::anyhow!("the answer is not a TimeStampResp: {e}"))?;
    let status = token::STATUSES
        .get(usize::from(response.status.status))
        .copied()
        .context("an unknown PKIStatus")?;
    let mut data = json!({"status": status});
    if let Some(text) = response
        .status
        .status_string
        .as_ref()
        .and_then(|t| t.first())
    {
        data["status_text"] = json!(crate::utils::truncate_str(
            &crate::utils::sanitize::line_field(text),
            300
        ));
    }
    if let Some(info) = &response.status.fail_info {
        data["failures"] = json!(token::failure_names(info));
    }
    let Some(content) = response.time_stamp_token else {
        ensure!(
            response.status.status > 1,
            "the TSA granted the request and sent no token"
        );
        return Ok(data);
    };
    ensure!(
        response.status.status <= 1,
        "a token arrived with status {status}"
    );
    ensure!(
        content.content_type == ID_SIGNED_DATA,
        "the token is not SignedData"
    );
    let signed = SignedData::from_der(&content.content.to_der()?)
        .map_err(|e| anyhow::anyhow!("the token's SignedData does not parse: {e}"))?;
    ensure!(
        signed.encap_content_info.econtent_type == ID_CT_TST_INFO,
        "the token does not carry a TSTInfo"
    );
    let tst_der = signed
        .encap_content_info
        .econtent
        .as_ref()
        .context("the token has no content")?
        .value()
        .to_vec();
    let tst = TstInfo::from_der(&tst_der)
        .map_err(|e| anyhow::anyhow!("the TSTInfo does not parse: {e}"))?;
    let (signature, tsa) = check_token(s.trust.as_ref(), &signed, &tst_der);
    let time = tst.gen_time.to_unix_duration().as_secs();
    data["time"] = json!(pki::rfc3339(time));
    data["serial"] = json!(pki::serial_hex(tst.serial_number.as_bytes()));
    data["policy"] = json!(tst.policy.to_string());
    data["hash_algorithm"] = json!(pki::hash_name(&tst.message_imprint.hash_algorithm.oid));
    data["imprint_matches"] = json!(
        tst.message_imprint.hash_algorithm.oid == query.imprint.hash_algorithm.oid
            && tst.message_imprint.hashed_message == query.imprint.hashed_message
    );
    data["nonce"] = json!(match (&query.nonce, &tst.nonce) {
        (None, _) => "not_sent",
        (Some(_), None) => "missing",
        (Some(sent), Some(got)) if sent == got => "matched",
        _ => "mismatch",
    });
    data["signature"] = json!(signature);
    data["tsa"] = json!(tsa);
    data["certificates"] = json!(signed.certificates.as_ref().map_or(0, |c| c.0.len()));
    if let Some(seconds) = tst.accuracy.as_ref().and_then(|a| a.seconds) {
        data["accuracy_secs"] = json!(seconds);
    }
    Ok(data)
}

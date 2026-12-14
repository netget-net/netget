//! KMIP key server (OASIS KMIP 1.0–1.4, 2.0, 2.1) over TLS. Rust owns TLS, TTLV framing and
//! its bounds, versions, the request header (credentials included), Discover Versions, Query,
//! and every refusal of a malformed or unsupported request; the handler names each created key,
//! supplies each Get's key material, answers each Locate and decides each Destroy. Nothing is
//! stored: what the handler said about a key is all there is.
pub mod actions;
pub mod ttlv;
pub mod wire;

use crate::llm::action_helper::call_llm;
use crate::llm::actions::protocol_trait::ActionResult;
use crate::logging::emit::Log;
use crate::protocol::{Event, SpawnContext};
use crate::server::accept_bounded::{accept_bounded, ConnectionLimiter, DEFAULT_MAX_CONNECTIONS};
use crate::server::connection::ConnectionId;
use crate::state::server::{ConnectionState, ConnectionStatus, ProtocolConnectionInfo};
use crate::utils::clock::Instant;
use actions::Answer;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::{json, Map, Value as Json};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use ttlv::{Item, TtlvError};
use wire::{op, reason, status, tag, Version};

pub const DEFAULT_VENDOR: &str = "NetGet";
pub const DEFAULT_REQUIRE_CLIENT_CERTIFICATE: bool = false;
/// The most batch items one request may carry.
pub const MAX_BATCH_ITEMS: usize = 32;
/// The longest unique identifier a handler may name.
pub const MAX_UID_CHARS: usize = 128;
/// The largest key a handler may return.
pub const MAX_KEY_BYTES: usize = 512;
/// The most identifiers one Locate answer may list.
pub const MAX_LOCATED: usize = 1000;
/// How long a connection may sit between requests.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(120);
/// How long the rest of a request may take once its header has arrived.
pub const BODY_TIMEOUT: Duration = Duration::from_secs(30);
const TLS_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CREDENTIAL_CHARS: usize = 256;

struct Shared {
    ctx: SpawnContext,
    vendor: String,
    username: Option<String>,
    password: Option<String>,
}

fn pem_certificates(path: &str, what: &str) -> anyhow::Result<Vec<CertificateDer<'static>>> {
    use der::Encode;
    crate::utils::pki::load_certificates(path, what)?
        .iter()
        .map(|c| Ok(CertificateDer::from(c.to_der()?)))
        .collect()
}

fn tls_config(
    tls: Option<(String, String)>,
    client_ca: Option<String>,
    require_client: bool,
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
            let cert = rcgen::generate_simple_self_signed(vec![
                "localhost".into(),
                "127.0.0.1".into(),
                "::1".into(),
            ])?;
            (
                vec![CertificateDer::from(cert.cert.der().to_vec())],
                PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
            )
        }
    };
    let builder = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?;
    let builder = match client_ca {
        Some(path) => {
            let mut roots = rustls::RootCertStore::empty();
            for cert in pem_certificates(&path, "client_ca_path")? {
                roots.add(cert)?;
            }
            let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
                Arc::new(roots),
                provider,
            );
            let verifier = if require_client {
                verifier.build()
            } else {
                verifier.allow_unauthenticated().build()
            }
            .map_err(|e| anyhow::anyhow!("client certificate verifier: {e}"))?;
            builder.with_client_cert_verifier(verifier)
        }
        None => {
            anyhow::ensure!(
                !require_client,
                "require_client_certificate needs client_ca_path"
            );
            builder.with_no_client_auth()
        }
    };
    let config = builder
        .with_single_cert(chain, key)
        .map_err(|e| anyhow::anyhow!("the TLS certificate and key do not match: {e}"))?;
    Ok(Arc::new(config))
}

pub async fn spawn(ctx: SpawnContext) -> anyhow::Result<SocketAddr> {
    let p = ctx.startup_params.as_ref();
    let s = |k: &str| -> anyhow::Result<Option<String>> {
        Ok(p.map(|p| p.get_optional_string(k)).transpose()?.flatten())
    };
    let tls = match (s("tls_cert_path")?, s("tls_key_path")?) {
        (Some(c), Some(k)) => Some((c, k)),
        (None, None) => None,
        _ => anyhow::bail!("tls_cert_path and tls_key_path go together"),
    };
    let require_client = p
        .map(|p| p.get_optional_bool("require_client_certificate"))
        .transpose()?
        .flatten()
        .unwrap_or(DEFAULT_REQUIRE_CLIENT_CERTIFICATE);
    let username = s("username")?;
    let password = s("password")?;
    anyhow::ensure!(
        username.is_none() || password.is_some(),
        "username needs password: the server checks the two together"
    );
    for value in [&username, &password].into_iter().flatten() {
        anyhow::ensure!(
            !value.is_empty() && value.chars().count() <= MAX_CREDENTIAL_CHARS,
            "username and password are 1 to {MAX_CREDENTIAL_CHARS} characters"
        );
    }
    let vendor = s("vendor_identification")?.unwrap_or_else(|| DEFAULT_VENDOR.to_owned());
    anyhow::ensure!(
        !vendor.is_empty() && vendor.len() <= 128 && !crate::utils::sanitize::has_controls(&vendor),
        "vendor_identification is 1 to 128 printable characters"
    );
    let acceptor =
        tokio_rustls::TlsAcceptor::from(tls_config(tls, s("client_ca_path")?, require_client)?);
    let listener = tokio::net::TcpListener::bind(ctx.legacy_listen_addr()).await?;
    let local = listener.local_addr()?;
    Log::new(Some(&ctx.status_tx)).info(format!(
        "KMIP key server on {local} (TLS{})",
        if password.is_some() {
            ", username/password credential required"
        } else {
            ""
        }
    ));
    let shared = Arc::new(Shared {
        ctx: ctx.clone(),
        vendor,
        username,
        password,
    });
    let server_id = ctx.server_id;
    let accept = tokio::spawn(async move {
        let limiter = ConnectionLimiter::new(DEFAULT_MAX_CONNECTIONS);
        loop {
            let (stream, peer_addr, permit) = match accept_bounded(
                &listener,
                &limiter,
                b"",
                "KMIP",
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
            let acceptor = acceptor.clone();
            shared
                .ctx
                .state
                .spawn_server_task(server_id, async move {
                    let _permit = permit;
                    let result =
                        match tokio::time::timeout(TLS_TIMEOUT, acceptor.accept(stream)).await {
                            Ok(Ok(tls)) => serve(&child, id, tls).await,
                            Ok(Err(e)) => Err(anyhow::anyhow!("TLS handshake: {e}")),
                            Err(_) => Err(anyhow::anyhow!("TLS handshake timed out")),
                        };
                    if let Err(e) = result {
                        Log::new(Some(&child.ctx.status_tx))
                            .debug(format!("KMIP connection {id}: {e:#}"));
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

/// What a read produced: a decoded message, or a refusal and whether the stream is still
/// framed (a bad header leaves no way to find the next message).
enum Inbound {
    Message(Item),
    Refused { why: TtlvError, framed: bool },
    Closed,
}

/// Read one message: the header under the idle timeout, its declared length checked before
/// the body is read or allocated, then the body under its own timeout.
pub async fn read_message<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
    idle: Duration,
) -> anyhow::Result<Option<Result<Item, (TtlvError, bool)>>> {
    let mut header = [0u8; ttlv::HEADER_BYTES];
    match tokio::time::timeout(idle, reader.read_exact(&mut header)).await {
        Err(_) => anyhow::bail!("idle for {}s", idle.as_secs()),
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Ok(Err(e)) => return Err(e.into()),
        Ok(Ok(_)) => {}
    }
    let length = match ttlv::message_length(&header) {
        Ok(n) => n,
        Err(e) => return Ok(Some(Err((e, false)))),
    };
    let mut message = vec![0u8; ttlv::HEADER_BYTES + length];
    message[..ttlv::HEADER_BYTES].copy_from_slice(&header);
    tokio::time::timeout(
        BODY_TIMEOUT,
        reader.read_exact(&mut message[ttlv::HEADER_BYTES..]),
    )
    .await
    .map_err(|_| anyhow::anyhow!("request body timed out"))??;
    Ok(Some(ttlv::decode(&message).map_err(|e| (e, true))))
}

async fn serve(
    shared: &Arc<Shared>,
    id: ConnectionId,
    tls: tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
) -> anyhow::Result<()> {
    let ctx = &shared.ctx;
    let client_certificate = tls
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|c| c.first())
        .and_then(|c| {
            use der::Decode;
            x509_cert::Certificate::from_der(c).ok()
        })
        .map(|c| crate::utils::sanitize::line_field(&c.tbs_certificate.subject.to_string()));
    let (mut reader, mut writer) = tokio::io::split(tls);
    loop {
        let inbound = match read_message(&mut reader, IDLE_TIMEOUT).await? {
            None => Inbound::Closed,
            Some(Ok(m)) => Inbound::Message(m),
            Some(Err((why, framed))) => Inbound::Refused { why, framed },
        };
        let (response, keep_open) = match inbound {
            Inbound::Closed => return Ok(()),
            Inbound::Refused { why, framed } => {
                outcome(ctx, id, "malformed_request", &format!(" reason=\"{why}\""));
                let text = format!("the message is not valid KMIP TTLV: {why}");
                (
                    refusal(
                        Version { major: 1, minor: 0 },
                        reason::INVALID_MESSAGE,
                        &text,
                    ),
                    framed,
                )
            }
            Inbound::Message(message) => {
                let size = ttlv::encode(&message).len() as u64;
                ctx.state
                    .update_connection_stats(ctx.server_id, id, Some(size), None, Some(1), None)
                    .await;
                (
                    handle_message(shared, id, client_certificate.as_deref(), &message).await,
                    true,
                )
            }
        };
        let bytes = ttlv::encode(&response);
        writer.write_all(&bytes).await?;
        writer.flush().await?;
        ctx.state
            .update_connection_stats(
                ctx.server_id,
                id,
                None,
                Some(bytes.len() as u64),
                None,
                Some(1),
            )
            .await;
        if !keep_open {
            let _ = writer.shutdown().await;
            return Ok(());
        }
    }
}

fn outcome(ctx: &SpawnContext, id: ConnectionId, decision: &str, detail: &str) {
    let summary = format!("KMIP connection {id} decision={decision}{detail}");
    let log = Log::new(Some(&ctx.status_tx));
    if decision.starts_with("fail_closed_") || decision == "model_silent" {
        log.error(summary);
    } else {
        log.info(summary);
    }
}

/// One batch item's result.
struct Outcome {
    status: u32,
    reason: Option<u32>,
    message: Option<String>,
    payload: Option<Vec<Item>>,
}

impl Outcome {
    fn ok(payload: Vec<Item>) -> Self {
        Self {
            status: status::SUCCESS,
            reason: None,
            message: None,
            payload: Some(payload),
        }
    }
    fn failed(reason: u32, message: impl Into<String>) -> Self {
        Self {
            status: status::OPERATION_FAILED,
            reason: Some(reason),
            message: Some(message.into()),
            payload: None,
        }
    }
}

fn response(version: Version, items: Vec<(Option<u32>, Option<Item>, Outcome)>) -> Item {
    let mut message = vec![Item::structure(
        tag::RESPONSE_HEADER,
        vec![
            version.item(),
            wire::now(),
            Item::integer(tag::BATCH_COUNT, items.len() as i32),
        ],
    )];
    for (operation, batch_id, o) in items {
        let mut item = Vec::new();
        if let Some(op) = operation {
            item.push(Item::enumeration(tag::OPERATION, op));
        }
        item.extend(batch_id);
        item.push(Item::enumeration(tag::RESULT_STATUS, o.status));
        if let Some(r) = o.reason {
            item.push(Item::enumeration(tag::RESULT_REASON, r));
        }
        if let Some(m) = o.message {
            item.push(Item::text(tag::RESULT_MESSAGE, m));
        }
        if let Some(p) = o.payload {
            item.push(Item::structure(tag::RESPONSE_PAYLOAD, p));
        }
        message.push(Item::structure(tag::BATCH_ITEM, item));
    }
    Item::structure(tag::RESPONSE_MESSAGE, message)
}

/// A response refusing the whole message.
fn refusal(version: Version, why: u32, text: &str) -> Item {
    response(version, vec![(None, None, Outcome::failed(why, text))])
}

/// The authenticated username, when `password` is configured and the request carries a
/// matching Username and Password credential; `Err` refuses every item.
fn authenticate(shared: &Shared, header: &Item) -> Result<Option<String>, ()> {
    let offered: Vec<(Option<&str>, Option<&str>)> = header
        .children(tag::AUTHENTICATION)
        .flat_map(|a| a.children(tag::CREDENTIAL))
        .filter(|c| {
            c.child(tag::CREDENTIAL_TYPE).and_then(Item::as_enum)
                == Some(wire::CREDENTIAL_USERNAME_PASSWORD)
        })
        .filter_map(|c| c.child(tag::CREDENTIAL_VALUE))
        .map(|v| {
            (
                v.child(tag::USERNAME).and_then(Item::as_text),
                v.child(tag::PASSWORD).and_then(Item::as_text),
            )
        })
        .collect();
    let shown = |u: &str| wire::shown_text(u, MAX_CREDENTIAL_CHARS);
    let Some(expected) = &shared.password else {
        return Ok(offered.first().and_then(|(u, _)| u.map(shown)));
    };
    offered
        .iter()
        .find(|(user, pass)| {
            let user_ok = match &shared.username {
                None => true,
                Some(want) => user.is_some_and(|u| constant_time_eq(u.as_bytes(), want.as_bytes())),
            };
            user_ok && pass.is_some_and(|p| constant_time_eq(p.as_bytes(), expected.as_bytes()))
        })
        .map(|(u, _)| u.map(shown))
        .ok_or(())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

async fn handle_message(
    shared: &Arc<Shared>,
    id: ConnectionId,
    client_certificate: Option<&str>,
    message: &Item,
) -> Item {
    let ctx = &shared.ctx;
    let v10 = Version { major: 1, minor: 0 };
    if message.tag != tag::REQUEST_MESSAGE {
        outcome(
            ctx,
            id,
            "malformed_request",
            " reason=\"not a Request Message\"",
        );
        return refusal(v10, reason::INVALID_MESSAGE, "not a KMIP Request Message");
    }
    let Some(header) = message.child(tag::REQUEST_HEADER) else {
        outcome(
            ctx,
            id,
            "malformed_request",
            " reason=\"no Request Header\"",
        );
        return refusal(
            v10,
            reason::INVALID_MESSAGE,
            "the request has no Request Header",
        );
    };
    let Some(version) = header
        .child(tag::PROTOCOL_VERSION)
        .and_then(Version::from_item)
    else {
        outcome(
            ctx,
            id,
            "malformed_request",
            " reason=\"no Protocol Version\"",
        );
        return refusal(
            v10,
            reason::INVALID_MESSAGE,
            "the Request Header has no Protocol Version",
        );
    };
    let batch: Vec<&Item> = message.children(tag::BATCH_ITEM).collect();
    if batch.is_empty() || batch.len() > MAX_BATCH_ITEMS {
        outcome(
            ctx,
            id,
            "malformed_request",
            &format!(" reason=\"{} batch items\"", batch.len()),
        );
        return refusal(
            version,
            reason::INVALID_MESSAGE,
            &format!("a request carries 1 to {MAX_BATCH_ITEMS} batch items"),
        );
    }
    if header.child(tag::BATCH_COUNT).and_then(Item::as_int) != Some(batch.len() as i32) {
        outcome(ctx, id, "malformed_request", " reason=\"batch count\"");
        return refusal(
            version,
            reason::INVALID_MESSAGE,
            "Batch Count does not match the batch items",
        );
    }
    let authenticated = authenticate(shared, header);
    let mut results = Vec::with_capacity(batch.len());
    // The ID Placeholder: the identifier the previous item produced, for an item without one.
    let mut placeholder: Option<String> = None;
    for item in batch {
        let operation = item.child(tag::OPERATION).and_then(Item::as_enum);
        let batch_id = item.child(tag::UNIQUE_BATCH_ITEM_ID).cloned();
        let empty = Item::structure(tag::REQUEST_PAYLOAD, vec![]);
        let payload = item.child(tag::REQUEST_PAYLOAD).unwrap_or(&empty);
        let result = match (operation, &authenticated) {
            (None, _) => {
                Outcome::failed(reason::INVALID_MESSAGE, "the batch item names no Operation")
            }
            (Some(op::DISCOVER_VERSIONS), _) => discover_versions(payload),
            (Some(_), _) if !version.supported() => {
                outcome(
                    ctx,
                    id,
                    "malformed_request",
                    &format!(" reason=\"version {version}\""),
                );
                Outcome::failed(
                    reason::INVALID_MESSAGE,
                    format!(
                        "protocol version {version} is not supported; ask with Discover Versions"
                    ),
                )
            }
            (Some(_), Err(())) => {
                outcome(ctx, id, "fail_closed_unauthenticated", "");
                Outcome::failed(
                    reason::AUTHENTICATION_NOT_SUCCESSFUL,
                    "a Username and Password credential this server accepts is required",
                )
            }
            (Some(op::QUERY), Ok(_)) => query(shared, payload),
            (Some(operation @ (op::CREATE | op::GET | op::LOCATE | op::DESTROY)), Ok(user)) => {
                let request = Request {
                    operation,
                    version,
                    username: user.clone(),
                    client_certificate,
                    payload,
                    placeholder: placeholder.as_deref(),
                };
                let (result, produced) = decided(shared, id, &request).await;
                if produced.is_some() {
                    placeholder = produced;
                }
                result
            }
            (Some(other), Ok(_)) => {
                outcome(
                    ctx,
                    id,
                    "unsupported_operation",
                    &format!(" operation={}", wire::name_of(wire::OPERATIONS, other)),
                );
                Outcome::failed(
                    reason::OPERATION_NOT_SUPPORTED,
                    format!(
                        "{} is not supported by this server",
                        wire::name_of(wire::OPERATIONS, other)
                    ),
                )
            }
        };
        results.push((operation, batch_id, result));
    }
    response(version, results)
}

fn discover_versions(payload: &Item) -> Outcome {
    let asked: Vec<Version> = payload
        .children(tag::PROTOCOL_VERSION)
        .filter_map(Version::from_item)
        .collect();
    Outcome::ok(
        wire::VERSIONS
            .iter()
            .filter(|v| asked.is_empty() || asked.contains(v))
            .map(|v| v.item())
            .collect(),
    )
}

fn query(shared: &Shared, payload: &Item) -> Outcome {
    let functions: Vec<u32> = payload
        .children(tag::QUERY_FUNCTION)
        .filter_map(Item::as_enum)
        .collect();
    let mut out = Vec::new();
    if functions.contains(&wire::QUERY_OPERATIONS) {
        out.extend(
            wire::SERVER_OPERATIONS
                .iter()
                .map(|o| Item::enumeration(tag::OPERATION, *o)),
        );
    }
    if functions.contains(&wire::QUERY_OBJECTS) {
        out.push(Item::enumeration(
            tag::OBJECT_TYPE,
            wire::OBJECT_TYPE_SYMMETRIC_KEY,
        ));
    }
    if functions.contains(&wire::QUERY_SERVER_INFORMATION) {
        out.push(Item::text(
            tag::VENDOR_IDENTIFICATION,
            shared.vendor.clone(),
        ));
    }
    Outcome::ok(out)
}

/// One operation the handler decides.
struct Request<'a> {
    operation: u32,
    version: Version,
    username: Option<String>,
    client_certificate: Option<&'a str>,
    payload: &'a Item,
    placeholder: Option<&'a str>,
}

fn uid_of(request: &Request) -> Result<String, Outcome> {
    match request
        .payload
        .child(tag::UNIQUE_IDENTIFIER)
        .map(Item::as_text)
    {
        Some(Some(uid))
            if !uid.is_empty()
                && uid.chars().count() <= MAX_UID_CHARS
                && !crate::utils::sanitize::has_controls(uid) =>
        {
            Ok(uid.to_owned())
        }
        Some(_) => Err(Outcome::failed(
            reason::INVALID_FIELD,
            format!("Unique Identifier is 1 to {MAX_UID_CHARS} printable characters"),
        )),
        None => request.placeholder.map(str::to_owned).ok_or_else(|| {
            Outcome::failed(
                reason::INVALID_FIELD,
                "the request names no Unique Identifier",
            )
        }),
    }
}

/// Ask the handler about one operation; (result, the identifier it produced for the ID
/// Placeholder).
async fn decided(
    shared: &Arc<Shared>,
    id: ConnectionId,
    request: &Request<'_>,
) -> (Outcome, Option<String>) {
    let ctx = &shared.ctx;
    let mut data = Map::new();
    data.insert("version".into(), json!(request.version.to_string()));
    if let Some(u) = &request.username {
        data.insert("username".into(), json!(u));
    }
    if let Some(c) = request.client_certificate {
        data.insert("client_certificate".into(), json!(c));
    }
    let mut uid = None;
    let event_type = match request.operation {
        op::CREATE => {
            let object = request
                .payload
                .child(tag::OBJECT_TYPE)
                .and_then(Item::as_enum);
            if object != Some(wire::OBJECT_TYPE_SYMMETRIC_KEY) {
                outcome(
                    ctx,
                    id,
                    "malformed_request",
                    " reason=\"create of a non-symmetric object\"",
                );
                return (
                    Outcome::failed(
                        reason::INVALID_FIELD,
                        "this server creates symmetric keys only",
                    ),
                    None,
                );
            }
            data.extend(wire::describe_attributes(request.payload));
            &*actions::CREATE_EVENT
        }
        op::LOCATE => {
            data.extend(wire::describe_attributes(request.payload));
            for (key, t) in [
                ("maximum_items", tag::MAXIMUM_ITEMS),
                ("offset_items", tag::OFFSET_ITEMS),
            ] {
                if let Some(n) = request.payload.child(t).and_then(Item::as_int) {
                    data.insert(key.into(), json!(n));
                }
            }
            &*actions::LOCATE_EVENT
        }
        _ => {
            let u = match uid_of(request) {
                Ok(u) => u,
                Err(refused) => {
                    outcome(
                        ctx,
                        id,
                        "malformed_request",
                        " reason=\"unique identifier\"",
                    );
                    return (refused, None);
                }
            };
            data.insert("unique_identifier".into(), json!(u));
            uid = Some(u);
            if request.operation == op::GET {
                if let Some(format) = request
                    .payload
                    .child(tag::KEY_FORMAT_TYPE)
                    .and_then(Item::as_enum)
                {
                    if format != wire::KEY_FORMAT_RAW {
                        outcome(ctx, id, "malformed_request", " reason=\"key format\"");
                        return (
                            Outcome::failed(
                                reason::KEY_FORMAT_TYPE_NOT_SUPPORTED,
                                "this server returns keys in the Raw format only",
                            ),
                            None,
                        );
                    }
                    data.insert("key_format_type".into(), json!("raw"));
                }
                &*actions::GET_EVENT
            } else {
                &*actions::DESTROY_EVENT
            }
        }
    };
    let answer = match ask(shared, id, Event::new(event_type, Json::Object(data))).await {
        Ok(a) => a,
        Err(refused) => return (refused, None),
    };
    let operation = request.operation;
    let mismatch = || {
        outcome(
            ctx,
            id,
            "fail_closed_invalid_reply",
            " reason=\"action does not answer this operation\"",
        );
        (
            Outcome::failed(
                reason::GENERAL_FAILURE,
                "the key server could not decide this request",
            ),
            None,
        )
    };
    match answer {
        Answer::Fail {
            reason: why,
            message,
        } => {
            outcome(
                ctx,
                id,
                "model_reject",
                &format!(" reason={}", wire::name_of(wire::RESULT_REASONS, why)),
            );
            let message = if message.is_empty() {
                wire::name_of(wire::RESULT_REASONS, why)
            } else {
                message
            };
            (Outcome::failed(why, message), None)
        }
        Answer::Created { uid: new } if operation == op::CREATE => {
            outcome(ctx, id, "model_answer", &format!(" created uid={new}"));
            (
                Outcome::ok(vec![
                    Item::enumeration(tag::OBJECT_TYPE, wire::OBJECT_TYPE_SYMMETRIC_KEY),
                    Item::text(tag::UNIQUE_IDENTIFIER, new.clone()),
                ]),
                Some(new),
            )
        }
        Answer::Key {
            material,
            algorithm,
        } if operation == op::GET => {
            let uid = uid.unwrap_or_default();
            outcome(
                ctx,
                id,
                "model_answer",
                &format!(" key uid={uid} bits={}", material.len() * 8),
            );
            (
                Outcome::ok(wire::symmetric_key_items(&uid, algorithm, &material)),
                Some(uid),
            )
        }
        Answer::Located { mut uids } if operation == op::LOCATE => {
            let offset = request
                .payload
                .child(tag::OFFSET_ITEMS)
                .and_then(Item::as_int)
                .unwrap_or(0)
                .max(0) as usize;
            let total = uids.len();
            uids = uids.into_iter().skip(offset).collect();
            if let Some(max) = request
                .payload
                .child(tag::MAXIMUM_ITEMS)
                .and_then(Item::as_int)
            {
                uids.truncate(max.max(0) as usize);
            }
            outcome(ctx, id, "model_answer", &format!(" located={}", uids.len()));
            let mut payload = Vec::new();
            // Located Items is KMIP 1.3 and later.
            if request.version >= (Version { major: 1, minor: 3 }) {
                payload.push(Item::integer(tag::LOCATED_ITEMS, total as i32));
            }
            let first = uids.first().cloned();
            payload.extend(
                uids.into_iter()
                    .map(|u| Item::text(tag::UNIQUE_IDENTIFIER, u)),
            );
            (Outcome::ok(payload), first)
        }
        Answer::Destroyed if operation == op::DESTROY => {
            let uid = uid.unwrap_or_default();
            outcome(ctx, id, "model_answer", &format!(" destroyed uid={uid}"));
            (
                Outcome::ok(vec![Item::text(tag::UNIQUE_IDENTIFIER, uid.clone())]),
                Some(uid),
            )
        }
        _ => mismatch(),
    }
}

/// Ask the handler. `Err` is the result a failure is answered with: Operation Failed, never a
/// key.
async fn ask(shared: &Shared, id: ConnectionId, event: Event) -> Result<Answer, Outcome> {
    let ctx = &shared.ctx;
    let undecided = || {
        Outcome::failed(
            reason::GENERAL_FAILURE,
            "the key server could not decide this request",
        )
    };
    let result = match call_llm(
        &ctx.llm_client,
        &ctx.state,
        ctx.server_id,
        Some(id),
        &event,
        &actions::KmipProtocol,
    )
    .await
    {
        Ok(r) => r,
        Err(e) => {
            outcome(ctx, id, "fail_closed_llm_error", "");
            Log::new(Some(&ctx.status_tx)).debug(format!("KMIP connection {id}: {e:#}"));
            let failure = crate::utils::WireFailure::classify(&e);
            return Err(Outcome::failed(reason::GENERAL_FAILURE, failure.text()));
        }
    };
    if !result.failures.is_empty() {
        outcome(ctx, id, "fail_closed_invalid_reply", "");
        return Err(undecided());
    }
    let mut answers: Vec<Json> = Vec::new();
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
            outcome(
                ctx,
                id,
                "fail_closed_invalid_reply",
                " reason=\"more than one answer\"",
            );
            Err(undecided())
        }
    }
}

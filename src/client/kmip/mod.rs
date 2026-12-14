//! KMIP client over TLS: one connection to a key management server, one request per action
//! (one batch item), each answer reported as `kmip_response`. The TTLV codec, its bounds and
//! KMIP's vocabulary are the server's (`crate::server::kmip`).
pub mod actions;
use crate::client::llm_budget::call_llm_for_client;
use crate::llm::actions::client_trait::{Client, ClientActionResult};
use crate::logging::emit::Log;
use crate::protocol::{ConnectContext, Event};
use crate::server::kmip::ttlv::{Item, Value as Ttlv};
use crate::server::kmip::wire::{self, op, tag, Version};
use crate::state::client_handles::{ClientCommand, ClientSendOutcome};
use crate::state::{AccessLogOwner, ClientStatus};
pub use actions::KmipClientProtocol;
use anyhow::{ensure, Context, Result};
use rustls::pki_types::{CertificateDer, ServerName};
use serde_json::{json, Map, Value};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::mpsc;

pub const DEFAULT_VERSION: &str = "1.4";
/// How many requests the model may chain from one event before its further ones are dropped.
pub const MAX_FOLLOWUPS: usize = 4;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// How long the server may take to answer one request.
pub const RESPONSE_TIMEOUT: Duration = Duration::from_secs(30);

type Tls = tokio_rustls::client::TlsStream<tokio::net::TcpStream>;

struct Session {
    reader: ReadHalf<Tls>,
    writer: WriteHalf<Tls>,
    version: Version,
    credential: Option<(String, String)>,
}

fn certificates(path: &str, what: &str) -> Result<Vec<CertificateDer<'static>>> {
    use der::Encode;
    crate::utils::pki::load_certificates(path, what)?
        .iter()
        .map(|c| Ok(CertificateDer::from(c.to_der()?)))
        .collect()
}

fn host_of(remote: &str) -> &str {
    remote
        .rsplit_once(':')
        .map(|(h, _)| h)
        .unwrap_or(remote)
        .trim_matches(['[', ']'])
}

pub async fn connect(ctx: ConnectContext) -> Result<SocketAddr> {
    let p = ctx.startup_params.as_ref();
    let s = |k: &str| -> Result<Option<String>> {
        Ok(p.map(|p| p.get_optional_string(k)).transpose()?.flatten())
    };
    ensure!(
        !ctx.remote_addr.trim().is_empty(),
        "a KMIP client needs the server's address; there is no default server"
    );
    let version_text = s("kmip_version")?.unwrap_or_else(|| DEFAULT_VERSION.to_owned());
    let version = Version::parse(&version_text)
        .filter(|v| v.supported())
        .with_context(|| {
            format!("kmip_version {version_text:?} is not one of 1.0, 1.1, 1.2, 1.3, 1.4, 2.0, 2.1")
        })?;
    let credential = match (s("username")?, s("password")?) {
        (Some(u), Some(p)) => Some((u, p)),
        (None, None) => None,
        _ => anyhow::bail!("username and password go together"),
    };
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    match s("ca_file")? {
        Some(file) => {
            for cert in certificates(&file, "ca_file")? {
                roots.add(cert)?;
            }
        }
        None => roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
    }
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots);
    let config = match (s("tls_cert_path")?, s("tls_key_path")?) {
        (Some(cert), Some(key)) => {
            let chain = certificates(&cert, "tls_cert_path")?;
            let pem = std::fs::read(&key).with_context(|| format!("reading tls_key_path {key}"))?;
            let key = rustls_pemfile::private_key(&mut pem.as_slice())?
                .context("tls_key_path holds no private key")?;
            builder
                .with_client_auth_cert(chain, key)
                .context("the client certificate and key do not match")?
        }
        (None, None) => builder.with_no_client_auth(),
        _ => anyhow::bail!("tls_cert_path and tls_key_path go together"),
    };
    let name = s("server_name")?.unwrap_or_else(|| host_of(&ctx.remote_addr).to_owned());
    let server_name = ServerName::try_from(name.clone())
        .with_context(|| format!("{name:?} is not a TLS server name"))?;
    let tcp = tokio::time::timeout(
        CONNECT_TIMEOUT,
        tokio::net::TcpStream::connect(&ctx.remote_addr),
    )
    .await
    .context("connecting timed out")?
    .with_context(|| format!("connecting to {}", ctx.remote_addr))?;
    let local = tcp.local_addr()?;
    let tls = tokio::time::timeout(
        CONNECT_TIMEOUT,
        tokio_rustls::TlsConnector::from(Arc::new(config)).connect(server_name, tcp),
    )
    .await
    .context("the TLS handshake timed out")?
    .context("the TLS handshake failed")?;
    let (reader, writer) = tokio::io::split(tls);
    let session = Session {
        reader,
        writer,
        version,
        credential,
    };
    Log::new(Some(&ctx.status_tx)).info(format!(
        "KMIP client connected to {} (KMIP {version})",
        ctx.remote_addr
    ));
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
            json!({"server": ctx.remote_addr, "version": version.to_string()}),
        ),
        0,
    ))?;
    let events_ctx = ctx.clone();
    let dispatcher = tokio::spawn(async move {
        let protocol = KmipClientProtocol;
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
                                "KMIP client: follow-up limit ({MAX_FOLLOWUPS}) reached; {} not sent",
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
                    Log::new(Some(&events_ctx.status_tx)).warn(format!("KMIP client handler: {e}"))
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
    Ok(local)
}

fn reply(command: Option<ClientCommand>, outcome: Result<ClientSendOutcome>) {
    if let Some(c) = command {
        crate::client::command_support::reply(c, outcome);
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
        match KmipClientProtocol.execute_action(action.clone()) {
            Ok(ClientActionResult::Disconnect) => {
                let _ = s.writer.shutdown().await;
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
        let (operation, payload) = match payload(&s, &action) {
            Ok(p) => p,
            Err(e) => {
                reply(
                    command,
                    Ok(ClientSendOutcome::Rejected {
                        error: format!("{e:#}"),
                    }),
                );
                continue;
            }
        };
        let bytes = crate::server::kmip::ttlv::encode(&request(&s, operation, payload));
        let sent = bytes.len();
        // A request that was sent always ends in an event; a broken connection ends the client.
        let (data, alive) = match exchange(&mut s, &bytes).await {
            Ok(response) => (read_response(operation, &response), true),
            Err(e) => {
                Log::new(Some(&ctx.status_tx)).warn(format!("KMIP request failed: {e:#}"));
                (
                    json!({
                        "operation": wire::name_of(wire::OPERATIONS, operation),
                        "status": "no_response",
                        "error": wire::shown_text(&format!("{e:#}"), 300),
                    }),
                    false,
                )
            }
        };
        if command.is_some() {
            ctx.state
                .record_access_log(
                    AccessLogOwner::Client(ctx.client_id.as_u32()),
                    "KMIP",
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
            || !alive
        {
            return;
        }
    }
}

async fn exchange(s: &mut Session, bytes: &[u8]) -> Result<Item> {
    s.writer.write_all(bytes).await?;
    s.writer.flush().await?;
    match crate::server::kmip::read_message(&mut s.reader, RESPONSE_TIMEOUT).await? {
        None => anyhow::bail!("the server closed the connection"),
        Some(Err((e, _))) => anyhow::bail!("the response is not valid TTLV: {e}"),
        Some(Ok(item)) => Ok(item),
    }
}

fn request(s: &Session, operation: u32, payload: Vec<Item>) -> Item {
    let mut header = vec![s.version.item()];
    if let Some((user, password)) = &s.credential {
        header.push(Item::structure(
            tag::AUTHENTICATION,
            vec![Item::structure(
                tag::CREDENTIAL,
                vec![
                    Item::enumeration(tag::CREDENTIAL_TYPE, wire::CREDENTIAL_USERNAME_PASSWORD),
                    Item::structure(
                        tag::CREDENTIAL_VALUE,
                        vec![
                            Item::text(tag::USERNAME, user.clone()),
                            Item::text(tag::PASSWORD, password.clone()),
                        ],
                    ),
                ],
            )],
        ));
    }
    header.push(Item::integer(tag::BATCH_COUNT, 1));
    Item::structure(
        tag::REQUEST_MESSAGE,
        vec![
            Item::structure(tag::REQUEST_HEADER, header),
            Item::structure(
                tag::BATCH_ITEM,
                vec![
                    Item::enumeration(tag::OPERATION, operation),
                    Item::structure(tag::REQUEST_PAYLOAD, payload),
                ],
            ),
        ],
    )
}

fn names(v: &Value, key: &str, table: &[(u32, &'static str)]) -> Option<Vec<u32>> {
    v.get(key)?.as_array().map(|list| {
        list.iter()
            .filter_map(|x| wire::code_of(table, x.as_str()?))
            .collect()
    })
}

/// The operation and request payload an action asks for.
fn payload(s: &Session, action: &Value) -> Result<(u32, Vec<Item>)> {
    let text = |k: &str| action[k].as_str();
    let algorithm = |default: Option<&str>| {
        text("algorithm")
            .or(default)
            .and_then(|a| wire::code_of(wire::ALGORITHMS, a))
            .map(|c| Item::enumeration(tag::CRYPTOGRAPHIC_ALGORITHM, c))
    };
    Ok(match text("type").unwrap_or_default() {
        "kmip_discover_versions" => (
            op::DISCOVER_VERSIONS,
            action["versions"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|x| Version::parse(x.as_str()?))
                .map(Version::item)
                .collect(),
        ),
        "kmip_query" => (
            op::QUERY,
            names(action, "functions", wire::QUERY_FUNCTIONS)
                .unwrap_or_else(|| {
                    vec![
                        wire::QUERY_OPERATIONS,
                        wire::QUERY_OBJECTS,
                        wire::QUERY_SERVER_INFORMATION,
                    ]
                })
                .into_iter()
                .map(|f| Item::enumeration(tag::QUERY_FUNCTION, f))
                .collect(),
        ),
        "kmip_create" => {
            let mask = names(action, "usage_mask", wire::USAGES)
                .unwrap_or_else(|| vec![0x04, 0x08])
                .into_iter()
                .fold(0u32, |a, b| a | b);
            let mut attributes = vec![
                algorithm(Some("AES")).context("algorithm")?,
                Item::integer(
                    tag::CRYPTOGRAPHIC_LENGTH,
                    i32::try_from(action["length"].as_u64().unwrap_or(256))?,
                ),
                Item::integer(tag::CRYPTOGRAPHIC_USAGE_MASK, mask as i32),
            ];
            if let Some(name) = text("name") {
                attributes.push(wire::name_item(name));
            }
            let attributes = wire::attribute_items(s.version, attributes);
            let mut payload = vec![Item::enumeration(
                tag::OBJECT_TYPE,
                wire::OBJECT_TYPE_SYMMETRIC_KEY,
            )];
            if s.version.is_v2() {
                payload.extend(attributes);
            } else {
                payload.push(Item::structure(tag::TEMPLATE_ATTRIBUTE, attributes));
            }
            (op::CREATE, payload)
        }
        "kmip_get" | "kmip_destroy" => (
            if text("type") == Some("kmip_get") {
                op::GET
            } else {
                op::DESTROY
            },
            vec![Item::text(
                tag::UNIQUE_IDENTIFIER,
                text("unique_identifier").unwrap_or_default(),
            )],
        ),
        "kmip_locate" => {
            let mut payload = Vec::new();
            if let Some(n) = action["maximum_items"].as_u64() {
                payload.push(Item::integer(tag::MAXIMUM_ITEMS, i32::try_from(n)?));
            }
            let mut attributes = Vec::new();
            if let Some(t) = text("object_type").and_then(|t| wire::code_of(wire::OBJECT_TYPES, t))
            {
                attributes.push(Item::enumeration(tag::OBJECT_TYPE, t));
            }
            attributes.extend(algorithm(None));
            if let Some(name) = text("name") {
                attributes.push(wire::name_item(name));
            }
            if !attributes.is_empty() {
                payload.extend(wire::attribute_items(s.version, attributes));
            }
            (op::LOCATE, payload)
        }
        other => anyhow::bail!("{other} is not a KMIP request"),
    })
}

/// A response as the handler sees it.
fn read_response(operation: u32, response: &Item) -> Value {
    let mut d = Map::new();
    d.insert(
        "operation".into(),
        json!(wire::name_of(wire::OPERATIONS, operation)),
    );
    let item = (response.tag == tag::RESPONSE_MESSAGE)
        .then(|| response.child(tag::BATCH_ITEM))
        .flatten();
    let Some(item) = item else {
        d.insert("status".into(), json!("no_response"));
        d.insert(
            "error".into(),
            json!("the answer is not a Response Message with a batch item"),
        );
        return Value::Object(d);
    };
    let status = item.child(tag::RESULT_STATUS).and_then(Item::as_enum);
    d.insert(
        "status".into(),
        json!(status.map_or("no_response".into(), |s| wire::name_of(
            wire::RESULT_STATUSES,
            s
        ))),
    );
    if let Some(r) = item.child(tag::RESULT_REASON).and_then(Item::as_enum) {
        d.insert(
            "reason".into(),
            json!(wire::name_of(wire::RESULT_REASONS, r)),
        );
    }
    if let Some(m) = item.child(tag::RESULT_MESSAGE).and_then(Item::as_text) {
        d.insert("message".into(), json!(wire::shown_text(m, 300)));
    }
    let Some(payload) = item.child(tag::RESPONSE_PAYLOAD) else {
        return Value::Object(d);
    };
    let uids: Vec<Value> = payload
        .children(tag::UNIQUE_IDENTIFIER)
        .filter_map(Item::as_text)
        .take(crate::server::kmip::MAX_LOCATED)
        .map(|u| json!(wire::shown_text(u, crate::server::kmip::MAX_UID_CHARS)))
        .collect();
    if let Some(first) = uids.first() {
        d.insert("unique_identifier".into(), first.clone());
    }
    if operation == op::LOCATE {
        d.insert("unique_identifiers".into(), json!(uids));
        if let Some(n) = payload.child(tag::LOCATED_ITEMS).and_then(Item::as_int) {
            d.insert("located_items".into(), json!(n));
        }
    }
    let object_types: Vec<String> = payload
        .children(tag::OBJECT_TYPE)
        .filter_map(Item::as_enum)
        .map(|t| wire::name_of(wire::OBJECT_TYPES, t))
        .collect();
    if operation == op::QUERY {
        d.insert("object_types".into(), json!(object_types));
        d.insert(
            "operations".into(),
            json!(payload
                .children(tag::OPERATION)
                .filter_map(Item::as_enum)
                .map(|o| wire::name_of(wire::OPERATIONS, o))
                .collect::<Vec<_>>()),
        );
        if let Some(v) = payload
            .child(tag::VENDOR_IDENTIFICATION)
            .and_then(Item::as_text)
        {
            d.insert("vendor".into(), json!(wire::shown_text(v, 128)));
        }
    } else if let Some(t) = object_types.first() {
        d.insert("object_type".into(), json!(t));
    }
    if operation == op::DISCOVER_VERSIONS {
        d.insert(
            "versions".into(),
            json!(payload
                .children(tag::PROTOCOL_VERSION)
                .filter_map(Version::from_item)
                .map(|v| v.to_string())
                .collect::<Vec<_>>()),
        );
    }
    // A key block, in whichever object carries it.
    if let Some(block) = payload
        .items()
        .iter()
        .find_map(|object| object.child(tag::KEY_BLOCK))
    {
        if let Some(a) = block
            .child(tag::CRYPTOGRAPHIC_ALGORITHM)
            .and_then(Item::as_enum)
        {
            d.insert(
                "algorithm".into(),
                json!(wire::name_of(wire::ALGORITHMS, a)),
            );
        }
        if let Some(n) = block
            .child(tag::CRYPTOGRAPHIC_LENGTH)
            .and_then(Item::as_int)
        {
            d.insert("length".into(), json!(n));
        }
        let material = block.child(tag::KEY_VALUE).and_then(|v| match &v.value {
            Ttlv::Bytes(b) => Some(b.as_slice()),
            Ttlv::Structure(_) => v.child(tag::KEY_MATERIAL).and_then(Item::as_bytes),
            _ => None,
        });
        if let Some(bytes) = material {
            d.insert("key_material".into(), json!(hex::encode(bytes)));
            d.insert("key_material_encoding".into(), json!("hex"));
        }
    }
    Value::Object(d)
}

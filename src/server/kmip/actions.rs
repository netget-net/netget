use super::wire::{self, reason};
use crate::llm::actions::{
    protocol_trait::{ActionResult, Protocol, Server},
    ActionDefinition, Parameter, ParameterDefinition,
};
use crate::protocol::log_template::LogTemplate;
use crate::protocol::{EventType, SpawnContext};
use crate::state::app_state::AppState;
use anyhow::{bail, ensure, Context, Result};
use serde_json::{json, Value};
use std::sync::LazyLock;

#[derive(Default)]
pub struct KmipProtocol;
impl KmipProtocol {
    pub fn new() -> Self {
        Self
    }
}

/// The result reasons a handler may refuse with.
pub const HANDLER_REASONS: &[&str] = &[
    "item_not_found",
    "permission_denied",
    "invalid_field",
    "illegal_operation",
    "object_already_exists",
    "feature_not_supported",
    "key_format_type_not_supported",
    "cryptographic_failure",
    "authentication_not_successful",
    "general_failure",
];

/// A handler's answer to one batch item.
#[derive(Debug, PartialEq, Eq)]
pub enum Answer {
    Created { uid: String },
    Key { material: Vec<u8>, algorithm: u32 },
    Located { uids: Vec<String> },
    Destroyed,
    Fail { reason: u32, message: String },
}

fn unique_identifier(v: &Value, key: &str) -> Result<String> {
    let uid = v[key]
        .as_str()
        .with_context(|| format!("{key} is a string"))?;
    ensure!(
        !uid.is_empty()
            && uid.len() <= super::MAX_UID_CHARS
            && !crate::utils::sanitize::has_controls(uid),
        "{key} is 1 to {} printable characters",
        super::MAX_UID_CHARS
    );
    Ok(uid.to_owned())
}

/// Read a handler's action; every shape error is one the handler can fix.
pub fn parse_answer(v: &Value) -> Result<Answer> {
    ensure!(
        crate::utils::json_budget::within_budget(v, 128 * 1024, 2_100, 3),
        "action exceeds the KMIP bounds"
    );
    match v["type"].as_str() {
        Some("kmip_created") => Ok(Answer::Created {
            uid: unique_identifier(v, "unique_identifier")?,
        }),
        Some("kmip_key") => {
            ensure!(
                v["encoding"].as_str() == Some("hex"),
                "encoding is \"hex\": key_material is the key's bytes as hex"
            );
            let text = v["key_material"]
                .as_str()
                .context("key_material is a hex string")?;
            let material = hex::decode(text).context("key_material is hex")?;
            ensure!(
                (1..=super::MAX_KEY_BYTES).contains(&material.len()),
                "key_material is 1 to {} bytes",
                super::MAX_KEY_BYTES
            );
            let algorithm = match v.get("algorithm").and_then(Value::as_str) {
                None => wire::code_of(wire::ALGORITHMS, "AES").unwrap_or(3),
                Some(name) => wire::code_of(wire::ALGORITHMS, name).with_context(|| {
                    format!("algorithm {name:?} is not one KMIP names (AES, 3DES, HMAC-SHA256, …)")
                })?,
            };
            Ok(Answer::Key {
                material,
                algorithm,
            })
        }
        Some("kmip_located") => {
            let list = v["unique_identifiers"]
                .as_array()
                .context("unique_identifiers is an array of strings")?;
            ensure!(
                list.len() <= super::MAX_LOCATED,
                "at most {} unique_identifiers",
                super::MAX_LOCATED
            );
            let uids = list
                .iter()
                .map(|u| unique_identifier(&json!({"u": u}), "u"))
                .collect::<Result<_>>()?;
            Ok(Answer::Located { uids })
        }
        Some("kmip_destroyed") => Ok(Answer::Destroyed),
        Some("kmip_fail") => {
            let name = v["reason"].as_str().unwrap_or_default();
            ensure!(
                HANDLER_REASONS.contains(&name),
                "reason {name:?} is not one of {}",
                HANDLER_REASONS.join(", ")
            );
            let reason =
                wire::code_of(wire::RESULT_REASONS, name).unwrap_or(reason::GENERAL_FAILURE);
            let message = v["message"].as_str().unwrap_or_default();
            ensure!(
                message.len() <= 200 && !crate::utils::sanitize::has_controls(message),
                "message is at most 200 printable characters"
            );
            Ok(Answer::Fail {
                reason,
                message: message.to_owned(),
            })
        }
        _ => bail!("Unknown KMIP server action"),
    }
}

fn parameter(name: &str, kind: &str, description: &str, required: bool) -> Parameter {
    Parameter {
        name: name.into(),
        type_hint: kind.into(),
        description: description.into(),
        required,
    }
}

fn action(
    name: &str,
    description: &str,
    parameters: Vec<Parameter>,
    example: Value,
) -> ActionDefinition {
    ActionDefinition {
        name: name.into(),
        description: description.into(),
        parameters,
        example,
        log_template: Some(LogTemplate::new().with_info(format!("-> KMIP {name}"))),
    }
}

fn created() -> ActionDefinition {
    action(
        "kmip_created",
        "Answer a Create: the key exists under this unique identifier. NetGet stores nothing, so answer later Get, Locate and Destroy requests for it consistently (derive the key from the identifier, or keep it in memory).",
        vec![parameter("unique_identifier", "string", "The new object's identifier, 1 to 128 printable characters", true)],
        json!({"type": "kmip_created", "unique_identifier": "key-0001"}),
    )
}

fn key() -> ActionDefinition {
    action(
        "kmip_key",
        "Answer a Get with a symmetric key: its bytes as hex, sent as a Raw key block",
        vec![
            parameter(
                "key_material",
                "string",
                "The key's bytes as hex (1 to 512 bytes; 64 hex digits for AES-256)",
                true,
            ),
            parameter("encoding", "string", "How key_material is written: \"hex\", two hex digits per key byte (the only encoding accepted)", true),
            parameter(
                "algorithm",
                "string",
                "Cryptographic algorithm: AES (default), 3DES, HMAC-SHA256, ChaCha20, …",
                false,
            ),
        ],
        json!({"type": "kmip_key", "key_material": "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", "encoding": "hex", "algorithm": "AES"}),
    )
}

fn located() -> ActionDefinition {
    action(
        "kmip_located",
        "Answer a Locate with the identifiers of the objects that match (an empty list when none do)",
        vec![parameter("unique_identifiers", "array", "Matching identifiers, at most 1000; NetGet sends at most maximum_items of them", true)],
        json!({"type": "kmip_located", "unique_identifiers": ["key-0001"]}),
    )
}

fn destroyed() -> ActionDefinition {
    action(
        "kmip_destroyed",
        "Answer a Destroy: the object is destroyed",
        vec![],
        json!({"type": "kmip_destroyed"}),
    )
}

fn fail() -> ActionDefinition {
    action(
        "kmip_fail",
        "Refuse the operation: the client gets Result Status Operation Failed with this reason and message",
        vec![
            parameter("reason", "string", "item_not_found, permission_denied, invalid_field, illegal_operation, object_already_exists, feature_not_supported, key_format_type_not_supported, cryptographic_failure, authentication_not_successful or general_failure", true),
            parameter("message", "string", "Result Message for the client, up to 200 characters", false),
        ],
        json!({"type": "kmip_fail", "reason": "item_not_found", "message": "no such key"}),
    )
}

fn common() -> Vec<Parameter> {
    vec![
        parameter("version", "string", "The KMIP protocol version of the request, e.g. 1.4 or 2.0", true),
        parameter("username", "string", "The username of the request's Username and Password credential, when it carries one (its password is checked by NetGet against the password startup parameter and never shown)", false),
        parameter("client_certificate", "string", "Subject of the TLS client certificate, when one was presented and verified against client_ca_path", false),
    ]
}

fn with_common(mut more: Vec<Parameter>) -> Vec<Parameter> {
    let mut all = common();
    all.append(&mut more);
    all
}

fn filters(object_purpose: &str) -> Vec<Parameter> {
    vec![
        parameter(
            "object_type",
            "string",
            &format!("Object type {object_purpose}: symmetric_key, secret_data, …"),
            false,
        ),
        parameter(
            "algorithm",
            "string",
            &format!("Cryptographic algorithm {object_purpose}: AES, 3DES, HMAC-SHA256, …"),
            false,
        ),
        parameter(
            "length",
            "number",
            &format!("Cryptographic length in bits {object_purpose}"),
            false,
        ),
        parameter(
            "usage_mask",
            "array",
            "Cryptographic usage mask names: encrypt, decrypt, wrap_key, …",
            false,
        ),
        parameter("names", "array", "Name attribute values", true),
        parameter("object_group", "string", "Object Group attribute", false),
        parameter(
            "other_attributes",
            "array",
            "Other attributes as [{name, value}]",
            false,
        ),
    ]
}

pub static CREATE_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "kmip_create",
        "A client asks the key server to create a symmetric key (KMIP Create). Name the new key with kmip_created or refuse with kmip_fail.",
        created().example.clone(),
    )
    .with_parameters(with_common(filters("requested")))
    .with_actions(vec![created(), fail()])
});

pub static GET_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "kmip_get",
        "A client asks for an object's key material (KMIP Get). Answer with kmip_key or refuse with kmip_fail (item_not_found for an identifier that names nothing).",
        key().example.clone(),
    )
    .with_parameters(with_common(vec![
        parameter("unique_identifier", "string", "The identifier asked for", true),
        parameter("key_format_type", "string", "The key format asked for (raw, or absent for the server's choice)", false),
    ]))
    .with_actions(vec![key(), fail()])
});

pub static LOCATE_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "kmip_locate",
        "A client searches for objects by attributes (KMIP Locate). Answer with kmip_located.",
        located().example.clone(),
    )
    .with_parameters(with_common({
        let mut p = filters("to match");
        p.push(parameter(
            "maximum_items",
            "number",
            "The most identifiers the client wants, when it set a limit",
            false,
        ));
        p.push(parameter(
            "offset_items",
            "number",
            "How many matches to skip (KMIP 1.3 and later), when given",
            false,
        ));
        p
    }))
    .with_actions(vec![located(), fail()])
});

pub static DESTROY_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "kmip_destroy",
        "A client asks for an object to be destroyed (KMIP Destroy). Answer with kmip_destroyed or refuse with kmip_fail.",
        destroyed().example.clone(),
    )
    .with_parameters(with_common(vec![parameter(
        "unique_identifier",
        "string",
        "The identifier to destroy",
        true,
    )]))
    .with_actions(vec![destroyed(), fail()])
});

fn startup(
    name: &str,
    kind: &str,
    description: &str,
    example: Value,
    default: Option<Value>,
) -> ParameterDefinition {
    ParameterDefinition {
        name: name.into(),
        type_hint: kind.into(),
        description: description.into(),
        required: false,
        example,
        default,
    }
}

impl Protocol for KmipProtocol {
    fn protocol_name(&self) -> &'static str {
        "KMIP"
    }
    fn stack_name(&self) -> &'static str {
        "ETH>IP>TCP>TLS>KMIP"
    }
    fn description(&self) -> &'static str {
        "OASIS Key Management Interoperability Protocol (KMIP 1.0–1.4, 2.0, 2.1) key server over TLS: Discover Versions and Query answered by NetGet; Create, Get, Locate and Destroy of symmetric keys decided by the handler"
    }
    fn keywords(&self) -> Vec<&'static str> {
        vec![
            "kmip",
            "key management interoperability protocol",
            "key management server",
            "ttlv",
        ]
    }
    fn get_async_actions(&self, _: &AppState) -> Vec<ActionDefinition> {
        vec![]
    }
    fn get_sync_actions(&self) -> Vec<ActionDefinition> {
        vec![created(), key(), located(), destroyed(), fail()]
    }
    fn get_event_types(&self) -> Vec<EventType> {
        vec![
            CREATE_EVENT.clone(),
            GET_EVENT.clone(),
            LOCATE_EVENT.clone(),
            DESTROY_EVENT.clone(),
        ]
    }
    fn get_startup_parameters(&self) -> Vec<ParameterDefinition> {
        vec![
            startup("tls_cert_path", "string", "PEM certificate chain the server presents (with tls_key_path). Without it a self-signed certificate for localhost, 127.0.0.1 and ::1 is generated at startup.", json!("/etc/netget/kmip.pem"), None),
            startup("tls_key_path", "string", "PEM private key for tls_cert_path", json!("/etc/netget/kmip.key"), None),
            startup("client_ca_path", "string", "PEM certificates that issue client certificates. With it the server asks for a client certificate and verifies it; the subject is shown to the handler.", json!("/etc/netget/kmip-clients.pem"), None),
            startup("require_client_certificate", "boolean", "Refuse a TLS client without a certificate client_ca_path issued (needs client_ca_path)", json!(true), Some(json!(super::DEFAULT_REQUIRE_CLIENT_CERTIFICATE))),
            startup("username", "string", "With password: the username every request's Username and Password credential must name", json!("backup-agent"), None),
            startup("password", "string", "Every request must carry a Username and Password credential with this password, or it fails with Authentication Not Successful before the handler is asked. Never shown to the handler.", json!("correct horse"), None),
            startup("vendor_identification", "string", "What Query reports as Vendor Identification", json!("ExampleCorp KMS"), Some(json!(super::DEFAULT_VENDOR))),
        ]
    }
    fn metadata(&self) -> crate::protocol::metadata::ProtocolMetadataV2 {
        use crate::protocol::metadata::*;
        ProtocolMetadataV2::builder()
            .state(DevelopmentState::Experimental)
            .privilege_requirement(PrivilegeRequirement::None)
            .well_known_port(5696)
            .no_connect_hint("KMIP has no standard command-line client: clients are libraries (PyKMIP, vendor SDKs) that build binary TTLV over TLS and need a CA bundle and usually a client certificate; tests/server/kmip/pykmip_client.py drives it with PyKMIP's ProxyKmipClient")
            .implementation("TTLV codec of NetGet's own with a depth bound and declared-length checks, over rustls (TLS 1.2 and 1.3, optional client certificates); KMIP 1.x TemplateAttribute/Attribute and 2.x Attributes forms both read and written")
            .llm_control("The identifier of each created key, the key material each Get returns, which identifiers each Locate finds, and whether to refuse any of them with a KMIP result reason")
            .e2e_testing("tests/server/kmip: PyKMIP 0.10.0's client (ProxyKmipClient and KMIPProxy, Python, independent) runs Create, Get, Locate, Destroy, Query and Discover Versions over KMIP 1.2 and 2.0 under a script handler, and is refused with Item Not Found and Authentication Not Successful; bounds and a nesting bomb from a raw TLS client; a mocked model")
            .notes("Experimental: one third-party client library (PyKMIP) exercises it. Symmetric keys only, Raw key format only; no Register, Activate, Get Attributes, Rekey, Encrypt or any other operation (Operation Not Supported); batches are processed in order with every item answered.")
            .answers_on_failure()
            .request_only("KMIP answers each request message with one response message carrying the same batch items; this server sends nothing unprompted")
            .max_inbound_bytes(super::ttlv::MAX_MESSAGE_BYTES + super::ttlv::HEADER_BYTES)
            .history(HistoryMode::Last(SESSION_HISTORY_ENTRIES))
            .batching(BatchingMode::Unsupported)
            .build()
    }
    fn example_prompt(&self) -> &'static str {
        "KMIP key server on port 5696 that hands out AES-256 keys derived from each key's identifier"
    }
    fn get_startup_examples(&self) -> crate::llm::actions::StartupExamples {
        let llm = json!({"type":"open_server","base_stack":"kmip","port":5696,"instruction":"Create AES keys named key-0001, key-0002, …; return 32 bytes of key material for any identifier you created; Locate finds all of them; refuse anything else with item_not_found"});
        let mut static_example = llm.clone();
        static_example["event_handlers"] = json!([
            {"event_pattern":"kmip_create","handler":{"type":"static","actions":[created().example]}},
            {"event_pattern":"kmip_get","handler":{"type":"static","actions":[key().example]}},
            {"event_pattern":"kmip_locate","handler":{"type":"static","actions":[located().example]}},
            {"event_pattern":"kmip_destroy","handler":{"type":"static","actions":[destroyed().example]}}
        ]);
        let mut scripted = llm.clone();
        scripted["event_handlers"] = json!([
            {"event_pattern":"*","handler":{"type":"script","language":"python","code":"import json,sys,hashlib\ne=json.load(sys.stdin)\nt=e['event_type_id'];d=e['event']\nif t=='kmip_create': a={'type':'kmip_created','unique_identifier':'key-'+'-'.join(d['names'] or ['anon'])}\nelif t=='kmip_get': a={'type':'kmip_key','encoding':'hex','key_material':hashlib.sha256(d['unique_identifier'].encode()).hexdigest()}\nelif t=='kmip_locate': a={'type':'kmip_located','unique_identifiers':['key-'+n for n in d['names']]}\nelse: a={'type':'kmip_destroyed'}\nprint(json.dumps({'actions':[a]}))"}}
        ]);
        crate::llm::actions::StartupExamples::new(llm, scripted, static_example)
    }
    fn group_name(&self) -> &'static str {
        "Security"
    }
}

impl Server for KmipProtocol {
    fn spawn(
        &self,
        ctx: SpawnContext,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<std::net::SocketAddr>> + Send>>
    {
        Box::pin(super::spawn(ctx))
    }
    fn execute_action(&self, v: Value) -> Result<ActionResult> {
        parse_answer(&v)?;
        Ok(ActionResult::Custom {
            name: v["type"].as_str().unwrap_or_default().into(),
            data: v,
        })
    }
}

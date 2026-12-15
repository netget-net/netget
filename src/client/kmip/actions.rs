use crate::llm::actions::{
    client_trait::{Client, ClientActionResult},
    protocol_trait::Protocol,
    ActionDefinition, Parameter, ParameterDefinition,
};
use crate::protocol::log_template::LogTemplate;
use crate::protocol::{ConnectContext, EventType};
use crate::server::kmip::wire::{self, Version};
use anyhow::{bail, ensure, Result};
use serde_json::{json, Value};
use std::sync::LazyLock;

#[derive(Default)]
pub struct KmipClientProtocol;
impl KmipClientProtocol {
    pub fn new() -> Self {
        Self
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

fn discover_versions() -> ActionDefinition {
    action(
        "kmip_discover_versions",
        "Ask which KMIP protocol versions the server speaks (Discover Versions)",
        vec![parameter("versions", "array", "Versions to offer, e.g. [\"2.0\", \"1.4\"]; the server lists all of its own when omitted", false)],
        json!({"type": "kmip_discover_versions"}),
    )
}

fn query() -> ActionDefinition {
    action(
        "kmip_query",
        "Ask the server what it supports (Query)",
        vec![parameter(
            "functions",
            "array",
            "Query functions: operations, objects, server_information (all three when omitted)",
            false,
        )],
        json!({"type": "kmip_query", "functions": ["operations", "objects", "server_information"]}),
    )
}

fn create() -> ActionDefinition {
    action(
        "kmip_create",
        "Ask the server to create a symmetric key (Create)",
        vec![
            parameter("algorithm", "string", "AES (default), 3DES, HMAC-SHA256, ChaCha20, …", false),
            parameter("length", "number", "Key length in bits (default 256)", false),
            parameter("name", "string", "A Name attribute for the key", false),
            parameter("usage_mask", "array", "Usage names (default [\"encrypt\", \"decrypt\"]): encrypt, decrypt, wrap_key, unwrap_key, mac_generate, …", false),
        ],
        json!({"type": "kmip_create", "algorithm": "AES", "length": 256, "name": "backup-key"}),
    )
}

fn get() -> ActionDefinition {
    action(
        "kmip_get",
        "Fetch an object's key material (Get)",
        vec![parameter(
            "unique_identifier",
            "string",
            "The object's identifier",
            true,
        )],
        json!({"type": "kmip_get", "unique_identifier": "1"}),
    )
}

fn locate() -> ActionDefinition {
    action(
        "kmip_locate",
        "Find objects by attributes (Locate); no filter finds every object the server lets this client see",
        vec![
            parameter("name", "string", "Name attribute to match", false),
            parameter("object_type", "string", "symmetric_key, secret_data, public_key, …", false),
            parameter("algorithm", "string", "Cryptographic algorithm to match", false),
            parameter("maximum_items", "number", "The most identifiers to return", false),
        ],
        json!({"type": "kmip_locate", "name": "backup-key"}),
    )
}

fn destroy() -> ActionDefinition {
    action(
        "kmip_destroy",
        "Destroy an object (Destroy)",
        vec![parameter(
            "unique_identifier",
            "string",
            "The object's identifier",
            true,
        )],
        json!({"type": "kmip_destroy", "unique_identifier": "1"}),
    )
}

fn disconnect() -> ActionDefinition {
    action(
        "disconnect",
        "Close the connection and stop this client",
        vec![],
        json!({"type": "disconnect"}),
    )
}

fn actions() -> Vec<ActionDefinition> {
    vec![
        discover_versions(),
        query(),
        create(),
        get(),
        locate(),
        destroy(),
        disconnect(),
    ]
}

pub static CONNECTED_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "kmip_connected",
        "The TLS connection to the key server is up (nothing has been sent yet)",
        create().example.clone(),
    )
    .with_parameters(vec![
        parameter("server", "string", "The server's address", true),
        parameter(
            "version",
            "string",
            "The KMIP protocol version this client speaks",
            true,
        ),
    ])
    .with_actions(actions())
});

pub static RESPONSE_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "kmip_response",
        "The server's answer to the last request, or that none arrived",
        disconnect().example.clone(),
    )
    .with_parameters(vec![
        parameter("operation", "string", "create, get, locate, destroy, query or discover_versions", true),
        parameter("status", "string", "success, operation_failed, operation_pending, operation_undone, or no_response when nothing usable came back (the connection is then closed)", true),
        parameter("reason", "string", "The result reason on a failure, e.g. item_not_found, permission_denied", false),
        parameter("message", "string", "The server's result message", false),
        parameter("unique_identifier", "string", "The identifier the server named (Create, Get, Destroy, the first Locate match)", false),
        parameter("unique_identifiers", "array", "Every identifier Locate found", false),
        parameter("located_items", "number", "How many objects matched in all (KMIP 1.3 and later)", false),
        parameter("object_type", "string", "The object's type", false),
        parameter("algorithm", "string", "The key's cryptographic algorithm (Get)", false),
        parameter("length", "number", "The key's length in bits (Get)", false),
        parameter("key_material", "string", "The key's bytes (Get), encoded as key_material_encoding says", false),
        parameter("key_material_encoding", "string", "How key_material is written: hex, two digits per key byte", false),
        parameter("versions", "array", "The protocol versions the server listed (Discover Versions)", false),
        parameter("operations", "array", "The operations the server supports (Query)", false),
        parameter("object_types", "array", "The object types the server supports (Query)", false),
        parameter("vendor", "string", "The server's Vendor Identification (Query)", false),
        parameter("error", "string", "Why there was no response, when status is no_response", false),
    ])
    .with_actions(actions())
});

impl Protocol for KmipClientProtocol {
    fn protocol_name(&self) -> &'static str {
        "KMIP"
    }
    fn stack_name(&self) -> &'static str {
        "ETH>IP>TCP>TLS>KMIP"
    }
    fn keywords(&self) -> Vec<&'static str> {
        vec![
            "kmip",
            "key management interoperability protocol",
            "key management server",
            "ttlv",
        ]
    }
    fn description(&self) -> &'static str {
        "KMIP (1.x and 2.x) client over TLS: discovers versions, queries, creates, fetches, locates and destroys symmetric keys on a key management server"
    }
    fn get_async_actions(&self, _: &crate::state::app_state::AppState) -> Vec<ActionDefinition> {
        actions()
    }
    fn get_sync_actions(&self) -> Vec<ActionDefinition> {
        vec![]
    }
    fn get_event_types(&self) -> Vec<EventType> {
        vec![CONNECTED_EVENT.clone(), RESPONSE_EVENT.clone()]
    }
    fn get_startup_parameters(&self) -> Vec<ParameterDefinition> {
        let p =
            |name: &str, kind: &str, description: &str, example: Value, default: Option<Value>| {
                ParameterDefinition {
                    name: name.into(),
                    type_hint: kind.into(),
                    description: description.into(),
                    required: false,
                    example,
                    default,
                }
            };
        vec![
            p("kmip_version", "string", "The protocol version every request is sent as: 1.0 to 1.4, 2.0 or 2.1", json!("2.0"), Some(json!(super::DEFAULT_VERSION))),
            p("ca_file", "string", "PEM certificate(s) the server's certificate must chain to; the public web roots when omitted", json!("/etc/kmip/ca.pem"), None),
            p("server_name", "string", "The name the server's certificate must carry; the host of the address when omitted", json!("kms.example.com"), None),
            p("tls_cert_path", "string", "PEM client certificate presented to the server (with tls_key_path); KMIP servers usually require one", json!("/etc/kmip/client.pem"), None),
            p("tls_key_path", "string", "PEM private key for tls_cert_path", json!("/etc/kmip/client.key"), None),
            p("username", "string", "Username of a Username and Password credential sent in every request header (with password)", json!("backup-agent"), None),
            p("password", "string", "Password of that credential", json!("correct horse"), None),
        ]
    }
    fn metadata(&self) -> crate::protocol::metadata::ProtocolMetadataV2 {
        use crate::protocol::metadata::*;
        ProtocolMetadataV2::builder()
            .state(DevelopmentState::Experimental)
            .privilege_requirement(PrivilegeRequirement::None)
            .implementation("tokio-rustls with an optional client certificate; the KMIP server's TTLV codec (depth and declared-length bounds) and vocabulary; 1.x TemplateAttribute/Attribute and 2.x Attributes request forms")
            .llm_control("Which operations to send and with what attributes, and what to do with each result")
            .e2e_testing("tests/client/kmip: PyKMIP 0.10.0's KmipServer (Python, independent) answers Discover Versions, Query, Create, Get, Locate and Destroy over KMIP 1.2 and 2.0 from injected actions and a mocked model; PyKMIP's own client reads back what this client created")
            .notes("Experimental: one third-party server (PyKMIP) exercises it. Symmetric keys only; one batch item per request; no Register, Activate, Get Attributes or cryptographic operations.")
            .max_inbound_bytes(crate::server::kmip::ttlv::MAX_MESSAGE_BYTES + crate::server::kmip::ttlv::HEADER_BYTES)
            .history(HistoryMode::Last(SESSION_HISTORY_ENTRIES))
            .batching(BatchingMode::Unsupported)
            .build()
    }
    fn example_prompt(&self) -> &'static str {
        "Connect to the KMIP server at localhost:5696, create an AES-256 key named backup-key and fetch it"
    }
    fn get_startup_examples(&self) -> crate::llm::actions::StartupExamples {
        let llm = json!({"type":"open_client","protocol":"kmip","remote_addr":"localhost:5696","instruction":"Create an AES-256 key named backup-key, fetch its material, then disconnect","startup_params":{"ca_file":"/etc/kmip/ca.pem","tls_cert_path":"/etc/kmip/client.pem","tls_key_path":"/etc/kmip/client.key"}});
        let mut static_example = llm.clone();
        static_example["event_handlers"] = json!([
            {"event_pattern":"kmip_connected","handler":{"type":"static","actions":[create().example]}},
            {"event_pattern":"kmip_response","handler":{"type":"static","actions":[]}}
        ]);
        let mut scripted = static_example.clone();
        scripted["event_handlers"][1]["handler"] = json!({"type":"script","language":"python","code":"import json,sys\nd=json.load(sys.stdin)['event']\nnext=[{'type':'kmip_get','unique_identifier':d['unique_identifier']}] if d['operation']=='create' and d['status']=='success' else [{'type':'disconnect'}]\nprint(json.dumps({'actions':next}))"});
        crate::llm::actions::StartupExamples::new(llm, scripted, static_example)
    }
    fn group_name(&self) -> &'static str {
        "Security"
    }
}

fn check_uid(v: &Value) -> Result<()> {
    let uid = v["unique_identifier"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("unique_identifier is a string"))?;
    ensure!(
        !uid.is_empty()
            && uid.chars().count() <= crate::server::kmip::MAX_UID_CHARS
            && !crate::utils::sanitize::has_controls(uid),
        "unique_identifier is 1 to {} printable characters",
        crate::server::kmip::MAX_UID_CHARS
    );
    Ok(())
}

fn check_names(v: &Value, key: &str, table: &[(u32, &'static str)]) -> Result<()> {
    if let Some(list) = v.get(key).filter(|x| !x.is_null()) {
        let list = list
            .as_array()
            .ok_or_else(|| anyhow::anyhow!("{key} is an array of names"))?;
        ensure!(list.len() <= 16, "{key} lists at most 16 names");
        for item in list {
            let name = item.as_str().unwrap_or_default();
            ensure!(
                wire::code_of(table, name).is_some(),
                "{key}: {name:?} is not one of {}",
                table.iter().map(|(_, n)| *n).collect::<Vec<_>>().join(", ")
            );
        }
    }
    Ok(())
}

fn check_name(v: &Value, key: &str, table: &[(u32, &'static str)]) -> Result<()> {
    if let Some(x) = v.get(key).filter(|x| !x.is_null()) {
        let name = x.as_str().unwrap_or_default();
        ensure!(
            wire::code_of(table, name).is_some(),
            "{key}: {name:?} is not one of {}",
            table.iter().map(|(_, n)| *n).collect::<Vec<_>>().join(", ")
        );
    }
    Ok(())
}

fn check_text(v: &Value, key: &str) -> Result<()> {
    if let Some(x) = v.get(key).filter(|x| !x.is_null()) {
        let s = x
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("{key} is a string"))?;
        ensure!(
            !s.is_empty() && s.chars().count() <= 256 && !crate::utils::sanitize::has_controls(s),
            "{key} is 1 to 256 printable characters"
        );
    }
    Ok(())
}

fn check_count(v: &Value, key: &str, range: std::ops::RangeInclusive<u64>) -> Result<()> {
    if let Some(x) = v.get(key).filter(|x| !x.is_null()) {
        let n = x
            .as_u64()
            .ok_or_else(|| anyhow::anyhow!("{key} is a whole number"))?;
        ensure!(
            range.contains(&n),
            "{key} is {} to {}",
            range.start(),
            range.end()
        );
    }
    Ok(())
}

impl Client for KmipClientProtocol {
    fn connect(
        &self,
        ctx: ConnectContext,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<std::net::SocketAddr>> + Send>>
    {
        Box::pin(super::connect(ctx))
    }
    fn execute_action(&self, v: Value) -> Result<ClientActionResult> {
        ensure!(
            crate::utils::json_budget::within_budget(&v, 16 * 1024, 100, 3),
            "action exceeds the KMIP bounds"
        );
        match v["type"].as_str() {
            Some("kmip_discover_versions") => {
                if let Some(list) = v.get("versions").filter(|x| !x.is_null()) {
                    let list = list
                        .as_array()
                        .ok_or_else(|| anyhow::anyhow!("versions is an array such as [\"2.0\"]"))?;
                    ensure!(list.len() <= 16, "versions lists at most 16");
                    for x in list {
                        ensure!(
                            x.as_str().and_then(Version::parse).is_some(),
                            "versions holds strings such as \"1.4\""
                        );
                    }
                }
            }
            Some("kmip_query") => check_names(&v, "functions", wire::QUERY_FUNCTIONS)?,
            Some("kmip_create") => {
                check_name(&v, "algorithm", wire::ALGORITHMS)?;
                check_count(&v, "length", 8..=8192)?;
                check_text(&v, "name")?;
                check_names(&v, "usage_mask", wire::USAGES)?;
            }
            Some("kmip_get") | Some("kmip_destroy") => check_uid(&v)?,
            Some("kmip_locate") => {
                check_text(&v, "name")?;
                check_name(&v, "object_type", wire::OBJECT_TYPES)?;
                check_name(&v, "algorithm", wire::ALGORITHMS)?;
                check_count(&v, "maximum_items", 1..=1000)?;
            }
            Some("disconnect") => return Ok(ClientActionResult::Disconnect),
            _ => bail!("Unknown KMIP client action"),
        }
        Ok(ClientActionResult::Custom {
            name: v["type"].as_str().unwrap_or_default().into(),
            data: v,
        })
    }
}

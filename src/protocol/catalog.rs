//! The protocol catalogue: every protocol in both registries as one JSON document.
//!
//! `netget --dump-protocol-catalog <DIR>` writes `<DIR>/catalog.json`, and `site/build_catalog.py`
//! turns that file into netget.net's protocol pages. The JSON is the whole interface between the
//! two: the page generator reads no Rust, and nothing here knows about HTML.
//!
//! The document describes the binary that wrote it. A protocol the build does not compile (a
//! platform gate, or a system-library feature that is off) is still listed, from
//! `ALL_KNOWN_PROTOCOLS` / `ALL_KNOWN_CLIENT_PROTOCOLS`, with `"compiled": false` and what a
//! build needs to include it — so the catalogue names every protocol whichever build wrote it,
//! and says which ones it could not describe.
//!
//! One entry per protocol, holding its server and its client where each exists. The two
//! registries name some protocols differently ("DoH" and "DNS-over-HTTPS"), so the join is
//! [`crate::protocol::dual::client_protocol_for_server`], the same one the dashboard uses to
//! offer "open a client against this server".
//!
//! Each compiled role carries a **quick start**: the `--server` / `--client` command line and
//! the MCP tool arguments that start it with a static rule built from the protocol's own
//! example action, so it runs with no model. `tests/protocol_catalog_test.rs` holds every one
//! of them to the protocol's own handler validation and starts a sample for real.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{json, Map, Value};

use crate::llm::actions::protocol_trait::Protocol;
use crate::llm::actions::{ActionDefinition, Parameter, ParameterDefinition};
use crate::protocol::docs::{example_fallback_actions, fresh_state, Role};
use crate::protocol::metadata::{
    BatchingMode, FailureMode, PrivilegeRequirement, PrivilegeSeverity, ProtocolMetadataV2,
};
use crate::protocol::EventType;
use crate::state::app_state::AppState;

/// Bumped when a field a consumer reads changes meaning or goes away. Adding a field does not
/// bump it.
pub const CATALOG_SCHEMA_VERSION: u32 = 2;

/// The file [`write_catalog`] writes inside the directory it is given.
pub const CATALOG_FILE_NAME: &str = "catalog.json";

/// What a quick start adds to a well-known port below 1024, so the command runs without root:
/// DNS's 53 becomes 8053, HTTP's 80 becomes 8080.
pub const UNPRIVILEGED_PORT_OFFSET: u16 = 8000;

/// Build the catalogue for this binary.
pub fn build_catalog() -> Value {
    let state = fresh_state();
    let server_registry = crate::protocol::server_registry::registry();
    let client_registry = &crate::protocol::CLIENT_REGISTRY;

    // Every server and client name NetGet has, compiled into this build or not, keyed by the
    // name as the registries compare names.
    let mut servers: BTreeMap<String, Side<dyn crate::llm::actions::Server>> = BTreeMap::new();
    for (name, protocol) in server_registry.all_protocols() {
        servers.insert(
            crate::protocol::name_match::normalize(&name),
            Side {
                name,
                requires: None,
                protocol: Some(protocol),
            },
        );
    }
    let server_rows_without_an_entry = add_known_names(
        &mut servers,
        crate::protocol::server_registry::ALL_KNOWN_PROTOCOLS,
        |name| {
            let (protocol, _) = server_registry.resolve_name(name).ok()?;
            Some(protocol.protocol_name().to_string())
        },
    );

    let mut clients: BTreeMap<String, Side<dyn crate::llm::actions::Client>> = BTreeMap::new();
    for protocol in client_registry.get_all() {
        let name = protocol.protocol_name().to_string();
        clients.insert(
            crate::protocol::name_match::normalize(&name),
            Side {
                name,
                requires: None,
                protocol: Some(protocol),
            },
        );
    }
    let client_rows_without_an_entry = add_known_names(
        &mut clients,
        crate::protocol::client_registry::ALL_KNOWN_CLIENT_PROTOCOLS,
        |name| {
            let (protocol, _) = client_registry.resolve_name(name).ok()?;
            Some(protocol.protocol_name().to_string())
        },
    );

    // Join: a server and the client that speaks to it share an entry.
    let mut paired_clients: BTreeSet<String> = BTreeSet::new();
    let mut entries: Vec<(String, Value)> = Vec::new();
    let mut slugs: BTreeSet<String> = BTreeSet::new();
    for server in servers.values() {
        let client_key = client_key_for_server(&server.name, &clients);
        let client = client_key.as_ref().and_then(|key| clients.get(key));
        if let Some(key) = &client_key {
            paired_clients.insert(key.clone());
        }
        // The server's well-known port is where a client of the same protocol connects.
        let server_port = server
            .protocol
            .as_ref()
            .and_then(|p| p.metadata().well_known_port);
        let slug = unique_slug(&server.name, &mut slugs);
        entries.push((
            slug.clone(),
            json!({
                "slug": slug,
                "name": server.name,
                "server": server_json(server, state),
                "client": client.map(|c| client_json(c, state, server_port)),
            }),
        ));
    }
    for (key, client) in &clients {
        if paired_clients.contains(key) {
            continue;
        }
        let slug = unique_slug(&client.name, &mut slugs);
        entries.push((
            slug.clone(),
            json!({
                "slug": slug,
                "name": client.name,
                "server": Value::Null,
                "client": client_json(client, state, None),
            }),
        ));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    let compiled = |sides: Vec<bool>| sides.iter().filter(|c| **c).count();
    let servers_compiled = compiled(servers.values().map(|s| s.protocol.is_some()).collect());
    let clients_compiled = compiled(clients.values().map(|c| c.protocol.is_some()).collect());

    json!({
        "schema_version": CATALOG_SCHEMA_VERSION,
        "netget_version": env!("CARGO_PKG_VERSION"),
        "build": {
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
            "system_library_features": {
                "libpcap": cfg!(feature = "libpcap"),
                "bluetooth": cfg!(feature = "bluetooth"),
                "pcsc": cfg!(feature = "pcsc"),
                "libusb": cfg!(feature = "libusb"),
                "libsmbclient": cfg!(feature = "libsmbclient"),
            },
        },
        "counts": {
            "protocols": entries.len(),
            "servers": servers.len(),
            "servers_compiled": servers_compiled,
            "clients": clients.len(),
            "clients_compiled": clients_compiled,
        },
        "known_names_without_an_entry": {
            "server": server_rows_without_an_entry,
            "client": client_rows_without_an_entry,
        },
        "protocols": entries.into_iter().map(|(_, entry)| entry).collect::<Vec<_>>(),
    })
}

/// Add the rows of an `ALL_KNOWN_*` table to `sides`: what a build needs for each protocol
/// already there, and an entry for each protocol this build does not compile.
///
/// The tables are lists of names a caller may type, not of protocols, so a row is not always
/// a protocol of its own: `Graylog` is a keyword of GELF, and `TR-069 (CWMP)` is a spelling
/// no protocol has. A row becomes a "not in this build" entry only when nothing says
/// otherwise — it does not name a compiled protocol (`resolves`, the exact-name lookup the
/// CLI and MCP use), this build does not already meet its requirement (a protocol whose
/// requirement is met would be registered), and no other absent row is the same name spelled
/// differently. The rows left out are returned, with the reason, so `site/build_catalog.py
/// --check` can tell them from a protocol the catalogue is missing.
fn add_known_names<P: ?Sized>(
    sides: &mut BTreeMap<String, Side<P>>,
    table: &[(&'static str, &'static str)],
    resolves: impl Fn(&str) -> Option<String>,
) -> Vec<Value> {
    let mut without_an_entry = Vec::new();
    for &(name, requires) in table {
        let key = crate::protocol::name_match::normalize(name);
        if let Some(side) = sides.get_mut(&key) {
            if side.requires.is_none() {
                side.requires = Some(requires);
            }
            continue;
        }
        if let Some(canonical) = resolves(name) {
            without_an_entry.push(json!({"name": name, "alias_of": canonical}));
            continue;
        }
        if build_meets(requires) == Some(true) {
            without_an_entry.push(json!({"name": name, "alias_of": Value::Null}));
            continue;
        }
        let same_name = sides.values().find(|side| {
            side.protocol.is_none()
                && alphanumeric_lowercase(&side.name) == alphanumeric_lowercase(name)
        });
        if let Some(side) = same_name {
            without_an_entry.push(json!({"name": name, "alias_of": side.name}));
            continue;
        }
        sides.insert(
            key,
            Side {
                name: name.to_string(),
                requires: Some(requires),
                protocol: None,
            },
        );
    }
    without_an_entry
}

/// Whether this build meets a requirement as the `ALL_KNOWN_*` tables word them. `None` for
/// wording this does not recognise, which is treated as not met: an unrecognised requirement
/// lists the protocol as absent rather than dropping it.
fn build_meets(requires: &str) -> Option<bool> {
    if requires.starts_with("nothing") || requires.starts_with("a native build") {
        // This module is not compiled for the browser, so every build that runs it is native.
        return Some(true);
    }
    if requires.starts_with("a Unix build") {
        return Some(cfg!(unix));
    }
    if requires.starts_with("a Linux build") {
        return Some(cfg!(target_os = "linux"));
    }
    let feature = requires.strip_prefix("the `")?.split('`').next()?;
    let enabled = match feature {
        "libpcap" => cfg!(feature = "libpcap"),
        "bluetooth" => cfg!(feature = "bluetooth"),
        "pcsc" => cfg!(feature = "pcsc"),
        "libusb" => cfg!(feature = "libusb"),
        "libsmbclient" => cfg!(feature = "libsmbclient"),
        _ => return None,
    };
    Some(cfg!(unix) && enabled)
}

/// Write the catalogue to `<dir>/catalog.json`, creating `dir`, and return the file's path.
pub fn write_catalog(dir: &std::path::Path) -> anyhow::Result<std::path::PathBuf> {
    use anyhow::Context;

    std::fs::create_dir_all(dir)
        .with_context(|| format!("cannot create the catalogue directory {}", dir.display()))?;
    let path = dir.join(CATALOG_FILE_NAME);
    let mut text = serde_json::to_string_pretty(&build_catalog())?;
    text.push('\n');
    // Written beside the target and renamed, so a reader never sees half a catalogue.
    let partial = dir.join(format!("{CATALOG_FILE_NAME}.partial"));
    std::fs::write(&partial, text)
        .with_context(|| format!("cannot write {}", partial.display()))?;
    std::fs::rename(&partial, &path)
        .with_context(|| format!("cannot move the catalogue to {}", path.display()))?;
    Ok(path)
}

/// One role of one protocol: its name, what a build needs to include it, and the
/// implementation when this build has it.
struct Side<P: ?Sized> {
    name: String,
    requires: Option<&'static str>,
    protocol: Option<std::sync::Arc<P>>,
}

/// The key in `clients` of the client that pairs with `server_name`: the dual-protocol join
/// where the client tables know the name, the same normalised equality otherwise (a client
/// registered without a row in `ALL_KNOWN_CLIENT_PROTOCOLS` still pairs).
fn client_key_for_server<P: ?Sized>(
    server_name: &str,
    clients: &BTreeMap<String, Side<P>>,
) -> Option<String> {
    if let Some(client) = crate::protocol::dual::client_protocol_for_server(server_name) {
        let key = crate::protocol::name_match::normalize(client);
        if clients.contains_key(&key) {
            return Some(key);
        }
    }
    let wanted = alphanumeric_lowercase(server_name);
    clients
        .iter()
        .find(|(_, client)| alphanumeric_lowercase(&client.name) == wanted)
        .map(|(key, _)| key.clone())
}

fn alphanumeric_lowercase(name: &str) -> String {
    name.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect::<String>()
        .to_ascii_lowercase()
}

/// A URL- and file-name-safe identifier for a protocol name: lowercase ASCII letters and
/// digits, every other run of characters one `-`. `"Bluetooth (BLE)"` is `bluetooth-ble`.
pub fn slug(name: &str) -> String {
    let mut out = String::new();
    for c in name.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else if !out.is_empty() && !out.ends_with('-') {
            out.push('-');
        }
    }
    let trimmed = out.trim_end_matches('-');
    if trimmed.is_empty() {
        "protocol".to_string()
    } else {
        trimmed.to_string()
    }
}

/// [`slug`], made unique among `taken` by a numeric suffix.
fn unique_slug(name: &str, taken: &mut BTreeSet<String>) -> String {
    let base = slug(name);
    let mut candidate = base.clone();
    let mut n = 2;
    while !taken.insert(candidate.clone()) {
        candidate = format!("{base}-{n}");
        n += 1;
    }
    candidate
}

fn server_json(side: &Side<dyn crate::llm::actions::Server>, state: &AppState) -> Value {
    let Some(protocol) = &side.protocol else {
        return not_compiled_json(&side.name, side.requires);
    };
    let mut entry = role_json(protocol.as_ref(), Role::Server, side.requires, state);
    let metadata = protocol.metadata();
    let object = entry.as_object_mut().expect("role_json returns an object");
    object.insert(
        "failure_mode".to_string(),
        json!({
            "mode": match metadata.failure_mode {
                FailureMode::Answers => "answers",
                FailureMode::DeliberatelySilent => "deliberately_silent",
            },
            "description": crate::protocol::docs::failure_mode_text(metadata.failure_mode),
        }),
    );
    object.insert("connectionless".to_string(), json!(metadata.connectionless));
    object.insert("request_only".to_string(), json!(metadata.request_only));
    object.insert(
        "max_inbound_bytes".to_string(),
        json!(metadata.max_inbound_bytes),
    );
    let binding = protocol.default_binding();
    let interface = binding.as_ref().and_then(|b| b.interface.clone());
    object.insert(
        "binding".to_string(),
        json!({
            "kind": if interface.is_some() { "interface" } else { "port" },
            "interface": interface,
            "host": binding
                .as_ref()
                .and_then(|b| b.host.clone())
                .unwrap_or_else(|| crate::protocol::default_port::DEFAULT_HOST.to_string()),
        }),
    );
    let quick_start = server_quick_start(protocol.as_ref(), interface.is_some());
    object.insert("quick_start".to_string(), quick_start);
    entry
}

fn client_json(
    side: &Side<dyn crate::llm::actions::Client>,
    state: &AppState,
    server_port: Option<u16>,
) -> Value {
    let Some(protocol) = &side.protocol else {
        return not_compiled_json(&side.name, side.requires);
    };
    let mut entry = role_json(protocol.as_ref(), Role::Client, side.requires, state);
    let quick_start = client_quick_start(protocol.as_ref(), state, server_port);
    entry
        .as_object_mut()
        .expect("role_json returns an object")
        .insert("quick_start".to_string(), quick_start);
    entry
}

fn not_compiled_json(name: &str, requires: Option<&'static str>) -> Value {
    json!({
        "name": name,
        "compiled": false,
        "requires": requires,
    })
}

/// Everything the two roles have in common.
fn role_json<P: Protocol + ?Sized>(
    protocol: &P,
    role: Role,
    requires: Option<&'static str>,
    state: &AppState,
) -> Value {
    let metadata = protocol.metadata();
    let keywords = protocol.keywords();
    let alias_notes: Map<String, Value> = keywords
        .iter()
        .filter_map(|alias| {
            protocol
                .alias_note(alias)
                .map(|note| (alias.to_string(), json!(note)))
        })
        .collect();

    let sync_actions = protocol.get_sync_actions();
    let async_actions = protocol.get_async_actions(state);
    let events = protocol.get_event_types();

    json!({
        "name": protocol.protocol_name(),
        "compiled": true,
        "requires": requires,
        "aliases": keywords,
        "alias_notes": alias_notes,
        "stack": protocol.stack_name(),
        "transport_families": transport_families(protocol.stack_name()),
        "group": protocol.group_name(),
        "description": protocol.description(),
        "example_prompt": protocol.example_prompt(),
        "source_module": source_module(protocol.implementation_type_name()),
        "maturity": {
            "state": metadata.state.as_str(),
            "implementation": metadata.implementation,
            "llm_control": metadata.llm_control,
            "e2e_testing": metadata.e2e_testing,
            "notes": metadata.notes,
        },
        "well_known_port": metadata.well_known_port.map(|port| json!({
            "port": port,
            "transport": metadata.well_known_transport.as_str(),
        })),
        "privilege": privilege_json(&metadata.privilege_requirement),
        "history": {
            "entries": metadata.history.entries(),
            "description": metadata.history.describe(),
        },
        "batching": {
            "mode": match metadata.batching {
                BatchingMode::Unsupported => "unsupported",
                BatchingMode::Off => "off",
                BatchingMode::On => "on",
            },
            "description": metadata.batching.describe(),
        },
        "search_terms": metadata.search_terms,
        "startup_parameters": protocol
            .get_startup_parameters()
            .iter()
            .map(startup_parameter_json)
            .collect::<Vec<_>>(),
        "events": events
            .iter()
            .map(|event| event_json(protocol, state, event, role, &sync_actions))
            .collect::<Vec<_>>(),
        "actions": actions_json(&sync_actions, &async_actions, &events),
    })
}

fn privilege_json(requirement: &PrivilegeRequirement) -> Value {
    let (kind, detail) = match requirement {
        PrivilegeRequirement::None => ("none", Value::Null),
        PrivilegeRequirement::PrivilegedPort(port) => ("privileged_port", json!(port)),
        PrivilegeRequirement::RawSockets => ("raw_sockets", Value::Null),
        PrivilegeRequirement::PacketCapture => ("packet_capture", Value::Null),
        PrivilegeRequirement::DeviceAccess(class) => ("device_access", json!(class.as_str())),
        PrivilegeRequirement::Root => ("root", Value::Null),
    };
    json!({
        "kind": kind,
        "detail": detail,
        "severity": match requirement.severity() {
            PrivilegeSeverity::None => "none",
            PrivilegeSeverity::Elevated => "elevated",
            PrivilegeSeverity::Root => "root",
        },
        "description": requirement.description(),
    })
}

fn parameter_json(parameter: &Parameter) -> Value {
    json!({
        "name": parameter.name,
        "type": parameter.type_hint,
        "description": parameter.description,
        "required": parameter.required,
    })
}

fn startup_parameter_json(parameter: &ParameterDefinition) -> Value {
    let mut entry = json!({
        "name": parameter.name,
        "type": parameter.type_hint,
        "description": parameter.description,
        "required": parameter.required,
        "example": parameter.example,
    });
    // Absent, not null, where the protocol declares none: a default of JSON `null` and "no
    // default" are different statements.
    if let Some(default) = &parameter.default {
        entry["default"] = default.clone();
    }
    entry
}

fn event_json<P: Protocol + ?Sized>(
    protocol: &P,
    state: &AppState,
    event: &EventType,
    role: Role,
    sync_actions: &[ActionDefinition],
) -> Value {
    let fallback = example_fallback_actions(protocol, state, event, role);
    // What may answer the event: its own actions, and for a server event that attached none
    // without saying so, the protocol's response actions (`call_llm` repairs it that way). A
    // client offers every action it has on every event; `answered_by_any_action` says so
    // rather than repeating the whole list on each one.
    let mut answers: Vec<&str> = event.actions.iter().map(|a| a.name.as_str()).collect();
    if role == Role::Server && event.has_no_usable_actions() {
        answers = sync_actions.iter().map(|a| a.name.as_str()).collect();
    }
    json!({
        "id": event.id,
        "description": event.description,
        "fields": event.parameters.iter().map(parameter_json).collect::<Vec<_>>(),
        "actions": answers,
        "answered_by_any_action": role == Role::Client,
        "example_answer": example_actions(event, &fallback),
        "alternative_examples": event
            .alternative_examples
            .iter()
            .filter_map(as_action_list)
            .collect::<Vec<_>>(),
        "raised_on_every_connection": event.on_every_connection,
        "decision_only": event.decision_only,
    })
}

/// Every action the protocol declares anywhere, once: its response actions, the ones an
/// event attaches beyond those, and the ones the instance takes on its own initiative.
fn actions_json(
    sync_actions: &[ActionDefinition],
    async_actions: &[ActionDefinition],
    events: &[EventType],
) -> Vec<Value> {
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut out = Vec::new();
    let event_actions = events.iter().flat_map(|event| event.actions.iter());
    let ordered = sync_actions
        .iter()
        .map(|a| (a, "response"))
        .chain(event_actions.map(|a| (a, "response")))
        .chain(async_actions.iter().map(|a| (a, "instance")));
    for (action, kind) in ordered {
        if !seen.insert(action.name.as_str()) {
            continue;
        }
        let offered_by: Vec<&str> = events
            .iter()
            .filter(|event| event.actions.iter().any(|a| a.name == action.name))
            .map(|event| event.id.as_str())
            .collect();
        out.push(json!({
            "name": action.name,
            "kind": kind,
            "description": action.description,
            "parameters": action.parameters.iter().map(parameter_json).collect::<Vec<_>>(),
            "example": action.example,
            "events": offered_by,
        }));
    }
    out
}

/// The transports a stack name rides on, for filtering: the lowest of `tcp` / `udp` / `sctp`
/// it names (both for `TCP|UDP`), plus `quic` and `http` where it names them. A stack with no
/// transport is `ip` (raw IP), `link` (Ethernet and below IP), `usb`, `bluetooth`, or `other`
/// (pipes, terminals, files).
pub fn transport_families(stack: &str) -> Vec<&'static str> {
    let layers: Vec<Vec<String>> = stack
        .split('>')
        .map(|layer| {
            layer
                .split(|c: char| !c.is_ascii_alphanumeric())
                .filter(|word| !word.is_empty())
                .map(|word| word.to_ascii_uppercase())
                .collect()
        })
        .collect();
    let has = |name: &str| layers.iter().any(|words| words.iter().any(|w| w == name));

    let mut families: Vec<&'static str> = Vec::new();
    if let Some(layer) = layers.iter().find(|words| {
        words
            .iter()
            .any(|w| matches!(w.as_str(), "TCP" | "UDP" | "SCTP"))
    }) {
        for (word, family) in [("TCP", "tcp"), ("UDP", "udp"), ("SCTP", "sctp")] {
            if layer.iter().any(|w| w == word) {
                families.push(family);
            }
        }
    }
    if has("QUIC") {
        families.push("quic");
    }
    if layers
        .iter()
        .any(|words| words.iter().any(|w| w.starts_with("HTTP")))
    {
        families.push("http");
    }
    if families.is_empty() {
        let family = if ["IP", "IPV6", "ICMP", "ICMPV6"].iter().any(|n| has(*n)) {
            "ip"
        } else if ["ETH", "LLC", "ARP"].iter().any(|n| has(*n)) {
            "link"
        } else if has("USB") {
            "usb"
        } else if has("BLE") || has("BLUETOOTH") {
            "bluetooth"
        } else {
            "other"
        };
        families.push(family);
    }
    families
}

/// The module that declares a protocol's type, without the crate name or the type:
/// `netget::server::redis::actions::RedisProtocol` is `server::redis::actions`. It is what
/// the page generator turns into the link to the protocol's `AGENTS.md`.
fn source_module(type_name: &str) -> String {
    let path = type_name.split('<').next().unwrap_or(type_name);
    let mut segments: Vec<&str> = path.split("::").collect();
    segments.pop();
    if segments.len() > 1 {
        segments.remove(0);
    }
    segments.join("::")
}

/// Suffixes of event ids that announce a connection's lifecycle rather than something the peer
/// asked. A quick start answers the first event that is not one of these.
const LIFECYCLE_EVENT_SUFFIXES: &[&str] = &[
    "_connected",
    "_opened",
    "_closed",
    "_disconnected",
    "_established",
    "_error",
    "_timeout",
];

fn is_lifecycle_event(event: &EventType) -> bool {
    event.on_every_connection
        || LIFECYCLE_EVENT_SUFFIXES
            .iter()
            .any(|suffix| event.id.ends_with(suffix))
}

/// Whether `value` is one action object: a JSON object whose `type` names an action, the
/// `placeholder` stand-in excepted.
fn is_action(value: &Value) -> bool {
    value
        .get("type")
        .and_then(Value::as_str)
        .is_some_and(|name| name != "placeholder")
}

/// A declared example as the list of actions it stands for: one action is a list of one, an
/// array of actions is the list. `None` for anything else.
fn as_action_list(example: &Value) -> Option<Vec<Value>> {
    match example {
        Value::Array(actions) if !actions.is_empty() && actions.iter().all(is_action) => {
            Some(actions.clone())
        }
        single if is_action(single) => Some(vec![single.clone()]),
        _ => None,
    }
}

/// The actions an event's example answers it with, as a list.
///
/// A protocol may declare its example as one action or as an array of them (IMAP's SELECT is
/// answered with an untagged `EXISTS` and then the tagged `OK`), and a few declare `{}`, which
/// is no action at all. The page shows `{"actions": <this list>}`, so a declared array is used as
/// it stands rather than wrapped in a second array, and an example that is not an action is
/// derived the way a placeholder is (`EventType::effective_response_example_from`) instead of
/// being printed.
fn example_actions(event: &EventType, offered: &[ActionDefinition]) -> Vec<Value> {
    if let Some(actions) = as_action_list(&event.response_example) {
        return actions;
    }
    let mut derived = event.clone();
    derived.response_example = json!({"type": "placeholder", "event_id": event.id});
    vec![derived.effective_response_example_from(offered)]
}

/// `example` with each per-request field the event carries replaced by a reference to it.
///
/// An example answers one request: `"query_id": 12345`. As a static rule it answers every
/// request, and a DNS client discards an answer whose id is not its own. The fields that
/// identify one request are [`crate::llm::answer_reuse::PER_REQUEST_FIELDS`], the same list
/// `export_rules` echoes through `{{event.…}}`; one is replaced only where the event declares
/// a field of that name, because a reference to a field the event does not carry is an error
/// when the rule runs.
fn echo_per_request_fields(example: &Value, event: &EventType) -> Value {
    let mut action = example.clone();
    if let Some(object) = action.as_object_mut() {
        for (key, value) in object.iter_mut() {
            if crate::llm::answer_reuse::is_per_request_field(key)
                && event.parameters.iter().any(|p| &p.name == key)
            {
                *value = json!(format!("{{{{event.{key}}}}}"));
            }
        }
    }
    action
}

fn static_rule(pattern: &str, actions: Vec<Value>) -> Value {
    json!({
        "event_pattern": pattern,
        "handler": {"type": "static", "actions": actions},
    })
}

/// The rules as the JSON a command line carries: one rule to a line, so a reader can see where
/// each begins. It is ordinary JSON, and the line breaks sit inside the shell's single quotes.
fn rules_text(handlers: &[Value]) -> String {
    let mut out = String::from("[\n");
    for (i, rule) in handlers.iter().enumerate() {
        out.push_str("  ");
        out.push_str(&rule.to_string());
        if i + 1 < handlers.len() {
            out.push(',');
        }
        out.push('\n');
    }
    out.push(']');
    out
}

/// The name to give `--server` / `--client` and the MCP tools: the canonical name in lower
/// case with spaces as `-` where that still names this protocol, the canonical name otherwise.
fn cli_name(canonical: &str, resolves: impl Fn(&str) -> bool) -> String {
    let friendly = canonical.to_lowercase().replace(' ', "-");
    if resolves(&friendly) {
        friendly
    } else {
        canonical.to_string()
    }
}

/// The values of the startup parameters a start cannot omit, from each one's own example.
fn required_startup_params(parameters: &[ParameterDefinition]) -> Option<Value> {
    let required: Map<String, Value> = parameters
        .iter()
        .filter(|p| p.required)
        .map(|p| (p.name.clone(), p.example.clone()))
        .collect();
    (!required.is_empty()).then_some(Value::Object(required))
}

/// A server's quick start: answer its first request event with that event's own example, and
/// everything else with nothing, so the server starts and answers with no model.
fn server_quick_start(protocol: &dyn crate::llm::actions::Server, interface_bound: bool) -> Value {
    let metadata = protocol.metadata();
    let events = protocol.get_event_types();
    let sync_actions = protocol.get_sync_actions();
    let sync_names: BTreeSet<&str> = sync_actions.iter().map(|a| a.name.as_str()).collect();

    // An event qualifies when its example is an action a static rule on it may name: the
    // protocol's response actions and the event's own (`events::handler`'s catalogue).
    let answerable: Vec<(&EventType, Vec<Value>)> = events
        .iter()
        .filter_map(|event| {
            let fallback = if event.has_no_usable_actions() {
                sync_actions.clone()
            } else {
                Vec::new()
            };
            let actions = example_actions(event, &fallback);
            let mut allowed = sync_names.clone();
            allowed.extend(event.actions.iter().map(|a| a.name.as_str()));
            let every_one_allowed = actions.iter().all(|action| {
                action
                    .get("type")
                    .and_then(Value::as_str)
                    .is_some_and(|name| allowed.contains(name))
            });
            every_one_allowed.then_some((event, actions))
        })
        .collect();
    let chosen = answerable
        .iter()
        .find(|(event, _)| !is_lifecycle_event(event))
        .or_else(|| answerable.first());

    let mut handlers = Vec::new();
    let mut answered_event = Value::Null;
    match chosen {
        Some((event, actions)) => {
            handlers.push(static_rule(
                &event.id,
                actions
                    .iter()
                    .map(|action| echo_per_request_fields(action, event))
                    .collect(),
            ));
            handlers.push(static_rule("*", Vec::new()));
            answered_event = json!(event.id);
        }
        None => {
            // No event to hang an example on: every event is answered with nothing, which
            // still starts the server without a model.
            handlers.push(static_rule("*", Vec::new()));
        }
    }

    let registry = crate::protocol::server_registry::registry();
    let canonical = protocol.protocol_name();
    let name = cli_name(canonical, |candidate| {
        registry
            .resolve_name(candidate)
            .map(|(p, _)| p.protocol_name() == canonical)
            .unwrap_or(false)
    });

    let (port, port_note) = if interface_bound {
        (None, "bound to a network interface, not a port".to_string())
    } else {
        match metadata.well_known_port {
            Some(port) if port >= 1024 => (Some(port), format!("the well-known port {port}")),
            Some(port) => {
                let shifted = port.saturating_add(UNPRIVILEGED_PORT_OFFSET);
                (
                    Some(shifted),
                    format!(
                        "the well-known port is {port}, which needs root; {shifted} runs \
                         without it"
                    ),
                )
            }
            None => (
                Some(0),
                "no well-known port: 0 asks the OS for a free one, and NetGet prints the \
                 port it bound"
                    .to_string(),
            ),
        }
    };

    let startup_params = required_startup_params(&protocol.get_startup_parameters());
    let handlers_text = rules_text(&handlers);

    let mut argv = vec!["netget".to_string(), "--server".to_string(), name.clone()];
    let mut mcp = Map::new();
    mcp.insert("protocol".to_string(), json!(name));
    if let Some(port) = port {
        argv.extend(["--port".to_string(), port.to_string()]);
        mcp.insert("port".to_string(), json!(port));
    }
    if let Some(params) = &startup_params {
        argv.extend(["--server-params".to_string(), params.to_string()]);
        mcp.insert("startup_params".to_string(), params.clone());
    }
    argv.extend(["--server-handlers".to_string(), handlers_text]);
    mcp.insert("event_handlers".to_string(), Value::Array(handlers.clone()));

    json!({
        "protocol": name,
        "port": port,
        "port_note": port_note,
        "answered_event": answered_event,
        "startup_params": startup_params,
        "handlers": handlers,
        "argv": argv,
        "shell": shell_line(&argv),
        "mcp": {"tool": "start_server", "arguments": mcp},
    })
}

/// A client's quick start: on its connect event, send its first action's own example, and
/// answer everything else with nothing. `null` for a client with no connect event or no
/// action to send — nothing built from its declarations would put a byte on the wire.
fn client_quick_start(
    protocol: &dyn crate::llm::actions::Client,
    state: &AppState,
    server_port: Option<u16>,
) -> Value {
    let events = protocol.get_event_types();
    let Some(connect_event) = events.iter().find(|e| e.id.ends_with("_connected")) else {
        return Value::Null;
    };
    // A client's static rule may name any action it declares (`client_llm_action_set`).
    let actions = crate::llm::actions::client_trait::client_llm_action_set(protocol, state, None);
    let Some(opening) = actions.iter().find(|action| {
        !EventType::is_placeholder(&action.example)
            && action.example.get("type").and_then(Value::as_str) == Some(action.name.as_str())
            && !CLIENT_NON_OPENING_ACTIONS.contains(&action.name.as_str())
    }) else {
        return Value::Null;
    };

    let handlers = vec![
        static_rule(
            &connect_event.id,
            vec![echo_per_request_fields(&opening.example, connect_event)],
        ),
        static_rule("*", Vec::new()),
    ];

    let registry = &crate::protocol::CLIENT_REGISTRY;
    let canonical = protocol.protocol_name();
    let name = cli_name(canonical, |candidate| {
        registry
            .resolve_name(candidate)
            .map(|(p, _)| p.protocol_name() == canonical)
            .unwrap_or(false)
    });

    // Where a server of this protocol listens: the client's own declaration, else its
    // server's. `PORT` stands in where neither names one.
    let port = protocol.metadata().well_known_port.or(server_port);
    let remote_addr = match port {
        Some(port) => format!("127.0.0.1:{port}"),
        None => "127.0.0.1:PORT".to_string(),
    };

    let startup_params = required_startup_params(&protocol.get_startup_parameters());
    let handlers_text = rules_text(&handlers);

    let mut argv = vec![
        "netget".to_string(),
        "--client".to_string(),
        name.clone(),
        "--connect".to_string(),
        remote_addr.clone(),
    ];
    let mut mcp = Map::new();
    mcp.insert("protocol".to_string(), json!(name));
    mcp.insert("remote_addr".to_string(), json!(remote_addr));
    if let Some(params) = &startup_params {
        argv.extend(["--client-params".to_string(), params.to_string()]);
        mcp.insert("startup_params".to_string(), params.clone());
    }
    argv.extend(["--client-handlers".to_string(), handlers_text]);
    mcp.insert("event_handlers".to_string(), Value::Array(handlers.clone()));

    json!({
        "protocol": name,
        "remote_addr": remote_addr,
        "remote_port_known": port.is_some(),
        "answered_event": connect_event.id,
        "startup_params": startup_params,
        "handlers": handlers,
        "argv": argv,
        "shell": shell_line(&argv),
        "mcp": {"tool": "start_client", "arguments": mcp},
    })
}

/// Actions every client declares that open nothing: a quick start that began by hanging up or
/// waiting would show a client doing nothing.
const CLIENT_NON_OPENING_ACTIONS: &[&str] = &[
    "disconnect",
    "close_connection",
    "close",
    "wait_for_more",
    "reconnect",
];

/// `argv` as one POSIX shell command line. An argument made only of characters the shell
/// reads literally is written bare; anything else goes in single quotes, where the only
/// character needing care is the single quote itself (`'\''`).
pub fn shell_line(argv: &[String]) -> String {
    argv.iter()
        .map(|arg| shell_word(arg))
        .collect::<Vec<_>>()
        .join(" ")
}

fn shell_word(arg: &str) -> String {
    let bare = !arg.is_empty()
        && arg
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "_-./:=@%+,".contains(c));
    if bare {
        arg.to_string()
    } else {
        format!("'{}'", arg.replace('\'', "'\\''"))
    }
}

/// The metadata fields the catalogue reads, named so a new field is a decision here: a field
/// added to [`ProtocolMetadataV2`] fails to compile until it is listed, and whoever lists it
/// decides whether the pages should show it.
#[allow(dead_code)]
fn every_metadata_field_is_considered(metadata: &ProtocolMetadataV2) {
    let ProtocolMetadataV2 {
        state: _,
        privilege_requirement: _,
        implementation: _,
        llm_control: _,
        e2e_testing: _,
        notes: _,
        connectionless: _,
        failure_mode: _,
        max_inbound_bytes: _,
        well_known_port: _,
        well_known_transport: _,
        request_only: _,
        history: _,
        batching: _,
        search_terms: _,
        // Not shown: whether a rule's transport faults can act on the server is a testing
        // detail, said by `get_protocol_docs` where rules are written.
        transport_faults: _,
        // Not shown yet: the command is a template for a running server's bound address
        // (`protocol::connect_hint`); a page would have to render it for the default port.
        connect_hint: _,
    } = metadata;
}

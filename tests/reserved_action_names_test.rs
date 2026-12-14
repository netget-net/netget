//! No protocol action may be named after a tool or a common action.
//!
//! The shared answer path decides what an item is by its `type` before any protocol sees it:
//! `ActionResponse::from_str` moves every item whose name is in `TOOL_ACTION_NAMES` under
//! `tools` and runs it as that tool, and `ConversationHandler` validates every item with a
//! common action's name as that `CommonAction`. A protocol action with one of those names is
//! therefore never delivered to the protocol. The CouchDB client's `list_databases`,
//! `create_database` and `delete_database`, the SMB client's `read_file` and the Ollama
//! client's `list_models` were all shaped like that: advertised to the model, answered by it,
//! and run as NetGet's own SQLite tool, file reader or model lister (or rejected as malformed
//! common actions) instead of reaching the peer.
//!
//! Without the renames (`couchdb_list_databases`, `smb_read_file`, `ollama_list_models`, …)
//! the two registry sweeps below fail and name each of those actions.

use std::collections::BTreeSet;

use netget::events::handler::common_action_names;
use netget::llm::action_helper::CLIENT_COMMON_ACTION_NAMES;
use netget::llm::actions::protocol_trait::Protocol;
use netget::llm::actions::TOOL_ACTION_NAMES;
use netget::protocol::client_registry::CLIENT_REGISTRY;
use netget::protocol::server_registry::registry;
use netget::state::app_state::AppState;

/// The SQLite facility's names. `create_database` and `delete_database` are listed by
/// `common_action_names()` only when the `sqlite` feature is compiled (the `ratchets` binary
/// builds without it), but `ConversationHandler` claims them as common actions in every build,
/// so they are reserved whatever the features.
const SQLITE_NAMES: &[&str] = &[
    "create_database",
    "delete_database",
    "execute_sql",
    "list_databases",
];

/// Protocol actions that are the common action itself, re-offered on purpose, as
/// `(protocol_name(), action)`. The shared path runs them as the common action, which is what
/// the protocol means.
///
/// DataLink's capture event answers with its own actions, so `notify_operator` is not offered
/// beside them (`network_event_common_actions_for`); capture is passive and a note to the
/// operator is its answer, so DataLink declares it, and its `execute_action` only acknowledges
/// what the shared executor already printed.
const REOFFERED_COMMON_ACTIONS: &[(&str, &str)] = &[("DataLink", "notify_operator")];

/// Every name the shared answer path takes for itself.
fn reserved_names() -> BTreeSet<&'static str> {
    TOOL_ACTION_NAMES
        .iter()
        .chain(common_action_names())
        .chain(CLIENT_COMMON_ACTION_NAMES)
        .chain(SQLITE_NAMES)
        .copied()
        .collect()
}

/// Every action name a protocol declares: async, sync and on any of its event types.
fn declared_action_names(protocol: &dyn Protocol, state: &AppState) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for action in protocol.get_async_actions(state) {
        names.insert(action.name);
    }
    for action in protocol.get_sync_actions() {
        names.insert(action.name);
    }
    for event_type in protocol.get_event_types() {
        for action in event_type.actions {
            names.insert(action.name);
        }
    }
    names
}

/// The declared names that are reserved, each as `[<side> <protocol>] <name>`.
fn collisions(
    side: &str,
    protocol: &str,
    declared: &BTreeSet<String>,
    reserved: &BTreeSet<&'static str>,
) -> Vec<String> {
    declared
        .iter()
        .filter(|name| reserved.contains(name.as_str()))
        .filter(|name| !REOFFERED_COMMON_ACTIONS.contains(&(protocol, name.as_str())))
        .map(|name| format!("[{side} {protocol}] {name}"))
        .collect()
}

/// Every [`REOFFERED_COMMON_ACTIONS`] entry still names an action its protocol declares, so a
/// stale entry cannot quietly exempt a later collision. DataLink needs libpcap; a build without
/// it registers no DataLink and has nothing to check.
#[test]
fn every_reoffered_common_action_is_still_declared() {
    let state = AppState::new();
    for (protocol, action) in REOFFERED_COMMON_ACTIONS {
        let Some((_, server)) = registry()
            .all_protocols()
            .into_iter()
            .find(|(_, p)| p.protocol_name() == *protocol)
        else {
            continue;
        };
        let declared = declared_action_names(server.as_ref() as &dyn Protocol, &state);
        assert!(
            declared.contains(*action),
            "{protocol} no longer declares {action}; drop it from REOFFERED_COMMON_ACTIONS"
        );
    }
}

fn assert_no_collisions(findings: &[String], inspected: usize) {
    assert!(inspected > 0, "the sweep inspected no protocol");
    assert!(
        findings.is_empty(),
        "{} protocol action(s) share a name with a tool or a common action. The shared \
         parser runs an answer by that name as the tool or common action, so the protocol \
         never receives it. Rename the action (prefix it with the protocol, as \
         `couchdb_list_databases` and `smb_read_file` are):\n{}",
        findings.len(),
        findings.join("\n")
    );
}

#[test]
fn no_server_action_is_named_after_a_tool_or_a_common_action() {
    let state = AppState::new();
    let reserved = reserved_names();
    let mut findings = Vec::new();
    let all = registry().all_protocols();
    for (_, server) in &all {
        let protocol = server.as_ref() as &dyn Protocol;
        let declared = declared_action_names(protocol, &state);
        findings.extend(collisions(
            "server",
            protocol.protocol_name(),
            &declared,
            &reserved,
        ));
    }
    assert_no_collisions(&findings, all.len());
}

#[test]
fn no_client_action_is_named_after_a_tool_or_a_common_action() {
    let state = AppState::new();
    let reserved = reserved_names();
    let mut findings = Vec::new();
    let all = CLIENT_REGISTRY.get_all();
    for client in &all {
        let protocol = client.as_ref() as &dyn Protocol;
        let declared = declared_action_names(protocol, &state);
        findings.extend(collisions(
            "client",
            protocol.protocol_name(),
            &declared,
            &reserved,
        ));
    }
    assert_no_collisions(&findings, all.len());
}

/// The check itself, on the names that were defects: each reserved one is reported and the
/// prefixed rename is not.
#[test]
fn the_names_that_were_defects_are_reported() {
    let reserved = reserved_names();
    let declared: BTreeSet<String> = [
        "list_databases",
        "create_database",
        "delete_database",
        "read_file",
        "list_models",
        "couchdb_list_databases",
        "smb_read_file",
        "ollama_list_models",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    let found = collisions("client", "Stub", &declared, &reserved);
    assert_eq!(
        found,
        [
            "[client Stub] create_database",
            "[client Stub] delete_database",
            "[client Stub] list_databases",
            "[client Stub] list_models",
            "[client Stub] read_file",
        ],
    );
}

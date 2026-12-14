//! The protocol catalogue (`netget --dump-protocol-catalog`), which netget.net's protocol
//! pages are generated from.
//!
//! Nobody reads the pages before they ship — there are about three hundred — so what they say
//! has to be held here:
//!
//! - **Coverage.** Every protocol in both registries has an entry. A protocol missing from the
//!   catalogue is a protocol the website does not have.
//! - **Shape.** The page generator (`site/build_catalog.py`) is not Rust and cannot be
//!   type-checked against the dump, so the fields it reads are spelled out as a schema.
//! - **The quick start runs.** Each page offers a command to copy. Every one is held to its
//!   protocol's own handler validation in-process, and a sample is started for real: the
//!   binary, the page's own arguments, port 0. HTTP and DNS are then asked a question, DNS
//!   because its answer must echo the query's id — the one thing the quick start rewrites in
//!   the protocol's example.
//!
//! Each check is a function that returns what is wrong, and each has a test that breaks a
//! catalogue and watches the check object — a check that cannot fail holds nothing.
//!
//! Run with:
//!   ./cargo-isolated.sh test --no-default-features --features mcp-stdio,sqlite \
//!       --test cli -- protocol_catalog_test:: --test-threads=32

use crate::helpers::child_guard;

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::{TcpStream, UdpSocket};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use netget::events::handler::{EventHandler, HandlerOwner};
use netget::protocol::catalog::{
    build_catalog, shell_line, slug, transport_families, CATALOG_FILE_NAME, CATALOG_SCHEMA_VERSION,
};
use serde_json::{json, Value};

fn temp_dir(name: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .subsec_nanos();
    let dir = std::env::temp_dir().join(format!(
        "netget-catalog-{name}-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir
}

/// The catalogue, built once: building it walks every protocol's declarations.
fn catalog() -> &'static Value {
    static CATALOG: std::sync::OnceLock<Value> = std::sync::OnceLock::new();
    CATALOG.get_or_init(build_catalog)
}

fn protocols(catalog: &Value) -> &Vec<Value> {
    catalog["protocols"].as_array().expect("protocols array")
}

/// Every role entry of `role` (`"server"` / `"client"`) this build compiles.
fn compiled_roles<'a>(catalog: &'a Value, role: &str) -> Vec<&'a Value> {
    protocols(catalog)
        .iter()
        .map(|entry| &entry[role])
        .filter(|side| side["compiled"] == json!(true))
        .collect()
}

// ---------------------------------------------------------------------------
// Coverage
// ---------------------------------------------------------------------------

/// What the catalogue is missing or has too much of, against the two registries.
fn coverage_problems(catalog: &Value) -> Vec<String> {
    let mut problems = Vec::new();

    let in_catalog = |role: &str| -> Vec<String> {
        compiled_roles(catalog, role)
            .iter()
            .map(|side| side["name"].as_str().unwrap_or_default().to_string())
            .collect()
    };

    let registered_servers: BTreeSet<String> = netget::protocol::registry()
        .all_protocols()
        .into_iter()
        .map(|(name, _)| name)
        .collect();
    let catalog_servers = in_catalog("server");
    for name in &registered_servers {
        // A server has exactly one page.
        let n = catalog_servers.iter().filter(|s| *s == name).count();
        if n != 1 {
            problems.push(format!("server {name:?} has {n} catalogue entries, not 1"));
        }
    }
    for name in &catalog_servers {
        if !registered_servers.contains(name) {
            problems.push(format!("catalogue server {name:?} is not registered"));
        }
    }

    let registered_clients: BTreeSet<String> = netget::protocol::CLIENT_REGISTRY
        .list_protocols()
        .into_iter()
        .collect();
    let catalog_clients = in_catalog("client");
    for name in &registered_clients {
        // A client appears on the page of each server it pairs with (SAML's client is on both
        // the identity provider's and the service provider's), so at least once.
        if !catalog_clients.contains(name) {
            problems.push(format!("client {name:?} has no catalogue entry"));
        }
    }
    for name in &catalog_clients {
        if !registered_clients.contains(name) {
            problems.push(format!("catalogue client {name:?} is not registered"));
        }
    }

    let mut slugs = BTreeSet::new();
    let mut previous = String::new();
    for entry in protocols(catalog) {
        let slug = entry["slug"].as_str().unwrap_or_default().to_string();
        if !slugs.insert(slug.clone()) {
            problems.push(format!("slug {slug:?} names two entries"));
        }
        if slug < previous {
            problems.push(format!("entries are not sorted by slug at {slug:?}"));
        }
        previous = slug;
        if entry["server"].is_null() && entry["client"].is_null() {
            problems.push(format!("entry {:?} has neither role", entry["slug"]));
        }
    }

    let counts = &catalog["counts"];
    if counts["protocols"] != json!(protocols(catalog).len()) {
        problems.push("counts.protocols is not the number of entries".to_string());
    }
    if counts["servers_compiled"] != json!(registered_servers.len()) {
        problems.push("counts.servers_compiled is not the server registry's size".to_string());
    }
    if counts["clients_compiled"] != json!(registered_clients.len()) {
        problems.push("counts.clients_compiled is not the client registry's size".to_string());
    }
    problems
}

#[test]
fn the_catalogue_covers_every_registered_protocol_in_both_registries() {
    let catalog = catalog();
    let problems = coverage_problems(catalog);
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    assert!(
        compiled_roles(catalog, "server").len() > 200,
        "the server registry walk found only {}",
        compiled_roles(catalog, "server").len()
    );
    assert!(
        compiled_roles(catalog, "client").len() > 150,
        "the client registry walk found only {}",
        compiled_roles(catalog, "client").len()
    );
}

#[test]
fn the_coverage_check_notices_a_missing_protocol() {
    let mut broken = catalog().clone();
    let entries = broken["protocols"].as_array_mut().unwrap();
    let at = entries
        .iter()
        .position(|e| e["slug"] == json!("redis"))
        .expect("redis is in the catalogue");
    entries.remove(at);
    let problems = coverage_problems(&broken);
    assert!(
        problems
            .iter()
            .any(|p| p.contains("server \"Redis\" has 0 catalogue entries")),
        "{problems:?}"
    );
    assert!(
        problems.iter().any(|p| p.contains("counts.protocols")),
        "{problems:?}"
    );
}

// ---------------------------------------------------------------------------
// Schema
// ---------------------------------------------------------------------------

/// The type a field must have. `Nullable` wraps the ones that may also be JSON `null`.
#[derive(Clone, Copy)]
enum Kind {
    Str,
    Bool,
    Uint,
    Array,
    Object,
    /// Any JSON value: an example, whose shape is the protocol's own.
    Any,
    Nullable(&'static Kind),
}

fn kind_matches(kind: Kind, value: &Value) -> bool {
    match kind {
        Kind::Str => value.is_string(),
        Kind::Bool => value.is_boolean(),
        Kind::Uint => value.is_u64(),
        Kind::Array => value.is_array(),
        Kind::Object => value.is_object(),
        Kind::Any => true,
        Kind::Nullable(inner) => value.is_null() || kind_matches(*inner, value),
    }
}

/// Require each named field of `object`, with its type. A missing field and a `null` one are
/// different: a field must be present even where it may be `null`.
fn require(object: &Value, at: &str, fields: &[(&str, Kind)], problems: &mut Vec<String>) {
    let Some(map) = object.as_object() else {
        problems.push(format!("{at}: not an object"));
        return;
    };
    for (name, kind) in fields {
        match map.get(*name) {
            None => problems.push(format!("{at}: no `{name}`")),
            Some(value) if !kind_matches(*kind, value) => {
                problems.push(format!("{at}: `{name}` has the wrong type: {value}"))
            }
            Some(_) => {}
        }
    }
}

const PARAMETER: &[(&str, Kind)] = &[
    ("name", Kind::Str),
    ("type", Kind::Str),
    ("description", Kind::Str),
    ("required", Kind::Bool),
];

const MATURITY_STATES: &[&str] = &["Incomplete", "Experimental", "Beta", "Stable"];
const TRANSPORT_FAMILIES: &[&str] = &[
    "tcp",
    "udp",
    "sctp",
    "quic",
    "http",
    "ip",
    "link",
    "usb",
    "bluetooth",
    "other",
];

fn quick_start_schema_problems(quick: &Value, at: &str, role: &str, problems: &mut Vec<String>) {
    require(
        quick,
        at,
        &[
            ("protocol", Kind::Str),
            ("answered_event", Kind::Nullable(&Kind::Str)),
            ("startup_params", Kind::Nullable(&Kind::Object)),
            ("handlers", Kind::Array),
            ("argv", Kind::Array),
            ("shell", Kind::Str),
            ("mcp", Kind::Object),
        ],
        problems,
    );
    require(
        &quick["mcp"],
        &format!("{at}.mcp"),
        &[("tool", Kind::Str), ("arguments", Kind::Object)],
        problems,
    );
    let tool = if role == "server" {
        require(
            quick,
            at,
            &[
                ("port", Kind::Nullable(&Kind::Uint)),
                ("port_note", Kind::Str),
            ],
            problems,
        );
        "start_server"
    } else {
        require(
            quick,
            at,
            &[
                ("remote_addr", Kind::Str),
                ("remote_port_known", Kind::Bool),
            ],
            problems,
        );
        "start_client"
    };
    if quick["mcp"]["tool"] != json!(tool) {
        problems.push(format!("{at}.mcp.tool is not {tool}"));
    }
}

fn role_schema_problems(side: &Value, at: &str, role: &str, problems: &mut Vec<String>) {
    require(
        side,
        at,
        &[
            ("name", Kind::Str),
            ("compiled", Kind::Bool),
            ("requires", Kind::Nullable(&Kind::Str)),
        ],
        problems,
    );
    if side["compiled"] != json!(true) {
        // A protocol this build does not have must at least say what a build needs.
        if !side["requires"].is_string() {
            problems.push(format!("{at}: not compiled and no `requires`"));
        }
        return;
    }

    require(
        side,
        at,
        &[
            ("aliases", Kind::Array),
            ("alias_notes", Kind::Object),
            ("stack", Kind::Str),
            ("transport_families", Kind::Array),
            ("group", Kind::Str),
            ("description", Kind::Str),
            ("example_prompt", Kind::Str),
            ("source_module", Kind::Str),
            ("maturity", Kind::Object),
            ("well_known_port", Kind::Nullable(&Kind::Object)),
            ("privilege", Kind::Object),
            ("history", Kind::Object),
            ("batching", Kind::Object),
            ("startup_parameters", Kind::Array),
            ("events", Kind::Array),
            ("actions", Kind::Array),
            ("quick_start", Kind::Nullable(&Kind::Object)),
        ],
        problems,
    );

    require(
        &side["maturity"],
        &format!("{at}.maturity"),
        &[
            ("state", Kind::Str),
            ("implementation", Kind::Str),
            ("llm_control", Kind::Str),
            ("e2e_testing", Kind::Str),
            ("notes", Kind::Nullable(&Kind::Str)),
        ],
        problems,
    );
    if !MATURITY_STATES.contains(&side["maturity"]["state"].as_str().unwrap_or_default()) {
        problems.push(format!(
            "{at}.maturity.state is not a maturity: {}",
            side["maturity"]["state"]
        ));
    }

    let families = side["transport_families"].as_array();
    if families.map(|f| f.is_empty()).unwrap_or(true) {
        problems.push(format!("{at}: no transport family"));
    }
    for family in families.into_iter().flatten() {
        if !TRANSPORT_FAMILIES.contains(&family.as_str().unwrap_or_default()) {
            problems.push(format!("{at}: unknown transport family {family}"));
        }
    }

    // The page links to the protocol's AGENTS.md through this.
    let module = side["source_module"].as_str().unwrap_or_default();
    if !module.starts_with(&format!("{role}::")) {
        problems.push(format!(
            "{at}.source_module {module:?} is not under {role}::"
        ));
    }

    if !side["well_known_port"].is_null() {
        require(
            &side["well_known_port"],
            &format!("{at}.well_known_port"),
            &[("port", Kind::Uint), ("transport", Kind::Str)],
            problems,
        );
    }
    require(
        &side["privilege"],
        &format!("{at}.privilege"),
        &[
            ("kind", Kind::Str),
            ("severity", Kind::Str),
            ("description", Kind::Str),
        ],
        problems,
    );
    require(
        &side["history"],
        &format!("{at}.history"),
        &[("entries", Kind::Uint), ("description", Kind::Str)],
        problems,
    );
    require(
        &side["batching"],
        &format!("{at}.batching"),
        &[("mode", Kind::Str), ("description", Kind::Str)],
        problems,
    );

    for (i, parameter) in side["startup_parameters"]
        .as_array()
        .into_iter()
        .flatten()
        .enumerate()
    {
        let at = format!("{at}.startup_parameters[{i}]");
        require(parameter, &at, PARAMETER, problems);
        require(parameter, &at, &[("example", Kind::Any)], problems);
    }

    let mut action_names = BTreeSet::new();
    for (i, action) in side["actions"].as_array().into_iter().flatten().enumerate() {
        let at = format!("{at}.actions[{i}]");
        require(
            action,
            &at,
            &[
                ("name", Kind::Str),
                ("kind", Kind::Str),
                ("description", Kind::Str),
                ("parameters", Kind::Array),
                ("example", Kind::Any),
                ("events", Kind::Array),
            ],
            problems,
        );
        for (j, parameter) in action["parameters"]
            .as_array()
            .into_iter()
            .flatten()
            .enumerate()
        {
            require(
                parameter,
                &format!("{at}.parameters[{j}]"),
                PARAMETER,
                problems,
            );
        }
        if !action_names.insert(action["name"].as_str().unwrap_or_default()) {
            problems.push(format!("{at}: action {} is listed twice", action["name"]));
        }
    }

    for (i, event) in side["events"].as_array().into_iter().flatten().enumerate() {
        let at = format!("{at}.events[{i}]");
        require(
            event,
            &at,
            &[
                ("id", Kind::Str),
                ("description", Kind::Str),
                ("fields", Kind::Array),
                ("actions", Kind::Array),
                ("answered_by_any_action", Kind::Bool),
                ("example_answer", Kind::Array),
                ("alternative_examples", Kind::Array),
                ("raised_on_every_connection", Kind::Bool),
                ("decision_only", Kind::Bool),
            ],
            problems,
        );
        for (j, field) in event["fields"].as_array().into_iter().flatten().enumerate() {
            require(field, &format!("{at}.fields[{j}]"), PARAMETER, problems);
        }
        // An example answer is the list of actions the page prints as `{"actions": [...]}`:
        // never empty, never a nested array, never `{}` and never the placeholder.
        if !is_action_list(&event["example_answer"]) {
            problems.push(format!("{at}.example_answer is not a list of actions"));
        }
        for (j, alternative) in event["alternative_examples"]
            .as_array()
            .into_iter()
            .flatten()
            .enumerate()
        {
            if !is_action_list(alternative) {
                problems.push(format!(
                    "{at}.alternative_examples[{j}] is not a list of actions"
                ));
            }
        }
        // Every action an event names is one the page documents.
        for name in event["actions"].as_array().into_iter().flatten() {
            if !action_names.contains(name.as_str().unwrap_or_default()) {
                problems.push(format!("{at}: action {name} is not in the role's actions"));
            }
        }
    }

    if role == "server" {
        require(
            side,
            at,
            &[
                ("failure_mode", Kind::Object),
                ("connectionless", Kind::Bool),
                ("request_only", Kind::Nullable(&Kind::Str)),
                ("max_inbound_bytes", Kind::Nullable(&Kind::Uint)),
                ("binding", Kind::Object),
            ],
            problems,
        );
        if side["quick_start"].is_null() {
            problems.push(format!("{at}: a compiled server has no quick start"));
        }
    }
    if !side["quick_start"].is_null() {
        quick_start_schema_problems(
            &side["quick_start"],
            &format!("{at}.quick_start"),
            role,
            problems,
        );
    }
}

/// Whether `value` is a non-empty array of action objects, each naming an action other than
/// the `placeholder` stand-in.
fn is_action_list(value: &Value) -> bool {
    value.as_array().is_some_and(|actions| {
        !actions.is_empty()
            && actions.iter().all(|action| {
                action["type"]
                    .as_str()
                    .is_some_and(|name| name != "placeholder")
            })
    })
}

/// Everything about `catalog`'s shape that `site/build_catalog.py` relies on and is not there.
fn schema_problems(catalog: &Value) -> Vec<String> {
    let mut problems = Vec::new();
    require(
        catalog,
        "catalog",
        &[
            ("schema_version", Kind::Uint),
            ("netget_version", Kind::Str),
            ("build", Kind::Object),
            ("counts", Kind::Object),
            ("known_names_without_an_entry", Kind::Object),
            ("protocols", Kind::Array),
        ],
        &mut problems,
    );
    require(
        &catalog["known_names_without_an_entry"],
        "catalog.known_names_without_an_entry",
        &[("server", Kind::Array), ("client", Kind::Array)],
        &mut problems,
    );
    if catalog["schema_version"] != json!(CATALOG_SCHEMA_VERSION) {
        problems.push("catalog.schema_version is not the current one".to_string());
    }
    require(
        &catalog["build"],
        "catalog.build",
        &[
            ("os", Kind::Str),
            ("arch", Kind::Str),
            ("system_library_features", Kind::Object),
        ],
        &mut problems,
    );
    require(
        &catalog["counts"],
        "catalog.counts",
        &[
            ("protocols", Kind::Uint),
            ("servers", Kind::Uint),
            ("servers_compiled", Kind::Uint),
            ("clients", Kind::Uint),
            ("clients_compiled", Kind::Uint),
        ],
        &mut problems,
    );
    for entry in catalog["protocols"].as_array().into_iter().flatten() {
        let slug = entry["slug"].as_str().unwrap_or("?").to_string();
        require(
            entry,
            &slug,
            &[
                ("slug", Kind::Str),
                ("name", Kind::Str),
                ("server", Kind::Nullable(&Kind::Object)),
                ("client", Kind::Nullable(&Kind::Object)),
            ],
            &mut problems,
        );
        // A slug is a file name and a URL: lowercase letters, digits and single dashes.
        let well_formed = !slug.is_empty()
            && !slug.starts_with('-')
            && !slug.ends_with('-')
            && !slug.contains("--")
            && slug
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
        if !well_formed {
            problems.push(format!("{slug:?} is not a usable page name"));
        }
        for role in ["server", "client"] {
            if !entry[role].is_null() {
                role_schema_problems(&entry[role], &format!("{slug}.{role}"), role, &mut problems);
            }
        }
    }
    problems
}

#[test]
fn the_catalogue_matches_its_schema() {
    let problems = schema_problems(catalog());
    assert!(
        problems.is_empty(),
        "{} problems:\n{}",
        problems.len(),
        problems
            .iter()
            .take(40)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
}

#[test]
fn the_schema_check_notices_a_missing_field_a_wrong_type_and_a_placeholder() {
    let index = protocols(catalog())
        .iter()
        .position(|e| e["slug"] == json!("http"))
        .expect("http is in the catalogue");

    let mut missing = catalog().clone();
    missing["protocols"][index]["server"]["maturity"]
        .as_object_mut()
        .unwrap()
        .remove("e2e_testing");
    let problems = schema_problems(&missing);
    assert!(
        problems
            .iter()
            .any(|p| p == "http.server.maturity: no `e2e_testing`"),
        "{problems:?}"
    );

    let mut wrong_type = catalog().clone();
    wrong_type["protocols"][index]["server"]["startup_parameters"] = json!("none");
    let problems = schema_problems(&wrong_type);
    assert!(
        problems
            .iter()
            .any(|p| p.starts_with("http.server: `startup_parameters` has the wrong type")),
        "{problems:?}"
    );

    let mut placeholder = catalog().clone();
    placeholder["protocols"][index]["server"]["events"][0]["example_answer"] =
        json!([{"type": "placeholder", "event_id": "http_request"}]);
    let problems = schema_problems(&placeholder);
    assert!(
        problems
            .iter()
            .any(|p| p == "http.server.events[0].example_answer is not a list of actions"),
        "{problems:?}"
    );

    // The other shapes that are not a list of actions: an empty object, an array wrapped in a
    // second array (what wrapping a declared array of actions produces), and nothing at all.
    // `event_example_actions_test` keeps the first two out of the declarations.
    for (broken, why) in [
        (json!([{}]), "empty object"),
        (json!([[{"type": "send_http_response"}]]), "nested array"),
        (json!([]), "empty list"),
        (
            json!({"type": "send_http_response"}),
            "one action, not a list",
        ),
    ] {
        let mut catalog = catalog().clone();
        catalog["protocols"][index]["server"]["events"][0]["example_answer"] = broken;
        let problems = schema_problems(&catalog);
        assert!(
            problems
                .iter()
                .any(|p| p.starts_with("http.server.events[0]")
                    && (p.ends_with("is not a list of actions") || p.contains("wrong type"))),
            "{why}: {problems:?}"
        );
    }
}

#[test]
fn each_example_answer_is_the_events_one_declared_action() {
    let event = |slug: &str, role: &str, id: &str| -> Value {
        protocols(catalog())
            .iter()
            .find(|e| e["slug"] == json!(slug))
            .unwrap_or_else(|| panic!("{slug} is in the catalogue"))[role]["events"]
            .as_array()
            .expect("events")
            .iter()
            .find(|e| e["id"] == json!(id))
            .unwrap_or_else(|| panic!("{slug} {role} raises {id}"))
            .clone()
    };
    let types = |list: &Value| -> Vec<String> {
        list.as_array()
            .expect("a list")
            .iter()
            .map(|a| a["type"].as_str().expect("an action").to_string())
            .collect()
    };
    // IMAP's imap_command declares one action, and one action as its alternative: each is a
    // list of one.
    let imap = event("imap", "server", "imap_command");
    assert_eq!(
        types(&imap["example_answer"]),
        ["send_imap_fetch"],
        "{imap}"
    );
    assert_eq!(
        types(&imap["alternative_examples"][0]),
        ["send_imap_response"],
        "{imap}"
    );
    // The ident client's connect event declares the query it opens with.
    let ident = event("ident", "client", "ident_connected");
    assert_eq!(
        types(&ident["example_answer"]),
        ["send_ident_query"],
        "{ident}"
    );
}

// ---------------------------------------------------------------------------
// The quick start
// ---------------------------------------------------------------------------

/// Split a POSIX shell command line made of bare words and single-quoted words (with `'\''`
/// for a quote inside one) — exactly what the catalogue writes — back into its arguments.
fn shell_split(line: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut in_word = false;
    let mut quoted = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if quoted {
            if c == '\'' {
                quoted = false;
            } else {
                word.push(c);
            }
        } else if c == '\'' {
            quoted = true;
            in_word = true;
        } else if c == '\\' {
            if let Some(next) = chars.next() {
                word.push(next);
                in_word = true;
            }
        } else if c == ' ' {
            if in_word {
                words.push(std::mem::take(&mut word));
                in_word = false;
            }
        } else {
            word.push(c);
            in_word = true;
        }
    }
    assert!(!quoted, "unterminated quote in {line:?}");
    if in_word {
        words.push(word);
    }
    words
}

/// What is wrong with one role's quick start, checked without starting anything.
fn quick_start_problems(side: &Value, role: &str) -> Vec<String> {
    let mut problems = Vec::new();
    let canonical = side["name"].as_str().unwrap_or_default();
    let quick = &side["quick_start"];
    let name = quick["protocol"].as_str().unwrap_or_default();
    let argv: Vec<String> = quick["argv"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|a| a.as_str().unwrap_or_default().to_string())
        .collect();
    let handlers = quick["handlers"].as_array().cloned().unwrap_or_default();

    // The name the command gives is this protocol's, as `--server` / `--client` resolve it.
    let resolved = if role == "server" {
        netget::protocol::registry()
            .resolve_name(name)
            .map(|(p, _)| p.protocol_name().to_string())
            .map_err(|e| e.to_string())
    } else {
        netget::protocol::CLIENT_REGISTRY
            .resolve_name(name)
            .map(|(p, _)| p.protocol_name().to_string())
            .map_err(|e| e.to_string())
    };
    if resolved.as_deref() != Ok(canonical) {
        problems.push(format!(
            "{name:?} resolves to {resolved:?}, not {canonical:?}"
        ));
    }

    // The rules pass the validation a start applies, and leave nothing for a model.
    let owner = if role == "server" {
        HandlerOwner::Server(canonical)
    } else {
        HandlerOwner::Client(canonical)
    };
    match EventHandler::parse_event_handlers_for(handlers.clone(), owner) {
        Err(e) => problems.push(format!("the rules are refused: {e:#}")),
        Ok(config) => {
            if config.may_reach_model() {
                problems.push("an event can still reach the model".to_string());
            }
        }
    }

    // The command line, the argument list and the MCP arguments say the same thing.
    let flag = format!("--{role}");
    if argv.first().map(String::as_str) != Some("netget")
        || argv.get(1) != Some(&flag)
        || argv.get(2).map(String::as_str) != Some(name)
    {
        problems.push(format!(
            "argv does not begin `netget {flag} {name}`: {argv:?}"
        ));
    }
    if shell_split(quick["shell"].as_str().unwrap_or_default()) != argv {
        problems.push("the shell line does not split back into argv".to_string());
    }
    let handlers_flag = format!("--{role}-handlers");
    let on_command_line = argv
        .iter()
        .position(|a| *a == handlers_flag)
        .and_then(|i| argv.get(i + 1))
        .and_then(|text| serde_json::from_str::<Value>(text).ok());
    if on_command_line != Some(Value::Array(handlers.clone())) {
        problems.push(format!("{handlers_flag} does not carry the rules"));
    }
    let mcp = &quick["mcp"]["arguments"];
    if mcp["event_handlers"] != Value::Array(handlers) || mcp["protocol"] != json!(name) {
        problems.push("the MCP arguments differ from the command line".to_string());
    }
    problems
}

#[test]
fn every_quick_start_passes_its_protocols_own_validation() {
    let mut problems = Vec::new();
    let mut checked = 0;
    for role in ["server", "client"] {
        for side in compiled_roles(catalog(), role) {
            if side["quick_start"].is_null() {
                continue;
            }
            checked += 1;
            for problem in quick_start_problems(side, role) {
                problems.push(format!("{role} {}: {problem}", side["name"]));
            }
        }
    }
    assert!(checked > 200, "only {checked} quick starts were checked");
    assert!(
        problems.is_empty(),
        "{} problems:\n{}",
        problems.len(),
        problems
            .iter()
            .take(40)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
}

/// The compiled server entry for `slug`.
fn server_entry(slug: &str) -> Value {
    protocols(catalog())
        .iter()
        .find(|e| e["slug"] == json!(slug))
        .unwrap_or_else(|| panic!("{slug} is in the catalogue"))["server"]
        .clone()
}

#[test]
fn the_quick_start_check_notices_an_action_the_protocol_cannot_execute() {
    let mut side = server_entry("http");
    side["quick_start"]["handlers"][0]["handler"]["actions"][0]["type"] =
        json!("send_dns_a_response");
    let problems = quick_start_problems(&side, "server");
    assert!(
        problems.iter().any(|p| p.contains("the rules are refused")),
        "{problems:?}"
    );

    // Without the closing `*` rule an event nobody answered would go to the model, and the
    // command would need one.
    let mut side = server_entry("http");
    side["quick_start"]["handlers"]
        .as_array_mut()
        .unwrap()
        .pop();
    let problems = quick_start_problems(&side, "server");
    assert!(
        problems
            .iter()
            .any(|p| p == "an event can still reach the model"),
        "{problems:?}"
    );
}

#[test]
fn a_per_request_id_in_an_example_becomes_a_reference_to_the_events_own() {
    // DNS's example answers query 12345. As a rule it has to answer whichever query arrives.
    let quick = &server_entry("dns")["quick_start"];
    assert_eq!(quick["answered_event"], json!("dns_query"));
    assert_eq!(
        quick["handlers"][0]["handler"]["actions"][0]["query_id"],
        json!("{{event.query_id}}"),
        "{quick}"
    );
    // A privileged well-known port is moved to one that needs no root, and the page says so.
    assert_eq!(quick["port"], json!(8053));
    assert!(quick["port_note"].as_str().unwrap().contains("53"));
    // Redis's is above 1023 and is used as it is.
    assert_eq!(server_entry("redis")["quick_start"]["port"], json!(6379));
}

/// A NetGet started from a page's quick start, killed when the test is done with it.
struct Running {
    child: Child,
    dir: PathBuf,
    port: u16,
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// The page's own argument list, with the port made 0 so tests do not fight over one, and no
/// model backend reachable: the quick start's claim is that it needs none.
fn test_arguments(quick: &Value) -> Vec<String> {
    let mut args: Vec<String> = quick["argv"]
        .as_array()
        .expect("argv")
        .iter()
        .skip(1)
        .map(|a| a.as_str().unwrap().to_string())
        .collect();
    let port = args
        .iter()
        .position(|a| a == "--port")
        .expect("a port-bound server's quick start names its port");
    args[port + 1] = "0".to_string();
    args
}

/// Start `arguments` and wait for the readiness report, or return why the process gave up.
fn start(name: &str, arguments: &[String]) -> Result<Running, String> {
    let dir = temp_dir(name);
    let ready = dir.join("ready.json");
    let mut child = Command::new(env!("CARGO_BIN_EXE_netget"))
        .args(arguments)
        .args([
            "--host",
            "127.0.0.1",
            "--ollama-url",
            "http://127.0.0.1:1",
            "--log-level",
            "error",
            "--run-for",
            "90",
            "--ready-file",
        ])
        .arg(&ready)
        .current_dir(&dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn netget");
    child_guard::tie_child(child.id());

    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if let Ok(text) = std::fs::read_to_string(&ready) {
            let report: Value = serde_json::from_str(&text).expect("ready report");
            let port = report["servers"][0]["port"].as_u64().expect("bound port") as u16;
            return Ok(Running { child, dir, port });
        }
        if let Some(status) = child.try_wait().expect("try_wait") {
            let mut stderr = String::new();
            if let Some(mut e) = child.stderr.take() {
                let _ = e.read_to_string(&mut stderr);
            }
            let _ = std::fs::remove_dir_all(&dir);
            return Err(format!(
                "netget exited ({status}) before it was ready: {stderr}"
            ));
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            let _ = std::fs::remove_dir_all(&dir);
            return Err("no --ready-file within 60s".to_string());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn start_quick_start(slug: &str) -> Running {
    let quick = server_entry(slug)["quick_start"].clone();
    start(slug, &test_arguments(&quick)).unwrap_or_else(|e| panic!("{slug}: {e}"))
}

#[test]
fn the_tcp_quick_start_starts() {
    let running = start_quick_start("tcp");
    TcpStream::connect(("127.0.0.1", running.port)).expect("the tcp server accepts");
}

#[test]
fn the_telnet_quick_start_starts() {
    let running = start_quick_start("telnet");
    TcpStream::connect(("127.0.0.1", running.port)).expect("the telnet server accepts");
}

#[test]
fn the_redis_quick_start_starts() {
    let running = start_quick_start("redis");
    TcpStream::connect(("127.0.0.1", running.port)).expect("the redis server accepts");
}

#[test]
fn the_http_quick_start_answers_a_request_with_its_example() {
    let quick = server_entry("http")["quick_start"].clone();
    let example = &quick["handlers"][0]["handler"]["actions"][0];
    assert_eq!(example["type"], json!("send_http_response"), "{quick}");
    let status = example["status"]
        .as_u64()
        .expect("the example has a status");

    let running = start_quick_start("http");
    let mut peer = TcpStream::connect(("127.0.0.1", running.port)).expect("connect");
    peer.set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    peer.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut response = String::new();
    let _ = peer.read_to_string(&mut response);
    assert!(
        response.starts_with(&format!("HTTP/1.1 {status}")),
        "the static rule answered with the example's status {status}: {response:?}"
    );
}

#[test]
fn the_dns_quick_start_answers_each_query_under_its_own_id() {
    let running = start_quick_start("dns");
    let socket = UdpSocket::bind("127.0.0.1:0").expect("bind");
    socket
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    // Two queries with different ids: a rule that kept the example's id would answer neither.
    for id in [0xBEEFu16, 0x1234] {
        let mut query = Vec::new();
        query.extend_from_slice(&id.to_be_bytes());
        query.extend_from_slice(&[0x01, 0x00]); // a standard query, recursion desired
        query.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]); // one question
        query.extend_from_slice(b"\x07example\x03com\x00");
        query.extend_from_slice(&[0, 1, 0, 1]); // A, IN
        socket
            .send_to(&query, ("127.0.0.1", running.port))
            .expect("send");
        let mut reply = [0u8; 512];
        let (n, _) = socket.recv_from(&mut reply).expect("a reply");
        assert!(n >= 12, "a DNS header: {:?}", &reply[..n]);
        assert_eq!(
            u16::from_be_bytes([reply[0], reply[1]]),
            id,
            "the reply carries the query's id"
        );
        assert_eq!(reply[2] & 0x80, 0x80, "it is a response");
        assert_eq!(reply[3] & 0x0F, 0, "RCODE is NOERROR");
        assert!(
            u16::from_be_bytes([reply[6], reply[7]]) >= 1,
            "it carries the example's answer"
        );
    }
}

#[test]
fn a_quick_start_naming_an_action_the_protocol_lacks_does_not_start() {
    // The control for the tests above: the same start, with the rule broken, is refused.
    let mut quick = server_entry("http")["quick_start"].clone();
    quick["handlers"][0]["handler"]["actions"][0]["type"] = json!("send_dns_a_response");
    let handlers = quick["handlers"].to_string();
    let mut arguments = test_arguments(&quick);
    let at = arguments
        .iter()
        .position(|a| a == "--server-handlers")
        .unwrap();
    arguments[at + 1] = handlers;
    let error = match start("refused", &arguments) {
        Ok(_) => panic!("a server with a rule it cannot execute started"),
        Err(e) => e,
    };
    assert!(error.contains("send_dns_a_response"), "{error}");
}

// ---------------------------------------------------------------------------
// Names, families and the command line
// ---------------------------------------------------------------------------

#[test]
fn a_stack_name_gives_the_transports_the_index_filters_by() {
    for (stack, families) in [
        ("ETH>IP>TCP", vec!["tcp"]),
        ("ETH>IP>TCP>HTTP>A2A", vec!["tcp", "http"]),
        ("ETH>IP>TCP>TLS>HTTPS>OpenAI", vec!["tcp", "http"]),
        ("ETH>IP>TCP>HTTP/2>gRPC", vec!["tcp", "http"]),
        ("ETH>IP>UDP>QUIC>HTTP3", vec!["udp", "quic", "http"]),
        ("ETH>IP>UDP>DTLS>SCTP>DataChannel", vec!["udp"]),
        ("ETH>IP>SCTP>M3UA", vec!["sctp"]),
        ("ETH>IP>TCP|UDP>ONC-RPC>NIS", vec!["tcp", "udp"]),
        ("ETH>IP(89)>OSPF", vec!["ip"]),
        ("IPv6>ICMPv6>NDP", vec!["ip"]),
        ("TUN/TAP>IP", vec!["ip"]),
        ("ETH>ARP", vec!["link"]),
        ("ETH(802.3)>LLC/SNAP>CDP", vec!["link"]),
        ("USB>HID>Keyboard", vec!["usb"]),
        ("BLUETOOTH_BLE_BATTERY", vec!["bluetooth"]),
        ("BLE>GATT", vec!["bluetooth"]),
        ("UNIX Socket > SSH Agent", vec!["other"]),
    ] {
        assert_eq!(transport_families(stack), families, "{stack}");
    }
}

#[test]
fn a_protocol_name_becomes_a_page_name() {
    assert_eq!(slug("Redis"), "redis");
    assert_eq!(slug("Bluetooth (BLE)"), "bluetooth-ble");
    assert_eq!(slug("Cap'n Proto RPC"), "cap-n-proto-rpc");
    assert_eq!(slug("KNX/IP"), "knx-ip");
    assert_eq!(slug("--"), "protocol");
}

#[test]
fn a_command_line_survives_the_shell() {
    let argv: Vec<String> = [
        "netget",
        "--server-handlers",
        "[\n  {\"body\":\"it's here\"}\n]",
        "",
        "plain-word_1.2:3",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let line = shell_line(&argv);
    assert!(line.starts_with("netget --server-handlers '["), "{line}");
    assert_eq!(shell_split(&line), argv, "{line}");
}

// ---------------------------------------------------------------------------
// The flag
// ---------------------------------------------------------------------------

#[test]
fn the_flag_writes_the_catalogue_as_valid_json_and_exits() {
    let dir = temp_dir("dump");
    let target = dir.join("out");
    let output = Command::new(env!("CARGO_BIN_EXE_netget"))
        .arg("--dump-protocol-catalog")
        .arg(&target)
        .current_dir(&dir)
        .stdin(Stdio::null())
        .output()
        .expect("run netget");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let path = target.join(CATALOG_FILE_NAME);
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        path.to_string_lossy(),
        "the flag prints the file it wrote"
    );
    let text = std::fs::read_to_string(&path).expect("the catalogue file");
    let _ = std::fs::remove_dir_all(&dir);
    let written: Value = serde_json::from_str(&text).expect("valid JSON");

    let problems = schema_problems(&written);
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    let problems = coverage_problems(&written);
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    // The same protocols as the in-process build: the binary and this test are one build.
    let slugs = |c: &Value| -> Vec<String> {
        protocols(c)
            .iter()
            .map(|e| e["slug"].as_str().unwrap().to_string())
            .collect()
    };
    assert_eq!(slugs(&written), slugs(catalog()));
    assert_eq!(written["counts"], catalog()["counts"]);
}

#[test]
fn the_flag_stays_out_of_help() {
    use clap::CommandFactory;
    let help = netget::cli::Args::command().render_long_help().to_string();
    assert!(!help.contains("--dump-protocol-catalog"), "{help}");
}

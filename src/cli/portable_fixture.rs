//! Versioned static fixture documents shared by the CLI and browser.

use anyhow::{ensure, Context, Result};
use serde_json::Value;

use crate::events::{handler::HandlerOwner, EventHandler};
use crate::protocol::{server_registry, StartupParams};

use super::management::ServerForm;

const VERSION: u64 = 1;
const VERSION_KEY: &str = "fixture_version";

pub(crate) fn is_document(document: &Value) -> bool {
    document.get(VERSION_KEY).is_some()
}

/// Validate a portable fixture and prepare its server without starting anything.
pub fn server_form(document: &Value) -> Result<ServerForm> {
    ensure!(
        crate::utils::json_budget::within_budget(document, 16 * 1024 * 1024, 65_536, 64),
        "Portable fixture exceeds the JSON size, node or depth budget"
    );
    fields(document, "fixture document", &[VERSION_KEY, "actions"])?;
    ensure!(
        document[VERSION_KEY].as_u64() == Some(VERSION),
        "Unsupported fixture_version. This runtime accepts fixture_version {VERSION}"
    );
    let actions = document["actions"]
        .as_array()
        .context("Portable fixture requires an actions array")?;
    let [action] = actions.as_slice() else {
        anyhow::bail!("Portable fixture v{VERSION} requires exactly one open_server action");
    };
    ensure!(
        action["type"].as_str() == Some("open_server"),
        "Unsupported fixture action. Portable fixture v{VERSION} accepts open_server only"
    );
    fields(
        action,
        "fixture open_server action",
        &[
            "type",
            "protocol",
            "host",
            "port",
            "instruction",
            "startup_params",
            "event_handlers",
        ],
    )?;
    let mut form: ServerForm =
        serde_json::from_value(action.clone()).context("Invalid fixture open_server action")?;
    ensure!(
        form.host.as_deref().is_none_or(|host| host == "127.0.0.1"),
        "Unsupported fixture host. Portable fixtures bind to 127.0.0.1"
    );
    ensure!(
        form.port.is_none_or(|port| port == 0 || port >= 1024),
        "Unsupported fixture port. Use 0 or an unprivileged port (1024–65535)"
    );
    ensure!(
        form.instruction.as_deref().is_none_or(str::is_empty),
        "Unsupported fixture instruction. Portable fixtures use static handlers"
    );

    let (protocol, _) = server_registry::registry()
        .resolve_name(&form.protocol)
        .context("Unsupported fixture protocol")?;
    let allowed_startup = protocol
        .portable_fixture_startup_parameters()
        .with_context(|| {
            format!(
                "{} does not support portable fixtures",
                protocol.protocol_name()
            )
        })?;
    if let Some(params) = &form.startup_params {
        let all = protocol.get_startup_parameters();
        StartupParams::new_validated(params.clone(), all)?;
        let params = params
            .as_object()
            .context("startup_params must be a JSON object")?;
        if let Some(key) = params
            .keys()
            .find(|key| !allowed_startup.contains(&key.as_str()))
        {
            anyhow::bail!("Unsupported fixture startup parameter '{key}'");
        }
    }
    let handlers = form
        .event_handlers
        .as_ref()
        .context("Portable fixture requires static event_handlers")?;
    validate_handlers(handlers, protocol.as_ref())?;

    form.protocol = protocol.protocol_name().to_owned();
    form.host = Some("127.0.0.1".into());
    form.port = Some(form.port.unwrap_or(0));
    form.instruction = Some(String::new());
    Ok(form)
}

pub(crate) fn actions_for_load(document: &Value) -> Result<Option<Vec<Value>>> {
    if !is_document(document) {
        return Ok(None);
    }
    let mut action = serde_json::to_value(server_form(document)?)?;
    action["type"] = Value::String("open_server".into());
    Ok(Some(vec![action]))
}

fn fields(value: &Value, label: &str, allowed: &[&str]) -> Result<()> {
    let object = value
        .as_object()
        .with_context(|| format!("{label} must be an object"))?;
    if let Some(key) = object.keys().find(|key| !allowed.contains(&key.as_str())) {
        anyhow::bail!(
            "Unsupported field '{key}' in {label}. Accepted fields: {}",
            allowed.join(", ")
        );
    }
    Ok(())
}

fn validate_handlers(handlers: &[Value], protocol: &dyn crate::llm::actions::Server) -> Result<()> {
    let events = protocol.get_event_types();
    let responses = protocol.get_sync_actions();
    let mut defaults = Vec::new();
    for rule in handlers {
        fields(
            rule,
            "fixture event handler",
            &["event_pattern", "match", "handler"],
        )?;
        let pattern = rule["event_pattern"]
            .as_str()
            .context("Fixture handler requires an event_pattern string")?;
        ensure!(
            pattern == "*" || events.iter().any(|event| event.id == pattern),
            "Unknown fixture event_pattern '{pattern}'"
        );
        match rule.get("match") {
            None => defaults.push(pattern),
            Some(conditions) => {
                let conditions = conditions
                    .as_object()
                    .context("Fixture handler match must be an object")?;
                if conditions.is_empty() {
                    defaults.push(pattern);
                }
                for key in conditions.keys() {
                    let (field, nested) = key
                        .split_once('.')
                        .map_or((key.as_str(), false), |(root, _)| (root, true));
                    ensure!(
                        events
                            .iter()
                            .filter(|event| pattern == "*" || event.id == pattern)
                            .flat_map(|event| &event.parameters)
                            .any(|parameter| parameter.name == field
                                && (!nested
                                    || matches!(parameter.type_hint.as_str(), "object" | "array"))),
                        "Unknown fixture event match field '{key}' for '{pattern}'"
                    );
                }
            }
        }
        let handler = &rule["handler"];
        ensure!(
            handler["type"].as_str() == Some("static"),
            "Unsupported fixture handler type. Portable fixtures accept static handlers only"
        );
        fields(handler, "fixture static handler", &["type", "actions"])?;
        let actions = handler["actions"]
            .as_array()
            .context("Fixture static handler requires an actions array")?;
        for action in actions {
            let name = action["type"]
                .as_str()
                .context("Fixture response requires a type string")?;
            let definition = responses
                .iter()
                .find(|response| response.name == name)
                .with_context(|| format!("Unsupported fixture response action '{name}'"))?;
            let mut allowed = vec!["type"];
            allowed.extend(
                definition
                    .parameters
                    .iter()
                    .map(|parameter| parameter.name.as_str()),
            );
            fields(action, name, &allowed)?;
            protocol
                .execute_action(action.clone())
                .with_context(|| format!("Invalid fixture response action '{name}'"))?;
        }
    }
    for event in events {
        ensure!(
            defaults
                .iter()
                .any(|pattern| *pattern == "*" || *pattern == event.id),
            "Fixture requires an unconditional static handler for '{}'",
            event.id
        );
    }
    EventHandler::parse_event_handlers_for(
        handlers.to_vec(),
        HandlerOwner::Server(protocol.protocol_name()),
    )?;
    Ok(())
}

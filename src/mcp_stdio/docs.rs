//! MCP-shaped protocol documentation.
//!
//! The model's own `read_documentation` tool (`llm::actions::tools`) frames a
//! protocol around the `open_server` / `open_client` **actions**. Neither exists
//! on the MCP surface: an MCP caller has `start_server` / `start_client` tools
//! with a fixed argument list.
//!
//! This module renders documentation aimed at an MCP caller — the exact tool
//! arguments that apply, the protocol's event ids with their field names and
//! types (needed to write an `event_handlers` script), its action names with
//! parameter schemas and examples, its startup parameters, its privilege
//! requirement, its maturity, what it writes when the model cannot answer
//! (`failure_mode`), and whether it keeps per-connection state (`connectionless`).
//!
//! Every action is rendered in full — parameters and a JSON example — including
//! the async ones, because those are invocable from MCP: a client's through
//! `send_to_client`, a server's through `send_to_peer` on a connection whose
//! protocol registers a peer handle.
//!
//! Nothing here mentions `open_server`, `open_client` or `base_stack`.
//!
//! What it says about the protocol itself — events and their fields, actions and their
//! parameters, startup parameters and their defaults — comes from the renderers in
//! `crate::protocol::docs`, which the model's `read_documentation` and `--docs` use too.

use std::fmt::Write as _;

use crate::llm::actions::ActionDefinition;
use crate::protocol::docs::{
    example_fallback_actions, failure_mode_text, render_action, render_event, render_startup_param,
    Role,
};
use crate::protocol::name_match::NameMatch;
use crate::state::app_state::AppState;

/// Render MCP-shaped documentation for one protocol.
///
/// `protocol` is a protocol *name*: the canonical name, the stack name, or a declared keyword
/// equal to the whole input (`ServerRegistry::resolve_name` / `ClientRegistry::resolve_name`).
/// The page is headed and its `protocol` arguments filled with the **canonical** name, and an
/// alias is said to be one — asking for `mptcp` gets "`mptcp` is an alias of `tcp`" and how to
/// turn MPTCP on, never TCP's page presented as MPTCP's.
///
/// `Err` carries the message for a name neither registry has, with did-you-mean suggestions
/// (it always contains "not found").
pub async fn render_protocol_docs(protocol: &str, state: &AppState) -> Result<String, String> {
    let server_registry = crate::protocol::server_registry::registry();
    let client_registry = &crate::protocol::CLIENT_REGISTRY;

    let server_lookup = server_registry.resolve_name(protocol);
    let client_lookup = client_registry.resolve_name(protocol);
    let (server, server_match) = match &server_lookup {
        Ok((p, how)) => (Some(p.clone()), Some(how.clone())),
        Err(_) => (None, None),
    };
    let (client, client_match) = match &client_lookup {
        Ok((p, how)) => (Some(p.clone()), Some(how.clone())),
        Err(_) => (None, None),
    };

    if server.is_none() && client.is_none() {
        let mut reasons: Vec<String> = Vec::new();
        for reason in [
            server_lookup.err().map(|e| e.to_string()),
            client_lookup.err().map(|e| e.to_string()),
        ]
        .into_iter()
        .flatten()
        {
            if !reasons.contains(&reason) {
                reasons.push(reason);
            }
        }
        return Err(format!(
            "Protocol '{protocol}' not found. {}\nPass a protocol name exactly as \
             `list_protocols` prints it (or one of its declared aliases).",
            reasons.join(" ")
        ));
    }

    let server_name = server.as_ref().map(|s| s.protocol_name().to_lowercase());
    let client_name = client.as_ref().map(|c| c.protocol_name().to_lowercase());
    let canonical = server_name
        .clone()
        .or_else(|| client_name.clone())
        .unwrap_or_default();

    let mut out = String::new();
    let _ = writeln!(out, "# `{}` — MCP reference\n", canonical);

    // Say how the input named it whenever it was not the canonical name, so an alias is never
    // mistaken for a protocol of its own.
    let alias = server_match
        .as_ref()
        .and_then(|m| m.alias())
        .or_else(|| client_match.as_ref().and_then(|m| m.alias()));
    let by_stack = matches!(server_match, Some(NameMatch::StackName))
        || matches!(client_match, Some(NameMatch::StackName));
    if let Some(alias) = alias {
        let _ = writeln!(
            out,
            "`{}` is an alias of `{}` — a keyword `{}` declares, not a protocol of its own. \
             Pass `\"{}\"` as `protocol`.\n",
            protocol.trim(),
            canonical,
            canonical,
            canonical
        );
        let note = server
            .as_ref()
            .and_then(|s| s.alias_note(alias))
            .or_else(|| client.as_ref().and_then(|c| c.alias_note(alias)));
        if let Some(note) = note {
            let _ = writeln!(out, "{note}\n");
        }
    } else if by_stack {
        let _ = writeln!(
            out,
            "`{}` is the stack name of `{}`.\n",
            protocol.trim(),
            canonical
        );
    }

    match (server.is_some(), client.is_some()) {
        (true, true) => out.push_str(
            "Available as a **server** (`start_server`) and as a **client** (`start_client`).\n\n",
        ),
        (true, false) => out.push_str(
            "Available as a **server** (`start_server`). No client implementation is compiled in.\n\n",
        ),
        (false, true) => out.push_str(
            "Available as a **client** (`start_client`). No server implementation is compiled in.\n\n",
        ),
        (false, false) => unreachable!(),
    }

    if let Some(server) = server {
        let metadata = server.metadata();
        let binding = server.default_binding();

        let _ = writeln!(out, "## Server — `start_server`\n");
        let _ = writeln!(out, "{}\n", server.description());
        let _ = writeln!(out, "- **maturity**: {}", metadata.state.as_str());
        let _ = writeln!(
            out,
            "- **privilege required**: {}",
            metadata.privilege_requirement.description()
        );
        let _ = writeln!(out, "- **network stack**: {}", server.stack_name());
        let _ = writeln!(out, "- **implementation**: {}", metadata.implementation);
        let _ = writeln!(out, "- **LLM controls**: {}", metadata.llm_control);
        let _ = writeln!(
            out,
            "- **when the model cannot answer**: {}",
            failure_mode_text(metadata.failure_mode)
        );
        let _ = writeln!(
            out,
            "- **connections**: {}",
            if metadata.connectionless {
                "connectionless — each datagram stands alone; a peer idle for ~10s is \
                 forgotten, and there is no per-connection state to rely on"
            } else {
                "connection-oriented — each peer has a connection id (see `server_status`) \
                 that lives until either side closes it"
            }
        );
        let _ = writeln!(out, "- **history**: {}", metadata.history.describe());
        let _ = writeln!(out, "- **batching**: {}", metadata.batching.describe());
        if let Some(notes) = metadata.notes {
            let _ = writeln!(out, "- **notes**: {}", notes);
        }
        out.push('\n');

        // --- start_server arguments -----------------------------------------
        out.push_str("### `start_server` arguments\n\n");
        let _ = writeln!(
            out,
            "- `protocol` (string, **required**) — `\"{}\"`",
            server_name.as_deref().unwrap_or(&canonical)
        );

        let interface_based = binding
            .as_ref()
            .map(|b| b.interface.is_some())
            .unwrap_or(false);

        if interface_based {
            let default_iface = binding
                .as_ref()
                .and_then(|b| b.interface.clone())
                .unwrap_or_else(|| "lo".to_string());
            let _ = writeln!(
                out,
                "- `interface` (string) — NIC to bind. This protocol is interface-bound, \
                 not port-bound. Default `\"{}\"`.",
                default_iface
            );
            let _ = writeln!(
                out,
                "- `mac_address` (string) — source MAC for layer-2 frames, e.g. \
                 `\"02:00:00:00:00:01\"`. Optional."
            );
            out.push_str("- `port` / `host` — ignored by this protocol.\n");
        } else {
            let default_host = binding
                .as_ref()
                .and_then(|b| b.host.clone())
                .unwrap_or_else(|| crate::protocol::default_port::DEFAULT_HOST.to_string());
            // The same resolution `start_server` applies when `port` is omitted, against this
            // process's privilege and what is bound right now.
            let caps = state.get_system_capabilities().await;
            let default = crate::protocol::default_port::default_port_for_server(
                server.as_ref(),
                None,
                &caps,
            );
            match default.as_ref().map(|d| (d.well_known, d.fallback, d.port)) {
                Some((Some(p), None, _)) => {
                    let _ = writeln!(
                        out,
                        "- `port` (number) — listen port. Omit it for the well-known port \
                         `{p}`. Pass `0` for an OS-assigned port; an explicit port, `0` \
                         included, is always used as given."
                    );
                }
                Some((Some(_), Some(_), _)) => {
                    let _ = writeln!(
                        out,
                        "- `port` (number) — listen port. Omitted, this server starts on an \
                         OS-assigned port: {}. The chosen port is reported in the tool result \
                         and by `list_servers`. An explicit port is always used as given.",
                        default.as_ref().map(|d| d.describe()).unwrap_or_default()
                    );
                }
                _ => out.push_str(
                    "- `port` (number) — listen port. This protocol has no well-known port, so \
                     omitting it (or passing `0`) asks the OS for a free one; the chosen port is \
                     reported in the tool result and by `list_servers`.\n",
                ),
            }
            let _ = writeln!(
                out,
                "- `host` (string) — bind address. Default `\"{}\"`.",
                default_host
            );
        }

        out.push_str(
            "- `event_handlers` (array) — **preferred**. Deterministic, in-process, no LLM \
             call. Each entry is `{\"event_pattern\": \"<event id>\" | \"*\", \"handler\": {…}}`, \
             matched in order, first match wins; an optional `\"match\": {\"method\": \"GET\", \
             \"path\": \"/a\"}` narrows a rule to events whose fields equal those values \
             (keys are field paths like `headers.host`). `handler` is one of `{\"type\":\"script\",\
             \"language\":\"python\"|\"javascript\",\"code\":\"…\"}`, \
             `{\"type\":\"static\",\"actions\":[…]}`, or `{\"type\":\"llm\",\"instruction\":\"…\"}`. \
             A script receives the event as JSON on stdin (fields under `data['event']`) and \
             must print `{\"actions\":[…]}` to stdout. Use the event ids and field names \
             listed below.\n",
        );
        let _ = writeln!(
            out,
            "- `faults` (on an `event_handlers` rule, optional) — inject faults into the rule's \
             answers, whoever gives them. `delay_ms` / `delay_ms_range: [low, high]` hold the \
             answer; `drop: true` answers with nothing; `fail: true` (or `\"overloaded\"` / \
             `\"unavailable\"`) takes this protocol's fail-closed reply. Schedule with \
             `probability` (+ `seed`), `every_nth`, `after_n`, `first_n`. Transport faults \
             (`truncate_bytes`, `reset`, `slow_drip` in bytes per second): {}.",
            if metadata.transport_faults {
                "**supported** by this server"
            } else {
                "**not supported** by this server — a rule carrying one is refused"
            }
        );
        out.push_str(
            "- `instruction` (string) — natural-language fallback. Costs one model call per \
             event; use only when the response genuinely needs reasoning.\n",
        );

        let startup_params = server.get_startup_parameters();
        if startup_params.is_empty() {
            out.push_str("- `startup_params` (object) — this protocol declares none.\n");
        } else {
            let names: Vec<String> = startup_params
                .iter()
                .map(|p| format!("`{}`", p.name))
                .collect();
            let _ = writeln!(
                out,
                "- `startup_params` (object) — this protocol accepts {}. Schema below. \
                 Passing a key this protocol does not declare is an error.",
                names.join(", ")
            );
        }

        if startup_params.iter().any(|p| p.name == "send_first") {
            out.push_str(
                "- `send_first` (boolean) — when true the server speaks first on connect \
                 (FTP/SMTP-style greeting banner) instead of waiting for the client. \
                 Equivalent to `startup_params.send_first`.\n",
            );
        }

        out.push_str(
            "- `initial_memory` (string) — seeds the server's LLM memory before the first \
             event.\n",
        );
        out.push_str(
            "- `feedback_instructions` (string) — natural-language instructions for the \
             automatic feedback loop that adjusts the server as it runs.\n",
        );
        out.push_str(
            "- `scheduled_tasks` (array) — server-scoped recurring/delayed LLM tasks. Each \
             entry: `{\"task_id\":\"…\",\"recurring\":true,\"interval_secs\":60,\
             \"instruction\":\"…\"}` (or `\"recurring\":false` with `\"delay_secs\"`). \
             Removed when the server stops.\n",
        );
        out.push_str(
            "- `history` (number) — earlier exchanges on the same connection the model is shown \
             with each event; 0 turns it off. Omit for the default above.\n",
        );
        out.push_str(
            "- `batching` (boolean) — deliver events that arrive during a call together \
             afterwards. Omit for the default above.\n",
        );
        out.push_str(
            "- `memoize_ttl_secs` (number) — memoise the model's answers: for this many \
             seconds an event identical to one the model already answered (ignoring per-request \
             ids such as a DNS `query_id`, which the replay echoes back) gets the same actions \
             with no model call, recorded in the access log as answered by `cache`. Off unless \
             set; 0 turns it off. Failures, answers that change memory or tasks, and \
             credential-bearing events are never memoised. With `history` on, answers are kept \
             per connection unless `memoize_across_connections` is true. To replay recorded \
             traffic with no model at all, use the `export_rules` tool instead.\n",
        );
        out.push_str(
            "- `answer_schema` (boolean) — constrain the model's answers to this instance's \
             events with a JSON Schema built from the actions each event offers, where the \
             endpoint decodes under one (Ollama `format`, an OpenAI-compatible `json_schema` \
             response format). An endpoint that refuses it is asked without it. Omit to follow \
             `--llm-answer-schema`.\n",
        );
        out.push('\n');

        // --- events ----------------------------------------------------------
        let event_types = server.get_event_types();
        if event_types.is_empty() {
            out.push_str(
                "### Events\n\nThis protocol declares no event types, so `event_handlers` \
                 cannot be targeted at a specific event id — use `\"event_pattern\": \"*\"` \
                 or the `instruction` fallback.\n\n",
            );
        } else {
            let ids: Vec<String> = event_types.iter().map(|e| format!("`{}`", e.id)).collect();
            let _ = writeln!(
                out,
                "### Events ({}) — valid values for `event_pattern`\n",
                ids.join(", ")
            );
            for event in &event_types {
                let fallback =
                    example_fallback_actions(server.as_ref(), state, event, Role::Server);
                render_event(&mut out, event, "####", &fallback);
            }
        }

        // --- actions ---------------------------------------------------------
        let sync_actions = server.get_sync_actions();
        if !sync_actions.is_empty() {
            out.push_str(
                "### Response actions\n\nThese are the action objects a handler may return \
                 (inside `{\"actions\":[…]}` for a script, or as `handler.actions` for a \
                 static handler).\n\n",
            );
            for action in &sync_actions {
                render_action(&mut out, action, "####");
            }
        }

        let async_actions: Vec<ActionDefinition> = server
            .get_async_actions(state)
            .into_iter()
            .filter(|a| !sync_actions.iter().any(|s| s.name == a.name))
            .collect();
        if !async_actions.is_empty() {
            out.push_str(
                "### Server-level actions\n\nThese are not tied to one event. The \
                 `instruction` LLM can use them, and on a live connection whose protocol \
                 registers a peer handle (`server_status` marks those) `send_to_peer` \
                 accepts them alongside the response actions above.\n\n",
            );
            for action in &async_actions {
                render_action(&mut out, action, "####");
            }
        }

        // --- startup params ---------------------------------------------------
        if !startup_params.is_empty() {
            out.push_str("### `startup_params` schema\n\n");
            for param in &startup_params {
                render_startup_param(&mut out, param);
            }
            out.push('\n');
        }

        out.push_str("---\n\n");
    }

    if let Some(client) = client {
        let metadata = client.metadata();

        let _ = writeln!(out, "## Client — `start_client`\n");
        let _ = writeln!(out, "{}\n", client.description());
        let _ = writeln!(out, "- **maturity**: {}", metadata.state.as_str());
        let _ = writeln!(
            out,
            "- **privilege required**: {}",
            metadata.privilege_requirement.description()
        );
        let _ = writeln!(out, "- **network stack**: {}", client.stack_name());
        let _ = writeln!(out, "- **implementation**: {}", metadata.implementation);
        let _ = writeln!(out, "- **LLM controls**: {}", metadata.llm_control);
        let _ = writeln!(out, "- **history**: {}", metadata.history.describe());
        let _ = writeln!(out, "- **batching**: {}", metadata.batching.describe());
        if let Some(notes) = metadata.notes {
            let _ = writeln!(out, "- **notes**: {}", notes);
        }
        out.push('\n');

        out.push_str("### `start_client` arguments\n\n");
        let _ = writeln!(
            out,
            "- `protocol` (string, **required**) — `\"{}\"`",
            client_name.as_deref().unwrap_or(&canonical)
        );
        out.push_str(
            "- `remote_addr` (string, **required**) — the server to connect to, \
             `host:port` (e.g. `\"127.0.0.1:6379\"`).\n",
        );
        out.push_str(
            "- `event_handlers` (array) — same shape as `start_server`; deterministic, no \
             LLM call. Target the client event ids listed below. A rule's optional `faults` \
             may hold `delay_ms`, `delay_ms_range`, `drop` and `fail` with `probability` / \
             `seed` / `every_nth` / `after_n` / `first_n`; transport faults are a server's.\n",
        );
        out.push_str(
            "- `instruction` (string) — natural-language fallback, one model call per \
             event.\n",
        );

        let startup_params = client.get_startup_parameters();
        if startup_params.is_empty() {
            out.push_str("- `startup_params` (object) — this protocol declares none.\n");
        } else {
            let names: Vec<String> = startup_params
                .iter()
                .map(|p| format!("`{}`", p.name))
                .collect();
            let _ = writeln!(
                out,
                "- `startup_params` (object) — this protocol accepts {}. Schema below.",
                names.join(", ")
            );
        }
        out.push_str("- `initial_memory` (string) — seeds the client's LLM memory.\n");
        out.push_str(
            "- `feedback_instructions` (string) — instructions for the automatic feedback \
             loop.\n",
        );
        out.push_str(
            "- `scheduled_tasks` (array) — client-scoped recurring/delayed LLM tasks, same \
             shape as for `start_server`.\n",
        );
        out.push_str(
            "- `history` (number) — earlier exchanges on the same connection the model is shown \
             with each event; 0 turns it off. Omit for the default above.\n",
        );
        out.push_str(
            "- `batching` (boolean) — deliver events that arrive during a call together \
             afterwards. Omit for the default above.\n",
        );
        out.push_str(
            "- `memoize_ttl_secs` (number) — memoise the model's answers: for this many \
             seconds an event identical to one the model already answered (ignoring per-request \
             ids such as a DNS `query_id`, which the replay echoes back) gets the same actions \
             with no model call, recorded in the access log as answered by `cache`. Off unless \
             set; 0 turns it off. Failures, answers that change memory or tasks, and \
             credential-bearing events are never memoised. With `history` on, answers are kept \
             per connection unless `memoize_across_connections` is true. To replay recorded \
             traffic with no model at all, use the `export_rules` tool instead.\n",
        );
        out.push_str(
            "- `answer_schema` (boolean) — constrain the model's answers to this instance's \
             events with a JSON Schema built from the actions each event offers, where the \
             endpoint decodes under one (Ollama `format`, an OpenAI-compatible `json_schema` \
             response format). An endpoint that refuses it is asked without it. Omit to follow \
             `--llm-answer-schema`.\n",
        );
        out.push_str(
            "- `restart_check` (boolean) — before the client re-sends, in answer to a server \
             message, what its first answer sent (from its first action on, word for word), \
             ask the model once whether its instruction calls for that; the repeat is dropped, \
             and whatever followed it sent, unless the instruction and the message share a \
             trigger word. On by default. Set false for a client \
             whose instruction relies on retries or repeats it decides on by itself (a retry \
             after an error the instruction does not mention): with it on, those are \
             dropped.\n",
        );
        out.push('\n');

        let event_types = client.get_event_types();
        if event_types.is_empty() {
            out.push_str(
                "### Events\n\nThis client declares no event types; use \
                 `\"event_pattern\": \"*\"` or the `instruction` fallback.\n\n",
            );
        } else {
            let ids: Vec<String> = event_types.iter().map(|e| format!("`{}`", e.id)).collect();
            let _ = writeln!(
                out,
                "### Events ({}) — valid values for `event_pattern`\n",
                ids.join(", ")
            );
            for event in &event_types {
                let fallback =
                    example_fallback_actions(client.as_ref(), state, event, Role::Client);
                render_event(&mut out, event, "####", &fallback);
            }
        }

        let sync_actions = client.get_sync_actions();
        if !sync_actions.is_empty() {
            out.push_str("### Response actions\n\nAction objects a client handler may return.\n\n");
            for action in &sync_actions {
                render_action(&mut out, action, "####");
            }
        }

        let async_actions: Vec<ActionDefinition> = client
            .get_async_actions(state)
            .into_iter()
            .filter(|a| !sync_actions.iter().any(|s| s.name == a.name))
            .collect();
        if !async_actions.is_empty() {
            out.push_str(
                "### Client actions\n\nWhat the client can do on its own initiative. The \
                 `instruction` LLM and handlers can use them, and `send_to_client` puts any \
                 of them — or of the response actions above — on the wire now.\n\n",
            );
            for action in &async_actions {
                render_action(&mut out, action, "####");
            }
        } else if !sync_actions.is_empty() {
            out.push_str(
                "`send_to_client` accepts any of the response actions above to put one on \
                 the wire now.\n\n",
            );
        }

        if !startup_params.is_empty() {
            out.push_str("### `startup_params` schema\n\n");
            for param in &startup_params {
                render_startup_param(&mut out, param);
            }
            out.push('\n');
        }
    }

    Ok(out)
}

# MCP Server Implementation (STDIO + HTTP)

## Overview

Runs NetGet as an MCP (Model Context Protocol) server, allowing MCP clients like
Claude Desktop and Claude Code to control protocol servers programmatically. Two
transports share the exact same tool implementation:

- **STDIO** (`--mcp`, feature `mcp-stdio`): one client over stdin/stdout. Used by
  Claude Desktop / Claude Code.
- **HTTP/SSE** (`--mcp-http PORT`, feature `mcp-http`): the MCP Streamable HTTP
  transport for remote/web clients. Multiple sessions share one `SharedState`
  (servers started in one session are visible to all). Bind address comes from
  `--listen-addr` (default `127.0.0.1`).

  **Every request is admitted by `http_guard::HttpGuard` first.** The tools are a
  control plane (`start_server` takes `event_handlers`, and a `script` handler runs
  `python3 -c <code>` as the operator), and rmcp's transport validates neither `Origin`
  nor `Host` — so without the guard a web page could drive the endpoint through DNS
  rebinding. Two modes: on a loopback bind with no token, `Host` and `Origin` must name
  a loopback host; with `--mcp-token` / `NETGET_MCP_TOKEN`, every request needs that
  bearer token and `Host`/`Origin` are free (a rebound page cannot know the token), and
  that is the only way `--listen-addr` may be a non-loopback address — `run_mcp_http`
  refuses to start otherwise. Bodies are capped at
  `http_guard::MAX_REQUEST_BODY_BYTES` (4 MiB) because rmcp collects a body in full
  before parsing it. `tests/mcp_http_guard_test.rs` pins the policy;
  `tests/mcp_http_transport_test.rs` drives the real binary over a socket.

The two flags are mutually exclusive.

## Architecture

```
MCP Client (Claude Desktop/Code, or remote HTTP client)
  | stdin/stdout OR HTTP/SSE (JSON-RPC 2.0)
  v
rmcp STDIO transport  /  rmcp StreamableHttpService
  |
  v
NetGetMcpService (tools.rs)
  |--- MCP tools (list_protocols, start_server, get_next_llm_request, ...)
  |--- AppState (shared server/client state)
  v
Protocol Servers (tcp, http, dns, ...)
  |
  v
OllamaClient (3 backends)
  |--- Ollama /api/chat        (local)
  |--- OpenAI /v1/chat         (remote)
  |--- Agent queue (--llm-agent): the calling MCP agent answers
```

## Library

- **rmcp** v1.2 - Official Rust MCP SDK
- Base features (`mcp-stdio`): `server`, `transport-io`, `client`
  (the `client` feature is enabled so the in-process smoke tests can drive the server)
- Added by `mcp-http`: `transport-streamable-http-server` (+ `axum` for the router/listener)
- **schemars** v1.0 - JSON Schema generation for tool parameters

## Entry Points

`netget --mcp` (alias `--mcp-stdio`) triggers `mcp_stdio::run_mcp_stdio()`:
1. Creates `NetGetMcpService` with AppState and tool router
2. Serves via `rmcp::transport::stdio()` (stdin/stdout), wrapped in `drain::DrainOnEof`
3. Detects modern per-request metadata / `server/discover` and uses rmcp's
   `serve_directly` entry point for MCP `2026-07-28`; legacy clients retain rmcp's
   normal `initialize` handshake. The adapter in `stdio.rs` checks modern metadata
   and adds `resultType` while preserving the SDK's framing, tool dispatch and cancellation.
   Its envelope decoder preserves `_meta` on parameterless requests such as `ping`,
   which rmcp 1.2's legacy `RequestNoParam` deserializer otherwise discards.
4. Waits until the client disconnects (stdin EOF) **and every ordinary request already received has been
   answered**, bounded by `drain::DRAIN_LIMIT` (300s). rmcp's serve loop stops the moment its
   input ends and drops the response of a handler still running, so a caller that writes its
   requests and closes stdin (a shell pipeline, a one-shot script) used to get the answer to
   `initialize` and nothing after it. `tests/mcp_stdio_eof_test.rs` pins it, with a control
   showing the unwrapped transport still loses the answer.
   Open `events/stream` subscriptions do not delay EOF draining; cancellation also
   removes an ordinary request from the drain count.

`netget --mcp-http PORT` triggers `mcp_stdio::run_mcp_http()`:
1. Builds `SharedState` once via `NetGetMcpService::create_shared_state()`
2. Wraps it in an rmcp `StreamableHttpService` (one `NetGetMcpService` per session,
   all sharing the same `SharedState`) mounted at `/mcp` on an axum router, behind
   the `admit` middleware (`HttpGuard::check`, then an `http_body_util::Limited` body)
3. Serves until the process is stopped

## MCP Tools

| Tool | Description | Maps To |
|------|-------------|---------|
| `list_protocols` | List available server/client protocols (both halves carry maturity + description); `query` / `layer` / `limit` narrow it — see "Finding a protocol" | `ServerRegistry`, `ClientRegistry`, `mcp_stdio::protocol_search` |
| `start_server` | Start protocol server | `server_startup::start_server_from_action()` |
| `load_fixture` | Start a portable static fixture from an inline JSON document | `portable_fixture::server_form()`, `ServerForm::create_from_action()` |
| `stop_server` | Stop server by ID (aborts its tasks + cancels its scheduled tasks) | `AppState::remove_server()` |
| `list_servers` | List running servers | `AppState::get_all_servers()` |
| `server_status` | Detailed server status, including the command that reaches it (its connect hint), each connection's id, whether it accepts `send_to_peer`, and its connection memory (what the model keeps about that one peer); its event handlers, activity counters, `### Metrics` and last 5 events | `AppState::get_server()`, `mcp_stdio::activity` |
| `start_client` | Connect a protocol client to a remote server | `client_startup::start_client_from_action()` |
| `stop_client` | Stop a client by ID (aborts its registered tasks) — see below | `AppState::remove_client()` |
| `list_clients` | List clients | `AppState::get_all_clients()` |
| `client_status` | Detailed client status: instruction (or that none was given), event handlers, activity counters (events, who answered, actions, model calls), byte/packet counts where the protocol keeps them, last 5 events | `AppState::get_client()`, `mcp_stdio::activity` |
| `send_to_client` | Put one of a client's actions on the wire now (the dashboard's `[ send ]`) | `AppState::send_to_client()` |
| `send_to_peer` | Put one of a server's actions on the wire to one live connection (`[ message ]`) | `AppState::send_to_peer()` |
| `disconnect_peer` | Hang up one live connection from the server side (`[ disconnect ]`) | `AppState::send_to_peer()` with `close_connection` |
| `list_intercepts` | Requests parked by a `manual` handler, with what they may be answered with and time left | `AppState::list_intercepts()` |
| `answer_intercept` | Answer a parked request with actions, or with `[]` ("say nothing") | `AppState::resolve_intercept()` |
| `fail_intercept` | Refuse a parked request now — the peer gets the fail-closed reply | `AppState::dismiss_intercept()` |
| `get_status` | Overall NetGet status: the model in use, whether the endpoint has it (asked live), how it was chosen, the last backend failure | `llm::model_selection::check_model()` + `AppState::model_health()` |
| `set_model` | Change LLM model; never refused — a model the endpoint lists is set silently, one it does not list is set with a warning naming the endpoint and the installed models | `llm::model_selection::check_model()` + `AppState::set_ollama_model()` |
| `get_protocol_docs` | MCP-shaped protocol documentation | `mcp_stdio::docs::render_protocol_docs()` |
| `update_server_instruction` | Update just a running server's instruction | `AppState::with_server_mut()` |
| `update_server` | Update a running server in place by id (supply only changed fields) — see below | `cli::management::update_server()` |
| `update_client` | Update a running client in place by id (supply only changed fields) — see below | `cli::management::update_client()` |
| `get_metrics` | NetGet's own counters for every instance or one (`server_id` / `client_id`), as Prometheus text — the same text `--metrics-port` serves; see "Metrics" below | `state::metrics::snapshot()` + `render_prometheus()` |
| `list_access_logs` | Recent request/response entries (newest first); `client_id` / `server_id` for one instance, `since_id` for only newer entries | `AppState::list_access_logs_for()` |
| `read_access_log_page` | Structured access-log metadata, oldest first, with an owner-scoped continuation cursor and a gap signal | `AppState::access_log_page()` |
| `get_access_log` | Full request + response for one entry by id | `AppState::get_access_log()` |
| `list_local_listeners` | The host's listening TCP / bound UDP sockets with pid and process, this NetGet's servers named (native only) | `mcp_stdio::local_listeners` (`listeners` crate) |
| `export_rules` | Turn an instance's model-authored answers into `event_handlers`; optionally apply them and/or write a `.netget` file — see below | `llm::rule_export::export_rules()` |
| `synthesize_script` | Have the model write one script handler reproducing a server's recorded model answers; installed or saved only if it agrees with every one — see below | `llm::script_synthesis::synthesize_script()` |
| `stop_all` | Stop all servers | Iterate + remove all |
| `get_next_llm_request` | (agent mode) Fetch next queued LLM request; optional long-poll | `LlmRequestQueue::wait_and_claim()` |
| `answer_llm_request` | (agent mode) Answer a queued request with action JSON | `LlmRequestQueue::answer()` |
| `list_llm_requests` | (agent mode) List outstanding requests with event/connection summaries | `LlmRequestQueue::list()` |
| `get_llm_request` / `release_llm_request` | (agent mode) Recover or release a claim | `LlmRequestQueue::get()` / `release()` |
| `answer_and_get_next_llm_request` | (agent mode) Answer then wait in one call | Answer + claim |
| `get_agent_status` | (agent mode) Listener activity and recent timings | `LlmRequestQueue::status()` |

## Finding a protocol (`list_protocols { query, layer, limit }`)

The unfiltered listing is ~250 lines per half (~28 KB with `include_disabled`), which is past
what an agent reads through. Three optional arguments narrow it; with none of them the output
is byte-for-byte the plain listing it always was.

- **`query`** — whole words, case-insensitive, a trailing plural `s` ignored (`ip` does not
  match `pipe`; `frames` matches `frame`); a word of three letters or more also matches inside
  the name (`sql` → `mysql`). A protocol is listed if it matches any word, ranked by how many it
  matches, then by how many of those hit its name, `keywords()`, metadata `search_terms`, group
  or layer vocabulary rather than only its description. Each line says what matched.
- **`layer`** — `l2`, `l3`, `l4`, `app`, `other` (synonyms: `link`/`ethernet`, `network`/`ip`,
  `transport`, `l7`/`application`, `local`). Derived from `stack_name()` by
  `protocol_search::layer_of_stack` — the last transport (TCP/UDP/SCTP/QUIC) decides l4 vs app,
  otherwise IP-family tokens mean l3, Ethernet/LLC/ARP mean l2, and anything off an IP stack
  (USB, BLE, CAN, pipes, PTYs) is `other`. There is no per-protocol layer table to maintain.
- **`limit`** — per section. Filtered output starts each section with "Showing N of M …, out
  of T in total" and ends with "… K more" when cut.

**Search aliases go in metadata, not in `keywords()`.** `keywords()` drive protocol-name
resolution from free text and must be unique across protocols, so "raw" or "packet" there
would hijack resolution. `ProtocolMetadataV2::search_terms` (builder `.search_terms(&[…])`)
is read only by this search and may repeat across protocols; the `datalink` client and server
declare `raw`, `packet`, `ip` so "raw ip packet" finds the only client that injects arbitrary
frames. Pinned by `tests/mcp_observability_test.rs`.

## Protocol documentation (`docs.rs`)

`get_protocol_docs` has its own framing (`src/mcp_stdio/docs.rs`) rather than
reusing the model's `read_documentation`, which is framed around the `open_server` /
`open_client` **actions** — an API no MCP caller can invoke. `docs.rs` renders what an
MCP caller actually has:

- the exact `start_server` / `start_client` arguments that apply to the protocol
  (interface-bound protocols get `interface`/`mac_address` instead of `port`/`host`);
- its event ids with field names and types, so `event_handlers` scripts can be
  written without guessing;
- its action names with parameter schemas and JSON examples — **async ones included**, since
  `send_to_client` and `send_to_peer` make them invocable from MCP;
- its `startup_params` schema — each parameter with `default: <v>` where the protocol declares
  the value it falls back to (`ParameterDefinition::default`) — privilege requirement and
  maturity;
- for a server, its `failure_mode` (what the peer gets when the model cannot answer) and
  whether it is `connectionless`.

**The `protocol` argument is a name, resolved exactly.** `get_protocol_docs`, `start_server`
and `start_client` use `ServerRegistry::resolve_name` / `ClientRegistry::resolve_name`
(`src/protocol/name_match.rs`): the canonical name, or a stack name or declared keyword equal
to the whole input, case- and `-`/`_`/space-insensitive. A canonical name always wins (`ftp`
is FTP although TCP declares `ftp` as a keyword); a stack name or keyword more than one
protocol declares (`rpc`: JSON-RPC, MessagePack-RPC, Thrift and WAMP) names none of them and is
refused with their names. Anything else is an error with did-you-mean suggestions — the
free-text parser's pick among them — never the closest substring hit. The CLI's `--server` and
`--client` resolve their protocol the same way (`cli::resolve_server_name` /
`resolve_client_name`), so `netget --server "a tcp server"` is refused with "did you mean
'tcp'" as `start_server` is (`tests/cli_protocol_names_test.rs`). `mptcp` used to return TCP's page headed "`mptcp` — MCP reference" because the
client registry matched keywords as raw substrings and the server registry ended with
"anything containing `tcp` is TCP". The page is now headed with the **canonical** name, the
`protocol` value in the argument lists is the canonical name, and an alias is announced
("`mptcp` is an alias of `tcp`", plus the protocol's `alias_note`). The model's
`read_documentation` resolves the same way. Free-text paths (`open_server`'s protocol, a
prompt) still go through `resolve` / `parse_from_str`, which match keywords as whole words
only.

An event's example answer is derived per role when it declares only a placeholder
(`protocol::docs::example_fallback_actions`): a server event from its own actions (or the sync
actions, for one that forgot them), a client event from the client's whole action set, since a
client offers every action on every event. `tests/event_example_actions_test.rs` checks every
event's rendered and alternative examples against what the runtime would offer it.

What both say about the protocol itself — each event with its fields, each action with its
parameters and example, each startup parameter with its default — is written by the shared
renderers in `src/protocol/docs.rs` (`render_event`, `render_action`, `render_startup_param`),
which `--docs` uses too, so the three cannot drift. `tests/prompt/mod.rs` snapshots both the
model's `read_documentation` output and this module's output for `http` and `ssh`.

## `start_server` without a `port`

An omitted `port` means the protocol's **well-known port** (`ProtocolMetadataV2::well_known_port`
— 6379 for redis, 53 for dns), resolved by `protocol::default_port` inside
`start_server_from_action`, so `open_server`, `--server` and the dashboard get the same answer:

- 1024 or above: taken as is.
- below 1024: taken when `SystemCapabilities::can_bind_privileged_ports`, otherwise an
  OS-assigned port;
- already held on the bind address (probed with the port's own transport): an OS-assigned port.

Every fallback puts one line in the tool result saying which and why ("well-known port 53 needs
root; starting on an OS-assigned port"). A protocol with no well-known port (tcp, udp, the
HTTP-carried mocks, anything interface- or path-bound — the list and the reasons are in
`tests/well_known_port_declaration_test.rs`) starts on an OS-assigned port.

**An explicit `port`, `0` included, is never replaced**, and a taken explicit port is an error.
Every MCP test passes `"port": 0`, so none of them depends on the default. Before this, an omitted
port was an error ("requires 'port' parameter") for every protocol without a `default_binding()`
— most of them — while `get_protocol_docs` said `0` was the default; the docs now render the
resolved default for this process, and the `start_server` schema says the same.

## What `start_server` / `start_client` return

An agent acts on the tool result alone, so the result carries what the next step needs:

- **The address first.** `start_server`'s first line is `Server #N (<Protocol>) listening on
  <ip>:<port>.` (or `started (no listening socket).`), read from the server's bound
  `local_addr`; the startup path's own `[SERVER] Starting … / listening on … / connect with …`
  lines, which repeat it, are dropped, and the protocol's own log lines follow. `start_client`
  leads with `Client #N (<Protocol>) connected to <addr>.`
- **How to reach it, second.** Where the protocol declares a connect hint
  (`ProtocolMetadataV2::connect_hint`, rendered for the bound address by
  `protocol::connect_hint::for_server`), the second line is ``Connect with: `redis-cli -h
  127.0.0.1 -p 6380` ``; `server_status` repeats it as `- **Connect with**: …`. A protocol whose
  command depends on a startup parameter (`tls_enabled`) overrides `Server::connect_hint`.
- **A model that will not answer, said at once.** When some event of the new instance can
  reach the model (`EventHandlerConfig::may_reach_model`: no `*` rule answered by a static,
  script or manual handler, and for a server a non-empty instruction), the tool asks the
  backend whether it works — `check_model` for a configured model, the model listing
  otherwise — bounded by `MODEL_PROBE_TIMEOUT` (3s), and adds one `WARNING:` line when it
  cannot be reached, does not have the model, or has none. The instance still starts: the
  operator may be about to start the backend. Without this a server reported a clean start
  and then failed every request closed, with nothing in any result saying why. The agent
  queue and the bridge are not asked.
- **Errors keep their cause.** Tool errors print the whole `anyhow` chain (`{:#}`), so a
  client pointed at a closed port reads `Failed to connect to Redis at 127.0.0.1:1:
  Connection refused (os error 61)`, not the outer context alone.
- **A taken port names itself.** `server_startup::explain_port_in_use` turns the protocol's
  `Address already in use (os error 48)` into `cannot listen on 127.0.0.1:6379: the port is
  already in use by this NetGet's server #3 (Redis) … Choose another port, or pass port 0 …`
  ("by another process" otherwise), for MCP, the model's `open_server` and `--server --port`
  alike. A privileged-port refusal says to use 1024 or above, or 0.

`tests/mcp_first_try_test.rs` drives each of these with `--ollama-url` at a closed port.

**A malformed argument names itself.** Every tool takes its arguments through
`mcp_stdio::params::Parameters`, a drop-in for rmcp's extractor (the `#[tool]` macro finds the
parameter type by its last path segment, `Parameters`, so `tools.rs` imports this one and no
signature changes). rmcp's extractor answered `start_server {"port": "abc"}` with `failed to
deserialize parameters: invalid digit found in string`; this one deserializes through
`serde_path_to_error`, reads the failing argument's type out of the tool's own input schema
(the one `tools/list` advertises) and answers ``start_server: argument `port` must be an
integer from 0 to 65535; got the string "abc"``. A missing required argument reads
``missing required argument `protocol` (a string)``, and when something failed, keys the
tool does not take are named too (``Not arguments of start_server: `protocl` ``), since one
of them is usually the intended field. It stays an `invalid_params` (-32602) JSON-RPC error. Numeric ids and
ports still accept a numeric string. `tests/mcp_argument_errors_test.rs` drives the binary
over stdio.

## Client control surface

`start_client` / `list_clients` / `client_status` / `stop_client` mirror the
server tools and route through `cli::client_startup::start_client_from_action`,
exactly as `start_server` routes through `start_server_from_action`. They take
the same `instruction` / `event_handlers` / `startup_params` /
`initial_memory` / `feedback_instructions` / `scheduled_tasks` arguments plus a
`remote_addr`.

**`stop_client` really stops a client.** `AppState::register_client_task()`
stores every background task a client spawns in `ClientInstance.handles` (a `Vec`,
not a single slot — several protocols spawn more than one task), and
`remove_client()` aborts them all. Dropping a Tokio `JoinHandle` only detaches the
task, so the abort is what releases the socket and stops further LLM calls.

Client protocols register their tasks from `connect_with_llm_actions`. Four spawn
sites are still unregistered because they have no `app_state` / `client_id` in
scope: `amqp`, `oauth2`, and the non-async helper spawns in `maven` and
`bluetooth`. For those, `stop_client` still only drops the bookkeeping. Protocols
that spawn nothing at all (`arp`, `datalink`, `isis`, `mssql`, `nfc`, `sqs`,
`syslog`, …) have no task to abort and are unaffected.

Related: clients also carry a per-session LLM call budget
(`AppState::try_consume_client_llm_call`, default 100, override with
`NETGET_CLIENT_LLM_CALL_LIMIT`, `0` = unlimited) so a non-converging client cannot
loop forever.

## Driving by hand (`send_to_client`, `send_to_peer`, intercepts)

Six tools give an MCP caller what the dashboard's buttons give a human. Each wraps an
`AppState` method the dashboard already calls; what the tool adds is **validation before
anything reaches a running loop** (`src/mcp_stdio/control.rs`): an action whose `type` the
target cannot execute is refused with the list of names it can, instead of travelling into the
connection task and coming back as an executor error.

- **`send_to_client {client_id, action, timeout_secs?}`** — `action` is checked against
  `client_llm_action_set` (async ∪ sync, what the model is shown). A client with no command
  channel (not connected, or a protocol that never registered one) fails **at once**; it does
  not wait out the timeout. If the client's loop is parked on a manual question, the error
  says so and names the request — its loop drains no commands until that is answered.
- **`send_to_peer {server_id, connection_id, action, timeout_secs?}`** — checked against the
  server protocol's sync ∪ async actions; needs a peer handle (`server/peer_support.rs`),
  which `server_status` now reports per connection alongside the connection ids a caller
  needs. A protocol declaring `ProtocolMetadataV2::request_only` (HTTP and the protocols on
  plain HTTP request/response) is refused up front with its own reason — it can only answer a
  request, so there is nothing to send unprompted — and `server_status` says so above its
  connections. **`disconnect_peer`** sends the protocol's own `close_connection` through the
  same handle and refuses on a protocol that declares none.
- **`list_intercepts`** — every request parked by a `manual` handler: id, owner and
  connection, event type and data, the actions it may be answered with (`name(param*, …)`),
  and seconds until it fails closed (`PendingIntercept::timeout_secs`, recorded at park time).
- **`answer_intercept {intercept_id, actions}`** — checked against exactly what
  `list_intercepts` offered, which is what the model would be offered for the same event
  (`state::intercepts::server_answer_actions` / `client_answer_actions`): a server event's own
  declared actions — redis's `redis_subscribe` declares four of the protocol's eighteen — with
  the protocol's sync set only where the event declares none, and for a client its async ∪
  sync ∪ the event's. Beside them (`list_intercepts`' "Alongside, if needed" line) only the
  common actions the model is offered with an event (`state::intercepts::intercept_common_actions`):
  `set_memory` / `append_memory`, the connection-memory pair on a lasting connection,
  `append_to_log`, and `notify_operator` only where the event has no protocol answer. Not the
  management actions (`open_server`, `close_all_servers`, `change_model`, …) and not the
  deprecated `show_message`; a refusal's "Accepted:" list is this list and nothing else
  (`tests/mcp_intercept_test.rs`). The dashboard's composer offers the same list.
  A refused answer leaves the request waiting. **`[]` is a real answer**: nothing is written
  and the connection carries on, which is distinct from a timeout.
- **A parked request lives as long as its connection.** Closing the connection, stopping the
  server or client, or a client disconnecting withdraws it (`AppState::reap_intercepts`): the
  dispatcher fails closed at once and the request leaves `list_intercepts`. `answer_intercept`
  on a request whose connection has ended — still parked because its protocol had not noticed
  — is refused with the reason and nothing is sent. Noticing is the protocol's part: a server
  that reads nothing while a command is parked learns of a hang-up only from its next read, so
  `redis` watches its socket while a command is being answered (`src/server/redis/mod.rs`).
- **`fail_intercept {intercept_id}`** — refuses now; the dispatcher takes the fail-closed path
  (TCP half-closes, HTTP answers an error status). There is deliberately **no separate
  `dismiss_intercept` tool**: `AppState::dismiss_intercept` *is* the dashboard's `[ Fail
  closed ]` — dropping the reply sender is what wakes the dispatcher onto the fail-closed
  branch — so a second tool would be the same call under another name.

`tests/mcp_client_send_test.rs` and `tests/mcp_intercept_test.rs` assert each of these from the
peer's side of a real socket (bytes read, EOF observed), not from the tool's text;
`tests/mcp_handler_and_intercept_scope_test.rs` covers the offered set and the hang-up, and
`tests/intercept_lifetime_test.rs` the store's side of it.

## What the tools show and what they do not

- **Ids are shared across kinds.** Servers, clients, connections, pipes and databases
  all draw from one counter (`AppState::next_unified_id`), so an id names exactly one
  thing whatever its kind. The consequence an MCP caller sees: server and client ids are not
  consecutive — a session that started server #1 and then accepted five connections starts its
  next server as #7. Ids are never reused, including after a failed start removes its row.
- **Status-channel control sentinels are not output.** Protocols signal the dashboard with
  `__UPDATE_UI__` on the same channel as their log lines; `start_server`'s result and MCP's
  stderr drop every line `utils::is_status_control_line` matches.
- **An instruction nobody gave is not reported as given.** A server started without an
  `instruction` runs on `state::server::default_server_instruction` ("You are a redis server.
  Handle requests appropriately.") — the 17 protocols with an `operator_wants_dynamic` gate
  consult the model only when the server has an instruction, so the default is what keeps an
  unmatched event reaching the model. `list_servers` / `server_status` report it as
  `(none given — NetGet's default applies: "…")`, not as the operator's. An explicit empty
  instruction remains the way to say "no model".
  **Clients the same**: `start_client`, `--client` and the management path fall back to
  `state::client::default_client_instruction` ("You are a datalink client connected to …"),
  which the model still receives; `list_clients` / `client_status` check
  `ClientInstance::instruction_is_default` and say `(none given …)` — with handlers, that only
  events no handler matches reach the model.
- **Status shows behaviour, not just configuration.** `client_status` and `server_status` end
  with the instance's event handlers in match order (`pattern → static: send_frame`,
  `script (python)`, `model: "…"`, `manual`), then **Activity** — events handled with a
  per-`answered_by` breakdown (`rule`, `model`, `cache`, `unrecorded`), actions answered
  with, actions sent by hand (`injected_action` entries), last event age, and for a client its
  model calls against the budget — then the last 5 access-log entries, pointing at
  `list_access_logs {"client_id": N}` / `get_access_log`. The counters are
  `AppState::access_activity(owner)`: lifetime totals kept beside the access-log ring buffer
  (so they survive its eviction) and dropped with the instance. A client with no
  `ClientConnectionState` (datalink, most packet-level clients) says its bytes/packets are not
  counted rather than omitting the line; capture, when on, counts them.
- **Disconnected clients stay listed, apart.** `disconnect_client` and a peer hanging up keep
  the client's row so `reconnect_client` (and the dashboard) can bring it back by id;
  `list_clients` lists them under their own heading after the live ones, and `stop_client`
  removes one.
- **Static handlers are validated against the instance's own protocol.** `start_server`,
  `start_client`, `update_server` and `update_client` hold every static action in
  `event_handlers` to that protocol's vocabulary (`EventHandler::parse_event_handlers_for`),
  wildcard patterns included, and a refusal lists that protocol's actions and the common ones.

## In-place update (`update_server` / `update_client`)

`update_server` / `update_client` amend a **running** server/client by id instead of starting a
second one, and route through `cli::management::update_server` / `update_client` (the same code
the TUI's management UI uses). Supply only the fields to change.

- **Hot-applied without dropping connections/reconnecting**: `instruction`, `event_handlers`,
  `initial_memory`, `feedback_instructions`, `scheduled_tasks`, `history`, `batching`, `capture`.
- **Requires a clean stop+start / reconnect** (connections dropped, the entity gets a **new id**):
  `port` / `host` for a server, `remote_addr` for a client, and `startup_params` for either.
- An unknown id and invalid `startup_params` **error cleanly and leave the running entity
  untouched** (validation happens before any restart). `scheduled_tasks` is parsed by the shared
  `parse_scheduled_tasks` first, so a malformed task array errors without touching the server.

Both tools re-sync `AppState`'s LLM client before applying, in case the update restarts the
entity. Prefer `update_server` over a second `start_server` when a server already exists;
`update_server_instruction` remains as the narrow "just the instruction" tool.

`memoize_ttl_secs` / `memoize_across_connections` (on `start_server`, `start_client`,
`update_server`, `update_client`) are hot-applied too; a changed setting starts an empty cache,
and the setting (not the cached answers) survives a restart. See "Reusing the model's answers".

`restart_check` (on `start_client` and `update_client`; on unless `false`) is hot-applied and
survives a reconnect: before a client re-sends, in answer to an event, the actions it opened its
session with, the model is asked once whether its instruction calls for that, and the repeat is
dropped unless it names a trigger found in both the instruction and the message
(`src/client/restart_check.rs`; root `AGENTS.md`, "A client that starts its instruction over").

`answer_schema` (on `start_server`, `start_client`, `update_server`, `update_client`) is
hot-applied and survives a restart: `true` or `false` turns schema-constrained answers on or
off for that instance, and omitting it follows the process-wide `--llm-answer-schema`
(`src/llm/AGENTS.md`). It is applied right after the instance is created, so a client that
answers its connect event inside `connect()` answers that one event under the process-wide
setting.

## Reusing the model's answers (`export_rules`, memoisation)

Both features live in `src/llm/answer_reuse.rs` (shared) and `src/llm/rule_export.rs`, and
both read `AccessLogEntry::answered_by` — `"model"`, `"cache"`, `"rule"` or `"upstream"` — which
the shared paths (`action_helper::call_llm`, `llm_budget::call_llm_for_client`) record.
Entries a protocol logs itself carry none and are ignored by both.

**`export_rules { server_id | client_id, apply?, fallback?, save_to? }`** derives static rules
from the instance's `model`/`cache`/`upstream` entries ("record with the model, or with a real
server, replay without it"):

- per event type, the fewest event fields that explain why the answers differ become each
  rule's `match` (an HTTP method + path, a DNS name), plus every other field that was constant
  and that the recording never showed to be irrelevant — so a rule is narrower rather than
  wrong. Fields describing the connection or client (`answer_reuse::TRANSPORT_INCIDENTAL_FIELDS`:
  `Host`, which carries the port, `User-Agent`, `Accept*`, `Content-Length`, `Connection`, …)
  are conditions only where the recorded answers differed by them, so rules recorded on one
  port replay on another;
- per-request fields (`answer_reuse::PER_REQUEST_FIELDS`: `query_id`, `id`, `tag`, `xid`,
  `client_port`, …, top-level only) are never conditions, and where an answer echoes one it
  becomes a `{{event.<field>}}` reference;
- every rule is validated by `parse_event_handlers` and replayed against each recorded event it
  covers before it is offered; groups the model answered differently with nothing to tell them
  apart are listed as undetermined, and answers that were empty (the model said nothing),
  failed, carried credentials, answered a batch, or also wrote memory/tasks/logs are listed as
  skipped;
- the returned table is the derived rules, then the instance's other rules, then the fallback:
  `keep` (default — the instance's own `*` rule), `llm`, `manual`, or `fail` (a `*` static rule
  with `faults: {fail: "unavailable"}`: anything unrecorded gets the protocol's fail-closed
  reply and no model is asked). The instance's `upstream` rules are never part of the table —
  the recording is meant to outlive the real server — and the summary counts them as left
  out. `apply: true` hot-applies
  it through `management::update_server`/`update_client`; `save_to` writes the instance with that
  table as a `.netget` file (`save_load::save_with_handlers`) that `--load` replays.

Rule matching gained an optional `match` object on each handler (field path → exact JSON
value; a missing field reads as `null`), validated in `parse_event_handlers` and used by
`EventHandlerConfig::find_handler_for`. `find_handler(id)` still ignores it, which is the
"might a rule answer this kind of event" question protocols ask without an event in hand.

**Memoisation** (`memoize_ttl_secs`, off by default) answers an event identical to one the
model answered within the TTL — same type, same data less per-request fields, same instruction,
memory and per-event handler instruction — with the stored actions re-rendered for the new
event, and logs it `answered_by: "cache"`. Rules and scripts still run first; a batch, a
credential-bearing event, a failed answer, an empty answer, or one that wrote memory/tasks is
never stored or replayed. With `history` on, answers are per connection unless
`memoize_across_connections` is set. 256 answers per instance, oldest dropped.

Tests: `tests/answer_reuse_test.rs` (HTTP and DNS record → export → apply → replay with zero
model calls, the `.netget` round trip, memoisation hits/expiry/failures/connection scope).

**Recording a real server (`upstream` rules).** `{"type":"upstream","address":"host:port",
"timeout_secs":10}` hands an event to a real server of the same protocol through
`Server::forward_to_upstream` (`src/llm/upstream.rs` is the shared half; each protocol's
`upstream.rs` translates the real answer into its own actions, exactly or not at all). Only
servers whose `Server::upstream_event_types()` is non-empty accept the rule — HTTP
(`http_request`) and Redis (`redis_command`) today; `parse_event_handlers_for` refuses it
elsewhere, on a client, and for an event the protocol does not forward. A failed or
untranslatable forward is `decision=fail_closed_upstream` and records nothing. Adding a
protocol is implementing those two trait methods; shared code does not change. Tests:
`tests/record_replay_test.rs` (real `redis-server` and Python `http.server`, required, not
skipped), `tests/record_replay_cli_test.rs`.

**`synthesize_script { server_id, language?, attempts?, apply?, save_to? }`**
(`src/llm/script_synthesis.rs`) asks the model for one Python or JavaScript script handler that
reproduces the server's recorded `model`/`cache` answers (the same skip rules as
`export_rules`), runs it on every recorded exchange — at most 200, the ones left out of the
prompt included — and compares the actions exactly. A disagreeing script is sent back with
the differences, up to `attempts` (default 2, max 4) model calls. Only a script agreeing with
every exchange is installable: `apply` installs it (existing deterministic rules, then one
script rule per recorded event type, then the rest) and `save_to` writes the `.netget`;
otherwise the tool returns an error result with the report and the last script, and nothing
changes. Validation runs without a connection and with the instance's current memory. Tests:
`tests/script_synthesis_test.rs`.

## Fault injection (`faults` on a rule)

A rule in `event_handlers` may carry `faults`, on every path that takes rules (`start_server`,
`start_client`, `update_*`, `--server-handlers` / `--client-handlers`, `.netget` files,
`open_server` / `open_client`). The faults apply whoever answers the event — static, script,
`manual`, or the model through an `llm` rule — so "the model answers, one reply in ten is held
3 s" is `{"type":"llm",…}` with `"faults": {"delay_ms": 3000, "probability": 0.1}`.
`src/faults/mod.rs` is the reference; `docs/guides/FAULT_INJECTION.md` is the user guide.

`faults` is one block or an array of up to 8. A block says what to do:

| Key | Effect | Where |
|---|---|---|
| `delay_ms`, `delay_ms_range: [low, high]` | hold the answer before it is executed (for an `llm` rule, hold the event before the model is asked) | every server and client |
| `drop: true` | zero actions; the handler is not run | every server and client |
| `fail: true \| "overloaded" \| "unavailable"` | the dispatch returns `Err(FaultInjected)`, so the protocol takes its own fail-closed path | every server and client |
| `truncate_bytes: N` | write N bytes of the reply, then close | servers declaring `.transport_faults()` |
| `reset: true` | close with a RST; alone, instead of answering | same |
| `slow_drip: N` | write the reply at N bytes per second | same |

and when: `probability` (0–1) with an optional `seed`, `every_nth`, `after_n`, `first_n`. All
given conditions must hold; a rule's matches are counted from 1; each block has its own
SplitMix64 generator, seeded by `seed` or at random. Counters and generators belong to the
parsed table (`FaultSet` shares them across the clones the dispatcher makes), so replacing an
instance's rules starts them over.

**`drop` is not `fail`.** `fail` is an outage: `call_llm` returns an error classified by
`WireFailure` (`true`/`"overloaded"` as a saturated backend: HTTP `503` + `Retry-After`, RESP
`-LOADING`; `"unavailable"` as a failed one: HTTP `500`), and DNS answers `SERVFAIL`. `drop`
is the handler answering with nothing: `call_llm` returns `Ok` with no actions, and the
protocol does what it does for that (TCP and Telnet say nothing and keep the connection; HTTP
sends its `default_response` or `500`).

**Where it is implemented.** The protocol-independent faults live in the two shared
dispatchers, `try_execute_event_handler_with_faults` and
`try_execute_client_event_handler_with_faults` (`src/llm/event_handler_executor.rs`), which
`call_llm` and `client::llm_budget` call; no protocol has code for them. A rule with faults
is never folded into a batch (`routes_to_one_model_call`), so each event is counted.

**Transport faults need a seam, and only some servers have it.** No shared code sees a
server's payload bytes except where the protocol wrapped its stream in
`capture::tcp::CapturedStream`. A server that also calls `.with_fault_slot(state, server_id,
connection_id)` on that wrapper registers the connection in `AppState::faults`
(`src/faults/transport.rs`) and declares `.transport_faults()` in `metadata()`: `tcp`,
`telnet`, `http` and `redis` today (`get_protocol_docs` says which). The dispatcher arms the
connection's slot when a fault fires and clears it when the next event on that connection is
dispatched; the wrapper counts and paces the writes and closes the socket itself, with
`SO_LINGER` 0 for a RST. On any other server, on every client, and for handlers parsed with no
protocol, a rule carrying `reset`, `truncate_bytes` or `slow_drip` is **refused when it is
parsed**, naming the key and the servers that support it. `dns` adopted capture but answers
mostly over UDP, where there is no connection to cut, so it does not declare it.

**Validation** is in `parse_event_handlers` (`FaultSet::parse` and
`validate_transport_faults`): an unknown key, a value out of range (`probability` outside 0–1,
`delay_ms` above 600 000, `every_nth: 0`), `drop` with `fail`, a transport fault with either, a
`seed` with nothing to seed, and a block that injects nothing are errors naming the key.

**Where it shows.** One `Log` INFO line per fired kind, on the status stream and in
`netget.log`: `decision=fault_delay`, `fault_drop`, `fault_fail`, `fault_truncate`,
`fault_reset`, `fault_slow_drip`, and `fault_not_applied` when a transport fault fired for an
event that arrived on no registered connection. The access-log entry carries `fault`
(`{"fired": ["delay"], "delay_ms": 3000, "rule": "http_request", "match_count": 7}`), shown by
`list_access_logs` and `get_access_log`; an event a `drop`, a `fail` or a close-before-answer
decided has `answered_by: "fault"` and no actions, and is not counted among the failed events.
`server_status` / `client_status` list each rule's faults, and the dashboard's rule row shows
`⚡` with the same summary.

Tests: `tests/fault_injection_test.rs`, every assertion from the peer's side of a loopback
socket (elapsed time for delays and the drip, status codes for the schedules and the seeded
pattern, bytes-then-EOF or `ECONNRESET` for the transport faults).

## Packet capture (`capture`)

`start_server`, `start_client`, `update_server` and `update_client` take `capture`: `true`
(`netget-<server|client>-<id>-<protocol>.pcap` in the capture directory — `--capture <dir>`, else
the working directory), a file path (relative paths land in the capture directory), or `false`
to stop. It is validated before anything starts (a missing directory, or an existing file that
is not a pcap, is refused; NetGet never overwrites one), begins before the protocol binds or
connects, and is hot on update. A restart forced by another field keeps the capture, appending to
the same file. `server_status` / `client_status` print a `Capture` line — path, packets, payload
bytes, drops, rotations — and say so when the protocol does not feed capture (its file stays
empty); see `src/capture/mod.rs` for which do. Stopping the instance closes the file.

## Server teardown and state reaping

`stop_server` / `stop_all` go through `AppState::remove_server()`, which owns the
whole teardown rather than leaving half of it to the caller:

- every background task registered with `AppState::register_server_task()` is
  **aborted** (dropping a Tokio `JoinHandle` only detaches the task, so the abort is
  what releases the listening socket);
- the scheduled tasks scoped to that server — **and** to its connections — are
  cancelled.

The cleanup used to live only in the TUI's stop paths (`cleanup_server_tasks`), so the
MCP tools left orphaned tasks behind on every stop. Doing it inside `remove_server` is
what stops that recurring — no caller can forget half the teardown.

`tests/mcp_stop_cleanup_test.rs` pins this from the tool surface rather than the state
API (`tests/server_stop_cleans_scheduled_tasks_test.rs` covers the latter), so a
rewrite of `stop_server`/`stop_all` that stops routing through `remove_server` fails a
test instead of shipping. It needs to see behind the tools — a tool result is text, and
`stop_server` reports "stopped" whether or not the tasks went with it — so
`NetGetMcpService::app_state()` exposes the service's `AppState` (a clone of the `Arc`,
i.e. the live state the tools mutate).

**Scheduled tasks now fire in MCP mode.** A dedicated ticker (`spawn_task_ticker`, started from
`create_shared_state` alongside the reaper) drives `execute_due_tasks_owned_public` on a **1s** cadence
(`TASK_TICK_INTERVAL_SECS`, matching the TUI event loop and the non-interactive runner, with
`MissedTickBehavior::Skip` so a slow batch cannot stampede catch-up ticks). So `start_server`'s
`scheduled_tasks` array and the `schedule_task` action now actually execute over both the STDIO and
HTTP transports (which share the one `SharedState`). Scoping is not re-implemented in the ticker:
`execute_due_tasks_owned_public` reads the live task set from `AppState` each tick, so Global / Server /
Connection scoping — and the removal of server-/connection-scoped tasks by `remove_server` on
`stop_server`/`stop_all` — are honoured exactly as in the TUI; only Global tasks persist a server
stop. The shared service owns the reaper, ticker and status-drain handles; dropping
its final STDIO/HTTP service owner stops them. Holding an AppState clone alone does
not keep the MCP timers running. A per-service cancellation token also cancels
already-launched MCP scheduled executions and marks their retained task definitions
Failed. Executions launched by another AppState owner are unaffected. The ticker
finishes any current claim/spawn batch before stopping, avoiding stranded claims.

`register_server_task()` stores a `Vec` of handles per server, like the client side:
a protocol with two long-lived loops (a UDP listener plus a TUN reader) gets both
aborted instead of only the last-registered one.

MCP mode also runs its own **reaper** (`spawn_state_reaper`, started from
`create_shared_state`), ticking every 5s over `cleanup_old_servers`,
`cleanup_closed_connections`, `cleanup_old_connections` and
`cleanup_old_conversations`. The TUI drives these from its event loop; MCP mode has
no such loop, so without the reaper an LLM-initiated `close_server` — which marks a
server `Stopped` rather than removing it — left the entry in `AppState` forever.

## Access Logs

Every network event a protocol server handles is recorded as an `AccessLogEntry`
in a bounded ring buffer on `AppState` (last **1000**, oldest dropped). The **request**
is the structured event data (e.g. HTTP method/path/headers); the **response** is
the action JSON the LLM produced (e.g. `send_http_response`). Recording happens
centrally in `action_helper::call_llm` after the event is handled, so it works for
every protocol without per-protocol wiring.

- `list_access_logs { limit?, client_id?, server_id?, since_id? }` — newest-first summaries
  (id, age, owner, protocol, request→response, and what answered it where recorded).
  `client_id` / `server_id` narrow to one instance (both at once is refused); `since_id` returns
  only entries with a larger id, for polling what happened since the last look.
- `get_access_log { id }` — full request and response JSON for one entry, with `answered_by`.

For cursor-based polling, call `read_access_log_page { cursor?, limit?, client_id?, server_id? }`.
Each result has `entries`, `cursor`, `has_more` and `gap` in structured content and JSON text.
Entries contain IDs, timestamps, owners, protocols, connection IDs, event types, and answer
sources. Use `get_access_log` for request and response payloads while they are retained.

- Omit `cursor` to start at the oldest retained entry. The default page size is 20 and the
  accepted range is 1–100. Entries are oldest first.
- Pass the returned cursor with the same owner filter to continue. `has_more` means the log
  had another matching entry when the page was read. Keep the cursor after an empty page or
  a page with `has_more: false` for the next poll.
- `gap: "retention"` means the global ring evicted entries past the cursor. With an owner
  filter those entries may include matching traffic. `gap: "reset"` means the cursor came
  from another log instance. Both cases resume at the oldest retained entry. A fresh cursorless
  read starts at the retained history with `gap: null`.

**Clients record too, and entries carry an owner.** `AccessLogEntry` has
`server_id: Option<u32>` and `client_id: Option<u32>`, exactly one set, both
`skip_serializing_if = "Option::is_none"` — so a server entry's JSON is
byte-identical to what it always was and existing consumers are unaffected.
`AppState::list_access_logs_for(owner, limit)` filters per instance (what the
dashboard's per-band request panes use). Client entries come from
`llm_budget::call_llm_for_client` and from injected `send_to_client` actions
(event type `injected_action`).

**A server event whose handling failed outright is logged too**
(`action_helper::record_failed_event_access_log`): its response is one
`{"type": "FAILED: <event id>", "error": "<why>"}` entry and it records no `answered_by`.
`list_access_logs` and the recent events in `server_status` print the reason beside it
(`FAILED: redis_command (cannot connect to Ollama at http://127.0.0.1:1 …)`), and the
activity counters count it as failed (`app_state::is_failed_event_response`), not as an
answer with one action.

**`--access-log-file <PATH>`** (applied by `cli::observability::apply`, here and in every other
way of running) also writes each entry as one JSON line, redacted with
`utils::redact::redact_sensitive` and size-capped with rotation
(`state/access_log_file.rs`; user docs in `docs/guides/OBSERVABILITY.md`). It is queued from
`AppState::record_access_log_inner` outside the ring's lock to a writer thread over a bounded
channel; a full queue drops and counts the line rather than delaying an answer.

One limitation worth knowing: a **client** entry records the actions that were *produced*,
not executed, because execution happens later inside the client's own connection loop, which
does not report back. The `send_to_client` path is honest about outcomes via
`ClientSendOutcome`.

## Metrics

`state/metrics.rs` keeps what the access log cannot see, per instance, behind its own short
`std::sync::Mutex` (never `AppState`'s lock): connections accepted
(`AppState::add_connection_to_server`, a new id only), model calls with their latency and
failures (around `generate_with_tools_and_retry` in `action_helper::call_llm_inner` and
`call_llm_for_client_with_earlier`), rule hits by kind (`event_handler_executor`, when a script,
static or manual rule handled the event), and per server event: the time from
`call_llm_with_earlier` starting to its outcome, and on failure the `WireFailure` category the
error classifies as (an injected `fail` fault is not counted). `server_status` /
`client_status` print it as `### Metrics` (`activity::metrics_section`); `get_metrics` and the
`--metrics-port` endpoint (`cli/observability.rs`) render it with the access log's
`AccessActivity` as Prometheus text (`metrics::render_prometheus`). Counters are dropped with
the instance. Clients get connections, model calls and rule hits; event latency and failure
categories are kept per server, where a peer is waiting on the answer.
`tests/metrics_and_access_log_file_test.rs` drives all of it, model-free.

## Local listeners (`list_local_listeners`)

`list_local_listeners { transport?, port? }` lists this host's TCP sockets in LISTEN and UDP
sockets bound to a port — address, pid, process name — so an agent looking for something to
point a client at does not shell out to `lsof` / `ss`. Read-only. The table comes from the
`listeners` crate (libproc on macOS, procfs on Linux, also Windows and the BSDs; a native-only
optional dependency enabled by `mcp-stdio` / `mcp-http`), read on a blocking thread; on any
other OS, and in the wasm build, the tool returns an error saying it is unsupported. A socket
owned by this process is labelled with the server on its port (`this NetGet — server #3
(http)`), one owned by another process named `netget` as `another NetGet process`. Without
root, other users' processes are not visible — the result says so.

## Startup configuration

`create_shared_state` is MCP's equivalent of the TUI's startup block, and must stay in
step with it. `--mcp` / `--mcp-http` return from `cli::run()` **before** every
`configure_rate_limiter` / `set_selected_scripting_mode` / `set_event_handler_mode` call
site, so anything the TUI or `non_interactive` applies has to be applied here too or the
flag is silently dead in headless mode. It used to build a bare `AppState::new()`, which
hard-codes `RateLimiterConfig::default()`, `ScriptingMode::On` and
`include_disabled_protocols: false` — so `--llm-max-concurrent`, `--llm-token-limit`,
`--llm-token-window`, `--env`, `--no-scripts`, `--handler` and
`--include-disabled-protocols` were all accepted and ignored, and the LLM client was built
without `with_app_state` (no token accounting) or `with_mock_config_file`.

All of those are wired now, plus the model falling back to the saved setting and `Ask`
web-search degrading to `Off` (MCP has no terminal to prompt on, same as the
non-interactive runner). `tests/mcp_startup_config_test.rs` asserts each one from the
service's `app_state()`, so a new flag that skips this path fails a test.

**The scripting runtimes are not probed here.** `AppState` used to run `python3 --version`,
`node --version`, `go version` and `perl` while it was built, ahead of the `initialize` answer:
measured on a debug build (13 November 2026, a loaded machine, 15 starts each), `initialize`
was answered in a median 206–466 ms with the probes and 31–34 ms without. Nothing at startup
probes now (`tests/scripting_environment_lazy_test.rs`); the first prompt that lists the
runtimes, the first script handler, or an `--env <runtime>` check probes once
(`AppState::get_scripting_env`). Checking `--env on` / `off` — what a saved setting usually
says — needs no runtime and does not probe (`AppState::scripting_mode_available`).

**The configured model is checked against the endpoint before it is stored**
(`llm::model_selection::resolve_configured_model`). Ollama lists its models, so a configured
model it does not have is replaced by the largest installed one — the dashboard's choice — and
the replacement is a `Model note` in `get_status` naming the missing model and the endpoint.
An OpenAI-compatible endpoint's list is advisory (aliases and routed names are often served
unlisted), so there an unlisted model is kept with a note; an endpoint that cannot be asked
keeps the configured model, noted as unverified. `--llm-agent` is not checked: the calling
agent answers whatever the model name. With no model configured nothing is asked at startup;
the first request auto-selects one and stores it (`ensure_state_model`), so `get_status` names
the model requests actually use.

**`set_model` never refuses a model.** The operator may be about to `ollama pull` it, or the
endpoint may serve a name it does not list, so the tool stores whatever it is given. When the
endpoint lists its models and this one is not among them, the reply carries a warning naming
the model, the endpoint and the installed models, and the same warning stays on `get_status` as
its `Model note`; an endpoint that cannot be asked gets an "unverified" warning instead. The
check is advisory here because two other places tell the truth at the moment it matters:
`get_status`'s `Model check` asks the endpoint live every time, and a request that meets the
backend's model-not-found fails with "not installed" naming the model and the endpoint (below).
`tests/llm_model_not_installed_test.rs` covers startup, `set_model` (listed and unlisted) and a
request meeting Ollama's 404.

**A backend failure is not a bad answer.** The transport raises `llm::LlmBackendError`
(model not installed, unreachable, timed out, key rejected, refused with a status) naming the
model and the endpoint. The conversation layer does not retry it and does not wrap it in
"failed to generate valid response after retries" (`backend_error::LlmContextExt`); the
access-log failure entry, the ERROR log line and `get_status`'s `Last LLM backend failure`
all carry its text. `OllamaClient::record_backend_outcome` records every one for
`get_status` — an unreachable endpoint and a timeout included, which are raised before any
response exists and so never pass through `report_backend_failure` — and a later success
clears it. The peer still gets only a `WireFailure` category.

## LLM Backend

Protocol servers started via `start_server` are driven by NetGet's own configured
LLM client (`SharedState.llm_client`), built once from the CLI args. Three
mutually-exclusive sources:

- **Ollama** (default) - local Ollama instance, or
- **OpenAI-compatible** - when `--openai-url` / `--api-key` are provided, or
- **Agent queue** - when `--llm-agent` is set (see below).

MCP **sampling** (routing protocol-server LLM calls back to the MCP client's model
via the spec's `sampling/createMessage`) is intentionally **not** supported: that
capability is being removed from the MCP spec. Agent-LLM mode below achieves the
same "the calling agent is the model" outcome with our own tool workflow, so it is
spec-independent.

## Agent LLM Backend (`--llm-agent`)

`netget --mcp --llm-agent` builds an `OllamaClient` backed by a
`crate::llm::agent_queue::LlmRequestQueue` instead of contacting any model. Every
protocol-server LLM call (all of them — `chat_with_tools` and `generate_with_format`
route through the new `LlmBackend::Queue` arm) enqueues a request and blocks until
the calling MCP agent answers it, or until `--llm-agent-timeout` (default 300s)
elapses, at which point the call errors and the connection resets to Idle — exactly
like an Ollama/OpenAI timeout.

Wiring: the queue is created in `create_shared_state`, embedded in the queue-backed
`llm_client`, and a clone of the `Arc` is stored in `SharedState.agent_queue`.
`start_server` already copies `SharedState.llm_client` into `AppState`, so every
server produced to the queue automatically. A placeholder model (`"agent"`) is
pre-seeded so `ensure_model_selected` never reaches out to Ollama's `/api/tags`.

Agent workflow:
1. `get_next_llm_request { wait_seconds?, lease_seconds?, include_prompt? }` claims
   the next request. It returns `structuredContent` plus a compact JSON text view:
   `request_id`, `context` (instance instruction, handler instruction, memory,
   connection history and explicit event data), deadline, offered action schemas,
   `claim_token` and lease expiry. Network events do not repeat the general model
   prompt. `include_prompt: true` retrieves the original messages; non-event calls
   retain their messages automatically. Validator corrections survive in `continuation`.
2. `answer_llm_request { request_id, claim_token?, actions }` hands actions to the
   protocol. New clients should echo the token; omitting it preserves old clients.
   A token from an expired/reassigned claim cannot answer or release the new claim.
3. `answer_and_get_next_llm_request` accepts the answer fields plus the get-next
   fields. It commits the answer first, then waits for the next event in one call.
4. `get_llm_request { request_id, include_prompt? }` retrieves even a claimed request
   after an interrupted tool result. `release_llm_request { request_id, claim_token? }`
   makes it immediately available again. Claims default to 60 seconds, configurable
   from 1 to 300; a long poll also wakes when an existing claim expires. Request
   deadlines still apply independently. Tokens differ across process restarts.
   `renew_llm_request { request_id, claim_token, lease_seconds? }` keeps an active
   claim alive; an expired claim cannot be renewed.
5. `list_llm_requests` includes owner/connection identifiers, protocol, event,
   HTTP method/path and deadlines. `get_agent_status` reports waiting consumers,
   claimed work, recent listener activity and the last 64 terminal request timings.

Every producer holds a queue cleanup guard. When a browser disconnects, a server
stops or the model future is otherwise cancelled, dropping that guard removes its
request immediately. A cancelled long poll also releases its listener count. A
claim whose tool response was lost is recovered by id, release, or lease expiry.

`get_agent_status` reports monotonic queue wait, agent wait and total wait, with
wall timestamps and instance/event identifiers for correlation. `answered` means
handed to the protocol, not delivered to a peer. HTTP separately logs
`request_received` and `response_ready` (handler completion, not proof of network
delivery). Lifecycle logs contain identifiers/timings, never event payloads.

### Supported listener client

With `mcp-http` compiled, `netget --agent-connect http://127.0.0.1:18040/mcp`
connects to an existing `netget --mcp-http 18040 --llm-agent` process. Create the
protocol server using the normal `start_server` MCP tool. The listener uses rmcp's
HTTP/SSE transport, keeps the session open, reconnects after transport/server
failure, and accepts `NETGET_MCP_TOKEN` for authenticated endpoints. Loopback
connections bypass environment proxies. TLS verification remains enabled.

Stdout is JSON lines: `{"type":"request","request":{...}}`. Write one answer line
on stdin: `{"request_id":1,"claim_token":"<echo from request>","actions":[{"type":"send_http_response","status":200,
"headers":{"Content-Type":"text/html"},"body":"<h1>Hello</h1>"}]}`. The listener
requires the host to echo the current claim token, rejecting delayed answers even
when numeric ids are reused after a restart. It renews its 60-second lease every
20 seconds while composing. If the client disappears, another listener can recover
its work after the lease. Status is on stderr; malformed
answers can be corrected without abandoning the request. Answers are acknowledged
before polling again; stdin EOF and Ctrl+C stop the client, releasing a current
claim. Input lines are capped at 16 MiB. An unacknowledged answer is checked against
its claim on reconnection, so a restarted server's reused numeric id cannot receive
an old answer.

The host must actively consume and answer these events. A persistent connection
alone cannot wake a chat agent after its host has ended the agent's turn. Hosts
supporting the Events extension or Claude Code Channels below can react to push.

Legacy notification paths (also available alongside the extension below):
- **Long-poll** (reliable default): `get_next_llm_request(wait_seconds)` blocks
  server-side (rmcp runs each request in its own task, so it never blocks other
  tools). `wait_seconds` is capped at 120 to stay under client tool-call timeouts.
- **FIFO push** (`--llm-agent-pipe <PATH>`): the new request id is written to the
  named pipe (created if absent) on each enqueue, so an idle agent can block-read it
  (`read id < pipe`) instead of polling. Best-effort — if no reader is attached the
  non-blocking write is dropped; the long-poll tool is the source of truth.
  Existing paths must be actual FIFOs, not regular files, directories or symlinks.
  Every notification also opens without following symlinks and checks the opened
  descriptor is still a FIFO, so replacing the path after startup cannot overwrite
  a regular file. The configured path and its parent directories remain trusted
  local configuration: these checks do not authenticate another FIFO's owner or
  protect traversal through attacker-controlled ancestor directories.

Note: the answer must use an action offered for that event. Using an action the
event does not expose (e.g. `close_connection` on `tcp_data_received`) triggers
NetGet's unknown-action retry, which enqueues a *second* request.

## Events extension and Claude Code Channels

The implementation pins **SEP-3415 revision `b08e4f9dd684f39d846d94089487fbeb28e666f5`**:
<https://github.com/modelcontextprotocol/modelcontextprotocol/pull/3415>.
The older working-group design sketch differs: the SEP requires protocol
`2026-07-28`, puts `io.modelcontextprotocol/events: {}` under
`capabilities.extensions`, and adds `resultType: "complete"` to results. Modern
stdio clients use `server/discover` and per-request `_meta` fields
`io.modelcontextprotocol/protocolVersion`, `io.modelcontextprotocol/clientInfo`
and `io.modelcontextprotocol/clientCapabilities`; they do not initialize. Legacy
clients still initialize and can use the same event methods as a compatibility
backport. No list-change capability is advertised: the event catalog is static.

`events/list` advertises these event types and their input/payload schemas:

| Event | Source | Read/control tools |
|---|---|---|
| `llm.request.pending` | Agent backend queue submission, with `--llm-agent` | `get_next_llm_request` to claim, `get_llm_request` to inspect, `answer_llm_request` to answer |
| `intercept.pending` | A `manual` handler parks a request | `list_intercepts`, `answer_intercept`, `fail_intercept` |
| `access_log.recorded` | Central server/client access-log insertion | `get_access_log` |

Each descriptor supports exact optional identifier filters (`request_id`,
`intercept_id` or `access_log_id`, plus `server_id`, `client_id`, `connection_id`),
`event_type`, and `protocol` where available. Unknown keys or wrong types fail
`InvalidParams`. Payloads contain identifiers and deadlines, never full prompts,
wire bodies, memory or claim tokens. Retrieve authoritative state through the tools:
an observed request may already have been claimed, answered or expired. The queue
and intercept code retain their existing validation and answer semantics.

**Polling**: `events/poll {name, arguments?, cursor?, maxAgeMs?, maxEvents?}`.
A missing/null cursor starts at now with an empty batch and a fresh cursor.
Responses carry `events`, `cursor`, `truncated`, `hasMore` and `nextPollMs` (1000).
The default batch is 100, capped at 1000. Drain `hasMore` immediately. Polling is
a protocol request, not a tool call, and never claims work.

**Stdio push**: `events/stream {name, arguments?, cursor?, maxAgeMs?}` stays open.
`notifications/events/active` confirms the start position, followed by
`notifications/events/event`. Every message carries the parent JSON-RPC request
id at `params._meta["io.modelcontextprotocol/subscriptionId"]`. Quiet streams
send `notifications/events/heartbeat` every 30 seconds, carrying the checked
cursor. Cancel with `notifications/cancelled {requestId}`. Each session permits
64 concurrent streams, separate from ordinary tool calls; cancellation and EOF
release them. Clients must exempt streams from ordinary request timeouts.

The shared journal (`events/journal.rs`) retains the latest **1024 occurrences**
across all event types, in memory. Stable process-unique event IDs support
deduplication across deliveries. Cursors advance over nonmatching events too.
Retention overflow, a previous process's cursor, a cursor ahead of the current
position, or `maxAgeMs` skipping history sets `truncated: true`. A push gap sends
a new `active` before continuing. Malformed cursors are `InvalidParams`.
State and history do not survive restart; clients can reconcile through the tools.

**Claude Code Channels**: stdio also advertises
`experimental: {"claude/channel": {}}`. After legacy initialization, actionable
`llm.request.pending` and `intercept.pending` occurrences are emitted as
`notifications/claude/channel {content, meta}`. `content` is the JSON occurrence;
`meta` contains string `event` and `event_id` values. Modern clients can opt in
with `experimental["claude/channel"]` in the per-request client capabilities of a
`subscriptions/listen {notifications:{}}` request. Its first notification is
`notifications/subscriptions/acknowledged`; channel messages carry the parent
subscription ID in `_meta`, and cancellation/EOF end that stream. Declaring the
capability on an ordinary modern tool request does not subscribe to channels.
Access logs are available through Events but do not flood the agent channel.
If a slow channel consumer falls behind retained history, a JSON `events.gap`
observation carries `truncated: true`; reconcile pending work through the tools.
Claude Code's own per-session opt-in decides whether it consumes the channel;
server advertisement alone cannot enable it. During research preview a configured
bare server uses `claude --dangerously-load-development-channels server:netget`.
The development flag is interactive-only; organization policy still applies.
There is no channel delivery acknowledgment. Choose one delivery mechanism, or
deduplicate by `eventId` if consuming more than one. Nothing is auto-claimed.

No webhooks are advertised or implemented. `events/subscribe` / `events/unsubscribe`
return `Unsupported` (`-32026`, deliveryMode=webhook). Unknown events use `NotFound`
(`-32023`), and the stream cap uses `ResourceExhausted` (`-32025`).
HTTP sessions retain the old transport and only advertise poll delivery in their
event descriptors; modern negotiation and push/Channels are specific to stdio.

`tests/mcp_events_stdio_test.rs` uses actual JSON-RPC lines through the binary's
stdio serving path, independent of rmcp's client models. It checks discovery,
advertisement, poll/replay/filter/gap behavior, concurrent streams, heartbeats,
cancellation/EOF, and real TCP replies driven by Events and Channels.

## Logging

All logging goes to stderr (stdout is JSON-RPC). Status messages from protocol servers are drained to stderr with `[NETGET]` prefix.

## Gaps that were fixed, and what is still not checked at creation

**All six gaps this section used to list have been fixed, and it kept claiming them.**
Re-verified against `src/mcp_stdio/` (September 2026) and `src/events/handler.rs` (October 2026):

| Former gap | Status |
|---|---|
| No client tools | **Fixed** — `start_client`, `list_clients`, `client_status`, `stop_client` all exist in `tools.rs` |
| `start_server` cannot pass `interface` / `mac_address` / `scheduled_tasks` / `initial_memory` / `feedback_instructions` | **Fixed** — all are tool params and are passed through |
| `send_first` accepted as `_send_first` and ignored on every path | **Fixed** — `params.send_first` is passed and folded into `startup_params`, though only where the protocol declares it |
| `get_protocol_docs` returns TUI docs describing an uninvokable API | **Fixed** — `docs.rs` is MCP-shaped and mentions neither `open_server` nor `base_stack` |
| `stop_server`/`stop_all` skip `cleanup_server_tasks()` | **Fixed** — teardown moved inside `AppState::remove_server`, pinned by `tests/mcp_stop_cleanup_test.rs` |
| Unknown action names in `event_handlers` accepted at startup | **Fixed** — `EventHandler::parse_event_handlers` runs `validate_static_action_names` on every static handler before anything is registered (`start_server`, `start_client`, `update_*`, `open_server`/`open_client`), and the error names the valid actions; pinned by `tests/static_handler_action_catalog_test.rs` |

**Everything the dashboard's buttons do is a tool too** — `send_to_client`, `send_to_peer`,
`disconnect_peer`, `list_intercepts`, `answer_intercept` (`[]` = answer with nothing) and
`fail_intercept`. Each validates the action `type` against the target's own set before handing
it to a running loop; `server_status` lists connection ids and which accept `send_to_peer`.
There is no `dismiss_intercept` tool on purpose: dismissing *is* failing closed. Details in
`src/mcp_stdio/AGENTS.md` ("Driving by hand").

**What is not checked at creation, and what is by design:**

- **A script handler's actions are only known when it runs**, so they cannot be validated up
  front, and a static handler on an event id no compiled protocol declares has no catalogue to
  check against and is accepted. Neither is silent at runtime: `executor.rs` logs an unknown
  action at ERROR and records a failure.
- **No state persists across process restarts**, which is by design.

**The lesson is about this file, not about MCP.** A "current gaps" list is the part of any
document that rots first, and rotting toward *understating* the code is the dangerous
direction: it tells the next person a capability is missing, so they build around an absence
that is not there. Re-derive such a list before trusting it, and prefer stating how to check
over stating what is true.

A long-running `netget --mcp` process keeps executing its original binary image after a
rebuild. When behavior contradicts the source, confirm which build is actually running before
concluding there's a bug.

## Limitations

- **STDIO is single-session**: one client at a time (HTTP supports many)
- **No elicitation yet**: Interactive config gathering not implemented
- **No dynamic tool list**: All tools exposed from start (no `tools/list_changed`)
- **No sampling**: protocol servers always use NetGet's own LLM backend, never the MCP client's model

## Testing

Automated in-process smoke tests (no Ollama, no real stdio) live in
`tests/mcp_stdio_test.rs` — see `tests/mcp_stdio_CLAUDE.md`. Teardown regressions are
pinned separately in `tests/mcp_stop_cleanup_test.rs`, and the hand-driving tools in
`tests/mcp_client_send_test.rs` and `tests/mcp_intercept_test.rs`; protocol search, status
activity, per-instance access logs and `list_local_listeners` in
`tests/mcp_observability_test.rs`. All drive the real tools over
`tokio::io::duplex`, so they are root-level test files rather than entries in
`tests/server/mod.rs` and are compiled without the mod.rs footgun.

```bash
# Build
cargo build --no-default-features --features mcp-stdio,sqlite  # STDIO
cargo build --no-default-features --features mcp-http,sqlite   # HTTP

# Smoke tests
./cargo-isolated.sh test --no-default-features --features mcp-stdio,sqlite \
    --test inprocess -- mcp_stdio_test:: --test-threads=100

# Claude Desktop config (claude_desktop_config.json):
{
  "mcpServers": {
    "netget": {
      "command": "/path/to/netget",
      "args": ["--mcp", "--model", "qwen3-coder:30b"]
    }
  }
}

# HTTP transport:
netget --mcp-http 8080          # serves MCP at http://127.0.0.1:8080/mcp
```

## Control validation boundary

MCP control rejects action names outside the offered vocabulary. Protocol action
executors own parameter semantics and types; `check_action_types` is deliberately
not a universal JSON-Schema validator. Script handlers are trusted local code,
with the resource/cleanup rules described in `src/scripting/AGENTS.md`; remote
untrusted script execution is outside this control interface's trust model.

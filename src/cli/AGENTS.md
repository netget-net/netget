# The command line (`src/cli/`)

Argument parsing (`args.rs`), the generic server and client startup paths
(`server_startup.rs`, `client_startup.rs` — no per-protocol `match`, see
`docs/agents/architecture.md`), the instance forms every surface applies through
(`management.rs`), the non-interactive runner (`non_interactive.rs`), the scheduled-task tick
(`tasks.rs`) and the native-crash terminal restorer (`crash_restore.rs`, described in
`docs/agents/building-and-disk.md`).

## Ways to run, and the non-interactive run

Three ways to run it: interactive TUI (default), headless (`--mcp` / `--mcp-http`, see
`src/mcp_stdio/AGENTS.md`), and non-interactive one-shot (`src/cli/non_interactive.rs`).

A non-interactive run (a prompt, `--load`, `--server`, `--client`) serves **every** server it
started until all have stopped or Ctrl+C, keeps a clients-only run alive while any client is
connected, and exits **non-zero** if anything it was asked to start failed. `--run-for <SECS>`
and `--exit-after-events <N>` end it with status 0; the event count is the access log's
monotonic total (`AppState::access_log_total`), so it counts every handled event on every
instance whoever answered it. `--ready-file <PATH>` writes a JSON report of every server's bound
address (and every client's target and status) once all of them have started — atomically, and
after removing any stale file at the path, so its appearance is the readiness signal for a
process started on port 0; a run that fails to start never writes it, and MCP and the TUI
refuse the flag. `tests/non_interactive_run_limits_test.rs` drives the binary. `--server <p>`
takes `--port`, `--host`, `--server-params` and `--server-handlers` (MCP's `event_handlers`
shape, as `--client-handlers` is for `--client`); when a `*` rule answers every event the run
asks no model and needs none (`tests/cli_server_direct_test.rs`), and a rule the protocol
refuses (an action it cannot execute) fails the run at once with that reason, before any model
is looked for. `--server` and `--client`
take a protocol *name*, resolved exactly as MCP's `start_server` / `start_client` resolve one
(`resolve_name`: the canonical name, or a stack name or alias only one protocol declares; an
alias several share is refused with their names, free text with suggestions —
`tests/cli_protocol_names_test.rs`). With exactly one server, `--export-rules <PATH>` (and
`--export-fallback keep|llm|manual|fail`) and `--synthesize-script <PATH>` (and
`--script-language`) run MCP's `export_rules` / `synthesize_script` when the run ends
(`RunLimits::finish`) and write the result as a `.netget` file; nothing derived, or a script that
disagrees with any recorded answer, writes nothing and exits non-zero. Interactive and MCP modes
refuse both flags (`tests/record_replay_cli_test.rs`). `-h` is a one-line-per-flag screenful; `--help` has each
flag's detail and the examples (`tests/cli_help_test.rs`). The test
fixture helpers built on it are `crates/netget-fixture` (Rust, depends only on `serde_json`) and
`sdk/python/netget_fixture` (stdlib, plus a pytest plugin); `tests/fixture_helpers_test.rs`
runs both against this tree's binary and needs `python3` with pytest. Neither is published.

`--no-model` disables model discovery and inference for explicit CLI fixtures and MCP.
Static, script and manual handlers can still answer. If a missing interpreter causes an
event to fall through to the model, the protocol's normal failure response reaches the peer.

## Observability flags and the connect hint

`--access-log-file <PATH>` (with `--access-log-max-bytes`, `--access-log-keep`) and
`--metrics-port <PORT>` (with `--metrics-host`, default `127.0.0.1`) are applied by
`observability::apply` right after the `AppState` is built, in every way of running — the
dashboard, `--mcp`/`--mcp-http` (`create_shared_state`), a prompt, `--load`, `--server` and
`--client` — and a file that cannot be opened or a port that cannot be bound fails startup.
The endpoint answers only `GET`/`HEAD /metrics`, reads a request head of at most
`MAX_REQUEST_HEAD_BYTES` within `REQUEST_HEAD_TIMEOUT`, and serves `MAX_CONCURRENT_SCRAPES`
connections at once. `--ready-file` carries `metrics_address`, `access_log_file` and, per
server, `connect_hint`. When a server reaches `Running`, `server_startup` sends
`[SERVER] Server #N (<Protocol>) connect with: <command>` where its protocol declares a
connect hint (`protocol/connect_hint.rs`), so a non-interactive run prints it. User docs:
`docs/guides/OBSERVABILITY.md`; tests: `tests/metrics_and_access_log_file_test.rs`,
`tests/connect_hint_declaration_test.rs`.

## Flags that print and exit

`--docs` prints every compiled protocol's documentation. `--dump-protocol-catalog <DIR>`
(hidden from `--help`) writes `<DIR>/catalog.json`, the input of netget.net's protocol pages:
every protocol in both registries, with its quick start, from `src/protocol/catalog.rs`. It is
a build step for the website, described in `site/AGENTS.md`, and
`tests/protocol_catalog_test.rs` holds its schema, its coverage of both registries and the
quick starts it composes.

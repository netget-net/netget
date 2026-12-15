# Seeing what a NetGet server is doing

Three things tell you about a running server without reading `netget.log`: the command that
reaches it, NetGet's own counters for it, and — when you ask for it — an access-log file with
one JSON line per handled event.

## How to reach a server: the connect hint

When a server starts, NetGet prints the command a real client uses to talk to it, with the
address it actually bound:

```
$ netget --server redis --port 6380
[SERVER] Server #1 (Redis) connect with: redis-cli -h 127.0.0.1 -p 6380
```

The same command is on the server's card in the dashboard (`connect: …`), in MCP
`start_server`'s second line (``Connect with: `…` ``) and in `server_status`
(`- **Connect with**: …`), and in `--ready-file` as each server's `connect_hint`. A server bound
to `0.0.0.0` or `::` is dialled on `127.0.0.1` or `::1`. A server started with TLS (for
example `tls_enabled: true` on `http`) gets the TLS form of the command.

Each protocol declares its own command, checked against the client's `--help` or manual.
A protocol no standard client can reach as configured (DHCP, mDNS, RTP, HTTP/2 over TLS, …)
says why in its metadata and prints nothing. Many protocols have not been checked yet and print
nothing either; `tests/connect_hint_declaration_test.rs` lists them. A server whose
configuration the command cannot express — a WebSocket `path` or GraphQL `endpoint` other than
the default, an `inetd` service on UDP only — prints nothing rather than a wrong command.

## NetGet's own counters

For every server (and client) NetGet counts:

| Counter | What it is |
|---|---|
| connections accepted | peers a server registered, for its whole life |
| events, by what answered them | `model`, `cache` (a memoised model answer), `rule`, `fault`, `failed` |
| rule hits | events an `event_handlers` rule answered, by kind: `script`, `static`, `manual`, `upstream` |
| model calls, and how many failed | one per model round-trip made to answer events (a batch is one) |
| failed events, by category | what the peer was told: `overloaded` (retry later) or `unavailable` |
| time to answer an event | from the event reaching NetGet's handling to its answer or failure |
| time per model call | how long each model call took |

A client counts its model calls (with their time) and rule hits; connections, failed events and
time to answer are counted for servers only.

Where to read them:

- **Dashboard**: the server's card has a line such as
  `4 conn · model 2 · static 3 · failed: unavailable 1 · answer avg 12ms · p95 ≤25ms · max 40ms`
  once anything has happened.
- **MCP**: `server_status` and `client_status` have a `### Metrics` section; `get_metrics`
  (optionally with `server_id` or `client_id`) returns all of them as Prometheus text.
- **Prometheus**: `--metrics-port <PORT>` serves the same text at `http://127.0.0.1:PORT/metrics`
  (`--metrics-host` binds another address; `0` picks a free port, which is logged and written to
  `--ready-file` as `metrics_address`). Metric names start with `netget_`; each series carries
  `kind` (`server`/`client`), `id` and `protocol` labels. The latency families are histograms
  (`netget_event_duration_seconds`, `netget_model_call_duration_seconds`).

  ```
  netget --mcp --metrics-port 9464
  curl -s http://127.0.0.1:9464/metrics | grep netget_rule_hits_total
  ```

  The endpoint is off unless the flag is given and serves nothing but `GET /metrics`. Binding
  it to anything but loopback exposes instance ids, protocol names and traffic volumes to
  whoever can reach it.

Counters start at zero when an instance starts and go away when it stops.

## The access-log file

`--access-log-file <PATH>` appends every handled event to `PATH` as one JSON line — the same
entry `list_access_logs` / `get_access_log` show: the event, the actions it was answered with,
what answered it and any fault a rule injected.

```
netget --server http --port 8080 --server-handlers '[…]' --access-log-file ./access.jsonl
tail -f access.jsonl | jq -c '{id, event_type, answered_by}'
```

- **Credentials are redacted.** Any field whose name marks a credential — `password`,
  `secret`, `api_key`, `authorization`, `cookie`, `token`, … at any depth — is written as
  `"<redacted>"`. A secret carried in free text (an FTP `PASS hunter2` command line, a body
  that is not JSON) is not recognised; do not ship the file anywhere you would not ship the
  traffic itself.
- **Size-capped.** When the next line would take the file past `--access-log-max-bytes`
  (10 MiB by default) it is rotated: `PATH` becomes `PATH.1`, `PATH.1` becomes `PATH.2`, up to
  `--access-log-keep` copies (3 by default; `0` truncates instead of rotating).
- **Never in the way.** A background thread writes the lines. If it falls 4096 lines behind,
  further lines are dropped and counted in `netget_access_log_file_dropped_lines_total`. Two
  events recorded at the same moment may land in either order; each line carries its `id`.

The in-memory access log (the last 1000 entries, for MCP and the dashboard) is unchanged by
the flag.

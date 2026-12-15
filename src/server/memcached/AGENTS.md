# Memcached Server (text protocol)

TCP 11211. The model is the cache. **Stable** (see "Maturity: the six conditions" at the foot).

One of its three clients is libmemcached 1.0.18's C tools in
`tests/server/memcached/real_client_test.rs` — `memcat` reads a model-invented value,
`memstat` and `memping` accept our `STAT`/`END` and `VERSION` replies. They are a separate C
implementation, invoked as subprocesses and never linked, and `memcat` is picky in exactly the
right place: it reads the byte count out of the `VALUE` header and then reads that many bytes,
so a wrong count surfaces as an empty or truncated result rather than as a pass. Neither test
is `#[ignore]`d and both **fail** rather than skip when the binaries are absent — they printed
`SKIPPED` and returned `Ok(())` until September 2026, a silent pass, which is what held this at
Experimental.

Every write verb rests on two more clients, `tests/server/memcached/python_clients_test.rs`:
**pymemcache** and **python-memcached**, pure-Python clients with their own framers, neither
sharing a line with the other, with libmemcached or with `protocol.rs`. Each runs one session
through every verb the server implements — get, multi-get, gets, set, add, replace, append,
prepend, cas, delete, incr, decr, touch, stats, flush_all, and version and quit (pymemcache) —
and the test records the verbs the server decoded, so a client that substituted one verb for
another fails. Both sessions cross a recording relay and Wireshark's memcache dissector reads
them.

Still unproven: the binary protocol and the meta commands (`mg`/`ms`/`md`), neither of which is
implemented, so no client has been pointed at them.

Files: `protocol.rs` (pure parsing and reply framing), `actions.rs` (LLM vocabulary +
executor), `mod.rs` (listener, per-connection loop).

## The rule this protocol exists to demonstrate: it stores nothing

There is **no map, no table, no file, no persistence of any kind** in this server. Grep for
`HashMap` in `src/server/memcached/` and you will find none. Every `get` is a question put to
the model; every `set` asks the model whether it would have stored the item.

That is the project rule — protocols must not implement storage — and here it is also the
whole point. A hash map is not worth emulating. A model deciding what `session:42` holds is.

The visible consequence, documented in `metadata().notes` so nobody is surprised: **two
successive `get`s of the same key are two independent questions and may legitimately return
different values.** If a key must keep its value, use a script handler (deterministic, no LLM
call) or the generic SQLite facility in `src/state/sqlite.rs` that the model opts into at
runtime. Neither belongs in this directory.

## Wire format

Text protocol only. The binary protocol was deprecated in memcached 1.6 (2020) and is no
longer documented upstream; the meta commands (`mg`/`ms`/`md`) are the sensible next
addition, not binary.

Implemented commands: `get`, `gets`, `set`, `add`, `replace`, `append`, `prepend`, `cas`,
`delete`, `incr`, `decr`, `touch`, `stats`, `version`, `flush_all`, `quit`.

**Byte counting is the thing to get right.** A storage command is
`<cmd> <key> <flags> <exptime> <bytes> [<cas>] [noreply]\r\n` followed by *exactly* `<bytes>`
octets and then `\r\n`. The data block may itself contain `\r\n`, so `parse_storage` counts
rather than scans — searching for a delimiter is the classic memcached implementation bug and
it corrupts every subsequent command on the connection.

Retrieval framing:

```text
VALUE <key> <flags> <bytes>[ <cas unique>]\r\n
<data block>\r\n
...
END\r\n
```

`<bytes>` is computed by `encode_values` from the actual payload length and is **never taken
from the model**. A count that disagrees with the payload desynchronises the client parser
for the rest of the connection, and a model asked to count bytes will eventually miscount.
An empty value list is a cache miss: `END\r\n` alone.

`noreply` is honoured on storage, delete, arithmetic, touch and flush_all: the LLM call still
happens, only the write is skipped.

`quit` is handled in `mod.rs` without an LLM call — it has no reply, so there is nothing to
decide.

## Events and actions

Nine events, one per command shape. Every one is raised by `mod.rs::event_for`, and every one
carries `.with_actions(...)`:

| Event | Raised by | Typical answer |
|---|---|---|
| `memcached_get` | `get` / `gets` | `send_memcached_values` |
| `memcached_store` | `set`/`add`/`replace`/`append`/`prepend`/`cas` | `send_memcached_status` |
| `memcached_delete` | `delete` | `DELETED` / `NOT_FOUND` |
| `memcached_arithmetic` | `incr` / `decr` | `send_memcached_number` |
| `memcached_touch` | `touch` | `TOUCHED` / `NOT_FOUND` |
| `memcached_stats` | `stats` | `send_memcached_stats` |
| `memcached_version` | `version` | `send_memcached_version` |
| `memcached_flush_all` | `flush_all` | `OK` |
| `memcached_unknown_command` | any other verb | `send_memcached_error` |

`close_memcached_connection` is attached to **every** event as well. It is in
`get_sync_actions()`, but a server's tool list is built from `event.event_type.actions` and
the `get_sync_actions()` fallback only fires when the event declares none — so while it was
listed on no event, the model could never close a connection however it was prompted, and the
executor arm was reachable only through dashboard injection.

Values carry an explicit `value_encoding` of `"utf8"` (default) or `"hex"`, in both
directions, and the executor really decodes hex (`decode_value`). This follows the
`send_tcp_data` fix in `d70bb5b5`: `"48656c6c6f"` is simultaneously valid text and valid hex,
so sniffing cannot work and only the sender knows what it meant. Cache values are frequently
binary, so this matters here rather than being theoretical.

### What the model is told, and what NetGet refuses to send

The real-model eval (`./run-eval.sh memcached`, llama3.1:8b, seed 42) scored
`memcached/missing-key` and `memcached/stats-version` 0/5. Told "you hold only the key motd;
every other key is missing", the model answered `get nothing-here` with the value of `motd`
(once with `nothing-here: ""` beside it), and pymemcache raised `KeyError` on the key it had not
asked for. Told "version 1.6.21 with 12 items", it sent `send_memcached_stats`' example verbatim
- `pid 1`, `uptime 3600`, `curr_items 12`, `bytes 4096` - and no `version`.

- **`memcached_get` and `memcached_stats` carry `answer_with`.** The get's names the requested
  keys as the only ones the answer may carry and says a key the cache does not hold is left
  out; the stats' names memcached's stat names and says a version the instruction gives goes
  in `version`.
- **A `VALUE` block for a key the client did not request is dropped** before the reply is
  written (`protocol::retain_requested_values`), logged `decision=unrequested_key_dropped`. A
  memcached server returns values only for requested keys, and a client relies on it -
  pymemcache discards the whole reply on a stranger. This is not leniency: the block can never
  be right, and dropping it leaves the reply the instruction meant (for the eval's case, a
  miss). It is applied only to the bytes `encode_values` produced, so the framing it parses is
  known exactly; anything else is left untouched.
- **One command, one reply.** One output of a batch is written and the rest are logged
  `decision=duplicate_response_dropped`: the reply of the action the command takes when the batch
  has it (`send_memcached_values` for a get, `send_memcached_stats` for stats, …), else the first
  (`ExecutionResult::chosen_reply`). The text protocol has no framing between replies, so a
  second `VALUE … END` block is read as the answer to the next command.
- **The examples read as shape.** `send_memcached_values`' keys are `example-key` /
  `example-blob`, and `send_memcached_stats`' example is `version 1.6.0`, `curr_items 0`,
  `uptime 0` - harmless when copied without an instruction, and not a plausible answer to one.

`tests/server/memcached/answer_with_test.rs` pins all three behaviours from the wire; the drop
and the key filter were each verified by removing them and watching it fail.

## Failure behaviour

Memcached clients block waiting for a reply, so silence hangs them until their own timeout.
When the model returns nothing usable, or the LLM call fails, `mod.rs` writes
`SERVER_ERROR ...` — the protocol's own way of saying this server failed. It never fabricates
a cache hit or a `STORED`, because inventing a successful store is the caching equivalent of
the OAuth2 fail-open.

Malformed commands get `CLIENT_ERROR <reason>`. Whether the connection continues depends on
whether the command is **self-delimiting**, and getting that wrong was a real defect:

- A retrieval or control line is one CRLF-terminated line, so the parser skips it
  (`Parsed::Invalid`) and the connection carries on.
- A **storage** command is `<header>\r\n<bytes octets>\r\n`. Rejecting the header while
  consuming only the header left `<bytes>` octets of attacker-chosen payload at the front of
  the buffer, where the next `parse_command` read them **as commands**:

  ```text
  set k notanumber 0 9\r\nversion\r\n\r\n
  ```

  answered `CLIENT_ERROR` for the header and then executed `version`. Anything a peer can put
  in a value it could put on the command path. `parse_storage` now parses `<bytes>` first and
  every rejection below it consumes the whole frame — which is what upstream's `conn_swallow`
  state does.
- Where `<bytes>` is missing or unparseable, there is no boundary to skip to. That is
  `Parsed::Fatal`: `CLIENT_ERROR <reason>` and **close**. Guessing a boundary is the bug
  above. Logged `decision=connection_closed_unframable`.
- Where `<bytes>` is larger than `MAX_VALUE_LEN` it is the same `Parsed::Fatal` with
  `too_large: true`, answered with upstream's own fixed text,
  **`SERVER_ERROR object too large for cache`** (libmemcached maps it to `E2BIG`), and then
  closed. Buffering an over-cap block purely to discard it is the allocation the cap exists to
  prevent, so upstream's swallow is not copied: instead the rest of the block is read into
  the reused read chunk and discarded for at most `LINGER_AFTER_REFUSAL` (2s) before the
  socket drops, because closing with it unread makes the kernel reset the connection and can
  destroy the refusal before the client reads it. Logged `decision=fail_closed_value_too_large`.

`decision=` tags carry what the wire cannot. The text protocol defines exactly one
server-failure reply, so a refusal, an outage and a model that answered with nothing usable
are indistinguishable to the client; the log tags them `fail_closed_no_action`,
`fail_closed_llm_overloaded` and `fail_closed_llm_error`. The overload/unavailable split that
`redis` maps onto `-LOADING` vs `-ERR` has nowhere to go here — inventing a second reply would
be a protocol extension no client understands — so it lives only in the log.

## Concurrency

Each connection is one task that reads, parses, calls the LLM, and writes, strictly in order.
This is deliberately *not* the Idle/Processing/Accumulating machine other connection-oriented
protocols hand-roll: that machine exists to prevent two concurrent LLM calls on one
connection, and a single sequential task achieves the same thing by construction. Data
arriving mid-call waits in the socket buffer.

## Dashboard injection (`[ message this peer ]` / `[ disconnect this peer ]`)

Every connection registers a peer handle (`server::peer_support`) the moment it is accepted —
memcached has no greeting, so nothing needs to arrive first. `AppState::send_to_peer` runs the
action through the same executor as the LLM path, and the reader task and the peer task share
one `Arc<Mutex<WriteHalf>>`, so their writes never interleave. Every wire verb returns
`ActionResult::Output` (or `CloseConnection` for `close_memcached_connection`), so the generic
peer task covers the whole vocabulary with **no `Custom` gap**. The dashboard's disconnect
injects the generic `{"type":"close_connection"}`; `execute_action` has an explicit arm for it
(not advertised to the model) that returns `CloseConnection` so the write side half-closes and
the client reads EOF. The handle is removed on every exit path (EOF, read/write error, client
`quit`, model-requested close, oversize buffer) through the single cleanup in
`handle_connection`. Injected writes **are** counted: `src/server/peer_support.rs` calls `update_connection_stats`
on `ClientSendOutcome::Sent`. (This file previously claimed the opposite, and
`tests/server/redis/peer_inject_test.rs` asserts the counters move for exactly this path.)
Test: `tests/server/memcached/peer_inject_test.rs` (zero LLM calls).

## Ports and privilege

11211 is above 1023, so `privilege_requirement` is `None`. Declaring `PrivilegedPort(11211)`
would be dead code — the `svn`/`PrivilegedPort(3690)` mistake.

## Known limitations

- Text protocol only; no binary, no meta commands, no SASL authentication.
- `exptime` is reported to the model but nothing expires, because nothing is stored.
- `cas_unique` is reported and can be echoed, but uniqueness is not tracked; a `cas` conflict
  is whatever the model says it is.
- One LLM call per command. A client that pipelines a hundred `get`s costs a hundred calls;
  use a script handler for anything throughput-shaped.
- UDP memcached (the legacy `-U` mode) is not implemented.

## Inbound size bound

`max_inbound_bytes` is declared as `protocol::MAX_VALUE_LEN` (1 MiB, upstream's default item
size). It is the only length in the text protocol a peer chooses — every other unit is one
CRLF-terminated line of at most `MAX_COMMAND_LINE` (8 KiB). A longer line is answered
`CLIENT_ERROR line too long` and the connection closes, as upstream does — as soon as the
buffered bytes pass the bound without a CRLF, or when the CRLF is found past it. It used to drop
what it had buffered and carry on reading, so the tail of the over-long line was parsed as the
next command (`command_line_bound_test.rs`). The check is on the `<bytes>` the storage command **declares**,
before any of the data block is buffered, so `set k 0 0 4000000000` costs its header line.

There is no separate cap on the read buffer: with both checks in the parser, a buffer can hold at
most one storage header of `MAX_COMMAND_LINE` plus its `MAX_VALUE_LEN` data block and CRLF
before the parser either completes the frame or refuses it. (A `MAX_BUFFERED` backstop that
nothing could reach was removed.)

`tests/server/memcached/inbound_limit_test.rs` drives the bound from the wire: a `set` of
exactly `MAX_VALUE_LEN` reaches the model, `MAX_VALUE_LEN + 1` is refused with no model call
and then closed, and a fresh connection is served afterwards.

## Connection bounds

Before September 2026 this server accepted without limit and bounded no read in time, so a peer
that connected and said nothing held a socket, a task and an `AppState` entry forever, and a
hundred of them was a free denial of service on a server that would happily accept a hundred
more. It now declares both halves; the constants and the reasoning live beside them in
`src/server/memcached/mod.rs`.

| Bound | Value | Why this number |
|---|---|---|
| `FIRST_COMMAND_READ_TIMEOUT` | 30s | The text protocol is client-speaks-first with no greeting; every real client issues a command immediately. |
| `IDLE_BETWEEN_COMMANDS_TIMEOUT` | 120s, override `idle_timeout_secs` | The shortest of the eighteen, because memcached has no session: every command is independent, the server holds nothing on a client's behalf, and a closed connection costs a pooling client one transparent reconnect. Real memcached's optional `-o idle_timeout` refuses to be set below 30 seconds, which is the protocol's own statement about how short is too short; two minutes is generous against that. |
| `MAX_CONNECTIONS` | 256 | Each connection may buffer one storage frame. Refusal: **`SERVER_ERROR too many connections`** — the text protocol's one way to say the server failed, already used here for the over-long-command case. No client can read it as a cache hit, a stored value or a successful delete, which is what makes it safe to send to a peer that has not spoken. |

**NetGet's own memcached client (`src/client/memcached/`) is a peer these bounds can close.**
It sends nothing until the model or the operator asks for something — a dashboard-created
client answers its connect event with nothing — so, pointed at this server and left alone past
30s (or 120s after its last command), it is closed here and reports `Disconnected`. That is the
outcome a real memcached with `-o idle_timeout` produces too, and memcached has no session to
lose: the client reports the close rather than keeping the socket alive.

**The deadline covers the read and nothing else.** The deadline wraps the `read()` call in this protocol's own loop, and everything that can legitimately take minutes happens after it returns. The LLM round-trip, and a `manual`
rule parking an event for a human (`src/state/intercepts.rs`, 300s by default), are outside
every deadline here, so an answer that takes minutes can never close the connection it is an
answer for. That is the `.connectionless()` lesson in the project `AGENTS.md` read in reverse:
TFTP evicted live transfers because "idle" was measured wrongly.

`tests/server/memcached/connection_bounds_test.rs` drives all three from the wire: the
first-command deadline, the longer idle deadline (that the default outlasts the first, and,
through `idle_timeout_secs`, that it holds under the bound and expires past it), and the cap — 256 connections each served, the
257th read `SERVER_ERROR too many connections` then EOF, and a freed slot served again.
`tests/tcp_server_bounds_ratchet_test.rs` fails the build if either bound is removed;
`tests/accept_bounded_test.rs` drives the shared helper, including the guarantee that a busy
connection is never reported as idle.

## Maturity: the six conditions

Re-derived against source on 14 December 2026. All six hold for the surface the server implements: the
text protocol's storage, retrieval, arithmetic, delete, touch, stats, version, flush_all and quit
commands. The binary protocol, the meta commands, SASL and UDP are not implemented.

| # | condition | holds? |
|---|---|---|
| 1 | two independent third-party clients, no skip, no `#[ignore]` | **yes, three** — pymemcache and python-memcached (`python_clients_test.rs`), each sending every verb the server implements, with the verbs the server decoded recorded and required; and libmemcached's C tools (`real_client_test.rs`). The server's framer is its own. |
| 2 | the pcap oracle is green over its wire traffic | **yes** — Wireshark's `memcache` dissector reads both Python sessions and `e2e_test.rs` |
| 3 | a fuzz target compiles and has run clean | **yes** — `memcached_command`, 30 minutes, 113k runs, clean, after every seed ran whole. The text protocol does not nest, so there is no depth bomb; the corpus seeds each bound (`line_at_bound`, `line_past_bound`, `oversized_value`, `pipeline_flood`) |
| 4 | every declared bound has a test that fails without it | **yes** — `MAX_COMMAND_LINE` (before and after the CRLF), `MAX_KEY_LEN`, `MAX_VALUE_LEN`, the first-command deadline, the idle deadline on both sides (through `idle_timeout_secs`), and `MAX_CONNECTIONS`. Each was removed once and its test failed |
| 5 | both `AGENTS.md` files verified against source | **yes**, in this pass |
| 6 | no `#[ignore]`, no skip gate | **yes** |

**Condition 4 found a real defect.** A command line with no CRLF was buffered without limit; the
line bound applied only once the CRLF arrived.

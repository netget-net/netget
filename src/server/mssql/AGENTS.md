# MSSQL Server Protocol Implementation

Microsoft SQL Server TDS 7.4 server. No Rust TDS *server* library exists
(`tiberius` is a client), so pre-login, login, packet framing and every response
token are built by hand. **There is no database** — the LLM answers every query.

**State**: Beta — `actions.rs` says `DevelopmentState::Beta` and this file used
to say `Experimental` two screens away from it. Beta is the correct one: five
tests drive `tiberius`, a real independent TDS client, through login and queries,
none `#[ignore]`d and none skipped when something is absent. Not Stable — that
additionally wants spec compliance and scripting support reviewed, which has not
been done. The pre-login/login handshake and the COLMETADATA/ROW/DONE token
stream were separately decoded byte-by-byte against MS-TDS during review.
**Port**: 1433 by default. **Privilege**: `None` (1433 > 1024).
**Stack**: `ETH>IP>TCP>TDS>MSSQL`.

## What the model sees and controls

**Events**: `mssql_login`, fired once per LOGIN7 (see "Not implemented"), and
`mssql_query`, fired for SQL Batch (0x01) and for RPC (0x03) when SQL text could
be recovered from the packet — but only once the session has been admitted.

| Field | Notes |
|---|---|
| `query` | the SQL text |

**Actions** (all sync; there are no async actions):

| Action | Parameters | Tokens sent |
|---|---|---|
| `mssql_query_response` | `columns` (required), `rows` (required) | COLMETADATA + ROW* + DONE |
| `mssql_ok_response` | `rows_affected` (optional) | DONE with DONE_COUNT |
| `mssql_error_response` | `error_number` (required), `message` (required), `severity` | ERROR + DONE |
| `close_this_connection` | — | answers the query, then closes |

### Column types

`columns` is an array of `{"name": …, "type": …}`. Every column is emitted as one
of TDS's **nullable** (variable-length) types, because those are the only ones
whose COLMETADATA carries a length byte and whose row values carry a length
prefix — which is the shape this encoder writes.

| Type name | TDS type | Metadata length | Row encoding |
|---|---|---|---|
| `TINYINT` | INTNTYPE 0x26 | 1 | 1-byte length + int |
| `SMALLINT` | INTNTYPE 0x26 | 2 | 1-byte length + int LE |
| `INT`, `INTEGER` | INTNTYPE 0x26 | 4 | 1-byte length + int LE |
| `BIGINT` | INTNTYPE 0x26 | 8 | 1-byte length + int LE |
| `BIT`, `BOOL`, `BOOLEAN` | BITNTYPE 0x68 | 1 | 1-byte length + 0/1 |
| `FLOAT`, `REAL`, `DOUBLE`, `DECIMAL`, `NUMERIC`, `MONEY` | FLTNTYPE 0x6D | 8 | 1-byte length + f64 LE |
| anything else (`NVARCHAR`, `VARCHAR`, `TEXT`, …) | NVARCHARTYPE 0xE7 | 8000 bytes | USHORT length + UTF-16LE |

JSON `null` becomes a real SQL NULL (length 0, or 0xFFFF for NVARCHAR). A row
shorter than the column list is padded with NULLs and extras are dropped, because
TDS requires exactly one value per described column. NVARCHAR values are
truncated at 4000 UTF-16 code units — `nvarchar(max)` would require PLP-chunked
row values, which this encoder does not produce.

The previous mapping handed out FIXEDLENTYPE codes (INT4TYPE 0x38, INT8TYPE 0x7F,
BITTYPE 0x32, FLT4TYPE 0x3B) while still writing length bytes, so every non-string
column put structurally invalid tokens on the wire. `VARCHAR` mapped to 0xA7
(non-Unicode) but was written as UTF-16. NULL was written as the four-character
string `"NULL"`.

DONE tokens set DONE_COUNT (0x0010); without it the client ignores DoneRowCount
entirely, which silently discarded the `rows_affected` the LLM supplied.

### Failure behavior

TDS clients block until a DONE or an ERROR token arrives, so every branch below
writes one. What is written carries a *category*, never netget's own error text:
the error itself goes to the log and the status stream only
(`crate::utils::WireFailure`).

The three outcomes are distinguishable in the log by a stable `decision=` tag, so
a deliberate refusal is never confused with netget failing to obtain an answer:

- **The model refused** (`mssql_error_response`) → its own ERROR token, logged
  `decision=model_reject`.
- **No response action** → ERROR 50000 severity 16, message
  `netget: request could not be processed`, logged `decision=fail_closed_no_action`.
  Not a bare DONE: in SQL that reads as "ran, matched nothing", which is a
  successful answer to a query nobody answered. The one exception is an explicit
  `close_this_connection` with no other action — a decision rather than silence —
  which still sends DONE and logs `decision=model_close`.
- **LLM call fails** → ERROR severity 16 logged `decision=fail_closed_llm_error`:
  49918 ("not enough resources", on SqlClient's transient-retry list) when the
  backend is overloaded, 50000 otherwise, with the fixed `netget: …` category
  message for that class.
- **A second response action after the first** → logged at WARN and dropped; TDS
  allows only one token stream per statement.
- **Action result the handler does not recognise** → logged at WARN and skipped.
- **TDS packet length below 8** → connection closed.
- **Bulk Load (0x0E) or an unknown packet type** → ERROR 40002.

## Packet framing

8-byte header: `type | status | length (u16 big-endian) | SPID | packetID |
window`, then payload.

Outbound messages are split into `TDS_PACKET_SIZE` (4096) byte packets, with
status 0x00 on every packet but the last and 0x01 (EOM) on the last. A single
oversized write used to wrap the u16 length field and emit a packet declaring a
length far shorter than its payload.

Handled inbound packet types: 0x12 pre-login, 0x10 login, 0x01 SQL batch, 0x03
RPC, 0x0E bulk load (rejected), 0x07 attention (ends the connection).

### RPC parsing is heuristic

`parse_rpc_request` does not decode the RPC header or its parameters. It decodes
the whole payload once as UTF-16LE and returns the text from the earliest
occurrence of `SELECT`/`INSERT`/`UPDATE`/`DELETE`/`CREATE`/`DROP`/`ALTER` up to
the first non-printable character. A parameterised `sp_executesql` therefore
reaches the model with its `@P1` placeholders intact and its parameter values
missing, and an RPC containing none of those keywords yields an empty DONE.

Two things about it are load-bearing rather than incidental, and both were wrong:

- **One decode, not one per offset.** It used to slide a 2000-byte window forward
  two bytes at a time, decoding and upper-casing at every position — about 32,000
  windows for a maximum-size TDS packet, each allocating two strings and running
  eight substring searches, with nothing to yield the tokio worker. A single
  64 KB packet was seconds of CPU, repeatable by one connection. Every window sat
  on the same UTF-16 code-unit grid, so one decode covers identical text.
- **ASCII case folding, never `to_uppercase`.** The keyword offset came from the
  upper-cased copy and was used to slice the *original*. Unicode case mapping
  changes byte length (U+FB01 `ﬁ` → the two bytes `FI`), so a payload with one
  such character ahead of the keyword sliced mid-character and **panicked** — from
  the wire, and the panic skipped `handle_connection`'s teardown, leaving the
  connection `Active` in the dashboard for the life of the process.
  `tests/server/mssql/hostile_input_test.rs` covers it.

## Architecture

- `spawn_with_llm_actions` binds with `?` (so a bind failure surfaces as
  `ServerStatus::Error` — confirmed: a busy port reports
  `Error: Address already in use`) and registers the accept-loop `JoinHandle` via
  `AppState::register_server_task()` so `stop_server` releases the socket.
- One task per connection. `handle_connection` wraps `run_session` so the peer
  handle is released, the write half shut down and the connection marked `Closed`
  in `AppState` on **every** exit, including the error paths — nothing `?`s past
  the teardown. Both directions are recorded: inbound per TDS packet read,
  outbound per packet written. Only the outbound side used to be counted, so the
  rail's `↓` sat at zero for every connection.
- `tokio::io::split()` (owning, never a clone) in `handle_connection`. Every
  handler that used to take `&mut TcpStream` only ever *wrote* through it — all
  reads happen in the top-level loop — so they take the shared
  `Arc<Mutex<WriteHalf>>` instead. `send_tds_packet` frames a whole message and
  writes it under **one** lock: locking per packet would let an injected write
  land between two continuation packets, which no TDS client can resynchronise
  from.
- Pre-login advertises version 16.0.0.0 and ENCRYPT_NOT_SUP. An **admitted**
  login is answered with ENVCHANGE (database from `mssql_login_ack`, default
  `master`; language `us_english`; packet size 4096), an INFO token and DONE —
  see "Not implemented" below for who decides, and note that admission is not the
  default.
- **A SQL Batch (0x01) or RPC (0x03) before any LOGIN7 is refused** with 18456
  severity 14, logged `decision=fail_closed_not_logged_in`, and the connection
  closes. The dispatch loop used to treat packet types as independent, so a peer
  that never sent a LOGIN7 had its statements answered and `mssql_login` never
  fired — the admission decision was skippable by declining to ask for it. Real
  drivers always log in; a hostile peer has no reason to.

### Dashboard injection (peer handle)

Every connection registers a peer handle (`server::peer_support`) **before its
first read**. TDS is client-speaks-first, so this server says nothing until
PRELOGIN arrives, and a `manual` rule parks the login itself (and every later
batch) — the operator must be able to reach, or hang up, a connection that is
waiting on their own answer.

**What an injected action can and cannot do, exactly:**

| Injected | Result |
|---|---|
| `close_connection` (what `[ disconnect this peer ]` sends) | half-close; the peer reads EOF, the connection is marked closed and the handle removed |
| `close_this_connection` | the same; it is the name the *model* uses |
| `mssql_query_response` / `mssql_ok_response` / `mssql_error_response` / `mssql_login_ack` | `ClientSendOutcome::Executed` — **executed, but nothing reaches the wire** |

The wire verbs are `ActionResult::Custom`, not `ActionResult::Output`:
`peer_support` writes `Output` bytes and reports everything else as executed, and
the TDS token stream each verb describes is framed by the read loop, which is the
only thing that knows which request it is answering. This is not a plumbing
shortfall that could be fixed by threading more state through — **TDS has no
unsolicited server message.** Every server packet is a typed response to a
request, and a TABULAR_RESULT arriving unrequested is a framing violation rather
than a message. So `[ message this peer ]` is of limited use on MSSQL, and saying
so is the honest rendering; `src/server/db2/` is in the same position.

`close_connection` is accepted by `execute_action` as an unadvertised alias of
`close_this_connection` (it is in neither `get_sync_actions()` nor any event's
action list, so the model's tool list is unchanged). Without it the dashboard's
`[ disconnect this peer ]`, which injects a bare `{"type": "close_connection"}`,
would fail as an unknown action.

After an injected half-close, the read loop stays parked until the peer closes
its own side or one of the bounds below fires — 30s before login,
600s afterwards — at which point the task ends. The connection is marked closed
and the handle removed immediately, by the peer task, so the dashboard never
shows a peer as live after the operator hung up on it.

`tests/server/mssql/peer_inject_test.rs` proves all of this with zero LLM calls.

## Not implemented

- **Password verification** — no NTLM, no Windows auth, no Azure AD, and the password in the
  LOGIN7 packet is never checked (or even parsed: it is deliberately not put into the event,
  because that would send a credential to the model and into the event log).

  The *decision*, however, is now the model's. Every TDS Login used to be accepted
  unconditionally — there was no `mssql_login` event and no action that could decline one, so
  an instruction like "only allow the user `reporting`" could not be enforced and the model was
  never asked. Authentication decided by default is the pattern the root `AGENTS.md` calls the
  most dangerous in this codebase.

  `mssql_login` now fires with `username`, `database` and `app_name` parsed from LOGIN7
  (MS-TDS 2.2.6.4). Admission requires an explicit `mssql_login_ack`; `mssql_error_response`
  refuses with the model's own error. Three things refuse, kept apart in the log because the
  wire can only carry one error number: `decision=model_reject`,
  `decision=fail_closed_no_action` (the handler ran and produced neither verdict) and
  `decision=fail_closed_llm_error`. All three send SQL Server's own 18456 "Login failed for
  user" at severity 14, which every driver already maps to an authentication failure, and then
  close — TDS cannot continue a session whose login failed.

  `mssql_login` is declared `EventType::decision_only`: the model is offered
  `mssql_login_ack` and `mssql_error_response` and no memory or log action, and the prompt has
  no memory section. Replaying the login prompt over 40 seeds, llama3.1:8b admitted `bob` under
  "Refuse the user bob" on 9 draws with those actions on offer and on 3 without; 6 more of the
  latter answered with bare action names, which NetGet does not execute. "Accepts any login"
  was admitted 40 of 40 both ways (`eval-results/2026-11-18-decision-only/`).

  **Open item: refusal is still the weak direction**, at 31 of 40 explicit refusals either way.
  The event carries no `answer_with` naming the refusal, as `ldap_bind` and `bolt_authenticate`
  do; that is the next thing to try.

  A malformed or truncated LOGIN7 yields empty strings rather than an error, so an unparseable
  login still reaches the model and is refused on the same no-answer path. It must never be the
  reason a login is *granted*.

  Note for tests: a server that only mocks `mssql_query` no longer gets a session at all. Every
  suite here answers `mssql_login` with `mssql_login_ack` explicitly.
- **TLS** — pre-login advertises ENCRYPT_NOT_SUP.
- **Prepared statements / RPC parameters** — see above.
- **Transactions, MARS, cursors, bulk load, `nvarchar(max)`, VARBINARY, XML,
  spatial and decimal precision/scale.**
- **`SELECT @@VERSION` and other system queries** — the model must be told to
  answer them.

## Testing

`tests/server/mssql/test.rs` (note: `test.rs`, not `e2e_test.rs`),
`llm_failure_test.rs`, `hostile_input_test.rs`, `severity_range_test.rs` and
`peer_inject_test.rs`, all declared in `tests/server/mssql/mod.rs`.

The first two drive `tiberius`, which is the Beta evidence: a real, independent
TDS client completing login and queries, not `#[ignore]`d and not skipped when
anything is missing (`tiberius` is a plain optional dependency the `mssql`
feature turns on, so it compiles wherever the feature does).

`hostile_input_test.rs` speaks raw TDS on purpose. Both defects it covers are
*unreachable through `tiberius`* — a conforming driver always logs in and never
emits a ligature — which is why a suite made entirely of real-client tests
missed them. A real-client test proves interoperability; it proves nothing about
what a peer that is not trying to interoperate can do.

```bash
./cargo-isolated.sh test --no-default-features --features mssql \
    --test server -- server::mssql::test --test-threads=100
```

**Gap**: every case in that file — including `test_mssql_multi_row_query` —
responds with `mssql_ok_response`. The entire COLMETADATA/ROW encoding path is
uncovered. It was verified during review with a raw socket that performs
pre-login and login, sends a SQL batch, and decodes the token stream:

```
columns: id type=0x26 len 4 | big type=0x26 len 8 | flag type=0x68 len 1
         score type=0x6d len 8 | name type=0xe7 len 8000
rows:    [[1, 9007199254740991, True, 3.5, 'Alice'], [2, None, False, None, None]]
DONE     status=0x0010 curcmd=0x00c1 rowcount=2, no trailing bytes
```

## Example prompts

```
Start an MSSQL server on port 1433. Answer SELECT with mssql_query_response
using INT for numeric columns and NVARCHAR for text, answer INSERT/UPDATE with
mssql_ok_response, and answer a query against an unknown object with
mssql_error_response error_number 208 severity 16.
```

## References

- [MS-TDS] Tabular Data Stream Protocol, Microsoft Open Specifications
- [tiberius](https://docs.rs/tiberius/) — the TDS client used by the E2E tests

## Connection bounds

Before September 2026 this server accepted without limit and bounded no read in time, so a peer
that connected and said nothing held a socket, a task and an `AppState` entry forever, and a
hundred of them was a free denial of service on a server that would happily accept a hundred
more. It now declares both halves; the constants and the reasoning live beside them in
`src/server/mssql/mod.rs`.

| Bound | Value | Why this number |
|---|---|---|
| `FIRST_PACKET_READ_TIMEOUT` | 30s | TDS is client-speaks-first: PRELOGIN is the first packet. `tiberius`, `sqlcmd` and every ADO.NET driver send it inside the connect path. |
| `IDLE_BETWEEN_PACKETS_TIMEOUT` | 600s | Applies once the peer has logged in. SQL Server has no idle-disconnect default to copy, so the number is argued the way MySQL's and PostgreSQL's are: this server holds nothing a reconnect would lose — no tables, no temp tables, no open transaction — so a reaped pooled connection costs one transparent reconnect. |
| `BODY_READ_TIMEOUT` | — | The announced-body read shares the bound above; a peer that declares a packet length and then stalls is closed. |
| `MAX_CONNECTIONS` | 256 | Refusal: **a plain close**, as a real SQL Server does. TDS has no message a server may send to a client still in PRELOGIN: every server packet is a typed response to a request, and a TABULAR_RESULT with an ERROR token read in that state is a framing violation rather than a diagnosis. |

**NetGet's own MSSQL client *speaks inside `connect()`*, so it is never the silent peer this
bound closes:** `src/client/mssql/mod.rs` hands the socket to tiberius, which sends PRELOGIN
and LOGIN7 before returning — `PROTOCOL_QUALITY.md`'s three-state test.

**The deadline covers the read and nothing else.** The deadline wraps the `read()` call in this protocol's own loop, and everything that can legitimately take minutes happens after it returns. The LLM round-trip, and a `manual`
rule parking an event for a human (`src/state/intercepts.rs`, 300s by default), are outside
every deadline here, so an answer that takes minutes can never close the connection it is an
answer for. That is the `.connectionless()` lesson in the project `AGENTS.md` read in reverse:
TFTP evicted live transfers because "idle" was measured wrongly.

`tests/tcp_server_bounds_ratchet_test.rs` fails the build if either bound is removed;
`tests/accept_bounded_test.rs` drives the shared helper, including the guarantee that a busy
connection is never reported as idle.

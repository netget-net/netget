# Telnet Server Implementation

## Overview

A line-based text server on the Telnet port. Every byte the client sees is produced by a
handler — script, static or LLM. It is deliberately **Telnet-lite**: no option negotiation, no
terminal emulation, no filesystem behind it.

**Status**: Stable — see "Maturity: the six conditions" at the foot of this file
**Port**: 23 (privileged — `privilege_requirement` is `PrivilegedPort(23)`)
**Files**: `mod.rs` (accept loop, read loop), `wire.rs` (IAC stripping and line framing, no
I/O — what the fuzzer runs), `actions.rs` (actions, events, metadata)

## What this is not

**IAC sequences are stripped, never answered.** RFC 854's `IAC WILL/WONT/DO/DONT`, and
subnegotiations (`IAC SB … IAC SE`), are recognised only well enough to be removed from the
data stream. The handler sees the text the user typed and nothing else; the client gets no
reply to its offers and therefore stays in its default line mode, which is the mode this
server can serve. A real `telnet(1)` client works in that mode; `nc` works too.

**This used to be worse than "not negotiated", and the difference is worth knowing.** The read
loop was `BufReader::read_line`, which validates UTF-8 across the whole line and returns
`InvalidData` when it fails. A real client opens with negotiation, whose bytes are not valid
UTF-8, so the first line the user typed arrived behind that junk, failed to decode, and the
loop treated the error as a reason to close — the connection died on the first line rather
than delivering the junk. `actions.rs` told the model those bytes "arrive as part of the first
message"; they never did. `tests/server/telnet/line_framing_test.rs` sends a real preamble and
asserts the handler received the typed line alone.

Stripping runs on the byte stream **before** lines are split out, and that ordering is load
bearing: an option byte can itself be `0x0A` (`IAC DO NAOCRD` is `FF FD 0A`), so a reader that
cut at newlines first would split a sequence in half. It also means a sequence straddling two
TCP reads is handled, because the machine's state survives between them.

The machine cannot be driven into unbounded state: its entire memory is one `IacState`, two
flags and a buffer whose data never exceeds `MAX_LINE_BYTES` (8 KiB) plus one read, and a
subnegotiation that never sends `IAC SE` discards bytes as they arrive rather than accumulating
them. A nested `IAC SB` inside a subnegotiation is just more discarded payload — nothing
recurses or counts depth. **Lines are capped**, and the cap is measured on the line's content
(without its `\n` and one `\r` before it), so a line of exactly 8192 bytes is answered and one
of 8193 is refused however the reads split it; a peer streaming bytes with no newline is refused
as soon as the 8193rd arrives. The refusal is `[netget] line too long` and a hang-up. Nothing
authenticates before that loop.

**RFC 854's bare carriage return is `CR NUL`**, which `telnet(1)` sends for a `\r` in its
input. The `NUL` is framing and is dropped, so the handler sees `a\rb` for `a CR NUL b`.

Also absent: character-at-a-time mode, server-side line editing, terminal type / window size
(`TTYPE`, `NAWS`), ANSI handling (colour codes are just bytes you emit), TLS or any encryption,
and any form of authentication that the handler does not invent for itself.

### Not a dependency, despite `Cargo.toml`

`Cargo.toml` still lists `nectar` under `# Telnet server`, but nothing in `src/` references it
— the codec is `wire.rs`. There is no `telnet` feature (no protocol has one). The dependency is
dead weight; removing it is an edit to `Cargo.toml`, which this module does not own.

## Architecture

### Connection flow

1. Accept TCP (`create_reusable_tcp_listener`).
2. Register the connection in `ServerInstance` (with `ProtocolConnectionInfo::empty()` — there
   is no Telnet-specific connection info variant). Byte/packet counters and `last_activity` are
   updated on every read and write via `update_connection_stats`; they used to stay at zero,
   so the dashboard drew every telnet peer as `↓0 ↑0`.
3. Register a peer command channel (`server::peer_support`), so the dashboard's
   `[ message this peer ]` / `[ disconnect this peer ]` — and `AppState::send_to_peer` generally
   — can inject `send_telnet_*` / `close_connection` into this connection through the same
   executor the handlers use. The handle is removed on the close path.
4. Raise `telnet_connection_opened` for **every** connection and write the result — the way to
   greet before the client types. The line reader starts only after it is answered. It used to
   be raised only with `send_first: true`, which a server started from a one-line instruction
   cannot set, so "greet everyone who connects" was unservable and the real-model eval scored
   every banner case 0. With nothing to say the model answers with no actions
   (`decision=model_no_actions`); a failure there is logged `decision=connect_event_failed` and
   the session goes on. A dashboard-created server answers it with a zero-action static rule
   (the event is declared `.raised_on_every_connection()`).
5. `TelnetLineReader::next_line` in a loop; per line, raise `telnet_message_received`, write
   the result. An oversize line is refused and closes the connection rather than raising it.
6. `close_connection` sets a flag that breaks the read loop and shuts the socket down.
7. Mark the connection closed in `ServerInstance`.

An idle telnet connection is **not** reaped: `AppState::cleanup_old_connections` only touches
protocols whose metadata declares `connectionless`, and Telnet does not. Before that scoping, a
peer whose line was parked more than 10s for a `manual` answer was evicted from state and shown
as closed while its socket was fine.

The accept-loop `JoinHandle` is registered with `AppState::register_server_task()`, so
`stop_server` aborts it and releases port 23. `spawn_with_llm_actions` propagates bind failure
with `?`.

Processing is strictly sequential: one line is fully handled before the next is read. There is
no Idle/Processing/Accumulating state machine and no `queued_data` — TCP backpressure does the
queueing. (Earlier revisions of this file described a state machine that does not exist.)

### Fixed failure modes

- `send_telnet_line` used to turn a `line` ending in `"\n"` into one ending in a lone `"\r"`,
  losing the line feed. It now always ends the line with exactly one CRLF.
- Log previews sliced `&text[..100]`, which panics when byte 100 falls inside a multi-byte
  UTF-8 character — reachable from any client that sends non-ASCII. Previews now truncate on a
  character boundary (`preview()` in `mod.rs`).
- `close_connection` broke out of the action loop only, leaving the read loop running and the
  socket open; it now closes the connection.
- Responses were round-tripped through `String::from_utf8_lossy` before being written, which
  silently replaced any non-UTF-8 byte with U+FFFD. Bytes are now written verbatim.
- `read_line` errors (non-UTF-8 input) were swallowed by `while let Ok(..)` and looked like a
  clean disconnect; they were then logged, and no longer happen at all — see the IAC note
  above, which is what was producing them.
- `read_line` buffered without limit, so an unauthenticated peer sending bytes with no newline
  among them made the server allocate for every one of them. Lines are now capped at 8 KiB.
- The cap was then checked only while no newline was buffered, so a line up to a read chunk
  (4 KiB) past it was accepted whenever its newline arrived in the same read as its 8193rd byte,
  and refused when it did not. The fuzz target's split-independence check exists because of it.
- `CR NUL` reached the handler with the `NUL` in it.

## LLM Integration

`call_llm` is used for both events, so script and static handlers run in-process with **zero**
LLM calls (`call_llm` → `try_execute_event_handler`).

### Events

| Event                      | When                                              | Parameters |
|----------------------------|---------------------------------------------------|------------|
| `telnet_connection_opened` | on every connect, before the first line is read  | –          |
| `telnet_message_received`  | one complete line arrived                         | `message`  |

`message` is the line with its trailing CR/LF and surrounding whitespace trimmed.

### Actions

| Action                 | Bytes written                                  | Parameters          |
|------------------------|------------------------------------------------|---------------------|
| `send_telnet_message`  | `message` verbatim, nothing added               | `message` (required)|
| `send_telnet_line`     | `line` + exactly one CRLF                       | `line` (required)   |
| `send_telnet_prompt`   | `prompt` verbatim, no newline (default `"> "`)  | `prompt` (optional) |
| `wait_for_more`        | nothing — read the next line first              | –                   |
| `close_connection`     | nothing — closes the connection                 | –                   |

`send_telnet_message` is the escape hatch for exact control (e.g. a banner and prompt in one
write, or a byte sequence with no line ending). There are no async (user-triggered) actions.

### Startup parameters

| Parameter    | Type    | Effect                                              |
|--------------|---------|-----------------------------------------------------|
| `send_first` | boolean | the peer is owed a greeting: a silent connect answer is WARN `decision=model_silent`, a failed one prints the notice line |

## Failure behaviour

Telnet has no status code, no framing and no transaction id — it is a byte stream with a human
on the other end — so on the wire it can say only two things: bytes, or nothing. Every `decision=`
distinction therefore has to live in the log, and three of the outcomes below are byte-for-byte
identical to the peer.

Nothing the server writes to the peer ever contains the error. `telnet_failure_notice` builds
its line from `crate::utils::WireFailure::classify(err).text()`, which returns `&'static str`
precisely so no value derived from an error can escape through it. This is the path that once
printed `[netget] cannot answer right now: ✗ LLM failed to generate valid response after
retries.` onto a stranger's terminal; `tests/wire_failure_test.rs` fails the build if the idiom
comes back.

| Outcome | On the wire | Log |
|---|---|---|
| Model answered `send_telnet_*` | those bytes | INFO `decision=model_answer` |
| Model answered `close_connection` with no reply | session closed, nothing written | INFO `decision=model_reject` |
| Model answered `wait_for_more` | nothing; session stays open | INFO `decision=model_wait_for_more` |
| Model answered with no usable action | nothing; session stays open | WARN `decision=model_silent` |
| An action could not be executed | nothing | ERROR `decision=fail_closed_bad_action` |
| Backend failed / saturated | `\r\n[netget] <category>\r\n` — a category, never the error | ERROR `decision=fail_closed_llm_error` / `decision=fail_closed_llm_overloaded` |
| Peer sent a line of more than 8 KiB | `\r\n[netget] line too long\r\n`, then close | WARN `decision=refused_line_too_long` (no LLM call was made) |

The connect path carries the same tags, prefixed `Telnet greeting for …` / `Telnet connect for …`
instead of `Telnet line from …`. `decision=model_silent` there means `send_first` was asked for and
the model produced no banner, so the peer stares at a blank screen with no notice; without
`send_first` an empty answer is `decision=model_no_actions` (DEBUG) and a failed one
`decision=connect_event_failed` (WARN, nothing written).

Two invented tokens, both because the sanctioned set has no row for them:
`decision=model_wait_for_more` (a *deliberate* "nothing yet", which the wire cannot distinguish
from accidental silence) and `decision=refused_line_too_long` (the protocol refused before any
model call, so no `model_*` or `fail_closed_llm_*` token applies).

**Known rough edge, not repaired in the tagging pass**: `decision=model_silent` leaves the peer
with no notice at all and the session open, so a human sees a terminal that looks hung. That is
not a fail-open — nothing affirmative is asserted — but it is worse than the backend-failure
path, which at least says something. `tests/server/telnet/decision_tag_test.rs` pins the current
behaviour so changing it is deliberate.

## Storage

None. The protocol holds no session state, no filesystem and no user database. Anything that
looks like state — the current directory, a login prompt sequence, a command history — lives in
the handler's own memory.

## Testing

`tests/server/telnet/` holds seven suites, all declared in its own `mod.rs` and all running.

| File | Covers |
|---|---|
| `real_client_test.rs` | GNU inetutils `telnet` and PuTTY `plink -telnet`, each through a negotiated session (greeting, two lines quoted back, `quit` → `close_connection`), recorded and read by the pcap oracle |
| `line_bound_test.rs` | a line of exactly `MAX_LINE_BYTES` answered and one byte more refused, timed; `CR NUL` |
| `connection_bounds_test.rs` | first-byte and idle deadlines, the parked-answer case, the connection cap, the 300 s default |
| `test.rs` | echo, prompt, multiple lines on one connection, concurrent connections |
| `llm_failure_test.rs` | the notice written when the backend fails, that it carries no error text, and that the log carries `decision=fail_closed_llm_*` |
| `decision_tag_test.rs` | the two silent endings: `close_connection` → `decision=model_reject` and session closed; an empty answer → `decision=model_silent`, nothing written, session left open |
| `line_framing_test.rs` | a real `telnet(1)` negotiation preamble leaving the handler exactly the typed line, and an 8 KiB run with no newline being refused |

`line_framing_test.rs` asserts the *content* the handler received (`[hello]`), not merely that
a reply arrived — a static reply would have proved only that the connection survived.

`tests/client_handle_test.rs` additionally covers the dashboard flow end to end without a
model: a telnet server and a telnet client both on the `*` → manual rule, the human's answer to
the client's parked `telnet_connected` arriving as `telnet_message_received` on the server, the
connection surviving the idle sweep while that question waits, and the server's answer reaching
the client.

By hand, any client works:

```
telnet localhost 2323     # negotiation is stripped; line mode
nc localhost 2323
help
exit
```

## Example prompts

### Interactive shell

```
listen on port 2323 via telnet with send_first
On connection open send "NetGet 1.0\r\n$ "
help  -> list the commands: help, date, echo <text>, exit
date  -> the current date and time
echo  -> the text after the command
exit  -> "bye" then close_connection
Send "$ " after every response
```

### Line collector

```
listen on port 2323 via telnet
Buffer lines with wait_for_more until the client sends END
Then reply with the number of lines collected
```

## Connection bounds

Before September 2026 this server accepted without limit and bounded no read in time, so a peer
that connected and said nothing held a socket, a task and an `AppState` entry forever. It now
declares both halves; the constants and the reasoning live beside them in
`src/server/telnet/mod.rs`.

| Bound | Value | Why this number |
|---|---|---|
| `FIRST_LINE_READ_TIMEOUT` | **300s**, overridable per server with `first_byte_timeout_secs` | Was 120s. That argument was right about the peer and wrong about the number: two minutes rather than a machine protocol's thirty seconds, because the other end is usually a *person* who connects, reads whatever banner `send_first` produced, and starts typing. It already knew this bound waits on a human — it just picked a figure this product contradicts elsewhere, because a `manual` rule gives that person **300** seconds (`src/state/intercepts.rs`). NetGet's own telnet client is the strongest case: it writes nothing until an action or `[ send message ]` says to, and a dashboard-made client is routed `*` → manual, so at 120s the server hung up less than halfway through the person's own window. Telnet was also the only one of the five protocols raised in the first pass of this sweep with no parameter to raise it with, so an operator could not even work around it. Cost: one idle stranger holds a slot for 300s rather than 120s, still capped at `MAX_CONNECTIONS`. A listener exposed to strangers should set the parameter low; 120 remains a sound choice for one. The banner is generated and written before the read loop starts, so the model's time over it is outside the deadline by construction. |
| `IDLE_BETWEEN_LINES_TIMEOUT` | 600s, overridable per server with `idle_timeout_secs` | Cisco IOS's `exec-timeout 10 0` default for vty lines — the canonical idle bound for exactly the kind of device an operator points this server at, and therefore the number every telnet user already expects. A session here is long-lived by nature: a person thinks, reads output, and types again. |
| `MAX_CONNECTIONS` | 256 | Refusal: **a plain notice line**, `\r\n[netget] too many connections\r\n`. Telnet has no error frame — it is a byte stream with a human on the other end — so the protocol-appropriate refusal is the same fixed notice this file already writes for an over-long line. A terminal prints it; no client can mistake it for a prompt or a login success. |

**NetGet's own telnet client is the *connected-and-silent* case, which is why this bound is
300s and both bounds are now declared parameters.** `src/client/telnet/mod.rs` writes nothing
until a model action or a human's `[ send message ]` (its only unprompted write is a reactive
IAC reply), so the two minutes this bound used to carry were less than half the 300s a `manual`
rule gives that same person — and, unlike `tcp`, there was no `first_byte_timeout_secs` for an
operator to raise it with. `PROTOCOL_QUALITY.md`'s three-state test; `src/server/redis/` is the
shape copied.

**The deadline wraps the read and nothing else.** `TelnetLineReader::next_line` takes the bound
and applies it to the wait for *more bytes*, so a person on a slow link who is still typing keeps
the connection. The LLM round-trip and a `manual` rule parking a line for a human
(`src/state/intercepts.rs`, 300s by default) happen further down the loop, after a line has
already been read, so a slow answer can never be timed out from under itself.

`tests/server/telnet/connection_bounds_test.rs` drives all five from the wire: a silent peer is
closed at `first_byte_timeout_secs`, a connection whose answer is parked for a human is not
closed at all however far past that bound the park runs, an answered connection that goes quiet
is closed at `idle_timeout_secs` rather than at the first-byte one, and the connection past
`MAX_CONNECTIONS` is answered with the refusal above and then a clean EOF. The fifth is the
regression for the raise: with **no parameters passed at all**, a silent peer is still open past
the 120 seconds this bound used to be, which is why that test is deliberately the slow one. Each
was verified by removing the thing it tests — the deadline, the parameter read, the busy
marking, the cap — and watching it fail; the default was verified by putting 120 back and watching
the regression test fail. `tests/tcp_server_bounds_ratchet_test.rs` fails the build if either bound
is removed from the source, and `tests/accept_bounded_test.rs` covers the shared cap mechanism
itself, including that a busy connection is never reported as idle.

## Transport faults

`metadata()` declares `.transport_faults()`: a rule's `reset`, `truncate_bytes` and `slow_drip`
(`src/faults/mod.rs`) act on this server's connections, because each accepted stream is wrapped
in `capture::tcp::CapturedStream` with `.with_fault_slot(…)` before it is split. A fault covers
what is written from the event that fired it until the next event on the connection, so put it
on the `telnet_message_received` rule to cut a reply line. `tests/fault_injection_test.rs` cuts
a `send_telnet_line` at five bytes.

## Maturity: the six conditions

Stable since 14 December 2026, for the surface this server implements: line-mode text with
option negotiation stripped and never answered (no TTYPE, NAWS, ECHO, character mode or TLS).

| # | Condition | Holds? |
|---|---|---|
| 1 | two independent third-party clients complete a real session | **yes** — GNU inetutils 2.8 `telnet` and PuTTY 0.85 `plink -telnet` (`real_client_test.rs`). The server uses no telnet library; its codec is `wire.rs`. Each client sends option negotiation (nine and seven offers, asserted from the recording), receives the greeting, sends two lines whose answers quote back what the handler was given, and is hung up on by `close_connection`. That is every verb the server has: greeting, line, the five reply actions' bytes on the wire, server close. Both hard-fail when absent |
| 2 | the pcap oracle is green over its wire traffic | **yes** — both sessions, both directions, negotiation and data, through Wireshark 5.0's `telnet` dissector |
| 3 | a fuzz target exists, compiles today and has run clean, with a depth bomb | **yes** — `telnet_lines` drives `wire::LineDecoder`, asserting the line bound and that decoding is independent of how reads split the stream. Built `cargo fuzz build --dev -s none` and run 30 minutes on 14 December 2026, clean. Nothing in the decoder recurses; the corpus carries a 10 000-deep `IAC SB` nesting bomb anyway, plus `IAC IAC` and `CR NUL` runs and lines at and one past the bound |
| 4 | every declared bound has a test that fails without it | **yes** — `MAX_LINE_BYTES` both sides, timed (`line_bound_test.rs`); `first_byte_timeout_secs`, `idle_timeout_secs`, the parked-answer case, `MAX_CONNECTIONS` and the 300 s default (`connection_bounds_test.rs`). The line bound was removed in this pass and both its tests failed; the connection bounds were verified the same way when their tests were written (September 2026) and that removal was not repeated |
| 5 | both `AGENTS.md` files verified against source in this pass | **yes** — corrected here: the `telnet` feature (none exists), the line-bound semantics, the testing table (which omitted `connection_bounds_test.rs`); in `tests/server/telnet/AGENTS.md`, the claims that the suite uses no scripts, has no close-connection or greeting test, and uses no telnet client |
| 6 | no `#[ignore]`, no skip-when-missing gate | **yes** — `grep -rn '#\[ignore' tests/server/telnet/` is empty; both clients and `tshark` fail rather than skip |

What the pass found: the line bound depended on read boundaries, and `CR NUL` reached the
handler unfolded (both above). Also worth knowing: plink drops data that arrives in the same
read as the server's FIN — measured against a plain Python listener — so its `bye` is asserted
from the relay's recording, not from its stdout.

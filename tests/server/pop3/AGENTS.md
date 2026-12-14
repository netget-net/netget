# POP3 Protocol E2E Tests

## Test Overview

Two independent real clients (python3's `poplib`, curl) for the Beta evidence, and raw TCP
sockets for failures, bounds and batching. Every model call is mocked. `CAPA` is answered by
NetGet and never reaches the model, so no test mocks it.

| File | What it holds |
|---|---|
| `test.rs` | greeting, `USER`/`PASS`, `STAT`, `QUIT` |
| `answer_with_test.rs` | one reply per command, and each told its answer (below) |
| `llm_failure_test.rs` | a backend failure on the greeting and on `USER` (`-ERR` with an RFC 2449 code); a command the handler answered with nothing, or with a status line holding CR/LF (`-ERR netget: no response was produced`, and the session goes on); a greeting left unanswered (the same `-ERR`, then the close) |
| `decision_tag_test.rs` | a backend outage on `USER` is `-ERR` and `decision=fail_closed_llm_*`; a model denial is `-ERR` and `decision=model_reject` |
| `line_limit_test.rs` | `MAX_COMMAND_BYTES`: 4 KiB with no newline refused without a model call; 900 bytes answered |
| `batching_test.rs` | pipelined commands: off, one call each; on, one call and one reply each; a short answer refused |
| `connection_bounds_test.rs` | the read deadlines and the connection cap (below) |
| `peer_inject_test.rs` | `send_to_peer` and `close_connection` on a raw socket, zero model calls |
| `real_client_test.rs` | poplib and curl, and curl over POP3S (below) |
| `tls_handshake_test.rs` | POP3S's handshake deadline (`first_byte_timeout_secs` 3), both sides: a ClientHello 1s in gets a TLS session and the `+OK` greeting inside it; none is closed at ~3s with nothing written; model-free |

## `answer_with_test.rs` - each command told its answer, and given exactly one

Pins, from the wire, what the real-model eval's `pop3/message-subject` (0/5) needed. Every rule
matches on the event's `answer_with` and `message_number`, so a missing hint is an unmatched
event:

- the greeting is answered with a greeting **and** a stray `+OK`; the client must read the
  greeting, then NetGet's `CAPA` block, then `USER`'s own `+OK` - never the stray one;
- `CAPA` is `+OK Capability list follows` / `USER` / `TOP` / `UIDL` / `RESP-CODES` / `.`, with
  no rule for it (an event would fail the session);
- `RETR 1` is answered with `from`/`subject`/`body` fields; the client must read the headers
  NetGet wrote, a byte-stuffed body line, the `.`, and an octet count equal to what was sent;
- `STAT` is answered with a bare `+OK` and then the `STAT` line; the client must read the
  `STAT` line, the reply of the action `answer_with` names;
- `RETR 2` is answered with a `+OK` and the message as raw `send_pop3_message` text; the client
  must read it framed, terminating `.` included (`decision=multiline_assembled`);
- `decision=duplicate_response_dropped` and `decision=netget_answer` are in the log.

Verified by removing the drop (the stray `+OK` precedes the `CAPA` block), the preferred reply
(`STAT` reads the bare `+OK`), the `CAPA` answer (the session fails on an unmatched event) and
the `RETR` assembly (the client waits for a `.` that never comes).

## `real_client_test.rs` - two independent clients

python3's stdlib `poplib` (14 LLM calls: every transaction command on one connection) and
curl's libcurl POP3 (11: a listing and a retrieval, each its own connection; and 11 again
over POP3S, `pop3s://` with `--cacert` against a `cert_path` certificate), each failing
rather than skipping when its client is absent. One mock rule per verb, keyed on the
`answer_with` hint, so `verify_mocks` counts what each client drove. The message served has a
line starting with `.` and multi-byte UTF-8, so the test sees both the unstuffing and that
`RETR`'s octet count equals the `LIST` size. The pcap oracle reads poplib's session through
`helpers::recording_relay`, as NetGet's `pop3` (Wireshark's `pop` dissector on port 110), and
`require_named("pop")` fails the test if that dissector did not read it; under the name `pop`
the oracle had no dissector to engage and checked TCP alone.

## Not covered

No test sends a line of exactly `MAX_COMMAND_BYTES` or one byte over it (the shared
`tests/max_inbound_bytes_bound_plus_one_test.rs` probe covers bound + 1), shows a slot coming
back after a close at `MAX_CONNECTIONS`, or tells `[SYS/TEMP]` from `[SYS/PERM]` (every test
accepts either). Neither client drives `UIDL n`, `TOP n m` with `m > 0`, or an `-ERR` path.

## `connection_bounds_test.rs` — 5 in-process tests, **0 LLM calls** (the backend is a dead port)

The read deadlines in `src/server/pop3/mod.rs` — `FIRST_COMMAND_READ_TIMEOUT` (300s) and `IDLE_BETWEEN_COMMANDS_TIMEOUT` (600s) — driven from the wire. No
mock: these assert on *clocks*, not on answers, and a reachable backend would only add noise.
Loopback only.

**What each test is for.** A peer that has connected and said nothing must eventually be let go
of, because nothing else in the process will close that socket. A connection whose answer is
parked for a human must **not** be let go of, which is what stops the lazy fix of wrapping the
answer in the deadline as well as the read. The two bounds are different claims, so one test
drives a connection into the post-answer state and checks it is governed by `idle_timeout_secs`
rather than by the first-byte one; the connection past `MAX_CONNECTIONS` is refused in POP3's own words and then a clean EOF.

**The last test is the regression, and it is deliberately the slow one.** The first-byte bound
was 60 seconds, and NetGet's own POP3 client is precisely a peer that bound stranded:
`src/client/pop3/mod.rs` reads the `+OK` greeting in its read loop and writes nothing until an action or `[ send message ]` says to, and a client made from the dashboard is routed `*` → manual — so it connects and
waits for a person, who gets 300 seconds (`src/state/intercepts.rs`). It is now 300s. Proving
that means holding a silent peer open **past 60 seconds with no startup parameters passed at
all**, so the wait cannot be made cheaper than the claim.

Every other test passes a short override instead of waiting the default out, which is also what
proves `first_byte_timeout_secs` and `idle_timeout_secs` are read rather than merely declared:
a parameter that was ignored would leave the 300-second default in force and the test would time
out. Each bound was verified by removing it and watching its test fail, and the default was
verified by putting 60 back and watching the regression test fail.

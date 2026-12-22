# SMTP Protocol Implementation

## Overview

SMTP (Simple Mail Transfer Protocol) server implementing basic RFC 5321 functionality for sending and receiving email
messages.

## Library Choices

- **Manual Implementation** - No external SMTP library used
- Raw TCP handling with tokio for async I/O
- Line-based protocol parsing with its own bounded reader (`read_raw_line`, see "Reading is
  bounded")
- **TLS Support** - rustls and tokio-rustls for optional SMTPS (implicit TLS)
- **Certificate Generation** - rcgen for self-signed certificates
- Chosen for maximum flexibility and LLM control over protocol behavior

## Architecture Decisions

### Connection Handling

- **Single Event Type**: `SMTP_COMMAND_EVENT` handles all SMTP commands
- **The executor refuses a reply that is not one line**: `hostname` and `message` of
  `send_smtp_greeting`, `send_smtp_ok`, `send_smtp_error` and `send_smtp_quit` may not hold CR
  or LF (a line break there is a second, forged reply the client reads as the answer to its
  next command), and `send_smtp_error`'s `code` must be 400-599. A refused action writes nothing
  and the command is answered `451`. `send_smtp_message` is the free-form reply and is exempt
- Commands are parsed line-by-line from the TCP stream
- Each command except `EHLO`/`HELO` triggers an LLM call for action-based response (see
  "What NetGet answers itself" below)
- Connection ID tracked for multi-connection support

### LLM Integration

- **Action-based responses** - LLM returns JSON actions for all protocol interactions
- **Greeting on connect** - Special `CONNECTION_ESTABLISHED` command triggers initial 220 greeting
- **One bit of state** - whether the session is inside `DATA` (a `354` has gone out and the
  terminating `.` has not arrived). Everything else about the transaction (MAIL FROM, RCPT TO)
  is the model's to track
- **A message is one event** - after `send_smtp_start_data` NetGet reads the message itself
  (`read_message` in `mod.rs`) and raises one `smtp_command` event at its terminating `.`, with
  `command: "."`, the header fields in `headers` (lower-case names, unfolded, first occurrence
  of each), the text in `body` (dot-unstuffed, CRLF shown as `\n`, cut at
  `MAX_EVENT_BODY_BYTES` with `body_truncated`), and `message_bytes`. That event gets the one
  reply the client waits for; `wait_for_more` is not an answer to it (it is answered `451`,
  `decision=model_silent`). See "Reading a message" below.
- **Protocol-aware actions** - Dedicated actions for SMTP responses (greeting, OK, error, etc.)

### Error Handling

A failed handler call is answered with a 4xx, never with silence and never with a 2xx. SMTP
already has the vocabulary for "the backend is unavailable, come back later" (RFC 5321 §4.2.1),
and a sending MTA that gets one requeues the message instead of bouncing it:

| Failure | Reply | Then |
|---|---|---|
| greeting (`CONNECTION_ESTABLISHED`) | `421 4.3.0` (`4.3.2` on overload) | session closes, per RFC 5321 §3.1 |
| model answered the greeting with **no reply** and no `close_connection` | `421 4.3.0 … (netget: no greeting was produced)` | session closes; `decision=model_silent` |
| any later command | `451 4.3.0` (`4.3.2` on overload) | session stays open |
| model answered a command with **no actions**, or every action was refused by the executor | `451 4.3.0` | session stays open |
| model answered anything but `DATA` with a `354` | `451 4.3.0`, and the session stays in command mode | `decision=fail_closed_bad_action` |
| line over `MAX_LINE_BYTES` | `500 5.5.2` | session closes |
| idle past `READ_TIMEOUT` | `421 4.4.2` | session closes |

An empty answer gets `451` and logs `decision=model_silent`. A command handler can explicitly
stay quiet with `wait_for_more`. A completed DATA message requires a final reply, so both
an empty answer and `wait_for_more` get `451`. The next command runs in command mode.
If the handler requests a close at message completion, NetGet writes the selected reply
before closing. A close without a reply gets the temporary `451` before EOF.

**A refused greeting is honoured.** `close_connection` is advertised on `smtp_command`, and
the greeting *is* an `smtp_command` event, so refusing the connection is an answer the model is
explicitly offered. `send_greeting` used to match only `ActionResult::Output`, dropping the
refusal and carrying on into the command loop on a connection the model had declined — a denial
that did not deny. It now returns `Ok(false)` and the session closes, logged
`decision=model_reject`. That is deliberately *not* an `Err`: a refusal is not a backend
failure and must not be reported as one.

The enhanced code splits the two cases apart: 4.3.2 ("system not accepting network messages")
is used when `crate::llm::is_overload_error` says the failure was capacity exhaustion, 4.3.0
otherwise. Both are refusals — a failure must never be able to look like acceptance, or an
outage would silently report mail as delivered.

Both are still logged at ERROR on the tracing and status channels. Covered by
`tests/server/smtp/llm_failure_test.rs`.

### Session Management

- No persistent session state beyond connection tracking
- SMTP transaction state (MAIL FROM → RCPT TO → DATA) determined by LLM logic
- Each command is stateless from NetGet's perspective

### Response Actions

The LLM controls SMTP responses through these actions:

- `send_smtp_greeting` - 220 greeting banner
- `send_smtp_ok` - 250 OK responses
- `send_smtp_start_data` - 354 start data input
- `send_smtp_error` - 4xx/5xx error responses
- `send_smtp_quit` - 221 closing connection
- `send_smtp_message` - Custom SMTP response
- `wait_for_more` - Send nothing and read the next line (never an answer to a message)
- `close_connection` - Terminate session

## What NetGet answers itself, and what the model is told

The real-model eval (`./run-eval.sh smtp`, llama3.1:8b, seed 42) scored all three SMTP cases
0/5 on its first run. Reading the runs showed one failure class, not three: the model reused
the greeting action for every command. `EHLO` and `MAIL` were answered `220 localhost ESMTP
Service Ready`, a greeting was answered with five greetings, and the banner the instruction
named was replaced by the action example's `mail.example.com ESMTP Service Ready`.

**`EHLO` and `HELO` are answered by NetGet** (`ehlo_reply` in `mod.rs`), never by the model.
The reply has exactly one correct form - the greeting's hostname and the extensions this
server implements - and both are facts about NetGet, not decisions: `250-<host> greets
<client>`, `250-SIZE 10485760` and `250 8BITMIME` (`EHLO_EXTENSIONS`), or `250 <host> greets <client>` for
`HELO`, or `501` when the argument is missing. The extensions are `SIZE 10485760`
(`MAX_MESSAGE_BYTES`, enforced) and `8BITMIME` (the reader is 8-bit clean), because those are
the two this server honours. An extension list the model
chose could advertise `STARTTLS` or `AUTH` - the `send_smtp_ehlo` example this replaced listed
`STARTTLS` - and a real MTA would then try it and fail. The weighed alternative was a per-request hint naming `send_smtp_ehlo`; it would still
leave the model choosing the extension list, which is the one thing it must not choose, so the
action is gone from the vocabulary rather than hinted at. The cost is that an event handler
can no longer see `EHLO`; nothing in the tree relied on that, and the one startup example that
answered it has been rewritten. Logged `decision=netget_answer`.

**Every other command carries `answer_with`** (`smtp_command_event_data`): the action and reply
code for that one line - `send_smtp_greeting` for `CONNECTION_ESTABLISHED`, `send_smtp_ok (250)`
or `send_smtp_error with code 550` for `MAIL FROM`/`RCPT TO`, `send_smtp_start_data (354)` for
`DATA`, `send_smtp_quit` then `close_connection` for `QUIT`, and `send_smtp_ok`/`send_smtp_error`
for the message. `MAIL FROM`/`RCPT TO` also carry the
`address` and its `domain`, because "refuse any other domain" is a decision about the domain.
A command whose verb says nothing (`VRFY`, an unknown verb) carries no hint. Every command
carries `verb`, its first word upper-cased: verbs are case-insensitive and clients differ
(smtplib sends `noop`, curl `NOOP`), so a rule or script should key on `verb`, not `command`.

**One command, one reply.** An extra reply shifts the client's view of the command sequence.
When answering the greeting or a single command, one `Output` is written and the rest are logged
`decision=duplicate_response_dropped`. The one written is the reply of the action the line's
`answer_with` names when the batch has it (`smtp_preferred_actions`: the greeting, `354` for
`DATA`, `221` for `QUIT`, `send_smtp_ok`/`send_smtp_error` for `MAIL`, `RCPT` and the
terminating `.`), else the first: a model that acknowledges and *then* answers is
answering with the second (`ExecutionResult::chosen_reply`, `src/llm/actions/executor.rs`).

**Batching (on by default).** Commands a client pipelines while the model is answering an
earlier one are answered in one model call (`call_llm_batch`), and still one reply each, in
order. Only `MAIL`, `RCPT` and `RSET` start or continue a batch; `DATA`, `QUIT`, `NOOP`,
`VRFY`, `EXPN` and `HELP` end one (RFC 2920 §3.1), so a 354 is only ever the last reply and a
message body is never batched. `EHLO`/`HELO`, `AUTH`, `STARTTLS` and unknown verbs are always
answered alone. Lines join only when already buffered (`command_batch::peek_ready_line`), and
only when one model call would answer them all (`command_batch::one_model_call_answers` — a
script, static or manual rule answers each command alone, because a fallen-back batch's
concatenated replies could not be told apart). `SmtpSession::answer_batch` writes the answer
only when it holds exactly one reply per command and a 354 only for `DATA`; otherwise every
pipelined command gets `451 4.3.0` (`decision=fail_closed_batch_mismatch`), which keeps the
client in step and accepts nothing. If model admission is overloaded, the batch instead gets
one `451 4.3.2` reply per command and the session stays open. A model call consumes at most
`MAX_BATCH_EVENTS` queued commands, currently 32. The EHLO reply advertises `SIZE` and
`8BITMIME`. `tests/server/smtp/batching_test.rs` checks reply ordering, short answers,
overloaded batches and the call counts for 32 and 33 queued commands.

**Inside `DATA`** a line is message text whatever it looks like: `EHLO` in a body is not
answered by NetGet and reaches the model only inside the message. The state flips on when a
reply beginning `354` is written and off at the terminating `.`.

### Reading a message

`read_message` reads from the 354 to the end of the message, and three rules decide what that
is (RFC 5321 §4.1.1.4, §4.5.2):

- **Only `<CRLF>.<CRLF>` ends it** (`ends_message`). A `.` line ended by a bare LF, or following
  a line that was, is message text: taking `<LF>.<LF>` for the end is what SMTP smuggling
  exploits, where two servers stop one message in different places and the rest is read as
  commands. A line is compared as it crossed, never trimmed — a body line `" ."` used to be
  trimmed into the terminator.
- **A leading `.` is a transparency dot** and is removed (`unstuff_line`), so the model sees
  `.leading dot` as the sender meant it, not as it went over the wire.
- **The size is bounded** at `MAX_MESSAGE_BYTES` (10 MiB, advertised as `SIZE`). A `MAIL FROM`
  declaring more (`SIZE=`, `declared_size`) is answered `552 5.3.4` by NetGet
  (`decision=netget_answer`); a message that turns out larger is read to its end, kept nowhere,
  and answered `552 5.3.4` without a model call (`decision=refused_message_too_big`).

`tests/server/smtp/data_framing_test.rs` drives the first and third from a raw socket, and
`real_client_test.rs` the lot through smtplib and curl.

The greeting action's example is now `mx.example.invalid` / `ESMTP`: copied when the
instruction names no banner it is a harmless default, and it no longer looks like a plausible
answer to "greet with the banner X".

`tests/server/smtp/answer_with_test.rs` pins all four from the wire; each guard was verified
by removing it and watching the test fail.

## Connection Management

- Connections tracked in `AppState` (bytes sent/received, packet counts): `handle_session`
  calls `add_connection_to_server` and `update_connection_stats` on every read and write, so
  the dashboard's `↓ ↑` counters and `last_activity` are live
- Each connection spawns independent async task
- Write operations go through a shared `Arc<Mutex<WriteHalf>>` (reader task and peer command
  task share it); the guard is dropped before any LLM call
- Reads go through `read_raw_line`, bounded in length and time

### Dashboard injection (`[ message this peer ]` / `[ disconnect this peer ]`)

Every connection registers a peer handle (`server::peer_support`) right after it is tracked and
*before* the greeting event, so a manual `*` rule parking the greeting still leaves the operator
able to reach the connection. `AppState::send_to_peer` runs the action through the same executor
as the LLM path; every wire verb here returns `ActionResult::Output` and `close_connection`
half-closes, so there is no `Custom` gap. The handle is removed on every exit path (EOF, read
error, `close_connection`, refused 421 greeting) through the single cleanup in `handle_session`,
which wraps `run_session`. Test: `tests/server/smtp/peer_inject_test.rs` (zero LLM calls).

## State Management

- **No protocol-specific state** - an SMTP connection's `ProtocolConnectionInfo` carries
  nothing of its own
- Connection lifecycle managed by tokio tasks
- Session state implicit in LLM conversation context

## TLS Support (SMTPS)

- **Implicit TLS** - SMTPS on port 465 (connection starts with TLS handshake)
- **Configurable** - Enable via `enable_tls: true` in open_server action options
- **Certificate configuration** - Use `cert_path` and `key_path` with `enable_tls: true` to
  load a PEM certificate or chain and private key. Omit both paths to generate a self-signed
  certificate with rcgen. CN, SAN, validity and organization customize generated certificates.
- **Startup errors** - A missing half of the certificate pair, certificate paths without
  `enable_tls`, or a certificate loading or generation error prevents the listener from starting.
- **Backward compatible** - TLS is optional, defaults to plain SMTP
- **Handshake deadline** - a connected peer has `TLS_HANDSHAKE_TIMEOUT` (60s, overridable with
  `tls_handshake_timeout_secs`) to complete its TLS handshake; one that does not is closed with
  nothing written (`decision=refused_tls_timeout`), as there is no session to reply in. The
  handshake runs before any SMTP line, so `READ_TIMEOUT` does not cover it
  (`tests/server/smtp/tls_handshake_test.rs`, both sides)

### Enabling SMTPS

Use the `open_server` action with TLS options:

```json
{
  "type": "open_server",
  "protocol": "smtp",
  "port": 465,
  "startup_params": {
    "enable_tls": true,
    "tls_common_name": "mail.example.com",
    "tls_san_dns_names": ["mail.example.com", "localhost"],
    "tls_validity_days": 365
  }
}
```

## Limitations

- **No STARTTLS support** - Only implicit TLS (SMTPS) is supported, not STARTTLS upgrade
- **No SMTP AUTH** - Authentication not implemented
- **No message persistence** - Messages logged but not stored; NetGet is not an MTA and never
  delivers or relays anything
- **Privileged default port** - `metadata()` declares `PrivilegedPort(25)`, so `server_startup`
  preflights the bind against `SystemCapabilities` instead of failing with a bare EPERM
- **No PIPELINING advertised** - pipelined commands are read in order and, with batching on,
  answered together (see "Batching" above)
- **Bounds** - a line is bounded (`MAX_LINE_BYTES`, 64 KiB), a message (`MAX_MESSAGE_BYTES`,
  10 MiB, see "Reading a message"), an idle session (`READ_TIMEOUT`, 300s, RFC 5321
  §4.5.3.2, applied to each read rather than to a whole line) and the number of connections
  (`MAX_CONNECTIONS`, 256, refused `421 4.3.2`; on an SMTPS listener refused with a close). The
  SMTPS handshake has its own deadline (`TLS_HANDSHAKE_TIMEOUT`, 60s, see "TLS Support")
- **No relay policy of its own** - every `MAIL FROM` and `RCPT TO` is the handler's decision

### Reading is bounded, and 8-bit clean

`read_line_bounded` replaces `BufReader::read_line`, which was wrong in two ways that only
show up under a hostile or merely non-English peer:

- It grew its `String` until it found a `\n`, so a peer that connected and streamed bytes
  without one allocated until the process died — one unauthenticated socket. Now capped at
  `MAX_LINE_BYTES`, answered `500 5.5.2 Line too long`, then closed (we stopped reading
  mid-line, so the remainder would otherwise be parsed as fresh commands).
- It required valid UTF-8 and returned `InvalidData` otherwise, which killed the session with
  **no reply at all** — while the default EHLO advertises `8BITMIME`, promising exactly the
  octets that killed it. One Latin-1 byte in a body was enough. The reader now decodes lossily;
  these bytes only ever become the model's event payload and a log line, and nothing here is
  re-emitted on the wire, so nothing a peer can observe is lost.

An idle connection now gets `421 4.4.2` and a close rather than holding a task forever.

## Examples

### Example LLM Prompt (Plain SMTP)

```
listen on port 25 via smtp. Send greeting '220 mail.example.com ESMTP'.
Accept all MAIL FROM and RCPT TO commands with '250 OK'.
For DATA, respond with '354 Start mail input' then '250 Message accepted'.
```

### Example LLM Prompt (SMTPS with TLS)

```
listen on port 465 via smtp with TLS enabled. Send greeting '220 secure.mail.example.com ESMTPS'.
Accept all MAIL FROM and RCPT TO commands with '250 OK'.
For DATA, respond with '354 Start mail input' then '250 Message accepted'.
```

### Example LLM Response (Greeting)

```json
{
  "actions": [
    {
      "type": "send_smtp_greeting",
      "hostname": "mail.example.com",
      "message": "ESMTP Service Ready"
    }
  ]
}
```

### Example LLM Response (Error)

```json
{
  "actions": [
    {
      "type": "send_smtp_error",
      "code": 550,
      "message": "Mailbox unavailable"
    }
  ]
}
```

## Maturity: Beta

Two independent clients complete real sessions in `tests/server/smtp/real_client_test.rs`, and
both tests fail rather than skip when the client is absent. Python's stdlib `smtplib` checks
the HELO greeting, EHLO feature table, NOOP, VRFY, a multiline EXPN expansion, HELP, MAIL
with `SIZE=`, an accepted and a refused RCPT, DATA with a dot-stuffed, folded, UTF-8 message,
RSET, a MAIL refused for its declared size, and QUIT. Curl's libcurl SMTP drives EHLO, MAIL
with `SIZE=`, two RCPTs, a message upload and QUIT. The pcap oracle dissects both plaintext
sessions through recording relays. Smtplib also delivers over implicit TLS while verifying
the server's certificate and loopback address using a fixture CA. Curl completes its two-recipient
delivery over implicit TLS with the same trust and address checks. Smtplib refuses the server
with an empty trust store, and curl refuses it with an unrelated CA. The oracle dissects SMTP
application records for smtplib and TLS records for curl. The SMTPS handshake deadline has
separate wire coverage.

| Stable evidence | Status |
| --- | --- |
| Independent clients | Smtplib and curl complete real SMTP transactions over plaintext and verified implicit TLS. The implemented command surface and which peer drives it are listed in `tests/server/smtp/real_client_test.rs`. |
| Capture oracle | Wireshark dissects both plaintext success paths, SMTP inside the verified smtplib TLS session, and curl's successful TLS record stream. |
| Decoder harness | On 21 December 2026, `smtp_session` built and completed 21,940 iterations on Apple Silicon macOS, seeded with two SMTP transcripts and a message with 65 header folds. The run used a 4,096-byte input cap. |
| Bounds and failures | The suite exercises command line, message, event header and body limits, connection cap, idle and handshake deadlines, batch size, and the final reply after DATA. The remaining bound controls are recorded in `tests/server/smtp/AGENTS.md`. |
| Source and test documentation | Both `AGENTS.md` files were checked against the implemented paths, test assertions and capture method. |
| Required peer tests | Every SMTP test is enabled. Required independent clients and the capture dissector cause test failures when absent. |

## References

- RFC 5321 - Simple Mail Transfer Protocol
- RFC 5322 - Internet Message Format
- tokio documentation: https://docs.rs/tokio

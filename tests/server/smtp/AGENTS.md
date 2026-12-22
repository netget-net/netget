# SMTP Protocol E2E Tests

## Test Overview

Two independent real clients (python3's `smtplib`, curl) for the Beta evidence, and raw TCP
sockets for what a real client will not produce on demand: framing edge cases, failures, bounds
and batching. Every model call is mocked; no test needs Ollama.

`EHLO`/`HELO` are answered by NetGet and never reach the model, so no test mocks them; an EHLO
rule would report zero calls. Every other command a test sends **must** have an event mock: an
unmatched event returns HTTP 500 from the mock, the greeting then fails closed with a `421`
that closes the session, and every later write dies on a broken pipe.

## Files

| File | What it holds |
|---|---|
| `test.rs` | `test_smtp_greeting`, `test_smtp_ehlo` (NetGet's own EHLO/HELO replies byte for byte, `501` for a bare `EHLO`), `test_smtp_mail_transaction`, `test_smtp_quit` (`221`, then the close), `test_smtp_error_handling` (the handler's `500` to an unknown verb) — each asserting its replies exactly |
| `answer_with_test.rs` | one reply per command, and each told its answer (below) |
| `data_framing_test.rs` | where a message ends, and how large it may be (below) |
| `size_bounds_test.rs` | exact command line, declared `SIZE` and dot-unstuffed DATA limits and their one-byte overflows, event header count, folded header value and body caps, and final DATA replies for positive, empty, `wait_for_more` and misplaced `354` answers. The socket remains usable after a temporary refusal. A requested close sends a final reply before EOF. Paused time verifies a completed DATA transfer at 299 seconds and an idle one refused at 301 seconds. All checks are model-free. |
| `llm_failure_test.rs` | a backend failure on the greeting (`421` + close) and on a command (`451`); overload on the greeting (`421 4.3.2` + close) and a command (`451 4.3.2`, followed by a successful HELO), using a zero token budget; a greeting left unanswered (`421` + close); a `354` to anything but `DATA` (`451`, the session stays in command mode); a reply field with CR/LF and a `send_smtp_error` with a 2xx code (`451`, and the next command still gets its own reply) |
| `batching_test.rs` | Pipelined `MAIL`/`RCPT`/`NOOP` get one call per command with batching off or one call for the group with batching on. A short answer gets `451` per command. With a zero token budget, 32 queued commands require one refused model admission and 33 require two. Every command gets `451 4.3.2` and a new NOOP succeeds after budget recovery. |
| `connection_bounds_test.rs` | `MAX_CONNECTIONS`: 256 admitted, the 257th gets the `421 4.3.2` greeting byte for byte, and a slot comes back after a close. Advance Tokio time through the 300-second `READ_TIMEOUT`: ordinary HELO before the bound gets `250`, the idle peer gets `421 4.4.2` and EOF, and the active peer still gets `250` |
| `peer_inject_test.rs` | `send_to_peer` writes to a raw socket and `close_connection` sends EOF, with zero model calls |
| `real_client_test.rs` | SMTP and verified SMTPS with both smtplib and curl (below) |
| `tls_handshake_test.rs` | SMTPS's handshake deadline (`tls_handshake_timeout_secs` 3), both sides: a ClientHello 1s in gets a TLS session and the `220` inside it; none is closed at ~3s with nothing written. At the connection cap all 256 admitted peers complete TLS and receive a `220`. The next socket gets EOF without bytes. Closing one peer admits exactly one replacement. Incomplete certificate settings fail startup; model-free |

## `answer_with_test.rs` - one reply per command, and each told its answer

The real-model eval's SMTP failures were one action reused for a whole session. This test pins
the fix from the wire, with every rule matched on the event's `answer_with` / `address` /
`domain` rather than on the raw command, so a missing hint is an unmatched event:

- the greeting is answered with a stray `250` and two banners, and the client must read the
  first banner and then NetGet's EHLO reply - not the second banner;
- `MAIL` is answered with two replies and the next `RCPT` must read its own `550`;
- inside `DATA`, a body line reading `EHLO …` must not be answered by NetGet and reaches the
  model inside the one event for the whole message (its `body`);
- `decision=duplicate_response_dropped` is in the log.

Verified by removing the drop (RCPT reads the stale `250`) and by answering `EHLO` inside
`DATA` (the client reads an EHLO reply where the `.`'s `250` belongs). 1 startup call and 6
events (greeting, MAIL, two RCPT, DATA, the message).

## `real_client_test.rs` - two independent clients

python3's stdlib `smtplib` (14 LLM calls) and curl's libcurl SMTP (8), each against its own
server, each failing rather than skipping when its client is absent. One mock rule per verb, so
`verify_mocks` counts what each client drove; the message rule records the event and answers
with what it saw (`queued: <bytes> bytes, subject <subject>`), so the client's own output
shows the model's view. Smtplib parses NetGet's single-line HELO greeting and the handler's
multiline EXPN and `214` HELP replies. Both clients' plaintext sessions run through
`helpers::recording_relay` and the pcap oracle. The header lists the verbs each client drives
and the defects they found.

NetGet loads a leaf certificate and key from the project CA fixture for both SMTPS tests.
Python rejects the server with an empty trust store, then verifies its certificate and loopback
address using the fixture CA and delivers a message (7 LLM calls). The test's session key log is
temporary. The oracle requires SMTP dissection inside the verified TLS connection.

Curl first refuses the same server with an unrelated CA. With the fixture CA it verifies the
server's certificate and loopback address and uploads a message to two recipients (8 LLM
calls). The curl transcript checks the SMTP commands and replies. The oracle checks the
successful TLS record stream.

## `data_framing_test.rs` - where a message ends, and how large it may be

A raw socket sends `<LF>.<LF>` and `<LF>.<CRLF>` inside a message with a `MAIL FROM` behind
them: the model must receive one message containing that line. Then a message three bytes over
`MAX_MESSAGE_BYTES` must get `552 5.3.4` from NetGet with no model call. 10 LLM calls.

## Stable evidence controls

The connection-cap test has a recorded guard-removal run. Its 257th connection received the
static `220` greeting with admission limiting removed. `answer_with_test.rs` and
`real_client_test.rs` record their own reply-selection and message-format controls.

The `SIZE`, event projection, complete DATA and batch checks put accepted and refused
cases in the same test. The DATA size fixture uses one extra dot on the wire and checks
that the handler receives the decoded size and retains the leading dot in the body.
The command and DATA idle tests use Tokio's paused clock to check both sides of the
300-second deadline. The SMTPS handshake test measures a real three-second deadline.

On 21 December 2026, the baseline fixtures passed in an isolated Apple Silicon macOS checkout.
Each of 12 controls tightened one threshold and produced the expected test failure. The
controls covered command length, declared and received size, message retention, header count
and value size, event body size, batch admission, idle timeout, both transports' connection
caps, and the SMTPS handshake deadline. Guard-removal controls for the remaining bounds
are still needed for Stable.

The completed-DATA close test requires a `451` before EOF when the handler only requests a
close. A handler that requests a close and supplies a `250` must send that reply before EOF
even when the close is listed first. The close-only loopback fixture returned immediate EOF
on the v0.3.14 binary.

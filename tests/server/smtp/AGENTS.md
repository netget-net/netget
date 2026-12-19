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
| `llm_failure_test.rs` | a backend failure on the greeting (`421` + close) and on a command (`451`); a greeting left unanswered (`421` + close); a `354` to anything but `DATA` (`451`, the session stays in command mode); a reply field with CR/LF and a `send_smtp_error` with a 2xx code (`451`, and the next command still gets its own reply) |
| `batching_test.rs` | pipelined `MAIL`/`RCPT`/`NOOP`: off, one call per command; on, one call and one reply each, in order; a short answer refused `451` for every command |
| `connection_bounds_test.rs` | `MAX_CONNECTIONS`: 256 admitted, the 257th gets the `421 4.3.2` greeting byte for byte, and a slot comes back after a close |
| `peer_inject_test.rs` | `send_to_peer` writes to a raw socket and `close_connection` sends EOF, with zero model calls |
| `real_client_test.rs` | smtplib and curl (below) |
| `tls_handshake_test.rs` | SMTPS's handshake deadline (`tls_handshake_timeout_secs` 3), both sides: a ClientHello 1s in gets a TLS session and the `220` inside it; none is closed at ~3s with nothing written; model-free |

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

## `data_framing_test.rs` - where a message ends, and how large it may be

A raw socket sends `<LF>.<LF>` and `<LF>.<CRLF>` inside a message with a `MAIL FROM` behind
them: the model must receive one message containing that line. Then a message three bytes over
`MAX_MESSAGE_BYTES` must get `552 5.3.4` from NetGet with no model call. 10 LLM calls.

## Not covered

No test drives `MAX_LINE_BYTES` (64 KiB) from either side for SMTP specifically (the shared
`tests/max_inbound_bytes_bound_plus_one_test.rs` probe covers bound + 1 only), `READ_TIMEOUT`
(300s, not a startup parameter), `MAX_EVENT_BODY_BYTES` / `MAX_EVENT_HEADERS`, a message of
exactly `MAX_MESSAGE_BYTES`, or the `4.3.2` overload codes. SMTPS (`enable_tls`) is driven
only by `tls_handshake_test.rs`'s rustls client: neither real client runs a mail transaction
over it.

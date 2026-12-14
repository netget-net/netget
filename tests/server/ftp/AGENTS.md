# FTP Server E2E Tests

## Test Strategy

Black-box: two independent real clients (python3's `ftplib`, curl) for the Stable evidence, and
raw TCP sockets for the bounds and failure paths a real client will not produce on demand.

## LLM Call Budget

Every model call here is mocked. The raw-socket tests make a handful each; the real-client
tests make one per command their client sends, which their own table below counts (curl's
fourteen connections are the largest, at 93).

## Test Cases

| Test | Description | LLM Calls | Expected Runtime |
|------|-------------|-----------|------------------|
| `test_ftp_greeting` | Verify 220 greeting on connect | 1 | ~2s |
| `test_ftp_user_pass` | Verify USER/PASS authentication flow | 1 | ~3s |
| `test_ftp_pwd_quit` | Verify PWD and QUIT commands, and that the connection closes after QUIT | 1 | ~3s |
| `llm_failure_test::test_ftp_answers_421_when_greeting_llm_fails` | 421 + close when the greeting handler fails | 1 | ~2s |
| `peer_injection_test::injected_ftp_response_reaches_raw_peer_and_close_sends_eof` | `send_to_peer` writes an injected reply to a raw socket, counters move, `close_connection` sends EOF | 0 | ~1s |
| `decision_tag_test::test_ftp_backend_failure_is_tagged_and_never_answers_2xx` | USER during a backend outage gets 421 and never a 2xx; log carries `decision=fail_closed_llm_*` and the greeting carries `decision=model_answer` with its reply code | 2 | ~3s |
| `decision_tag_test::test_ftp_close_connection_is_tagged_model_reject` | `close_connection` ends the session with no reply and is tagged `decision=model_reject`, distinct from the 421 above | 3 | ~3s |

`decision_tag_test` is the fail-open guard. FTP's worst possible defect would be a failure
path that answers `230 User logged in`, which would make an LLM outage an authentication
bypass; the first test asserts from the wire that no 2xx can come back when the backend is
down. See `src/server/ftp/AGENTS.md`, "Failure behaviour", for the full outcome table.

`test_ftp_user_pass` and `test_ftp_pwd_quit` had no mock rules for the `ftp_command` events,
so the server 421-closed the greeting and the tests bailed out before `verify_mocks` — they
failed for as long as the server refused unanswered greetings. They now mock each command and
assert the reply codes; `read_reply` panics on silence instead of printing a note.

## Mock Configuration

All tests use mock LLM responses via `.with_mock()` builder:
- No actual Ollama required for CI
- Deterministic responses for predictable testing
- Mock expectations verified with `.verify_mocks().await?`

## Running Tests

```bash
# Run with mocks (default, no Ollama needed)
./test-e2e.sh ftp

# Run with real Ollama
./test-e2e.sh --use-ollama ftp

# Run with cargo
./cargo-isolated.sh test --test server -- server::ftp:: --test-threads=100
```

## `real_client_test.rs` — the two-client evidence (Stable condition 1)

| Test | Client | LLM calls |
|---|---|---|
| `ftplib_lists_retrieves_and_stores_against_the_ftp_server` | python3 stdlib `ftplib`, one control connection through the recording relay (pcap oracle `ftp`) | 19 |
| `ftplib_restarts_stores_unique_and_aborts_against_the_ftp_server` | `ftplib`: `REST` (`RETR`, `STOR`, past the end), `STOU`, `ABOR` during an upload, a 1 MiB download and nothing; straight to the server, since a relay would drop the urgent byte `abort()` ends its line with | 11 |
| `ftplib_ftps_against_the_ftp_server` | `ftplib.FTP_TLS` verifying a `cert_path` certificate against a `require_tls` server: `AUTH TLS`, `PBSZ`, `PROT P`, TLS transfers both ways | 10 |
| `curl_lists_retrieves_and_uploads_against_the_ftp_server` | curl, fourteen connections | 93 |
| `curl_ftps_against_the_ftp_server` | curl `--ssl-reqd --cacert` against a `require_tls` server, three connections | 20 |
| `ftplib_implicit_ftps_against_the_ftp_server` | an `ftplib.FTP_TLS` subclass that wraps the control socket in TLS at connect, against an `implicit_tls` server: the explicit session's verbs, `SYST` reading `tls=true`, `AUTH TLS` refused `503` | 11 |
| `ftplib_ccc_against_the_ftp_server` | `ftplib.FTP_TLS.ccc()` against an `allow_ccc` server: `AUTH TLS`, `PBSZ`, `PROT P`, `CCC` with `close_notify` both ways, `SYST` reading `tls=false` after it, `PBSZ`/`PROT` refused `503`, TLS transfers both ways | 11 |
| `curl_implicit_ftps_against_the_ftp_server` | curl `ftps://` against an `implicit_tls` server, three connections, no `AUTH` sent | 20 |
| `curl_ccc_against_the_ftp_server` | curl `--ftp-ssl-ccc` against an `allow_ccc` server in `--ftp-ssl-ccc-mode active` (curl sends `close_notify`) and `passive` (it sends none), three connections | 20 |

Every test **fails** when its client is absent. The file's header has the verb-by-verb table of
what each client drives against what the server implements; between them they cover `PASV`,
`EPSV`, `PORT`, `EPRT`, `TYPE A`/`I`, `LIST`, `NLST`, `MLSD`, `RETR` (both types, all four
channel kinds, a binary file byte-exact, and a `550` refusal), `SIZE`, `MDTM`, `REST`, `STOR`
(ASCII, binary text, binary non-UTF-8, restarted), `APPE`, `STOU`, `ABOR`, `AUTH TLS`/`SSL`,
`PBSZ`, `PROT P`, `MODE S`, `STRU F` (and, from ftplib, `MODE B` refused `504`), implicit FTPS
and `CCC`. The FTPS sessions have no pcap oracle: the oracle
reads ftplib's clear-text session only, as no FTPS session here writes a TLS key log. Each upload is answered by a rule that compares what reached the handler —
size, text or hex, restart offset — with what the client sent and says `intact` or `DIFFERENT`
in the reply the client returns, so a conversion error on either side fails on the client's own
output. The relay records only the control connection; data connections go straight to the
server at the port its `227`/`229` named.

## `transfer_control_test.rs` — `REST`, `STOU`, `ABOR`, hex, from a raw socket

In-process, mocked. A binary download given as hex arrives byte-exact in `TYPE I` and
line-converted in `TYPE A`; a hex field that does not decode, or an encoding that is neither
`utf8` nor `hex`, is `451` before any `150`. `max_hex_upload_bytes` (8) from both sides: 8 binary
bytes reach the handler as `upload_hex`, 9 as their size alone. `REST` from both sides of its
bound: at the file's length an empty transfer and `226`, one past it `554` and no `150`; it is
consumed by the next transfer, reaches a restarted `STOR` as `restart_offset`, is dropped before
`APPE`, and never reaches the handler. `STOU`'s `150 FILE: <name>` names what the event's
`unique_name` carries, and two `STOU`s get two names. `ABOR` while the data connection is still
being waited for, while an upload is read (behind Telnet `IAC IP IAC DM`) and while a 12 MiB
download is written: `426` then `226`, the data connection closed, the upload never asked about;
with nothing in progress `225`; and a command pipelined behind an upload is answered after the
upload's `226`.

## `ftps_test.rs` — FTPS from a rustls client

In-process, mocked. `PBSZ`/`PROT` before `AUTH` and `PROT` before `PBSZ` are `503`, another
mechanism `504`, a second `AUTH` `503`, `AUTH SSL` accepted; `PROT C` keeps data connections
clear under a TLS control connection. The control handshake bound (`idle_timeout_secs` 3): a
ClientHello 1s after the `234` makes a session, none closes the connection at ~3s with nothing
written after the `234`. `PROT P`: a download and an upload over TLS data connections
byte-exact, `ABOR` over the TLS control connection during a TLS upload, and the data handshake
bound (`data_connect_timeout_secs` 3): a handshake 1s in completes, a TCP connection that never
sends a ClientHello is `425` at ~3s and the file never crosses in the clear. With no
`cert_path`/`key_path` the generated certificate serves a session. `require_tls`, both sides:
on, `USER`, `PASS`, `PWD`, `EPSV`, `TYPE`, `RETR` and `ABOR` are `530` before `AUTH TLS` while
`SYST`, `NOOP`, `HELP` and `FEAT` are answered, and after it a transfer is `521` until `PROT P`
(`PROT C` included), then crosses over TLS; off, `USER` and a clear transfer are served. `SYST`
says back the event's `tls` field (`false` before `AUTH TLS`, `true` after) and the TLS upload's
reply carries it too.

Implicit FTPS (`implicit_tls`): the greeting and `SYST` (`tls=true`) arrive inside TLS from the
first byte, `AUTH TLS` is `503`, a download crosses a TLS data connection with no `PBSZ`/`PROT`
sent, `PROT C` makes the next one clear and `PROT P` TLS again, and a clear-text peer sending
`USER` gets no `220` or `230`, only the close. Its handshake bound (`first_byte_timeout_secs`
3): a ClientHello 1s in makes a session, none closes the connection at ~3s with nothing written.
`CCC` (`allow_ccc`), with the client sending its own `close_notify` and without: the `200` comes
inside TLS, the server's `close_notify` follows it, and `SYST` then reads `tls=false` over the
bare socket; `PBSZ` and `PROT` are `503`, `AUTH` `534`, a second `CCC` `533`, and a download
still crosses only over TLS, as `PROT P` set it. Refused: `533` on a clear control connection,
`534` by default (the session goes on inside TLS), `534` with `require_tls` even with
`allow_ccc`, `530` before the handler has answered a login with `230` and `200` once it has
(`ccc_is_refused_before_a_login`); and `CCC` clears an implicit-TLS connection too, its data connections staying
protected. The shutdown bound (`idle_timeout_secs` 3): a `close_notify` 1s after the `200` keeps
the session (`SYST` answered in clear text), neither a `close_notify` nor a command closes it at
~3s. Its byte bound (`tls::MAX_BEFORE_CLOSE_NOTIFY`, 64 KiB of records): 4 KiB of application
data before the `close_notify` is discarded and the session goes on; 80 KiB and no
`close_notify` closes the connection well inside a 60s `idle_timeout_secs`. Its record bound
(`tls::MAX_TLS_RECORD`, 2^14 + 2048): a record header declaring 18432 bytes is waited for, one
declaring 18433 closes the connection at once
(`ccc_shutdown_refuses_a_record_longer_than_tls_allows`).

## `data_connection_test.rs` — bounds and fail-closed paths, in-process, mocked

Every data-connection bound from both sides (`data_connect_timeout_secs` 3: a connect 1s in
completes, none is `425` at ~3s; `data_idle_timeout_secs` 3: a 1s pause completes, a stall is
`426` at ~3s; `max_upload_bytes` 64: 64 bytes reach the handler, 65 are `552` and never do), a
transfer with no channel (`425`, handler not asked), the setup verbs (`TYPE`, with an unknown type echoed without its CR or escape sequence,
`MODE`, `STRU`,
`PASV`, `EPSV`, `EPSV ALL`), the bounce guard on `PORT`/`EPRT` (a third host or a privileged
port is `500`), active mode end to end, `451` for a transfer or command the handler left
unanswered or answered with no payload, the server-owned `150`/`226` replacing replies the
handler wrote beside a payload, and that the passive listener of a server on 127.0.0.1 refuses a
connection to the machine's LAN address. That last test needs one interface besides loopback
and fails, naming it, without one.

## FTP Response Codes Tested

- 220: Service ready (greeting)
- 221: Service closing (QUIT)
- 230: User logged in (after PASS)
- 257: Pathname created/current directory (PWD)
- 331: User name okay, need password (USER)

## `connection_bounds_test.rs` — 5 in-process tests, **0 LLM calls** (the backend is a dead port)

The read deadlines in `src/server/ftp/mod.rs` — `FIRST_COMMAND_READ_TIMEOUT` (300s) and `IDLE_BETWEEN_COMMANDS_TIMEOUT` (300s) — driven from the wire. No
mock: these assert on *clocks*, not on answers, and a reachable backend would only add noise.
Loopback only.

**What each test is for.** A peer that has connected and said nothing must eventually be let go
of, because nothing else in the process will close that socket. A connection whose answer is
parked for a human must **not** be let go of, which is what stops the lazy fix of wrapping the
answer in the deadline as well as the read. The two bounds are different claims, so one test
drives a connection into the post-answer state and checks it is governed by `idle_timeout_secs`
rather than by the first-byte one; the connection past `MAX_CONNECTIONS` is answered `421` and then a clean EOF.

**The last test is the regression, and it is deliberately the slow one.** The first-byte bound
was 60 seconds, and NetGet's own FTP client is precisely a peer that bound stranded:
`src/client/ftp/mod.rs` reads the `220` in its read loop and writes nothing until an action or `[ send message ]` says to, and a client made from the dashboard is routed `*` → manual — so it connects and
waits for a person, who gets 300 seconds (`src/state/intercepts.rs`). It is now 300s. Proving
that means holding a silent peer open **past 60 seconds with no startup parameters passed at
all**, so the wait cannot be made cheaper than the claim.

Every other test passes a short override instead of waiting the default out, which is also what
proves `first_byte_timeout_secs` and `idle_timeout_secs` are read rather than merely declared:
a parameter that was ignored would leave the 300-second default in force and the test would time
out. Each bound was verified by removing it and watching its test fail, and the default was
verified by putting 60 back and watching the regression test fail.

## `batching_test.rs`

`pipelined_commands_are_answered_together_with_one_reply_each`: with batching off one model
call per command; on, pipelined commands in one call with one reply each, in order; and a batch
answer with the wrong number of completion replies refused with `421`
(`decision=fail_closed_batch_mismatch`).

## `one_reply_test.rs`

One command, one completion reply: a greeting answered with three `220`s reaches the client as
the first only, `USER` is answered by its own `331` (the rule matches only when the event's
`answer_with` names 331), and the drop is logged `decision=duplicate_response_dropped`. Verified by
removing the check in `OneReply::admit`.

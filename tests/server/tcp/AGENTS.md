# TCP Protocol E2E Tests

Every file here is declared in `mod.rs` and runs as `--test server -- server::tcp::`. The
filter is a substring, so it also matches other protocols' modules whose path contains
`tcp::`; count the `server::tcp::` lines in the output, not the total.

## What a "third-party client" and a "real session" mean for raw TCP

There is no protocol above the transport, so no client can check this server's framing: the
byte stream *is* the protocol, and both ends reach it through their kernel. The Stable bar's
"two independent third-party clients" therefore cannot mean "two codecs". What a client does
bring is its own discipline over the stream — how it splits writes, when it half-closes,
whether it reads to EOF — and that is where this server has been wrong. A netcat writes what
it reads from stdin, half-closes when stdin ends and reads until the server closes: the
`printf … | nc host port` pipeline every operator types. Against that shape the server dropped
every read queued behind an answer in flight the moment the FIN arrived, so a two-line request
got one reply, and no test written here with tokio had ever half-closed.

So a real session here is a third-party program's own stream discipline (writes, half-close,
read to EOF) carried through to completion, with every byte checked and the server's side of
the wire judged by Wireshark's TCP analysis. The two clients are the system's OpenBSD-derived
`nc` and Nmap's `ncat` (its own code on its own `nsock` I/O library); they share no code with
each other or with tokio.

## Files

| File | What it pins | Model |
|---|---|---|
| `test.rs` | FTP-like commands, echo, custom replies, `wait_for_more` keeping its fragment | mocked, 7 calls |
| `real_client_test.rs` | `nc` and `ncat` sessions: two lines together, two lines across a half-close with the first answered slowly, four binary bytes through `hex`; a live loopback capture judged by `LiveCapture::assert_clean_from_port` | none (Python script handler) |
| `stream_lifecycle_test.rs` | half-close answers everything queued then sends FIN; a reset marks the row closed; `MAX_QUEUED_BYTES` kept at the bound and refused one byte past it, timed; idle bound closes a quiet peer and not before; the same bound as write deadline closes a peer that stops reading, and a slow reader inside it gets its whole answer | none (static and `manual` rules) |
| `connection_bounds_test.rs` | first-byte deadline (set to 6 s), a parked answer suspends it, `MAX_CONNECTIONS` refusal | none |
| `read_order_test.rs` | replies come back in read order, batching off and on | none (static echo) |
| `read_queue_test.rs` | each `ReadQueue` decision directly, including reads past `MAX_QUEUED_READS` joining the newest in order | none, no socket |
| `model_close_test.rs` | `close_this_connection` answers, then FIN, then the row is closed | none (static) |
| `mptcp_test.rs` | `multipath` on Linux (static rules keyed on `mptcp`), refusal elsewhere | none |
| `peer_lifecycle_test.rs` | removing a server or one peer cancels a blocked peer-command writer | none, no socket |

The top-level `tests/connection_map_race_test.rs`, `tests/tcp_server_bounds_ratchet_test.rs`,
`tests/accept_bounded_test.rs` and `tests/fault_injection_test.rs` also cover this server.

## Real peers required

`nc`, `ncat` (`brew install nmap` / `apt install ncat`) and `tshark` with permission to capture
on loopback. Each missing one fails `real_client_test.rs` with its install line; none is
skipped. On Linux `nc` is invoked with `-N`, because Debian's `netcat-openbsd` does not
half-close on stdin EOF without it; Apple's `nc` does and has no `-N`.

## `connection_bounds_test.rs` — the deadlines, and why it overrides them

Three assertions, all from the wire, against a server whose LLM endpoint is a dead port — these
are about *deadlines*, not answers:

1. a peer that connects and sends nothing is closed at the first-byte bound, and **not before**
   (the lower assertion is what stops something else tearing the connection down from passing
   this test without the bound existing);
2. a connection whose answer is **parked for a human** is not closed, which is what stops the
   first from being satisfiable by a server that hangs up on everybody;
3. the connection past `MAX_CONNECTIONS` is refused and the slot comes back.

**It passes `first_byte_timeout_secs: 6`, and the override is the point rather than a shortcut.**
The shipped default is 300 seconds. A test cannot wait five minutes; what is asserted is that
the deadline is *applied* and that work in flight suspends it. The value is argued in
`src/server/tcp/AGENTS.md`. `stream_lifecycle_test.rs` does the same with `idle_timeout_secs`.

**TCP is the only server whose read loop keeps reading while a request is answered**, so it is
the only one where the deadline and the answer are live at the same moment. That is why
`read_bounded` consults `ConnectionActivity`, why assertion 2 exists, and why a peer that
stops *reading* needs its own deadline: the answering task's busy marking holds the read
deadlines off for as long as its write is blocked.

## `stream_lifecycle_test.rs` — how the answer in flight is held

Every test that needs an answer in flight parks it with a `manual` rule matching `HOLD` and
releases it with `resolve_intercept`, so the order of events on the wire is the test's to
decide rather than a race against a model. Waits are on conditions (a log line, a row's
status, bytes read), never fixed sleeps, except the one-second delay that makes the slow
reader slow. The write-deadline tests give the peer a 4 KiB receive window (socket2, before
connect) so a 4 MiB answer it does not read blocks the server's write at once.

Each test was checked by removing the thing it tests and watching it fail: the half-close
handling, the reset path's row close, the `MAX_QUEUED_BYTES` check, `MAX_QUEUED_READS`, and the
write deadline.

## `test.rs` — mocked model

- `test_ftp_greeting()`: 1 call · `test_ftp_user_command()`: 1 · `test_ftp_pwd_command()`: 1 ·
  `test_simple_echo()`: 1 · `test_custom_response()`: 1 ·
  `test_wait_for_more_keeps_the_fragment()`: 2 (first half → `wait_for_more`, second half →
  echo of the joined payload). **Total: 7.**
- `test_wait_for_more_keeps_the_fragment` asserts a *silent* two-second gap after the first
  write. That is what stops it passing vacuously: two writes coalesced into one read would
  satisfy the final assertion whether or not the fragment was retained.
- The FTP greeting test sends `CONNECT` to trigger the banner instead of using `send_first`.
  `send_first` itself is exercised by `tests/examples/tcp_examples_test.rs`,
  `tests/connection_history_test.rs` and `tests/llm_live/tcp.rs`, not by this directory.

## Gaps

1. Nothing covers the dashboard's injected `close_connection` (every other peer-bearing
   protocol has a `peer_inject_test`).
2. Connection memory is carried but nothing updates it, and nothing tests it.
3. The pcap judgement covers TCP-level behaviour only — Wireshark's TCP analysis flags at
   Warn or above, such as a reset or a window problem — because the payload is opaque to
   Wireshark by definition.

## References

- [RFC 9293: Transmission Control Protocol](https://datatracker.ietf.org/doc/html/rfc9293)
- [Tokio TcpStream](https://docs.rs/tokio/latest/tokio/net/struct.TcpStream.html)

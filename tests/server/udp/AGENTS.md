# UDP Protocol E2E Tests

Every file here is declared in `mod.rs` and runs as `--test server -- server::udp::`. The
filter is a substring, so it can match other protocols' modules too; count the
`server::udp::` lines in the output.

## What a "third-party client" and a "real session" mean for raw UDP

Nothing above the datagram is a protocol here, so no client can check this server's framing;
both ends reach UDP through their kernel. What a third-party client does that a socket in a
test would not is choose its own source address and port, size its own datagrams from what it
read, and print whatever comes back to the address it sent from. So the server must answer the
peer's real address, from the port the peer sent to, with exactly the bytes its answer named.
A "real session" is that exchange carried out by a program that shares no code with this
server: the system's OpenBSD-derived `nc -u` and Nmap's `ncat -u` (its own code on its own
`nsock` library), each with text and binary datagrams, and every datagram the server sent
judged by Wireshark's UDP dissector on a live loopback capture.

UDP has no session, so there is no half-close, no ordering and no connection to end; those
properties of the tcp suite have no UDP counterpart to test.

## Files

| File | What it pins | Model |
|---|---|---|
| `test.rs` | echo; `send_to_address` reaches the named address and not the triggering peer | mocked, 2 calls |
| `real_client_test.rs` | `nc -u` and `ncat -u`: a text line answered upper-cased, four binary bytes answered byte-for-byte through `hex`; `LiveCapture::assert_clean_from_port("udp", …)` judges at least two datagrams | none (Python script handler) |
| `bounds_test.rs` | a 65507-byte datagram (the IPv4 maximum) arrives whole; rows stop at `MAX_TRACKED_DATAGRAMS` and the oldest go first | none (static rules) |
| `decision_tag_test.rs` | `ignore_datagram` and `[]` are both silent on the wire and logged distinctly | mocked, 2 × 2 calls |
| `llm_failure_test.rs` | a failing backend is silent on the wire and logged `decision=fail_closed_llm_*` | mocked, 1 call |

**Total mocked model calls: 7.**

## Real peers required

`nc`, `ncat` (`brew install nmap` / `apt install ncat`) and `tshark` with permission to capture
on loopback. Each missing one fails `real_client_test.rs`; none is skipped. `ncat -u` exits as
soon as stdin ends, before any reply can arrive, so the test holds its stdin open
(three seconds) before ending it; `nc -u -w 3` waits on its own.

## The bounds

- **Datagram size**: the receive buffer is 65535 bytes and no datagram can exceed it: the
  largest UDP payload IPv4 carries is 65507. So there is no `bound + 1` a peer can send, and the
  test asserts only the side that can fail, that the largest datagram arrives whole
  (`data_length` is 65507). macOS caps `net.inet.udp.maxdgram` at 9216, so the sender raises
  `SO_SNDBUF` through socket2 first.
- **Tracked rows**: `MAX_TRACKED_DATAGRAMS` (1024). The test sends exactly the bound, in
  batches of 64 that it waits on, to a static `ignore_datagram` rule, and asserts every one kept
  its row; then one more, and asserts the count is still the bound, the oldest row went and
  the newest has one. Removing the eviction fails it.

## The `decision=` pair (`decision_tag_test.rs`, and `llm_failure_test.rs` beside it)

UDP writes **nothing** on every unhappy path, so the log is the only place those paths differ.
Each of these tests asserts **both** halves, and neither half means anything alone: silence
with no log is indistinguishable from the "reset to Idle and write nothing" defect, and a log
line with a datagram beside it would mean the tag was lying.

| Test | Model answered | Asserted |
|---|---|---|
| `test_udp_ignore_datagram_is_silent_and_logged_as_a_refusal` | `ignore_datagram` | nothing on the socket; `decision=model_reject`; **no** `decision=fail_closed` |
| `test_udp_empty_answer_is_silent_and_logged_as_model_silence` | `[]` | nothing on the socket; `decision=model_silent`; **no** `decision=fail_closed` |
| `test_udp_stays_silent_but_logs_when_llm_fails` (`llm_failure_test.rs`) | nothing — the mock 500s | nothing on the socket; the "bare UDP has no error form" sentence; `decision=fail_closed_llm_*` |

Do **not** "fix" the silence — see `src/server/udp/AGENTS.md`. Any bytes invented here could be
parsed as a real reply by whatever protocol the peer is actually speaking.

## `test.rs`

- `test_udp_echo_server`: the mock's `data` carries an explicit `"encoding": "hex"`, so the
  test asserts the echo rather than the `auto` guess. Both the timeout and the receive error
  fail the test.
- `test_send_to_address_reaches_the_named_address_only`: the observer receives `FORWARDED`, and
  the triggering peer receives nothing. Both halves are asserted, because a fix that sent to
  *both* addresses would satisfy the first alone.

## Gaps

1. The `auto` encoding of `send_udp_response` (guess hex when the string parses as hex) has no
   test pinning the guess in either direction.
2. Concurrent datagrams from many peers are exercised only by `bounds_test.rs`'s batches, which
   use a static rule; nothing measures concurrent model calls.

## References

- [RFC 768: User Datagram Protocol](https://datatracker.ietf.org/doc/html/rfc768)
- Protocol suites that exercise UDP more deeply: `tests/server/{dns,dhcp,ntp,snmp}/`

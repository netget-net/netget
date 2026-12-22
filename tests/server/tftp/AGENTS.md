# TFTP Server E2E Tests

## Test Strategy

Two real clients (curl, the system `tftp(1)`) for the Beta evidence, and raw UDP sockets for
what a real client on loopback never produces: repeats, losses, strangers, failures. Every
model call is mocked; no test needs Ollama.

| File | Tests | What it holds |
|---|---|---|
| `e2e_test.rs` | 5 | an RRQ answered with one `send_tftp_data` block (the pcap oracle reads the RRQ and the DATA), a WRQ, a file-not-found `ERROR 1`, a two-block download answered block by block (the second block short, so it ends the transfer), and a download aborted with `send_tftp_error` after block 1 |
| `retransmit_test.rs` | 3 | duplicate handling, both six-send retry limits, the two-second retry interval, and the original final-ACK dally deadline |
| `real_client_test.rs` | 2 | curl and `tftp(1)` (below) |
| `llm_failure_test.rs` | 7 | backend failure on RRQ, WRQ, download continuation and upload DATA. WRQ overload returns its own category while a static upload still completes. A silent continuation and incorrect DATA or ACK block numbers produce `ERROR 0` with the corresponding decision log. |
| `listener_error_test.rs` | 1 | scripted local receive errors recover at 63 consecutive failures, reset on a successful datagram and stop with Error status after the 64th failure |
| `decision_tag_test.rs` | 2 | a backend failure and a handler refusal put the same opcode 5 on the wire and different `decision=` tokens in the log (below) |
| `upload_bound_test.rs` | 3 | exact and over-limit upload size, 516-byte datagrams versus 517-byte refusals at both sockets, and startup at the maximum configurable upload size and one byte above it |
| `wire_bound_test.rs` | 4 | exact and over-limit whole-file bounds at action admission and in octet and netascii output, plus DATA, ACK and ERROR action boundaries |

The raw-socket files build packets by hand (`build_rrq_packet()`, `build_ack_packet()`, …) on a
`tokio::net::UdpSocket`, and follow the transfer to the TID port the server answers from.

## `real_client_test.rs` - two independent clients

curl's libcurl TFTP (7 LLM calls: a `send_tftp_file` download of three blocks, a
`send_tftp_data` download answered block by block, a refused RRQ curl reports as exit 68, and an
upload of two blocks) and the system `tftp(1)` (BSD on macOS, tftp-hpa on Linux, 5 calls for a
`netascii` download, an `octet` download of exactly 1024 bytes ending in an empty block, and an
upload). Both fail rather than skip when the client is absent. Downloads are compared byte for
byte with what the model served; uploads are reassembled from the `data` the model was shown.
curl sends RFC 2347 options, which the server ignores, and falls back to 512-byte blocks.
Both successful exchanges are captured using the listener and TID socket taps and
checked with the pcap oracle. The assertions check both directions, the switch from the request
port to a separate TID, each DATA and ACK block, and the full contents, including exact netascii
line endings and the empty final DATA block for an exact-multiple file. Curl's separate
file-not-found check runs after capture stops.

## `retransmit_test.rs` - the lockstep's failure cases

One server, raw sockets, 6 LLM calls: the same RRQ twice back to back (one transfer, one TID),
a withheld ACK (block 1 again, same TID), a stranger's datagram on the TID (`ERROR 5`), a stale
ACK (no retransmission), an upload whose block 1 is sent twice (ACK 1 again, one model call),
and a `netascii` download whose blocks must carry CR LF. The dedupe and the encoding were each
verified by removing them. A run takes several seconds: the retransmission timeout is 2s and
the stale-ACK check waits out a quiet window.

The deadline case resends final DATA during dally, reads the identical ACK, and starts a
new transfer after the original dally expires. A second test observes six sends in each
direction and then completes a fresh transfer from each peer's socket.

The model-free retry timing fixture starts both transfer directions in one paused Tokio
runtime. A separate loopback socket confirms each transfer is receiving before the clock
advances. The transfers have each sent one packet at 1,999 ms, then deliver identical DATA
and ACK retransmissions at 2,001 ms. The interval allows one tick for timer rounding.

## `decision_tag_test.rs`

| Test | What it asserts |
|---|---|
| `test_tftp_backend_failure_is_tagged_fail_closed` | An RRQ during a backend outage returns ERROR code 0 with one of the two **fixed** category messages (never netget's error text), and the log carries `decision=fail_closed_llm_*` and *not* `decision=model_reject` |
| `test_tftp_handler_refusal_is_tagged_model_reject` | An RRQ the handler refuses with `send_tftp_error` returns the handler's own code and message, and the log carries `decision=model_reject` and *not* `decision=fail_closed` |

Both put **opcode 5** on the wire, and a client parses nothing that tells them apart — which
is the point. Each test asserts the packet *and* the log line. See `src/server/tftp/AGENTS.md`,
"Failure behaviour", for every outcome and its token.

## Stable evidence controls

On 21 December 2026, the baseline fixtures passed in an isolated Apple Silicon macOS checkout.
Each of 15 controls tightened one threshold and produced the expected test failure. The
controls covered both sockets' datagram bounds, the upload configuration and transfer size,
the encoded whole-file size in both modes, file-action admission, DATA block and payload
limits, the download and upload send counts, the final-ACK dally period, and the handler's
ERROR code range.

The model-free file-action test submits the exact byte limit and one byte over it directly to
`send_tftp_file`. Both inputs contain a multibyte UTF-8 character. This distinguishes byte
counting from character counting and exercises admission before the separate wire-size check.
The model-free ACK and ERROR test checks exact packet bytes for ACK blocks 0 and 65,535 and
ERROR code 7. It also checks that ACK block 65,536 and ERROR code 8 are refused.

## Not covered

The network fixtures use loopback and confirm that TIDs differ from the listener port.
Binding on a dedicated non-loopback interface is outside these fixtures. The listener error
test injects receive results at the same boundary as the production socket. The send counts
and dally period have controls. The retry interval fixture checks the clock on both sides of
the deadline. The remaining guard-removal controls are still needed for Stable.

On 21 December 2026, the flat request parser and netascii encoder's `tftp_request` harness
built and completed 20,502 iterations on Apple Silicon macOS. The run started from four
checked-in fixtures and capped inputs at the 516-byte datagram boundary.

## Running Tests

```bash
./cargo-isolated.sh test --test server -- server::tftp:: --test-threads=100
```

A filter is a substring: `server::tftp::` matches only TFTP, where `ftp::` would match both.

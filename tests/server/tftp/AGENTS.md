# TFTP Server E2E Tests

## Test Strategy

Two real clients (curl, the system `tftp(1)`) for the Beta evidence, and raw UDP sockets for
what a real client on loopback never produces: repeats, losses, strangers, failures. Every
model call is mocked; no test needs Ollama.

| File | Tests | What it holds |
|---|---|---|
| `e2e_test.rs` | 5 | an RRQ answered with one `send_tftp_data` block (the pcap oracle reads the RRQ and the DATA), a WRQ, a file-not-found `ERROR 1`, a two-block download answered block by block (the second block short, so it ends the transfer), and a download aborted with `send_tftp_error` after block 1 |
| `retransmit_test.rs` | 1 | the lockstep's failure cases (below) |
| `real_client_test.rs` | 2 | curl and `tftp(1)` (below) |
| `llm_failure_test.rs` | 3 | a backend failure on the RRQ, on the ACK that asks for the next block, and on an upload's DATA block: each `ERROR 0` with a fixed category message |
| `decision_tag_test.rs` | 2 | a backend failure and a handler refusal put the same opcode 5 on the wire and different `decision=` tokens in the log (below) |
| `upload_bound_test.rs` | 1 | `max_upload_bytes` (1000), both sides: 512 + 488 bytes acknowledged to the last block, 512 + 489 answered `ERROR 3` at block 2 without a model call |
| `wire_bound_test.rs` | 1 | `MAX_FILE_BYTES` checked on the bytes that cross: a netascii file that doubles past it is refused, exactly the bound is served and one byte over is refused, in both modes; model-free |

The raw-socket files build packets by hand (`build_rrq_packet()`, `build_ack_packet()`, …) on a
`tokio::net::UdpSocket`, and follow the transfer to the TID port the server answers from.

## `real_client_test.rs` - two independent clients

curl's libcurl TFTP (8 LLM calls: a `send_tftp_file` download of three blocks, a
`send_tftp_data` download answered block by block, a refused RRQ curl reports as exit 68, and an
upload of two blocks) and the system `tftp(1)` — BSD tftp on macOS, tftp-hpa on Linux — (6: a
`netascii` download, an `octet` download of exactly 1024 bytes ending in an empty block, and an
upload). Both fail rather than skip when the client is absent. Downloads are compared byte for
byte with what the model served; uploads are reassembled from the `data` the model was shown.
curl sends RFC 2347 options, which the server ignores, and falls back to 512-byte blocks.
`tftp(1)`'s transcript and exit status are not asserted, and the netascii download would pass
whether or not the server encoded it; neither client's traffic is read by the pcap oracle,
because the recording relay cannot follow a transfer to its TID port.

## `retransmit_test.rs` - the lockstep's failure cases

One server, raw sockets, 6 LLM calls: the same RRQ twice back to back (one transfer, one TID),
a withheld ACK (block 1 again, same TID), a stranger's datagram on the TID (`ERROR 5`), a stale
ACK (no retransmission), an upload whose block 1 is sent twice (ACK 1 again, one model call),
and a `netascii` download whose blocks must carry CR LF. The dedupe and the encoding were each
verified by removing them. A run takes several seconds: the retransmission timeout is 2s and
the stale-ACK check waits out a quiet window.

## `decision_tag_test.rs`

| Test | What it asserts |
|---|---|
| `test_tftp_backend_failure_is_tagged_fail_closed` | An RRQ during a backend outage returns ERROR code 0 with one of the two **fixed** category messages (never netget's error text), and the log carries `decision=fail_closed_llm_*` and *not* `decision=model_reject` |
| `test_tftp_handler_refusal_is_tagged_model_reject` | An RRQ the handler refuses with `send_tftp_error` returns the handler's own code and message, and the log carries `decision=model_reject` and *not* `decision=fail_closed` |

Both put **opcode 5** on the wire, and a client parses nothing that tells them apart — which
is the point. Each test asserts the packet *and* the log line. See `src/server/tftp/AGENTS.md`,
"Failure behaviour", for every outcome and its token.

## Not covered

No test exercises `MAX_SENDS` (giving up after six sends), an upload's resent ACK on silence,
the dally after the last upload block, the `model_silent` / `fail_closed_bad_action` `ERROR 0`,
a backend failure on the WRQ itself, or the TID bound to the configured host (undetectable on
loopback). Option negotiation (OACK, `blksize`, `tsize`) is not implemented.

## Running Tests

```bash
./cargo-isolated.sh test --test server -- server::tftp:: --test-threads=100
```

A filter is a substring: `server::tftp::` matches only TFTP, where `ftp::` would match both.

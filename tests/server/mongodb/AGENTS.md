# MongoDB Server E2E Testing

## Testing Strategy

**Black-box, mock-driven testing** with three drivers — mongosh, pymongo and the Rust `mongodb` crate — plus raw-socket tests that need no model.

### Test Philosophy

1. **Mock-first**: All tests use `.with_mock()` builder pattern
2. **LLM call budget**: each test file stays near ten mocked calls; the client sessions are
   above it (pymongo about 11) because a real driver sends commands of its own
3. **Real clients**: mongosh and pymongo are the independent ones; the `mongodb` crate shares the server's `bson` codec
4. **No storage verification**: Server is stateless, verify responses only
5. **Not feature-gated**: every protocol compiles into every build; nothing here is `cfg`-gated

## Test Suite Structure

### Test Files

- `tests/server/mongodb/e2e_test.rs` - Main E2E tests with mocks
- `tests/server/mongodb/connection_bounds_test.rs` - the read deadlines, from a raw socket
- `tests/server/mongodb/bson_depth_test.rs` - a BSON nesting bomb is refused before `bson` decodes it
- `tests/server/mongodb/document_sequence_test.rs` - OP_MSG kind-1 document sequences reach the event
- `tests/server/mongodb/real_client_test.rs` - mongosh, with and without a server API declared
- `tests/server/mongodb/pymongo_client_test.rs` (+ `pymongo_client.py`) - pymongo's whole session
- `tests/server/mongodb/op_query_and_more_to_come_test.rs` - the legacy handshake and `w: 0`, raw
- `tests/server/mongodb/message_bounds_test.rs` - `MAX_MESSAGE_SIZE` both sides, `BODY_READ_TIMEOUT`
- `tests/server/mongodb/AGENTS.md` - This file (test strategy)

### `document_sequence_test.rs` — a driver's write batch reaches the model

The Rust driver sends `insert_many`'s documents, `update_one`'s statement and `delete_one`'s
statement as OP_MSG **kind-1** document sequences, not inside the body. A server that reads only
the kind-0 body hands each of those to the model with `document`/`updates`/`deletes` null, and the
model acknowledges a write of nothing. `driver_write_batches_reach_the_model_in_full`
answers each with the real acknowledgement only if the event carries exactly what the driver sent,
and with `error_response` otherwise — so the driver itself raises the failure. Three LLM calls
plus startup.

The raw half builds kind-1 sections by hand, so the encoding is certain rather than a driver's
choice, and costs no LLM call: a `script` rule echoes the event's `document` back as a cursor, so
the reply proves what reached the event. It also pins the checksum-bit strip, the refusal of a
field supplied both inline and as a sequence, the refusal of an unknown required flag bit, and the
depth scan on a sequence member — 62 levels answered, 63 refused (members are held two levels
shallower than `MAX_BSON_DEPTH` because merging nests them under the command and an array), and
10 000 answered with `Overflow` on a connection that stays in step.

Verified by removal: without the merge, the driver test and the echo test fail (`"document":
null`); with the member scan at `MAX_BSON_DEPTH` instead of `MAX_BSON_DEPTH - 2`, the 63-level
member is answered and the depth test fails.

### `bson_depth_test.rs` — the decoder never sees a document it would die on

`bson` 3.0 recurses once per embedded document with no limit, seven bytes a level, and a debug
build overflows a 2 MiB stack at 284 levels — which aborted the **whole process** from the first
`OP_MSG` of an unauthenticated connection. `src/utils/bson_depth.rs` walks the document
iteratively first. Zero LLM calls: raw OP_MSG over a socket, `hello` answered in Rust, a `*`
static handler answering any command that gets through with an empty `find_response`, and
`instruction: Some(String::new())`. It decodes replies with the `bson` crate.

| Test | Claim |
|---|---|
| `a_nesting_bomb_is_refused_and_the_server_survives` | a 10 000-level `find` filter (~80 KB) gets `{ok: 0, code: 15, errmsg: "BSONObj exceeded maximum nested object depth"}` answering its own `requestID`; the **same** connection then answers `hello`, and so does a fresh one |
| `a_document_at_the_depth_limit_is_answered_and_one_deeper_is_not` | a command exactly `MAX_BSON_DEPTH` (64) documents deep reaches the handler (`ok: 1` with a cursor); 65 gets the refusal |
| `a_document_declaring_more_than_the_message_holds_is_refused` | a document declaring `i32::MAX` bytes closes the connection and the server still answers a fresh one. This one pins behaviour rather than proving the scan — `bson` rejects it too, just after reserving 2 GiB |

**Without the scan the first test does not fail — the test binary aborts** with
`has overflowed its stack / fatal runtime error: stack overflow` (SIGABRT), and the second fails
because 65 levels are answered. That is how the defect was confirmed and how the guard was
verified by removal. `fuzz/fuzz_targets/bson_document.rs` fuzzes the same pair with a
16 384-level `depth_bomb` seed.

### `connection_bounds_test.rs` — deadlines, not answers

Zero LLM calls: the LLM endpoint is a dead port and the server is built with
`instruction: Some(String::new())`, so the model is genuinely never consulted. It speaks raw
OP_MSG rather than driving the `mongodb` crate.

Five cases. The third is the one that stops a lazy fix:

| Case | Asserts |
|---|---|
| peer connects and says nothing | closed at `FIRST_HEADER_READ_TIMEOUT`, having written nothing (MongoDB has no greeting) |
| peer sends eight bytes of a sixteen-byte header | closed too — `BODY_READ_TIMEOUT` never covered a *partial* header, because it arms only downstream of a complete one |
| peer completes the `hello` handshake, then goes quiet past 30 s | **not** closed: an answered session gets `IDLE_BETWEEN_MESSAGES_TIMEOUT`, because a driver's pooled connection is idle for minutes by design |
| `MAX_CONNECTIONS` (256) filled, then one more | the extra peer is closed with nothing written, and a freed slot is served again |
| `idle_timeout_secs: 4`; `hello`, quiet for two seconds, `hello` again, then quiet | open, silent and answering under the bound; closed with nothing written past it, no sooner than two seconds |

Remove the `tokio::time::timeout` around the header read and the first two hang until their own
60 s assertion windows expire. Collapse the pair onto one short number and the third fails. Multiply the idle deadline a
thousandfold and the fifth fails.
Each waits generously against the 30 s bound so an ordinary scheduling delay under
`--test-threads=100` is not mistaken for a missing deadline; what is asserted is that the
connection ends *at all*, and that it did not end far too early.

### Test Coverage

**`e2e_test.rs`** (5 tests, the Rust driver):
1. `test_mongodb_find_with_mocks` - Query with filter
2. `test_mongodb_insert_with_mocks` - Insert document
3. `test_mongodb_update_with_mocks` - Update documents
4. `test_mongodb_delete_with_mocks` - Delete documents
5. `test_mongodb_error_with_mocks` - Error responses

**LLM calls**: 10 (startup plus one command per test).

**Also here**: `llm_failure_test.rs` (a backend failure is answered `{ok: 0}`, code 1, rather than
dropping the connection), `required_fields_test.rs` (the write acknowledgements and
`error_response` refuse to invent a missing count or code; no network), and
`peer_inject_test.rs` (an action injected from the dashboard reaches the raw socket, and a close
sends EOF).

## Mock patterns

Rules are first-match-wins: put the specific `on_event("mongodb_command")
.and_event_data_contains("command", …)` rules first and a catch-all empty `find_response` last
(a real driver sends `ping`, `buildInfo`, `endSessions` and others). Validate the event in
`respond_with_actions_from_event` and answer `error_response` when it is not what the client
sent, so the driver itself raises the failure. End every test with `wait_for_mocks` and
`verify_mocks`.

## Running

```bash
./cargo-isolated.sh test --test server -- server::mongodb:: --test-threads=100
./test-e2e.sh mongodb
```

The deadline tests wait 30-60 s each (`connection_bounds_test.rs`, the stalled body in
`message_bounds_test.rs`); everything else finishes in seconds. CI runs the real-client tests in
the `registry-audit` job of `.github/workflows/ci.yml`.

## References

- [MongoDB Rust Driver Testing](https://github.com/mongodb/mongo-rust-driver/tree/main/tests)
- [BSON Test Utilities](https://docs.rs/bson/latest/bson/)
- [NetGet Test Infrastructure](../../README.md)

## The independent clients: mongosh and pymongo

The Rust `mongodb` driver in `e2e_test.rs` is built on the same `bson` crate the server encodes
with, so it is not independent of the server's codec. The two that are:

- **mongosh** (`real_client_test.rs`) — MongoDB's shell, JavaScript on the Node.js driver and
  `js-bson`. `test_mongodb_find_against_mongosh` runs with `--apiVersion 1` (OP_MSG handshake) and
  asserts the documents the driver decoded field by field.
  `mongosh_writes_and_reads_after_the_legacy_handshake` declares no server API, so the driver opens
  with OP_QUERY, then runs insertOne, updateOne, deleteOne and find; each write is acknowledged only
  if the event carries what the shell sent, and the test compares the counts and documents the
  shell printed. Its traffic goes through the recording relay and Wireshark's MongoDB dissector.
- **pymongo** (`pymongo_client_test.rs`, `python3 -I pymongo_client.py <port>`) — the Python driver
  with its own C BSON codec, `maxPoolSize=1`: OP_MSG handshake, ping, find, insert_one,
  insert_many (a kind-1 sequence), update_one, delete_one, a refusal it must raise as
  `OperationFailure` code 13, a `w: 0` insert (moreToCome), and a find on the same pooled
  connection, which pymongo rejects on `responseTo` if the server answered the `w: 0` write. Fails
  when pymongo is missing (`python3 -m pip install 'pymongo==4.*'`). About 10 LLM calls, mocked.

Both need a catch-all `mongodb_command` rule, declared **last** (rules are first-match-wins): a
real driver also sends `ping`, `buildInfo`, `getParameter`, `endSessions` and others, and an empty
`find_response` is the only shape in the vocabulary that says `ok: 1` with no data.

## Raw-socket bounds and the handshake (no model)

`op_query_and_more_to_come_test.rs`: pymongo's `$query`-wrapped `isMaster` and the Node driver's
bare `hello` over OP_QUERY each get an OP_REPLY with `responseTo`, flags 0 and the handshake
document, and the same connection then serves OP_MSG; any other OP_QUERY gets `QueryFailure` with
code 352 and the connection stays open; a `moreToCome` insert followed by a `hello` reads the
`hello` reply first; an unknown required flag bit is closed unanswered.

`message_bounds_test.rs`: a `find` of exactly `MAX_MESSAGE_SIZE` (48 MB) is answered `ok: 1`;
headers declaring `MAX_MESSAGE_SIZE + 1`, 15 and -1 are closed within 10 s with nothing written,
which is well under `BODY_READ_TIMEOUT`; a header and part of its body, then silence, is closed
between 15 and 60 s.

Unproven: authentication (none is implemented), OP_COMPRESSED, OP_MSG checksum verification,
getMore/killCursors (every cursor id is 0), transactions, change
streams, and replica-set or sharded topology discovery.

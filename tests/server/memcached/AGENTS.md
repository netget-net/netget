# Memcached server test strategy

## Layer 1 — parsing and framing (`e2e_test.rs`, no network, no LLM)

LLM calls: **0**. Runtime: milliseconds.

The load-bearing test is `a_stored_value_may_contain_crlf`. A storage command's data block is
delimited by its declared byte count, **not** by scanning for `\r\n`; scanning is the classic
memcached implementation bug and it corrupts every subsequent command on the connection. The
test stores `"line one\r\nline two"`, asserts the payload survives byte for byte, and then
parses a `version` command from immediately behind it to prove the stream stayed aligned.

`a_storage_command_is_incomplete_until_the_whole_data_block_arrives` walks every prefix of a
complete frame and requires `Incomplete` for all of them — so a partially-arrived command can
never be mistaken for a short one.

`frames_values_exactly`, `frames_gets_with_the_cas_unique` and `a_cache_miss_is_end_alone` pin
the reply framing against literal bytes, including a binary payload with a NUL and a 0xFF.

### `the_protocol_implements_no_storage`

This one is unusual and deliberate: it reads `src/server/memcached/*.rs`, strips comments, and
fails if the code contains `HashMap`, `BTreeMap`, `DashMap` or `std::fs::`.

"The model is the cache" is the entire design claim of this protocol. It is also exactly the
kind of claim that erodes quietly — the first time someone wants `gets` to return a stable
`cas_unique`, or wants two `get`s of the same key to agree, a small map is the obvious fix and
nobody would notice. This test makes adding one a conscious argument rather than an
accident. The comment-stripping matters because the module docs discuss `HashMap` precisely to
say there isn't one.

If persistence is genuinely wanted, the sanctioned route is the generic SQLite facility in
`src/state/sqlite.rs`, which the model opts into at runtime.

## Layer 2 — end to end through the real binary (`e2e_test.rs`, LLM mocked)

A raw `TcpStream` plays the client so the assertions can be on exact bytes.

| Test | LLM calls | What it pins |
|---|---|---|
| `get_returns_the_value_the_model_invents` | 3 | Hit framed exactly (`VALUE greeting 0 11\r\n…`), miss is `END\r\n` alone. The mock builds its answer from the event's `keys`, so wrong key parsing turns it red |
| `set_with_an_embedded_crlf_is_counted_not_scanned` | 3 | The CRLF payload case end to end, *and* a pipelined `version` behind it. The mock answers `SERVER_ERROR` with the wrong framing spelled out if `bytes`/`value` are not exactly right, so a failure names the defect |
| `arithmetic_delete_and_unknown_verbs` | 4 | incr derives its answer from `delta`; delete and an unknown verb bundled into the same server to stay inside budget |
| `an_unanswered_command_becomes_server_error_not_a_fabricated_hit` | 2 | See below |

Total: **12 LLM calls** across four servers, i.e. 2–4 per test. The budget guidance is
~10 per suite; these are cheap mocked calls and bundling further would make failures harder to
attribute, which is the worse trade.

### The fail-visibly test

`an_unanswered_command_becomes_server_error_not_a_fabricated_hit` is the memcached analogue of
the RADIUS fail-closed test. Memcached clients block on a reply, so silence hangs them until
their own timeout. The server answers `SERVER_ERROR`, and the test asserts three things:

- the reply starts with `SERVER_ERROR`;
- it contains no `VALUE` — silence must never become a cache hit;
- it contains no `END\r\n` either. Reporting a clean miss would be a *lie the client caches*,
  and is the caching equivalent of OAuth2's fail-open.

### `answer_with_test.rs` — the real-model eval's two zeros, pinned from the wire

| Step | Mocked answer | Must reach the client |
|---|---|---|
| `get nothing-here` | the value of `motd` (the eval's wrong answer) | `END\r\n` alone, `decision=unrequested_key_dropped` logged |
| `get motd` | two `send_memcached_values` | the first block only |
| `stats` | `version 1.6.21`, `curr_items 12` | those two `STAT` lines, not the get's stale second block; `decision=duplicate_response_dropped` logged |

Every rule matches on the event's `answer_with`, so a missing hint is an unmatched event.
**4 LLM calls** (startup + three events). Verified by removing the key filter and the drop, each
separately.

## Layer 3 — a real, independent client (`real_client_test.rs`)

**libmemcached 1.0.18** (`brew install libmemcached`; BSD-3, invoked as subprocesses, never
linked). One of the three peers here that NetGet did not write; the two Python clients are
Layer 3b.

`memcat` is a good oracle precisely because it trusts the `VALUE` header: it reads exactly the
declared number of bytes, so a byte count that disagrees with the payload shows up as empty or
truncated output rather than a passing test. `memstat` parses `STAT` lines up to `END`;
`memping` exercises `version`.

| Test | LLM calls | What it pins |
|---|---|---|
| `libmemcached_memcat_reads_a_value_the_model_invented` | ≥2 | A foreign C client reads a model-invented value |
| `libmemcached_memstat_and_memping_accept_our_replies` | ≥3 | Stats and version framing accepted by a foreign client |

Both **fail** with an explicit message when the tools are absent — they do not skip. A
skip-when-missing gate returns `Ok(())` on a runner without libmemcached, which is a silent
pass, and one of the clients Memcached's rating rests on would be missing. Install with
`brew install libmemcached` or `apt-get install -y libmemcached-tools`. These use `expect_at_least` rather than `expect_calls` because libmemcached opens
connections and issues probe commands at its own discretion.

## Layer 3b — two more independent clients (`python_clients_test.rs`)

pymemcache 4 and python-memcached 1.62, run as `python3 -I tests/server/memcached/python_clients.py
<port> <client>`, each through one session of every verb the server implements (the list is in
`src/server/memcached/AGENTS.md`). The mock answers from what the server decoded: a store is
`STORED` only when the data block is exactly `data-<key>` and the event's `bytes` agrees, `gets`
carries cas_unique 4242 and `cas` succeeds only with it, the counter is 10 before each incr or
decr, and the key `missing` is a miss everywhere. The verbs each client caused are recorded from
the events and every one is required, so python-memcached quietly turning `cas` into `set` (it
does when it holds no unique) would fail. Both sessions are replayed into Wireshark's memcache
dissector. Fails when either library is missing (`python3 -m pip install 'pymemcache==4.*'
python-memcached==1.62`).

LLM calls: 1 startup + 21 (pymemcache) + 18 (python-memcached) = 40, mocked.

## Layer 4 — the declared inbound bound (`inbound_limit_test.rs`)

`max_inbound_bytes` is `protocol::MAX_VALUE_LEN`. One in-process server, a mock model that
answers everything with no actions and counts calls (`tests/helpers/inbound_limit.rs`), and
three assertions: a `set` declaring exactly `MAX_VALUE_LEN` with its data block reaches the
model; one declaring `MAX_VALUE_LEN + 1` is answered `SERVER_ERROR object too large for
cache\r\n`, closed, and costs zero model calls; a fresh connection's `get` still reaches the
model. Verified by removing the `bytes > MAX_VALUE_LEN` check in `parse_storage`: the over-cap
`set` then reaches the model and the reply assertion fails.

LLM calls: 2 (mocked, uncounted by `expect_*`).

## Layer 5 — the line and key bounds (`command_line_bound_test.rs`)

No model (dead endpoint, so a command that reaches it is answered `SERVER_ERROR`). A `get` line
of exactly `MAX_COMMAND_LINE` bytes is served and the session continues; one byte more, with its
CRLF, reads exactly one `CLIENT_ERROR line too long` and EOF; an unterminated line past the bound
is refused before its CRLF is ever sent, and the `version` that follows it on the same line is
never answered. `MAX_KEY_LEN` is pinned on both sides for a retrieval and a storage key.

Verified by removal, with both line checks lifted in one run: the unterminated case and the
one-byte-over case both fail.

## Layer 6 — the connection cap (`connection_bounds_test.rs`)

Besides the two read deadlines, `the_connection_past_the_cap_is_refused_in_memcached_vocabulary_and_the_slot_comes_back`
fills `MAX_CONNECTIONS` (256) with connections that have each been answered, so no sleep guesses
when the accept loop has caught up; the 257th reads `SERVER_ERROR too many connections` and EOF,
and after one is dropped a new connection is served (polled, not slept).
`an_answered_peer_that_goes_quiet_is_closed_at_the_idle_bound` drives the idle bound on both
sides through `idle_timeout_secs: 4`: after one answered command the connection is still open
and silent at two seconds and answers a second command, then reads EOF with nothing written,
no sooner than two seconds and within thirty.

Verified by removal: with the cap lifted the cap test fails; with the idle deadline multiplied
a thousandfold the idle test fails.

## Also here

`llm_failure_test.rs` (`test_memcached_answers_server_error_when_llm_fails`): a backend failure is
answered `SERVER_ERROR`, never a hit or a miss. `peer_inject_test.rs`
(`injected_memcached_action_reaches_raw_socket_and_close_sends_eof`): an action injected from the
dashboard reaches the raw socket, and a close sends EOF.

## Not tested, because not implemented

The binary protocol (deprecated upstream in 1.6, 2020), the meta commands (`mg`/`ms`/`md`),
SASL authentication, and UDP mode. `metadata()` says so. Expiry is reported to the model but
nothing expires, because nothing is stored — there is no test asserting expiry works.

## Running

```bash
./cargo-isolated.sh test --test server -- server::memcached:: --test-threads=100
```

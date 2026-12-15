# Kafka Protocol E2E Test Documentation

**Location**: `tests/server/kafka/` — this file opens with `e2e_test.rs` (the mocked round trip:
~1-2 s, 7 LLM calls) and then takes each other file in turn.
**Third-party clients**: kcat (librdkafka), Apache Kafka's Java client and franz-go, in
`real_client_test.rs`, `flexible_versions_test.rs`, `consumer_group_test.rs` and
`producer_options_test.rs`. Everything else speaks through `kafka-protocol`'s client-side
codecs (`support.rs`), and none of those suites asks a model.

## How these tests avoid asserting NetGet against itself

A test that feeds NetGet's encoder output to NetGet's decoder proves nothing. There is also
no usable pure-Rust Kafka client in this workspace: `rdkafka` was removed because it aborts
in malloc, and adding a dev-dependency would mean editing `Cargo.toml`.

So the "client" in these tests is built from `kafka-protocol`'s **client-side** codecs —
`Encodable` on the request types and `Decodable` on the response types, both generated from
Apache Kafka's own message schemas. The broker does the opposite: decodes requests, encodes
responses. Nothing in `e2e_test.rs` calls a function `src/server/kafka/` wrote; the bound
tests call a few directly (`decode_record_batches`, `TopicIds`, `topic_id`).

`kafka-protocol` is not a dev-dependency, so it is reached through the re-export at the top
of `src/server/kafka/mod.rs`:

```rust
use netget::server::kafka::kafka_protocol::messages::{ApiKey, MetadataResponse, ...};
```

**What this validates**: NetGet's framing, request/response header version selection, body
version selection, API dispatch, event emission, action handling, and the record-batch
encode/decode round trip.

**What it does not validate**: the schemas themselves, and behaviour against a real client's
state machine — which is what `real_client_test.rs` (kcat) and `flexible_versions_test.rs`
(the Java client and franz-go) are for.

## Proof the tests can fail

Both tests were re-run against two deliberate mutations of `mod.rs`:

| Mutation | Result |
|---|---|
| `let header_version = 0;` (the original bug: hardcoded request header version) | both tests fail; server logs show `client_id=""`, the exact symptom |
| `encode_field` forced to always return hex | `test_kafka_produce_fetch_roundtrip` fails at the value assertion; the metadata test still passes |

The second mutation matters because it fails *only* the test that should fail, which means
the round-trip assertion is load-bearing rather than incidentally satisfied.

## Test 1: `test_kafka_api_versions_and_metadata`

3 LLM calls (startup + 2 metadata events). Seven stages on one server:

1. **ApiVersions v3** — asserts `error_code == 0`, the correlation id echoes, and the
   advertised table contains the implemented ranges: ApiVersions 0–3, Metadata 0–12,
   Produce 0–11, Fetch 0–16, OffsetCommit 0–9, ListOffsets 0–8, OffsetFetch 0–9,
   FindCoordinator 0–5, JoinGroup 0–9, Heartbeat 0–4, LeaveGroup 0–5, SyncGroup 0–5. Also
   asserts `DescribeGroups` is **absent**, because advertising an API with no handler is worse
   than not advertising it.
2. **ApiVersions v9** (unsupported) — hand-encodes the header, then asserts the reply
   decodes *at v0* with `error_code == 35` and a non-empty api_keys table. This is Kafka's
   negotiation rule; without the table the client has nothing to step down to.
3. **Metadata v8 for `orders`** — the mock returns a topic list and deliberately names **no
   broker**. Asserts `cluster_id == "netget-test"` and `controller_id == 7` (both from
   `startup_params`, and both gated on Metadata v2/v1 so a v0-only encoder would drop them),
   exactly one broker whose `node_id == 7` and whose **port equals the server's actual bound
   port**, and one partition whose `leader_id == 7`. That last pair is the "leadership points
   back at this server" check.
4. **Metadata v8 for `ghost`** — a topic the model does not describe. Asserts `error_code == 3`
   on that topic rather than it being silently absent.
5. **DescribeGroups v1** on a fresh connection — an API the broker does not implement; asserts
   the broker closes the connection (`read` returns 0) rather than answering.
6. **Hostile length prefixes** `0, 3, -1, i32::MIN, i32::MAX` — each on a fresh connection,
   each must close cleanly. These are the sign-extension and under-minimum cases that used
   to abort the process or panic inside a detached `tokio::spawn`.
7. **ApiVersions again** — proves the broker survived stages 5 and 6.

## Test 2: `test_kafka_produce_fetch_roundtrip`

4 LLM calls (startup + produce + fetch + offset commit).

The produce and fetch mocks share one `Arc<Mutex<Vec<Value>>>`. The produce mock stores the
`records` array NetGet decoded off the wire; the fetch mock hands exactly those back as its
`fetch_response`. The final assertion — that the fetched key and value equal the bytes the
test originally encoded into the batch — therefore only holds if NetGet's produce-side
record-batch decoding and its fetch-side record-batch encoding are both correct *and* agree.

Also asserted:

- `base_offset == 42`, the offset **the model chose**, not one Rust computed. Under the old
  implementation this came from `partition.len()`.
- The produce event carried `key`/`value` as text with `value_encoding == "utf8"` — no raw
  bytes and no base64 reach the model.
- `high_watermark == 43` for one record at offset 42.
- The fetched record sits at offset 42, the offset the consumer asked from. A batch whose
  base offset is below `fetch_offset` is discarded by real consumers.
- The batch decodes with `RecordBatchDecoder` — i.e. CRC, magic byte and offset deltas are
  all right, not just the field values.
- OffsetCommit v2 returns `error_code == 0` for the right partition index.

Both tests end with `server.verify_mocks().await?` and `server.stop().await?`.

## Mock notes

- The `on_any()` startup rule is declared **last**. Rules are first-match-wins, and the
  server instruction contains the word "Kafka", so an `on_instruction_containing("Kafka")`
  rule placed first would also swallow every event request — the event rules must precede it.
- The produce/fetch/offset-commit rules use `respond_with_actions_from_event` so they can
  echo the event's own `topic`, `partition` and `fetch_offset` back. Static action JSON is
  fine for metadata, which has nothing to echo.
- `expect_calls` is set on every rule, so an extra or missing model round trip fails the
  suite rather than passing silently.

## Not covered

Each of these is covered elsewhere, not in `e2e_test.rs`:

- Any real client: `real_client_test.rs` and `flexible_versions_test.rs`.
- Compressed record batches and `acks=0` from a real producer: `producer_options_test.rs`
  (kcat and the Java client). `inflation_bound_test.rs` drives the bounded decoder with
  `kafka-protocol`'s own encoder.
- Consumer groups: `consumer_group_test.rs` (three real clients) and `group_protocol_test.rs`
  (every group API under the oracle).

## `connection_task_cleanup_test.rs` — teardown reaps what the connection owned

Zero LLM calls, in-process `AppState`, `instruction: Some(String::new())`. A peer connects, a
recurring `TaskScope::Connection` task is registered against the connection the broker tracked,
the peer's socket is dropped, and once the row reaches `Closed` the test asserts
`get_connection_tasks` is empty.

Two things make it evidence rather than decoration. It asserts the task is present **while the
connection is live** first, so a run that registered nothing cannot pass by reaping nothing.
And it looks at the task map rather than at the connection row: `update_connection_status(…,
Closed)` and `close_connection_on_server` leave the row identical and differ only in whether
`cleanup_connection_tasks` ran, so the row says nothing about which one the teardown called.
Put `update_connection_status` back in `src/server/kafka/mod.rs` and it fails naming the
surviving task.

## Running

```bash
./cargo-isolated.sh test --test server -- server::kafka:: --test-threads=100
```

## References

- [Kafka Protocol Guide](https://kafka.apache.org/protocol)
- Implementation: `src/server/kafka/AGENTS.md`
- Test helpers: `tests/helpers/`

## The real client: `kcat` on librdkafka

Until September 2026 this suite's only peer was `kafka-protocol`'s own client-side codecs —
the same crate `src/server/kafka/mod.rs` frames with. That proves the crate round-trips through
itself, which is the circular case CLAUDE.md names for `websocket`/tokio-tungstenite. It is why
Kafka sat at Experimental with a full e2e suite.

`real_client_test.rs::test_kafka_produce_and_fetch_against_kcat` closes that. `kcat` (librdkafka; 2.16 on
this machine, 2.3 on Ubuntu's runners) is C, and NetGet links none of it. It is **not** `#[ignore]`d and it **fails**
rather than skipping when kcat is absent. Kafka is Beta on the strength of it.

Two runs against one broker:

1. **Produce.** `kcat -P -K :` completes ApiVersions → Metadata → Produce. The test then asserts
   on what the *server* decoded out of librdkafka's v2 record batch — key `order-1`, value the
   JSON body — before going anywhere near the fetch. Without that intermediate check the fetch
   assertion would be vacuous: the broker stores nothing, so a fetch returns whatever the
   produce captured, and an empty capture would make the round trip assert against itself.
2. **Fetch.** `kcat -C -o 0 -c 1 -e` completes ApiVersions → Metadata → Fetch and prints the key
   and value back. librdkafka checks the batch CRC, the varint framing, the attributes word and
   the per-record offset deltas, so printing the body at all means this broker's v2 encoder is
   acceptable to the reference non-JVM implementation.

Four things about the invocation are load-bearing, and three of them cost a debugging pass:

- **stdin, not a file argument.** In produce mode `kcat` sends each **file** as one whole
  message, so `-K :` never splits a key off it: the first version of this test passed a temp
  file and the record arrived with `key: null` and a value of `order-1:{...}\n`, delimiter and
  trailing newline included. Line splitting and key splitting only happen on stdin.
- **`-o 0`, an absolute offset, not `-o beginning`.** Resolving `beginning` is a ListOffsets
  request, which raises a `kafka_list_offsets_request` this test's mock has no rule for.
  (`consumer_group_test.rs` is where a real client's ListOffsets is answered.)
- **`brokers` is omitted from `metadata_response`,** so the server advertises itself. librdkafka
  connects to the address the metadata names; a fabricated `localhost:9092` sends it somewhere
  that does not exist.
- **`expect_at_least`, never `expect_calls`.** librdkafka refreshes metadata on its own schedule
  and each `kcat` run is a fresh client, so the metadata and fetch counts are not predictable.

Not implemented, so unproven by any client: transactions and idempotent producers, TLS/SASL,
groups of more than one member. Multi-broker metadata is the handler's to answer and no test
drives a client across two brokers. The Java client and franz-go are in
`flexible_versions_test.rs`, below; consumer groups, kcat's included, in
`consumer_group_test.rs`; compressed and `acks=0` batches in `producer_options_test.rs`.

## Flexible versions (`flexible_versions_test.rs`)

Apache Kafka's Java client (kafka-clients 3.9.1, run from `peer/JavaPeer.java` as a
single-file source program) and franz-go 1.18.1 (`peer/franz/`, built by `install_peers.py`
with its `go.sum` pinned) each produce one record and consume one. One python handler plays the
store; a fetch from offset 0 answers a record whose value is `served at fetch v<N>`, so the
line each client prints proves it decoded a response encoded at that version. The versions
are also read from the broker's events: both clients negotiate Metadata v12, Produce v11 and
Fetch v16, by topic id. A third test sends a Fetch v16 by an id never reported and asserts
`UNKNOWN_TOPIC_ID` without the handler being asked. Leaving the topic id out of Metadata
fails both client tests (they fall back below v13). `NETGET_KAFKA_PEERS` is mandatory.

`topic_id_cache_test.rs` holds the topic-id table's two bounds: on `TopicIds` directly (a
249-byte name is remembered and a 250-byte one is not; past `MAX_KNOWN_TOPIC_IDS` only the
oldest id goes and the rest still resolve), and on the wire, where a Metadata v12 answer
naming both lengths describes the 249-byte topic with its id, answers the 250-byte one
`UNKNOWN_TOPIC_OR_PARTITION` with no id, and a Fetch v16 by the id the long name would have
is `UNKNOWN_TOPIC_ID`. No peer needed.

The tshark oracle in `e2e_test.rs` allows expert info containing ` version. Supports v0-`:
Wireshark 4.2's Kafka dissector says that on any ApiVersions response advertising beyond
its own table, which is a statement about the dissector, not these bytes.

## `legacy_nesting_test.rs` — the depth bomb, at a running broker

A Produce v2 request carrying `fuzz/corpus/kafka_request/produce_v2_legacy_nesting_bomb`
(20 000 legacy messages nested inside each other, each flagged gzip, each with a correct
CRC-32) is answered UNSUPPORTED_COMPRESSION_TYPE (76) and the connection keeps working; a single
compressed legacy wrapper is answered the same; an uncompressed legacy message before and after
is decoded and reaches the handler. Without the refusal in `declared_records` the test binary
dies with a stack overflow on the bomb.

## `request_bounds_test.rs` — the per-request bounds, both sides of each

`MAX_PARTITIONS` (partition 1024 is produced, 1025 and -1 are answered 3 and never reach the
handler), `MAX_UNITS_PER_REQUEST` (64 partitions in one Produce all reach the handler; of 65,
the 65th is answered -1 unasked), `MAX_RECORDS_PER_FETCH` (an answer of 1000 records is sent
whole, of 1001 the first 1000) and `MIN_REQUEST_BYTES` (an 8-byte ApiVersions at an unsupported version is answered, a 7-byte
request closes the connection), `MAX_REQUEST_BYTES` (a request of exactly 100 MiB is read and
answered, a size prefix one byte larger closes the connection before anything is read),
`MAX_TRACE_HEX_BYTES` (the TRACE line of a 4 KiB frame holds all of it, of a larger one its
first 4 KiB) and `MAX_FETCH_PAYLOAD_BYTES` (below). What the handler was asked is read from
the access log. The deadlines and the connection cap are in
`connection_bounds_test.rs`, the event-description bounds `MAX_EVENT_RECORDS` (20) and
`MAX_EVENT_VALUE_BYTES` (1 024, text and hex) in `event_description_bound_test.rs`, and the
group bounds in `group_bounds_test.rs`.

## Stable condition 3: the fuzz target, and the bombs it carries

Condition 2 is `e2e_test.rs`'s oracle (above). `fuzz/fuzz_targets/kafka_request.rs` drives
the broker's decode path — `kafka-protocol`'s header and body decoders for all twelve APIs the
broker accepts, at the version the request names, decode → encode → decode asserted equal (except a body carrying
an unknown tagged field whose tag is 2^31 or more: `kafka-protocol` keys it by a negative `i32`,
counts it when encoding and does not write it, so the re-encoding does not decode — the crate's
defect, which the broker cannot reach because it never encodes a request; found by this target
on 13 November 2026, kept in the corpus as `apiversions_v3_tag_past_i32_max`), and for Produce
`kafka::decode_record_batches`, each batch a second time with its CRC-32C fixed so the search
reaches the decompressors (a legacy message gets its CRC-32 fixed the same way), and for
JoinGroup each protocol's metadata through `kafka::groups::subscription_topics`. Its corpus carries `produce_v2_legacy_nesting_bomb` (above) and `produce_gzip_inflation_bomb`, a 64 KiB gzip batch
of 64 MiB of zeros. Writing it is what showed that `kafka-protocol`'s gzip, zstd and lz4
decompressors have no output bound, so the broker inflated that batch in full;
`MAX_INFLATED_PRODUCE_BYTES` (16 MiB per request, MESSAGE_TOO_LARGE past it; the reasoning for
the number is in `src/server/kafka/AGENTS.md`) is the fix, and `inflation_bound_test.rs` pins it
for all four codecs: a bomb at four times the budget, one batch inflating to exactly the budget
(taken, budget left at zero) and one byte more (refused), and the budget shared across a
request's batches. The same file pins `MAX_PRODUCE_RECORDS` (100 000 records per request,
MESSAGE_TOO_LARGE past it) uncompressed and gzip: exactly the bound taken, one record more
refused at no cost to the budget, the bound shared across batches, and a header declaring
`i32::MAX` records — more than its bytes can hold — refused as corrupt before the batch is
decoded (its CRC is deliberately wrong, so only the screen's own error can pass). The corpus
also has a seed per group API, size lies on a JoinGroup's protocol and subscription-topic
counts, and two Produce seeds in snappy-java's stream framing, all written by
`fuzz/seed_corpus.py`, and Produce element bombs (9 000 partitions; 9 000 tagged fields). The
target also checks `produce_request_elements` against the decoder (it frames every Produce the
decoder accepts and never undercounts) and the record-header budget. Run 30 minutes on
13 December 2026 from a **dev** (unoptimized) instrumented build (`cargo fuzz build --dev -s
none`; a release build of the whole library does not finish inside a 90-minute build slot on
this machine), from 28 seeds and one crash input: 39 962 executions, no crash, 1 428 new units,
peak RSS 1.1 GB. The 30-minute run before it found the walker refusing a request the decoder
accepts (a five-byte varint), now fixed and seeded. Earlier: 300 s on 7 December 2026, dev
build, 7 161 executions, clean. Earlier runs, release builds: 13 November 2026 from 14 seeds,
78 434 executions, clean, peak RSS 1.1 GB; 1 November 2026, 5 510 executions, no crash.

## Consumer groups against real clients (`consumer_group_test.rs`)

kcat (`-G`, librdkafka), the Java client (`JavaPeer.java ... group <id>`) and franz-go
(`franz-peer ... group <id>`) each run as a group member **twice**, as two processes in one
group. Run 1 finds the coordinator, joins (MEMBER_ID_REQUIRED, then again), syncs, asks
OffsetFetch (nothing committed), ListOffsets (earliest), fetches offset 0, commits 1 and leaves;
the Java client and franz-go then read the commit back with their own OffsetFetch before
leaving, and franz-go prints the OffsetCommit response's per-partition error code. Run 2 must
consume **offset 1**: it asked where the group was and fetched from there, so a broker that
acknowledged commits and lost them fails it. librdkafka commits on close, so for kcat the
resume is the client-side evidence.

**Heartbeat, for kcat and the Java client** (`JavaPeer.java ... linger <id>`): a member
joins with a 6 s session timeout and a 1 s heartbeat interval. An OffsetCommit and a SyncGroup
refresh a session too (as in Kafka's own coordinator), and kcat was seen committing with
`enable.auto.commit=false` alone, so the test waits until the member has gone 2 s
without either, then requires it to still hold its group 9 s later — a newcomer's JoinGroup is
answered `GROUP_MAX_SIZE_REACHED` — with no commit or SyncGroup in between (asserted), so only
its Heartbeats can have refreshed the session. Then its process is killed, so no LeaveGroup is sent, and once the
session runs out the newcomer is admitted. franz-go is not in this pair: the two clients
already cover the verb, and the group tests above run franz-go through every other one.

The handler is a python script that plays the offset store (a JSON file in a temp dir) —
the broker stores nothing. The access log is read for what the broker decoded: a join from
each run with `subscribed_topics` decoded from the member's subscription, the commit's offset,
member and generation, an OffsetFetch naming the partition and a ListOffsets for it. SyncGroup
and LeaveGroup are answered by Rust and raise no event, so the broker's status lines
(`support::broker_with_status`) are read for them: an accepted SyncGroup and a LeaveGroup from
each of the two runs. FindCoordinator is implied (a client joins no group without it).
Heartbeat is not counted per client: the broker logs heartbeats to its file only, and whether
a short run sends one at all is up to the client's heartbeat interval. Every peer is mandatory (`kcat` on `PATH`,
`NETGET_KAFKA_PEERS` for the other two).

## The group APIs on the wire (`group_protocol_test.rs`)

One session at pre-flexible versions (FindCoordinator v2, JoinGroup v5, SyncGroup v3,
Heartbeat v3, OffsetCommit v7, OffsetFetch v5, ListOffsets v5, LeaveGroup v3) and one at
flexible versions (v4, v9, v5, v4, v9, v7, v8, v5), every exchange also handed to tshark's
Kafka dissector (`support::Conn::with_oracle`). In place: FindCoordinator names this broker;
MEMBER_ID_REQUIRED and the model not asked until the rejoin; the join answer (generation,
leader, the member's own subscription echoed, the first protocol chosen); a second member
GROUP_MAX_SIZE_REACHED, unasked, whether it names no member id or one the broker never issued
(Kafka's coordinator checks the size first), and an unissued id UNKNOWN_MEMBER_ID once the group
has room, after LeaveGroup; SyncGroup echoing
the leader's assignment and refusing a stale generation; Heartbeat; a member commit reaching
the handler with member and generation, a standalone commit while the group has a member and a
stale-generation commit refused unasked; OffsetFetch filling an omitted partition with -1;
ListOffsets earliest/latest; a rejoin moving the generation on; LeaveGroup emptying the group;
a join the handler refuses. Also OffsetFetch v8 (two groups, two events), JoinGroup v3 (member
id at once) and ListOffsets v0 (`old_style_offsets`).

## Group bounds (`group_bounds_test.rs`)

Both sides of each: session timeout 5 999 / 6 000 and 1 800 000 / 1 800 001 ms; group id 255 /
256 bytes on JoinGroup, OffsetFetch and OffsetCommit; 1 024 live groups taken, the 1 025th
COORDINATOR_NOT_AVAILABLE and taken once a group is left; OffsetFetch and ListOffsets
describing 64 partitions and answering the 65th -1 unasked, partition 1 024 asked and 1 025 /
-1 answered 3; a member kept by heartbeats and expired after its session timeout of silence;
a JoinGroup offering 64 protocols with 64 subscribed topics described whole and one offering 65
of each described to its first 64 (with `subscribed_topic_count` 65); a 64-character client id
kept whole in the member id and a 65-character one cut to 64.
The handlers are static rules, so a thousand joins cost no script processes.

## Connection bounds (`connection_bounds_test.rs`)

256 silent peers admitted and still open, the 257th reads EOF, a closed one frees its slot; a
silent peer open at 25 s and closed by 40 s at the default 30 s first-request bound;
`first_byte_timeout_secs` 2 closing a silent peer and a request stalled part-way;
`idle_timeout_secs` 2 closing a peer silent after an answered ApiVersions; a Metadata request
parked for a person for 6 s (three times both deadlines) keeping its connection and getting
its answer. The declared defaults of both parameters are compared with 30 and 600, which is
what pins the constants. The 600 s default itself is not waited out on the wire.

## The fetch payload bound (`request_bounds_test.rs`)

`MAX_FETCH_PAYLOAD_BYTES` (4 MiB) is reached by a person's answer: a `manual` rule parks the
fetch and the test answers it through `AppState::resolve_intercept` with two values of 2 MiB
(sent whole, exactly 4 MiB) and then 2 MiB + 2 MiB + 1 (only the first sent). The answer runs
as a static rule does, so it is bounded by the shared JSON budget (`MAX_INTERPOLATION_BYTES`,
40 MiB) before the broker sees it. The payload bound is half of a script's 8 MiB of stdout
(`MAX_STDOUT_BYTES`), the smallest handler bound.

## Metadata topics (`metadata_topic_bound_test.rs`)

`MAX_METADATA_TOPICS` on both sides: a Metadata v9 request naming 1 024 topics has every one
described to the handler and answered from it; of 1 025 the handler is told 1 024 and the
last is answered -1 unasked. Then 100 000 topics in one request (about 0.8 MB, inside the
1 MiB cap on requests other than Produce) must all be answered within 15 s — the answer used to
look each undescribed topic up in the answer built so far, which is quadratic: with the bound
and the hash set removed, a request of 200 000 topics took about 34 minutes. Both tests were
checked by that removal.

## Compressed batches and `acks=0` from real producers (`producer_options_test.rs`)

kcat and the Java client (`JavaPeer.java ... produce <codec> <acks> <value>`) each produce a
record in gzip, snappy, lz4 and zstd, and one with `acks=0`, through
`tests/helpers/recording_relay.rs` — the handler's Metadata answer names the relay as the
broker, so every connection a client opens crosses it. For each codec the test decodes the
client's own Produce request off the relay and asserts its batch carries that codec in its
attributes and was answered, and that the handler was shown the value inflated; the Java
client also reports the offset the broker gave it. For `acks=0` the handler is asked (the event
says `acks` 0) and no frame with that request's correlation id comes back.

Snappy is the one codec the two clients frame differently. librdkafka writes one raw snappy
block; the Java client writes snappy-java's stream format, which the test asserts it saw. The
broker read only the raw form until this file was written, so every snappy batch from a Java
producer was answered `CORRUPT_MESSAGE`. `inflation_bound_test.rs` holds the stream form
directly: a multi-block batch decodes to the same record as the raw form, blocks inflating to
exactly the budget in total are taken and one byte more is refused, a block cut short is
corrupt, and a raw snappy decoder cannot read the stream form at all.

The Java client's codecs come from Kafka's own `libs/` (snappy-java, lz4-java, zstd-jni), which
`install_peers.py` already unpacks.

## What a request decodes to (`request_bounds_test.rs`, `inflation_bound_test.rs`)

Three bounds hold a request to what it decodes to, each on both sides with the decode at the
bound timed. `MAX_REQUEST_BYTES_EXCEPT_PRODUCE`: a Metadata v1 request of exactly 1 MiB
(~105 000 eight-byte topic names) is decoded and answered within 10 s; of 1 MiB + 1 only the
size prefix and the 8-byte fixed header are sent and the connection must close, which proves
the body is never read; a 100 MiB ApiVersions is closed the same way. `MAX_PRODUCE_ELEMENTS`: a
Produce v3 naming 1 topic and 8 191 partitions is answered (every partition, within 30 s),
8 193 closes; a Produce v9 with 1 topic, 1 partition and 8 190 tagged fields split 4 000 in the
header and 4 190 in the body is answered, one more closes. `MAX_PRODUCE_HEADERS`: one record
carrying 100 000 distinct headers decodes within 10 s, uncompressed and gzip; 100 001 is
`TooManyHeaders`; two batches of 60 000 are refused at the second. The 100 MiB
`MAX_REQUEST_BYTES` test is a Produce, the one API allowed that size. Each bound was checked by
removing it.

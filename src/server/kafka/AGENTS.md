# Kafka Protocol Implementation

## Status: Stable

`DevelopmentState::Stable` (`src/server/kafka/actions.rs`) since 13 December 2026, for the
surface below and nothing more: no transactions, no idempotent producers, no groups of more than
one member. Three independent clients complete against it: librdkafka (kcat), Apache Kafka's
own Java client 3.9.1 and franz-go 1.18.1 — see [Testing](#testing). "Maturity: the six
conditions" at the foot of this file has the evidence for each condition.

## Supported surface — this is the whole of it

| API | key | versions | answered by |
|---|---|---|---|
| ApiVersions     | 18 | 0–3  | Rust, no LLM call |
| Metadata        | 3  | 0–12 | LLM / script / static handler |
| Produce         | 0  | 0–11 | LLM / script / static handler |
| Fetch           | 1  | 0–16 | LLM / script / static handler |
| ListOffsets     | 2  | 0–8  | LLM / script / static handler |
| OffsetCommit    | 8  | 0–9  | the group check in Rust, then LLM / script / static handler |
| OffsetFetch     | 9  | 0–9  | LLM / script / static handler |
| JoinGroup       | 11 | 0–9  | membership in Rust, then admission by LLM / script / static handler |
| FindCoordinator | 10 | 0–5  | Rust, no LLM call |
| SyncGroup       | 14 | 0–5  | Rust, no LLM call |
| Heartbeat       | 12 | 0–4  | Rust, no LLM call |
| LeaveGroup      | 13 | 0–5  | Rust, no LLM call |

`SUPPORTED_APIS` in `mod.rs` is the single source of truth: ApiVersions is generated from
it and the dispatcher validates against it, so the advertised table and the implemented set
cannot drift apart.

The ceilings are the newest versions `kafka-protocol` 0.14 knows, flexible (tagged-field)
versions and the topic-UUID versions (Metadata v10+, Fetch v13+) included. Anything above
them is refused rather than mis-encoded.

### Flexible versions and topic ids

The codec does the flexible encoding; what the broker had to add was topic ids. NetGet
stores no topics, so there is nowhere to keep an id assigned at creation: `topic_id(name)`
derives one from the name (two FNV-1a hashes, RFC 9562 version nibble 8), so the same name
gets the same id across connections and restarts, as a real broker's stored id would.
Metadata v10+ reports it, and the broker remembers the most recent 4096 it reported
(`MAX_KNOWN_TOPIC_IDS`, in `TopicIds`) so a Fetch v13+ or a Metadata v12 request naming a
topic **by id alone** can be answered. Past 4096 the oldest id is forgotten, one at a time —
a forgotten id costs a client one `UNKNOWN_TOPIC_ID` and a metadata refresh. The names come
from the model, so a topic named over Kafka's own 249-byte limit (`MAX_TOPIC_NAME_LEN`) is
left out of the Metadata answer and never remembered; if the client asked for it, it is
answered `UNKNOWN_TOPIC_OR_PARTITION` like any topic the model did not describe. An id it
never reported is `UNKNOWN_TOPIC_ID` (100), and the handler is not asked. Every event carries `api_version`.

Which client speaks what, measured by hand (no test asserts the versions): librdkafka 2.3
(Ubuntu's kcat) negotiates Metadata v12, Produce v7 and Fetch v11; Apache Kafka's Java client and franz-go both take Metadata v12, Produce
v11 and Fetch v16. Wireshark 4.2's dissector stops at Metadata v9, Produce v8, Fetch v11
and OffsetCommit v8 and warns on an ApiVersions response advertising more, which the
pcap-oracle test allows by name.

**Not implemented, and not advertised**: the admin APIs, InitProducerId and the rest of
transactions and idempotence, DescribeGroups/ListGroups/DeleteGroups, OffsetForLeaderEpoch,
OffsetDelete and the KIP-848 consumer protocol (ConsumerGroupHeartbeat). FindCoordinator for a
transactional id (`key_type` 1) is answered `COORDINATOR_NOT_AVAILABLE` (15).

## Consumer groups (`groups.rs`)

**Every group has at most one member.** Coordinating several needs a rebalance barrier —
holding every member's JoinGroup response until all have rejoined, then relaying one leader's
assignment to the others — and this broker does not implement it. It runs each group the way
Apache Kafka runs one with `group.max.size=1`: a JoinGroup from a second member while the first
is live is refused `GROUP_MAX_SIZE_REACHED` (81), Kafka's own answer to a full group. The
practical consequence: one consumer per group id; a second process in the same group is told
the group is full (the Java client raises `GroupMaxSizeReachedException`), and is let in once
the first leaves or its session expires.

Who decides what:

| | decided by | why |
|---|---|---|
| FindCoordinator | Rust: this broker, at its advertised host and bound port | transport truth, the same reason Metadata's broker list defaults to it |
| member ids, generations | Rust | KIP-394: a v4+ JoinGroup with no member id is answered `MEMBER_ID_REQUIRED` (79) with `<client.id>-<uuid>`; an id the broker never issued is `UNKNOWN_MEMBER_ID` (25) when the group has room, and `GROUP_MAX_SIZE_REACHED` when it is full, since Kafka's coordinator checks the size first. Each admitted join moves the generation on |
| admission (`kafka_join_group_request`) | the model | `join_group_response` admits, `error_response` refuses (e.g. 30, GROUP_AUTHORIZATION_FAILED). The event carries the subscribed topics, decoded from the member's `ConsumerProtocolSubscription` |
| SyncGroup | Rust | the member leads its own group, so the assignment it sends for itself is the one it gets back |
| Heartbeat, LeaveGroup | Rust | `UNKNOWN_MEMBER_ID` for a member that is not the live one, `ILLEGAL_GENERATION` (22) for a stale generation |
| OffsetCommit | Rust checks the member, then the model | a commit with a member and generation must be the live member's at the current generation; one without (manual assignment) is taken only while the group has no live member, as Kafka's classic coordinator decides it |
| OffsetFetch (`kafka_offset_fetch_request`) | the model | one event per group naming every partition asked about; `offset_fetch_response` lists `{topic, partition, offset, metadata}`, and a partition it leaves out has no committed offset (-1) — Kafka's own answer when nothing was committed |
| ListOffsets (`kafka_list_offsets_request`) | the model | one event per partition, with `position` `earliest` / `latest` / `max_timestamp` / `earliest_local` / `at_time`; a consumer with no committed offset asks this for `auto.offset.reset` |

**What Rust keeps is membership, not storage.** `GroupTable` holds, per group, the live
member's id, its generation and when it was last heard from, plus a member id handed out with
`MEMBER_ID_REQUIRED` and not yet used. Nothing in it is data a client produced. Committed
offsets are not kept anywhere in Rust: the model holds them in its memory (it was told each
commit by `kafka_offset_commit_request`), a script in whatever it likes —
`tests/server/kafka/consumer_group_test.rs`'s handler uses a JSON file.

A member expires when its own session timeout passes without a heartbeat (or a SyncGroup or
commit, which also count); its group then takes a new member. Static membership
(`group.instance.id`) is echoed and treated as dynamic.

## What happens to everything else

Nothing is answered with a body this broker cannot build correctly.

- **Unknown API key** → ERROR log + status message, connection closed.
- **Known API key at an unsupported version** → same. Real brokers close the connection
  here too.
- **ApiVersions at an unsupported version** → the one exception, and it is Kafka's own
  rule: reply `UNSUPPORTED_VERSION` (35) *plus the supported-API table*, both encoded at
  v0, which every client can parse. That is how a client steps down to a version this
  broker implements. Encoding that reply at the requested version would leave the client
  unable to read the message telling it what to do.

The old `create_error_response`, which wrote a bare `i16` as an entire response body — not
a valid body for any Kafka API — is gone.

## Version handling

`api_key`, `api_version` and `correlation_id` are read from fixed offsets in the first
eight bytes, before any decode. Then:

- request header ← `ApiKey::request_header_version(api_version)`
- request body ← `api_version`, decoded from the *same cursor* the header left
- response header ← `ApiKey::response_header_version(api_version)`
- response body ← `api_version`

Because `correlation_id` sits at a fixed offset in every request header version, an
ApiVersions request at a version this broker does not implement is answered (UNSUPPORTED_VERSION
and the table, at v0) without its header being decoded. The other refusals before a body is
decoded — an unknown API key, an unsupported version of any other API, a header that does not
decode — close the connection and write nothing.

## LLM integration

Each request unit raises one event through `call_llm`, which is also where script and
static `event_handlers` are dispatched — so all three handling modes work here exactly as
they do elsewhere.

| Event | raised | expects |
|---|---|---|
| `kafka_metadata_request`      | once per Metadata request | `metadata_response` |
| `kafka_produce_request`       | once per (topic, partition) | `produce_response` |
| `kafka_fetch_request`         | once per (topic, partition) | `fetch_response` |
| `kafka_offset_commit_request` | once per (topic, partition), after the group check | `offset_commit_response` |
| `kafka_join_group_request`    | once per JoinGroup that passes the membership checks | `join_group_response` |
| `kafka_offset_fetch_request`  | once per group in an OffsetFetch | `offset_fetch_response` |
| `kafka_list_offsets_request`  | once per (topic, partition) | `list_offsets_response` |

`error_response` is accepted for all seven. The first recognised action wins, so a refusal
is never overridden by a later success.

A Produce or Fetch naming many partitions therefore costs many model round trips.
`MAX_UNITS_PER_REQUEST` (64) caps that; units beyond it are rejected with
`UNKNOWN_SERVER_ERROR` without consulting the model, so an attacker cannot use one frame to
amplify requests against the model backend.

There are **no async actions**. Kafka is pull-based — a broker cannot push a record to a
consumer, only answer a Fetch — and this broker stores nothing, so there is no topic list
to create or delete against. The previous `publish_message`, `create_topic`, `delete_topic`
and `set_retention` had no implementation and could not have had one; they are deleted
rather than left as documentation of a lie.

## Failure is refusal

If the model returns nothing usable, the client gets the correct response *type* carrying an
error code. Silence never becomes success:

- Produce: the failure code, `base_offset = -1`.
- Fetch: the failure code, empty record set.
- OffsetCommit: the failure code.
- JoinGroup: the failure code, generation -1, and the member is not admitted.
- OffsetFetch: the failure code for the group and for every partition asked about, offset -1.
  (A partition the handler's `offset_fetch_response` leaves out is different: that is "nothing
  committed", offset -1 with no error.)
- ListOffsets: the failure code, offset -1. An `offset` below -1 or missing is the same as no
  answer (`decision=model_silent`).
- Metadata: every topic the client *asked about* comes back with it. A topic the client
  asked about that the model simply did not describe comes back `UNKNOWN_TOPIC_OR_PARTITION`
  (3) — omission is reported, never silently dropped.

An `error_response` carrying `error_code: 0` is a contradiction and is rewritten to -1 with
a WARN, so a refusal can never be mistaken for an acknowledgement.

**A saturated backend is not a broken broker.** The three ways of getting no usable answer
are distinct on the wire and in the log:

| what happened | wire | log tag |
|---|---|---|
| the LLM backend is at capacity | `REQUEST_TIMED_OUT` (7), which every Kafka client treats as **retriable** | `decision=fail_closed_llm_error class=overloaded` |
| the backend erred or timed out | `UNKNOWN_SERVER_ERROR` (-1), permanent | `decision=fail_closed_llm_error class=unavailable` |
| the handler ran and produced nothing usable | `UNKNOWN_SERVER_ERROR` (-1), permanent | `decision=model_silent` |
| the model deliberately refused | its own `error_response` code | `decision=model_reject` |

Collapsing all of these onto -1 made an overloaded backend look like a broken broker, so a
client recorded a permanent fault where it should have backed off and retried. The `class=`
comes from `crate::utils::WireFailure`, which classifies the error without ever rendering it
— the error text goes to the log, the peer gets a code.

**The one default.** A Metadata reply always carries at least one broker, and if the model
names none it is this server's own `advertised_host` and bound port, with `broker_id` as the
node id and the default partition leader. That is transport truth the model has no way to
know, and no client can proceed without it. A topic the model lists with zero partitions is
given one partition led by this broker for the same reason (logged at DEBUG). Neither
invents a topic; both only make a topic the model *did* declare usable.

## No storage

`topics` and `consumer_offsets` — an in-Rust broker database written from unauthenticated
network input and never evicted — are gone. `KafkaServer` holds `cluster_id`, `broker_id`,
`advertised_host` and the two read deadlines, all fixed at startup, and two bounded tables
that are not data a client produced: the topic ids it has reported (`TopicIds`, 4096) and
group membership (`GroupTable`, 1024 groups).

There is no per-connection or per-server offset bookkeeping either. A Fetch returns exactly
the records the handler supplied for that request; if the model wants a consumer to advance,
it returns different records next time. The only transport state is the record offsets
*within one response*, which are derived from the request's `fetch_offset` and not retained.

**A Fetch is not held.** `max_wait_ms` and `min_bytes` are not honoured: a Fetch the handler
answers with no records is answered at once, so a consumer at the end of a topic asks again
immediately — one handler call per round. A handler that wants a quiet consumer waits before
answering (`consumer_group_test.rs`'s script sleeps 0.3 s before an empty answer).

## Record encoding

Record keys and values are bytes; models cannot produce or read base64. Following the
pattern TCP settled on, the encoding is stated explicitly rather than sniffed:

- **Inbound** (produce events): each record carries `key`/`value` plus `key_encoding`/
  `value_encoding`, which is `"utf8"` when the bytes were printable text and `"hex"`
  otherwise. Keys and values are truncated to `MAX_EVENT_VALUE_BYTES` (1 KiB; 512 source bytes when
  hex-encoded) and at most `MAX_EVENT_RECORDS` (20) records are described.
- **Outbound** (`fetch_response`): each record may carry `key_encoding`/`value_encoding`
  (or a single `encoding` for both), defaulting to `"utf8"`. `"hex"` **is** decoded —
  `decode_field` is the executor, so the documented encoding and the implementation agree.
  Invalid hex fails the whole partition with `UNKNOWN_SERVER_ERROR` rather than putting
  literal ASCII on the wire.

Fetch offsets are made contiguous from the batch base, which is never below the request's
`fetch_offset`. Kafka's v2 batch stores per-record offset *deltas* and the encoder requires
`offset - sequence` to be constant across a batch, so honouring arbitrary gaps would split
or corrupt it. A rewritten offset is logged at DEBUG.

## Startup parameters

- `cluster_id` (string, default `"netget-kafka-1"`) — reaches the wire at Metadata v2+;
  earlier Metadata versions have no such field.
- `broker_id` (number, default 0) — node id, controller id and default partition leader.
- `advertised_host` (string) — host advertised in Metadata when the model names no broker.
  Defaults to the bound IP, or `localhost` when bound to a wildcard address, because
  `0.0.0.0` is not a connectable address.
- `first_byte_timeout_secs` (number, default `FIRST_REQUEST_READ_TIMEOUT`, 30) and
  `idle_timeout_secs` (number, default `IDLE_BETWEEN_REQUESTS_TIMEOUT`, 600) — the two read
  deadlines below. 0 is refused at startup.

`auto_create_topics`, `default_partitions` and `log_retention_hours` are **removed**. All
three were parsed and never read, and with no storage none of them has a meaning. Passing
one now produces a clean startup error naming the key.

## Bounds and DoS surface

Kept from the earlier audit and still enforced:

- Size prefix read with `read_exact` into a fixed `[u8; 4]`; validated against
  `MIN_REQUEST_BYTES` (8) and `MAX_REQUEST_BYTES` (100 MiB) **in i64** before any
  allocation, so neither sign extension nor `4 + len` can wrap. The read buffer only ever
  grows. `request_bounds_test.rs` holds both: an 8-byte request answered and a 7-byte one
  closed; a request of exactly 100 MiB read whole and answered, a size prefix of 100 MiB + 1
  closed before anything is read.
- Partition indices outside `0..=MAX_PARTITIONS` (1024, inclusive) are answered error 3
  without asking the model on the produce and fetch paths; a partition the model names outside
  it in a `metadata_response` is dropped with a WARN. OffsetCommit does not check the index.
  `request_bounds_test.rs` holds 1024, 1025 and -1 on the produce path.
- At most `MAX_UNITS_PER_REQUEST` (64) topic-partitions of one Produce, Fetch or OffsetCommit
  reach the model; the rest are answered UNKNOWN_SERVER_ERROR (-1) unasked. A Fetch answer is
  cut at `MAX_RECORDS_PER_FETCH` (1000) records and at `MAX_FETCH_PAYLOAD_BYTES` (4 MiB) of
  key and value bytes — the record that would cross it and every one after are not sent. The
  payload bound is half the 8 MiB a script's stdout may carry (`MAX_STDOUT_BYTES`), the
  smallest handler bound (static rules and operator answers are held to the 40 MiB shared JSON
  budget, `MAX_INTERPOLATION_BYTES`), so every kind of handler can reach it. `request_bounds_test.rs` holds the unit bound (on the
  produce path), the record bound and the payload bound on both sides, the last through an
  operator's answer to a parked fetch. `event_description_bound_test.rs` holds
  `MAX_EVENT_RECORDS` and `MAX_EVENT_VALUE_BYTES`.
- At most `MAX_METADATA_TOPICS` (1024) topics of one Metadata request are described to the
  model; the rest are answered UNKNOWN_SERVER_ERROR (-1) unasked, and a topic name asked twice
  is answered once. Requested topics the answer leaves out are found through a hash set, so
  building the answer is linear in the topics asked for. `metadata_topic_bound_test.rs` holds
  1024 and 1025, and 100 000 topics in one request (inside the 1 MiB cap below) answered in
  seconds. Each used to be looked up in the answer built so far, which is quadratic: measured
  on 18 November 2026 with the bound and the hash set removed, a request of 200 000 topics held
  its connection's worker for about 34 minutes of a debug build.
- TRACE hex dumps capped at `MAX_TRACE_HEX_BYTES` (4 KiB) in both directions (`trace_hex`).
  The dump is built before the log level is consulted, so the cap bounds every frame at every
  level; `request_bounds_test.rs` holds 4 KiB and 4 KiB + 1.
- Accept loop breaks on error instead of spinning.
- Connections are closed through `AppState::close_connection_on_server` when their task ends,
  which marks the row `Closed` **and** reaps the connection's scheduled tasks. This used to be
  `update_connection_status(…, Closed)`: the same row, the same status, and none of the
  reaping, so a `TaskScope::Connection` task outlived the socket that owned it — and a
  *recurring* one kept ticking, each tick an LLM prompt about a peer that had hung up. The
  distinction is invisible from the dashboard, since both leave the row looking identical;
  `tests/server/kafka/connection_task_cleanup_test.rs` asserts the reaping directly.

Added this pass:

- `MAX_UNITS_PER_REQUEST` (64) caps model round trips per frame.
- `MAX_RECORDS_PER_FETCH` (1000) and `MAX_FETCH_PAYLOAD_BYTES` (4 MiB) cap what a handler
  can make the broker encode.
- Byte and packet counters are now updated, so connection stats no longer read zero.
- A record batch that fails to decode returns `CORRUPT_MESSAGE` (2). It used to be replaced
  by an empty placeholder record and acknowledged with `error_code(0)` — the producer was
  told its data was durable after it had been silently dropped.

There are no `unwrap()`s on parsed bytes anywhere in the module.

**A request is held to what it decodes to, not only to its bytes.** The fork bounds every
array by the bytes left, one byte per element, but a decoded element is far larger than its
wire form: a flexible Metadata topic is three bytes on the wire and about a hundred decoded, a
tagged field three bytes and a map entry, a Produce partition with no records six bytes and a
struct. At the 100 MiB transport cap one unauthenticated request decoded to gigabytes — a byte
cap bounds memory, not what the bytes become. Three bounds close it, each counted before the
decoder sees anything:

- **`MAX_REQUEST_BYTES_EXCEPT_PRODUCE` (1 MiB)** for every API but Produce, checked from the
  API key in the 8-byte fixed header before the body is read or anything is allocated for it
  (the fixed header is read first, under the same deadline as the rest). Only Produce carries
  bulk data; every other request a real client sends is kilobytes. Past it the connection is
  closed, as for a request past `MAX_REQUEST_BYTES`, logged `decision=refused_request_size`.
  1 MiB decodes to tens of MiB at worst.
- **`MAX_PRODUCE_ELEMENTS` (8 192)** topics, partitions and tagged fields per Produce request,
  header included, counted from the wire by `produce_request_elements`, a walker of the
  Produce v0–11 and request-header v1–2 layouts. A request past it, or one the walker cannot
  frame, closes the connection, logged `decision=refused_produce_elements`.
  `fuzz/fuzz_targets/kafka_request.rs` checks the walker against the decoder: it frames every
  request the decoder accepts and never counts fewer elements than were decoded. That check
  found the walker refusing a request the decoder accepts: the codec reads an unsigned varint as
  at most five bytes and stops there even when the fifth says more follow, so both walkers
  (this one and the record-header one) read varints through `kafka_uvarint`, which does the same.
- **`MAX_PRODUCE_HEADERS` (100 000)** record headers per Produce request, all batches together,
  counted from each batch's inflated record bytes inside the bounded decompressor, before the
  records are decoded. Past it the partition is answered `MESSAGE_TOO_LARGE`, logged
  `decision=refused_header_bound`. A header with a three-byte key is five bytes on the wire and
  an `IndexMap` entry of ~80 bytes decoded.

Walking the headers found a decoder defect: Kafka writes a null header value as length -1, and
so does `kafka-protocol`'s own encoder, but its decoder reads only -2 as null and takes -1 for a
length, so **every batch carrying a null header value was refused as `CORRUPT_MESSAGE`** — any
Java producer that sets a header to null. The same walk records each one-byte -1 and rewrites
it in place to -2 (both are one zigzag byte), so the decoder reads it as null.
`inflation_bound_test.rs` decodes a null header beside a non-null one, uncompressed and gzip.
The fork should read -1 as null itself; until it does, the rewrite stays.

`request_bounds_test.rs` holds the first two on both sides with the decode at the bound timed:
a Metadata request of exactly 1 MiB (~105 000 topics) answered within 10 s, 1 MiB + 1 closed
after its fixed header, and a 100 MiB ApiVersions closed the same way; 1 topic and 8 191
partitions answered, 8 193 closed, and at v9 8 192 elements split across header and body
tagged fields answered, one more closed. `inflation_bound_test.rs` holds the third: 100 000
headers decode within 10 s uncompressed and gzip, 100 001 are refused, and the bound is shared
across batches. Each was checked by removing it.

**The bounds that were not NetGet's to enforce live in the decoder, and the decoder is
vendored for them.** `kafka-protocol` 0.14.1 sized allocations from peer-supplied numbers
before reading the bytes they describe. An allocator failure aborts the whole process: not a
panic, so `tokio::spawn` cannot contain it and `panic_log` never sees it, and the frame-size
check above cannot help because each lever is a tiny, legitimately sized frame:

- **Arrays** — `Vec::with_capacity(n)` from the wire count, so a Metadata v1 request of
  **18 bytes** whose topics array declares `0x7fffffff` entries asked for ~144 GiB.
- **Record batches** — every Produce request's batches are decoded here (and the client
  decodes every Fetch response's the same way). `records.reserve(record_count)` took the
  batch's `i32` count as given, so a **61-byte** batch with a correct CRC declaring
  `0x7fffffff` records reserved hundreds of GiB; each record's header count did the same.
- **Snappy** — a snappy batch's 5-byte length header made the decompressor zero-fill up to
  4 GiB before decoding anything.
- **Owned byte/string decoders** — `vec![0; n]` from a declared length. No generated message
  reaches these in 0.14.1; they are bounded anyway.

The `netget-kafka-protocol` fork (github.com/netget-net/kafka-protocol-rs) bounds every count by `buf.remaining()` (each element costs at least
one byte), refuses every declared length the buffer cannot hold before allocating it, and
caps a snappy header at 32× the compressed input. `NETGET.md` there lists each patched
site and the upgrade steps; `tests/vendored_kafka_protocol_patch_test.rs` fails if Cargo
builds anything else, if a patched line goes missing, or if any allocation-sizing call in the
vendored source cannot be classified as bounded; and
`tests/server/kafka/declared_array_length_test.rs` sends the 18-byte Metadata request and a
Produce request carrying the 61-byte batch to a running broker and decodes each hostile batch
beside a well-formed control. The reproduction is one `sed` away: removing the array bound
makes the ratchet's decode test die with `memory allocation of 154618822584 bytes failed`.

**Legacy (magic 0/1) compressed messages are refused before the decoder.** `kafka-protocol`
decodes a compressed legacy wrapper by recursing into its value once per nested wrapper with no
depth counter — and without inflating anything: it reads the compressed bytes as if they were a
message set. A Produce v0–2 request of nested "compressed" wrappers, 34 bytes and a correct
CRC-32 a level, is therefore a stack overflow that kills the process (a `SIGSEGV`, not a
panic). `declared_records` refuses any compressed legacy wrapper while it walks the batches, so
the recursion is never reached, and the partition is answered UNSUPPORTED_COMPRESSION_TYPE (76),
logged `decision=protocol_error`. Uncompressed legacy messages decode as before.
`tests/server/kafka/legacy_nesting_test.rs` sends the fuzz corpus's 20 000-level bomb to a
running broker; without the refusal the test binary dies of a stack overflow.

## Compression and `MAX_INFLATED_PRODUCE_BYTES`

Produce batches are decoded with `RecordBatchDecoder::decode_with_custom_compression` and
NetGet's own `inflate_bounded` (`mod.rs`), not the crate's built-in codecs: those copy the whole
inflated stream into one buffer before decoding a record and have no output bound, so a 64 KiB
gzip batch of zeros became 64 MiB here. Every batch of one Produce request draws on one budget,
`MAX_INFLATED_PRODUCE_BYTES` = **16 MiB**; a partition whose batches would take the request past
it is answered `MESSAGE_TOO_LARGE` (10) without consulting the model, logged
`decision=refused_inflation_bound`. Gzip, lz4 and zstd are read through `take(left + 1)`; snappy's
declared length is checked before anything is allocated. An uncompressed batch costs no budget —
its bytes are already inside the `MAX_REQUEST_BYTES` frame.

**Snappy arrives in two framings, and the crate reads one.** librdkafka writes a snappy batch
as one raw snappy block. Apache Kafka's Java client writes snappy-java's stream format:
`\x82SNAPPY\0`, a version and a compatible-version word, then blocks of a big-endian length
and that much raw snappy (32 KiB of input a block by default). `kafka-protocol`'s snappy codec
and NetGet's `inflate_bounded` both read only the raw form until December 2026, so every
snappy batch from a Java producer was answered `CORRUPT_MESSAGE` — found by reading the Java
client's codec against the broker's decoder while writing the first test that sent the broker
a compressed batch from a real producer. With the stream form disabled the Java client's
snappy produce in `producer_options_test.rs` fails.
`inflate_bounded` now takes the stream form too, checking each block's declared length
against what is left of the request's budget before inflating it.
`producer_options_test.rs` drives all four codecs from kcat and from the Java client;
`inflation_bound_test.rs` holds the stream form to the budget across blocks.

**Why this bound exists although Apache Kafka has none.** Read in Kafka 3.9.1's source:

- The broker bounds the **compressed** batch only. `UnifiedLog.analyzeAndValidateRecords`
  refuses a batch whose `sizeInBytes` exceeds `message.max.bytes` with `RecordTooLargeException`
  — the wire's `MESSAGE_TOO_LARGE` — and the topic doc says it in as many words: "the largest
  record batch size allowed by Kafka (after compression if compression is enabled)". The default
  is `1024 * 1024 + Records.LOG_OVERHEAD` = 1 048 588 (`LogConfig.DEFAULT_MAX_MESSAGE_BYTES`); a
  whole request is capped by `socket.request.max.bytes`, 100 MiB, which `MAX_REQUEST_BYTES`
  copies. After validation `append()` checks the *recompressed* batch against the same limit.
- Nothing bounds the decompressed size. `LogValidator.validateMessagesAndAssignOffsetsCompressed`
  adds each record's size into `uncompressedSizeInBytes` for statistics and compares it with
  nothing. What keeps the Java broker's memory small is that it never holds an inflated batch:
  it walks records one at a time through `streamingIterator`, and when the producer's codec is
  the topic's it uses `skipKeyValueIterator`, which skips keys and values without reading them
  (`DefaultRecord.readPartiallyFrom`). A bomb costs a Java broker CPU, not memory.
- `kafka-protocol` cannot stream: it inflates the batch, then decodes every record into a
  `Vec<Record>`. So NetGet needs a bound the broker it imitates does not have, and
  `MESSAGE_TOO_LARGE` is the answer a real broker gives a batch it will not take.

**Why 16 MiB.** Real producers' requests are about a mebibyte compressed: Kafka's Java producer
defaults to `max.request.size` 1 048 576 and `batch.size` 16 384, librdkafka (2.16.0
`CONFIGURATION.md`) to `message.max.bytes` 1 000 000 per request and `batch.size` 1 000 000 per
MessageSet, *before* compression. 16 MiB is sixteen times the request a default producer
sends, so a full default request still decodes at a 16:1 compression ratio, and any librdkafka
MessageSet within its default `batch.size` inflates to under a sixteenth of the budget. When a
very compressible request does go past it, the Java producer recovers by itself: on
`MESSAGE_TOO_LARGE` for a batch of more than one record it splits the batch and re-sends
(`Sender.completeBatch` → `splitAndReenqueue`), so the refusal costs a retry, not data.
librdkafka treats `MSG_SIZE_TOO_LARGE` as permanent for those messages.

The model is not what sizes this. A `kafka_produce_request` event carries at most
`MAX_EVENT_RECORDS` (20) records, each key and value cut to `MAX_EVENT_VALUE_BYTES` (1 KiB),
plus `record_count`, so beyond ~40 KiB nothing inflated reaches the prompt; the bound is for
memory and CPU, and a lower one would refuse real traffic without making any prompt better.

**Why not a ratio or a per-record bound.** A ratio (inflated ÷ compressed) bounds nothing
absolute: at the 100 MiB request cap even a 10:1 ratio admits 1 GiB, and it refuses exactly the
legitimate case compression exists for — repetitive JSON and log lines compress far past 10:1. A
per-record cap does not bound the total, since a request can carry millions of small records,
and the broker has none to copy (`DefaultRecord.readFrom` takes a record's declared size as
given); a default producer cannot send a record over `max.request.size` anyway. One absolute
budget per request is the only one of the three that bounds what a request can cost.

## Decoded records and `MAX_PRODUCE_RECORDS`

The inflation budget bounds bytes, not what decoding them costs. Each decoded record is a
`Record` struct (`kafka-protocol` 0.14.1; `size_of::<Record>()` is 176 bytes on aarch64,
measured) and a v2 record with no key, value or headers encodes in 7 bytes (measured with the
crate's own encoder), so the decoded `Vec<Record>` can be ~25× the bytes it came from — 16 MiB
inflated is ~2.4 M records, ~420 MB, and a 100 MiB **uncompressed** request ~15 M records,
~2.5 GiB. So one Produce request's batches, compressed or not, may decode to at most
`MAX_PRODUCE_RECORDS` = **100 000** records between them (~17.6 MB of `Record`s), the same
per-request budget shape as the inflation bound (`ProduceBudget` carries both). A partition past
it is answered `MESSAGE_TOO_LARGE`, logged `decision=refused_record_bound`.

- **Refused before anything is allocated.** `declared_records` walks the partition's batches
  by their length fields and reads each v2 batch's `recordsCount` (header offset 57) before the
  batch is copied, inflated or decoded; a v2 batch decodes to exactly that many records or
  fails, so the declared count is the decoded count. An uncompressed legacy (magic 0/1) message
  counts as one; a compressed legacy wrapper is refused UNSUPPORTED_COMPRESSION_TYPE (76)
  before anything decodes it (see "legacy" below), and the records that come out are counted
  again after decoding.
- **A count the batch cannot hold is corrupt, not too large.** A v2 record takes at least 7
  bytes, so an uncompressed batch holds at most its record bytes over 7, and a compressed one at
  most what is left of the inflation budget over 7. A batch declaring more is answered
  `CORRUPT_MESSAGE` (2) by the same screen, before the decoder — which reserves for the declared
  count — is reached; `declared_array_length_test.rs` sends the 61-byte batch declaring
  `i32::MAX` records to a running broker and expects exactly that.
- **Why 100 000.** Kafka has no record-count limit to copy. Real producers stay far under it:
  the Java producer's 16 KiB default `batch.size` holds a few thousand records at most, and
  librdkafka caps a MessageSet at `batch.num.messages` 10 000. The model sees 20 records
  either way. The coordinator set the number from these figures, the maintainer having left the
  Kafka limits to them.
- **Why `MESSAGE_TOO_LARGE`.** Kafka's four candidates (`Errors.java`, 3.9.1) mean different
  things to a producer. `CORRUPT_MESSAGE` (2) says the batch is damaged, and its exception,
  `CorruptRecordException`, extends `RetriableException`, so a producer would re-send the same
  batch until its delivery timeout. `INVALID_RECORD` (87) says a record failed validation, which
  these records did not. `RECORD_LIST_TOO_LARGE` (18) is the segment-size refusal and permanent.
  `MESSAGE_TOO_LARGE` (10), "larger than the max message size the server will accept", is the
  size refusal a broker gives a batch past `message.max.bytes`, and it is the one the Java
  producer answers by splitting the batch and re-sending the halves (`Sender.completeBatch`),
  which is the recovery a request with too many records needs.

## Testing

`tests/server/kafka/AGENTS.md` has every file. The third-party clients are kcat
(librdkafka, `real_client_test.rs`), Apache Kafka's Java client and franz-go
(`flexible_versions_test.rs`), all three again as consumer-group members
(`consumer_group_test.rs`, where kcat and the Java client also hold a group on Heartbeats
alone), and kcat and the Java client as producers of compressed and `acks=0` batches
(`producer_options_test.rs`), each failing rather than skipping without its peer. The rest build
requests and decode responses with `kafka-protocol`'s **client-side** codecs, reached through
the `pub use kafka_protocol;` re-export in `mod.rs` (`support.rs` holds the plumbing):
`e2e_test.rs` and `group_protocol_test.rs` (the pcap oracle on every exchange) and the bound
and hardening tests (`request_bounds_test.rs`, `group_bounds_test.rs`,
`connection_bounds_test.rs`, `event_description_bound_test.rs`, `inflation_bound_test.rs`,
`legacy_nesting_test.rs`, `declared_array_length_test.rs`, `topic_id_cache_test.rs`,
`connection_task_cleanup_test.rs`, `peer_inject_test.rs`).

## Dashboard injection (peer handle)

Every connection registers a peer handle (`server::peer_support`) **before its first read**,
so the dashboard shows `[ message this peer ]` / `[ disconnect this peer ]` on a live broker
connection. Before the first read is the point that matters: Kafka is client-speaks-first and
the broker says nothing until a request arrives, so a `*` manual rule parks the connection's
very first request — and the operator being asked to answer it must be able to reach, or hang
up, the connection while it waits.

The socket is split with `tokio::io::split` (never cloned) and the write half is an
`Arc<Mutex<WriteHalf>>` shared by the session and the peer-command task. `write_frame` takes
one lock for the whole frame, because the size prefix and the body are a single unit on the
wire and an injected write landing between them would desynchronise the client for the rest of
the connection.

- **`[ disconnect this peer ]`** works: it injects a bare `{"type": "close_connection"}`,
  which `execute_action` maps to `ActionResult::CloseConnection`. That arm exists for this
  button alone and is deliberately **not advertised** in `get_sync_actions`/`get_async_actions`
  — Kafka has no close message, so the model has nothing to gain from it and the tool list
  stays as it was. The generic peer task half-closes the write side; the reader's
  `UnexpectedEof` path runs the normal teardown and the peer reads EOF.
- **Custom-result gap:** all eight wire verbs (`metadata_response`, `produce_response`,
  `fetch_response`, `offset_commit_response`, `join_group_response`, `offset_fetch_response`,
  `list_offsets_response`, `error_response`) return `ActionResult::Custom`,
  never `ActionResult::Output`, because a Kafka response is `(size)(correlation_id)(body)` and
  the correlation id belongs to the **request being answered** — an out-of-band injection is
  answering none. The generic peer task therefore reports an injected wire verb as `Executed`
  and writes nothing. No bespoke path is provided: a response carrying an invented correlation
  id is matched to the wrong in-flight request by every client, which is worse than not
  writing. Wire replies stay driven by the read loop, where the id is known.
- Connection counters (`update_connection_stats`) were already updated on every request read
  and every response write, size prefix included, and still are. Bytes written by the generic
  peer task are not counted here (that is `peer_support.rs`'s job).

`tests/server/kafka/peer_inject_test.rs` proves all of it with zero LLM calls.

## Route to Stable

The six conditions at the foot of this file say what holds. What would most widen what real
clients can do now:

1. Groups of more than one member: the rebalance barrier (hold every member's JoinGroup until
   all have rejoined, relay the leader's assignment through SyncGroup). Today a second member
   is refused `GROUP_MAX_SIZE_REACHED`.
2. Idempotent and transactional producers (`InitProducerId` and the transaction APIs), not
   advertised today.

## References

- [Apache Kafka Protocol Guide](https://kafka.apache.org/protocol)
- [kafka-protocol Rust Crate](https://docs.rs/kafka-protocol/) — `Cargo.toml` depends on NetGet's `netget-kafka-protocol` 0.14.1 fork
- [Kafka Error Codes](https://kafka.apache.org/protocol.html#protocol_error_codes)
- Testing notes: `tests/server/kafka/AGENTS.md`

## Connection bounds

Before September 2026 this server accepted without limit and bounded no read in time, so a peer
that connected and said nothing held a socket, a task and an `AppState` entry forever, and a
hundred of them was a free denial of service on a server that would happily accept a hundred
more. It now declares both halves; the constants and the reasoning live beside them in
`src/server/kafka/mod.rs`.

| Bound | Value | Why this number |
|---|---|---|
| `FIRST_REQUEST_READ_TIMEOUT` | 30s | Kafka is client-speaks-first with no broker greeting, and every real client opens with `ApiVersions` — `librdkafka`, the Java client and `kcat` all send it inside the connect path. |
| `IDLE_BETWEEN_REQUESTS_TIMEOUT` | 600s | Not a guess: it is `connections.max.idle.ms`, the setting real Kafka ships with exactly this job at exactly this default. A producer between batches or a consumer between long polls is legitimately silent for minutes, and copying the broker's own number is the one choice no real client can be surprised by. |
| `MAX_CONNECTIONS` | 256 | Each connection may buffer up to `MAX_REQUEST_BYTES` (100 MiB). Refusal: **a plain close**, which is what a real broker does. Every Kafka response is `(size)(correlation_id)(body)` and the correlation id belongs to the request; a refused peer has sent none. Brokers hitting `max.connections` close without a word for the same reason. |

**NetGet's own Kafka client *speaks inside `connect()`*, so it is never the silent peer this
bound closes:** `src/client/kafka/mod.rs` sends an `ApiVersions` frame and then a `Metadata`
frame unconditionally before any model turn — `docs/planning/PROTOCOL_QUALITY.md`'s three-state test.

**The deadline covers the read and nothing else.** The deadline wraps the `read()` call in this protocol's own loop, and everything that can legitimately take minutes happens after it returns. Both the size-prefix read and the announced-body read are bounded, so a peer that declares a request size and then stalls is closed too. The LLM round-trip, and a `manual`
rule parking an event for a human (`src/state/intercepts.rs`, 300s by default), are outside
every deadline here, so an answer that takes minutes can never close the connection it is an
answer for. That is the `.connectionless()` lesson in the project `AGENTS.md` read in reverse:
TFTP evicted live transfers because "idle" was measured wrongly.

`tests/server/kafka/connection_bounds_test.rs` holds all three on the wire: 256 peers admitted
and the 257th closed, the 30 s default waited out, both deadlines shortened through their
parameters (and a request stalled part-way), a request parked for a person outliving both, and
the declared defaults compared with 30 and 600. `tests/tcp_server_bounds_ratchet_test.rs` fails
the build if either bound is removed from the source; `tests/accept_bounded_test.rs` drives the
shared helper.

## Maturity: the six conditions

Measured between 21 November and 13 December 2026 against the root `AGENTS.md`'s Stable bar. **Kafka is Stable**,
for the twelve APIs in the table at the top of this file.

| # | condition | holds? |
|---|---|---|
| 1 | two independent third-party clients, no skip, no `#[ignore]` | **yes** — kcat (librdkafka, C), the Java client and franz-go (Go), none built on `kafka-protocol`. ApiVersions, Metadata, Produce and Fetch by all three (`real_client_test.rs`, `flexible_versions_test.rs`); FindCoordinator, JoinGroup, SyncGroup, OffsetFetch, ListOffsets, OffsetCommit and LeaveGroup by all three as group members, each counted from the broker's side (`consumer_group_test.rs`); Heartbeat by kcat and the Java client, as the only thing keeping a member past its session timeout; compressed batches in all four codecs and `acks=0` by kcat and the Java client (`producer_options_test.rs`) |
| 2 | the pcap oracle is green over its wire traffic | **yes** — every API, pre-flexible and flexible, through tshark's Kafka dissector (`e2e_test.rs`, `group_protocol_test.rs`); green under tshark 5.0.0 on 13 December 2026 |
| 3 | a fuzz target exists and has run clean, with a depth bomb | **yes** — `kafka_request` covers all twelve request decoders, `decode_record_batches` and the JoinGroup subscription decoder; its corpus carries the legacy nesting bomb, the gzip inflation bomb and size lies, including the group APIs' and snappy-java framing's. Run 30 minutes on 13 December 2026 from a dev (unoptimized) instrumented build — a release build of the whole library does not fit a 90-minute build slot here: 39 962 executions, no crash, peak RSS 1.1 GB. The run before it found the Produce element walker refusing a request the decoder accepts, now fixed and seeded |
| 4 | every declared bound has a test | **yes** — each on both sides, and each checked by removing it and watching its test fail: the request size (`MIN_REQUEST_BYTES`, `MAX_REQUEST_BYTES`, `MAX_REQUEST_BYTES_EXCEPT_PRODUCE`), what a Produce request decodes to (`MAX_PRODUCE_ELEMENTS`, `MAX_PRODUCE_HEADERS`, the decode timed at each), the two read deadlines and the 256-connection cap, partitions, units, Metadata topics, fetch records and payload, the inflation and record budgets (snappy-java framing included), the event descriptions, topic ids and names, the group bounds (session timeout, group id, groups, event topics, member-id prefix) and the TRACE dump. The 600 s idle default is not waited out; its constant is compared and the same code path is driven at 2 s |
| 5 | both `AGENTS.md` files verified against source in this pass | **yes** — both re-read claim by claim between 21 November and 13 December 2026; corrected were the event count, the failure answers of the group APIs, what `KafkaServer` holds, the claims that ListOffsets, compressed real-client batches and `acks=0` were untested or unimplemented, and the fuzz target's API count |
| 6 | no `#[ignore]`, no skip-when-missing gate | **yes** — kcat and `NETGET_KAFKA_PEERS` are mandatory in every real-client file |

What the pass found, worth expecting of the next protocol:

- **Condition 1 was again true of a sample.** Three clients ran, but no client had sent a
  compressed batch or used `acks=0`, and nothing showed any client sending a Heartbeat. Driving
  them found the Java client's snappy batches refused as `CORRUPT_MESSAGE`: snappy-java frames
  its output in a stream format the broker's decoder did not read, while librdkafka's raw
  snappy decoded fine — one client agreeing with one framing.
- **Condition 4 found two bounds that bounded less than they said.** `MAX_FETCH_PAYLOAD_BYTES`
  was 8 MiB, which no script, static rule or operator answer can reach (each is held to 8 MiB
  of JSON first); it is 4 MiB. And the Metadata path answered tens of millions of topics,
  quadratically; `MAX_METADATA_TOPICS` bounds it.
- **A test expectation can be the defect.** `group_protocol_test.rs` expected an unissued member
  id to be `UNKNOWN_MEMBER_ID` while the group was full; Kafka's coordinator checks the size
  first and answers `GROUP_MAX_SIZE_REACHED`, as the broker did.

- **A bound's test can find a decoder defect.** Building a record with 100 000 headers using
  null values failed to decode at all: `kafka-protocol` reads only -2 as a null header value,
  while Kafka and the crate's own encoder write -1. The broker rewrites the null before decoding.
- **A byte cap bounds memory, not what the bytes decode to.** At the 100 MiB transport cap
  one unauthenticated Metadata request decoded to gigabytes, and a Produce request's partition
  entries, tagged fields and record headers did the same inside its own cap. Three bounds
  counted before decoding close it (see "Bounds and DoS surface"), each timed at the bound.

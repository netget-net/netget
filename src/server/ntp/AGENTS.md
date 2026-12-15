# NTP Protocol Implementation

## Overview

NTP (Network Time Protocol) server implementing RFC 5905 for time synchronization.

### Default behaviour: static, no LLM

A normal time response is **mechanical** — stratum 2, LOCL reference id, current-time timestamps,
with the origin timestamp and version echoed from the request — so **by default the server answers
statically with no LLM round-trip.** The model is consulted only when the operator **opts in**: a
non-empty server instruction, or a per-event handler configured for the request event (gated by
`operator_wants_dynamic` in `mod.rs` = `has_instruction || has_handler`). Opt-in is how you make the
server skew or lie about the time. In opt-in mode a failed LLM call is answered with a
**Kiss-o'-Death**, never a time sample ("Failure behaviour" below). The `Action-Based LLM Control`
and `LLM Integration` material below describes that opt-in path; it is not invoked on the default
path.

### Which datagrams are answered

`parse_ntp_request` (`mod.rs`) decides before anything is registered or decided: a datagram of at
least 48 bytes with version 1-4 and mode 3 (client), or version 1 and mode 0 (the RFC 1305
compatibility case), is a request. Anything else — shorter than the header, version 0 or 5-7, or
any other mode (symmetric, server, broadcast, control, private) — is dropped with a DEBUG line
naming the refusal (`decision=dropped_short_datagram`, `dropped_unsupported_version`,
`dropped_not_a_client_request`) and answered with nothing. Before this the server answered every
datagram: a one-byte packet got 48 bytes back (amplification for a spoofed source), and a mode-4
reply from another NetGet NTP server got answered, so two pointed at each other looped.

**Status**: Stable (see "Maturity: the six conditions" at the foot)
**RFC**: RFC 5905 (NTPv4), RFC 1305 (NTPv3)
**Port**: 123 (UDP)
**Privilege**: declares `PrivilegeRequirement::PrivilegedPort(123)`; any port above 1023 needs none.
**Test coverage**: two independent clients. `tests/server/ntp/test.rs` (note the file is
`test.rs`, not `e2e_test.rs`) drives `rsntp`, which must **succeed** — it validates the
origin-timestamp echo, the mode and the leap indicator, which are the three things a real client
rejects a reply over — and a raw 48-byte path that decodes every field by hand against RFC 5905.
`ntplib_client_test.rs` drives `ntplib` (Python) for versions 3 and 4 against a model that takes
two seconds, and asserts the clock offset ntplib computes. Wireshark's ntp dissector reads both.

This paragraph used to say the raw path "only prints its outcome and never asserts, so the suite
passes even if the client rejects every reply", and to call the whole file a smoke test. That was
true of the old body, where `rsntp` failing was caught and printed as "this may be expected if
LLM doesn't respond" — a timeout, an I/O error and a rejected packet were indistinguishable from
a pass. It is not true now, and the description outlived the code by long enough to be worth
naming: **a "treat this as a smoke test" note is exactly the claim to re-derive**, because it
tells the next person not to trust coverage that may since have become real.

## Library Choices

- **Manual NTP packet construction** - No external library
    - NTP protocol is simple enough to implement directly
    - 48-byte fixed-size packet structure
    - Minimal parsing required (just extract client's transmit timestamp)
    - Custom `build_ntp_packet()` function constructs responses

**Rationale**: Unlike DNS/DHCP, NTP packet structure is very simple (fixed 48 bytes, mostly timestamps). Using a library
would add unnecessary dependency. Manual implementation provides full control and is easier to understand.

**Note**: ntpd-rs exists but is a full NTP daemon implementation, not a simple protocol library.

## Architecture Decisions

### 1. Action-Based LLM Control

The LLM responds with a single action:

- `send_ntp_time_response` - Send time synchronization response
- `send_ntp_response` - Send raw hex packet (advanced)
- `ignore_request` - No response

The `send_ntp_time_response` action has many optional parameters (stratum, precision, timestamps), all with sensible
defaults. LLM typically only needs to specify stratum level.

### 2. Automatic Origin Timestamp Echo

NTP requires the server to echo the client's transmit timestamp as the origin timestamp:

1. Client sends a request with transmit_timestamp = T1
2. The reply must carry T1 verbatim in bytes 24-31
3. The client matches the reply to its request by that value and uses it for round-trip delay —
   `rsntp`, `chrony` and `ntpdate` all discard a reply whose origin timestamp is anything else,
   which surfaces as a timeout rather than an error

**Implementation**: the socket loop reads bytes 40-47 of the request and builds a per-request
`NtpProtocol::for_request(origin, version)` handler. `send_ntp_time_response` writes that value into
the reply unless the action explicitly overrides `origin_timestamp`. Because the handler instance
belongs to one datagram, concurrent requests cannot pick up each other's timestamps.

Two things this deliberately does *not* do:

- It does not answer a request too short to carry a transmit timestamp: a datagram under 48
  bytes is dropped by `parse_ntp_request`, so there is never an origin to fabricate.
- It does not modify the action list after `call_llm` returns. An earlier version tried to inject
  `origin_timestamp` into `execution_result.raw_actions` after the call, but `call_llm` has already
  executed the actions and built the packet by then, so that code never affected a single byte on
  the wire and the origin timestamp was always zero-or-now. Any similar post-hoc mutation of
  `raw_actions` is dead code.

### 2b. Version Echo

RFC 5905 says a server answers in the version the client used. Byte 0's version field is copied from
the request (clamped to 1-4, default 4), so an NTPv3 client gets a v3 reply. Mode is always 4
(server).

### 3. Flexible Timestamp Format

Timestamps can be provided as:

- `"current_time"` - Use system's current time (most common)
- Unix timestamp (seconds since 1970) - Converted to NTP format
- Raw NTP timestamp (64-bit: seconds + fraction) - Used as-is
- `null` or omitted - Defaults to current_time

**NTP Epoch**: NTP uses January 1, 1900 as epoch (2,208,988,800 seconds before Unix epoch)

### 4. Sensible Defaults

LLM doesn't need to understand NTP packet structure. Default values:

- `leap_indicator`: 0 (no warning)
- `stratum`: 2 (secondary time source)
- `poll`: 6 (64-second polling interval)
- `precision`: -20 (~1 microsecond)
- `root_delay`: 0.0 (no delay)
- `root_dispersion`: 0.0 (no error)
- `reference_id`: "" (empty)
- All timestamps: current_time

LLM can override any field if instructed (e.g., "act as stratum 1 server").

### 5. Dual Logging

- **DEBUG**: Request summary ("NTP received 48 bytes from 127.0.0.1")
- **TRACE**: Full hex dump of NTP packets (both request and response)
- Both go to netget.log only; INFO and above also reach the dashboard

### 6. Connection Tracking

Each NTP request creates a "connection" entry:

- Connection ID: unique per request
- Protocol info: `ProtocolConnectionInfo::empty()` — no NTP-specific payload is attached
- Records the peer address, byte and packet counts
- Status: Active. NTP is `.connectionless()`, so `AppState::cleanup_old_connections` reaps an
  entry after ten idle seconds — but only the dashboard's event loop and the MCP server tick that
  sweep. A non-interactive `--server` run never calls it, so there a busy server accumulates one
  entry per request

## LLM Integration

### Event Type

**`ntp_request`** - Triggered when NTP client sends time request

Event parameters:

- `current_time` (number) - server's current time as a Unix timestamp
- `client_transmit_timestamp` (number) - the client's transmit time as the **raw 64-bit NTP
  value**
- `client_transmit_unix` (number, optional) - the same value in whole Unix seconds, lossy, for
  readability only
- `client_version` (number) - NTP version of the request, echoed in the reply
- `client_mode` (number) - mode field of the request: 3, or 0 for an NTPv1 request
- `bytes_received` (number) - size of the received datagram; > 48 means extension fields or an
  authentication MAC, which are ignored

### Available Actions

#### `send_ntp_time_response`

Send NTP time synchronization response. Most fields have sensible defaults.

Parameters (all optional except where noted):

- `leap_indicator` - Leap second warning: 0=none, 1=+1s, 2=-1s, 3=unsync (default: 0)
- `stratum` - Stratum level: 0=unspec, 1=primary, 2-15=secondary (default: 2)
- `poll` - Poll interval as log2(seconds): 4=16s, 6=64s, 10=1024s (default: 6)
- `precision` - Clock precision as log2(seconds), negative values (default: -20)
- `root_delay` - Round-trip delay to primary reference in seconds (default: 0.0)
- `root_dispersion` - Max error relative to primary reference in seconds (default: 0.0)
- `reference_id` - 4-char identifier: "LOCL", "GPS.", "PPS.", "ATOM", or IP (default: "")
- `reference_timestamp` - When clock was last set (default: current_time)
- `origin_timestamp` - leave unset; the server copies the client's transmit time from the request
- `receive_timestamp` - When server received request (default, and `"current_time"`: the
  moment the datagram arrived, taken before the model is asked)
- `transmit_timestamp` - When server sends response (default: current_time)

**Note**: leave `origin_timestamp` unset — the server writes the correct value.

#### `send_ntp_response` (Advanced)

Send a complete packet as hex, at least 96 hex characters (48 bytes). The field is decoded strictly
as hex: whitespace, `:` separators and a leading `0x` are stripped, anything else that fails to
decode returns an error instead of being sent as literal ASCII. Nothing is echoed into a raw packet,
so bytes 24-31 must hold the client's transmit timestamp or the reply will be discarded.

#### `ignore_request`

Don't send any response.

### Example LLM Response

```json
{
  "actions": [
    {
      "type": "send_ntp_time_response",
      "stratum": 2
    },
    {
      "type": "notify_operator",
      "message": "Sent NTP time response as stratum 2 server"
    }
  ]
}
```

### Example: Stratum 1 Server

```json
{
  "actions": [
    {
      "type": "send_ntp_time_response",
      "stratum": 1,
      "reference_id": "GPS.",
      "precision": -20,
      "root_delay": 0.001,
      "root_dispersion": 0.001
    }
  ]
}
```

## Connection Management

### Connection Lifecycle

1. **Request Received**: UDP datagram on port 123; its arrival time is the receive timestamp
2. **Validate and parse**: `parse_ntp_request` drops anything that is not a client request, and
   reads the client's transmit timestamp (bytes 40-47)
3. **Register**: Create ConnectionId and add to ServerInstance
4. **Process**:
   - **Default (no operator policy)** → build the static time response directly, **no LLM call**
   - **Opt-in only** (instruction or handler) → call the handler/LLM with the `ntp_request` event
5. **Auto-Inject**: Echo origin_timestamp if not provided
6. **Build**: Construct 48-byte NTP response packet
7. **Respond**: Send UDP response
8. **Update**: Track bytes/packets sent/received
9. **Persist**: Connection remains in UI

### NTP Packet Structure

Fixed 48-byte packet:

- Byte 0: LI (2 bits) + Version (3 bits) + Mode (3 bits)
- Byte 1: Stratum
- Byte 2: Poll interval
- Byte 3: Precision
- Bytes 4-7: Root delay (32-bit fixed point)
- Bytes 8-11: Root dispersion (32-bit fixed point)
- Bytes 12-15: Reference ID (4 ASCII chars)
- Bytes 16-23: Reference timestamp (64-bit NTP timestamp)
- Bytes 24-31: Origin timestamp (64-bit NTP timestamp)
- Bytes 32-39: Receive timestamp (64-bit NTP timestamp)
- Bytes 40-47: Transmit timestamp (64-bit NTP timestamp)

**NTP Timestamp Format**: 64 bits = 32-bit seconds + 32-bit fraction (1/2^32 seconds precision)

## Known Limitations

### 1. NTPv1-v4 Only

- Accepts versions 1-4 and answers in the same version; 0 and 5-7 are dropped
- No NTPv5 support (still in draft)
- Only a client request (mode 3, or mode 0 at version 1) is answered; see "Which datagrams are
  answered" above

### 2. No NTP Extensions

- Extension fields and a MAC after the 48-byte header are accepted and ignored
- No authentication (NTP extensions)
- No autokey or symmetric key authentication

### 3. No Stratum 0

- Server can't act as primary reference clock (stratum 0 is reserved)
- Can act as stratum 1 (primary) or 2-15 (secondary)
- No integration with actual hardware clocks (GPS, atomic, etc.)

### 4. Simplified Time Handling

- Uses system time (`utils::clock::SystemTime`), with the 32-bit fraction filled
- No clock discipline algorithms
- No tracking of time offset or drift
- Just returns current system time with NTP formatting

### 5. No NTP Control Protocol

- Only implements client/server mode (mode 3 request → mode 4 response)
- No broadcast mode (mode 5)
- No NTP control messages (ntpq/ntpdc protocol)

### 6. No rate limiting

- A Kiss-o'-Death is sent only when the model fails ("Failure behaviour"), never to rate-limit a
  client
- No per-client rate limiting. A reply the server builds (the time response, the KoD) is 48 bytes,
  never larger than the request it answers; a model's raw `send_ntp_response` packet may be longer

## Example Prompts

### Basic NTP Server

```
listen on port 123 via ntp
Respond to NTP requests with the current system time
Use stratum 2
```

### Stratum 1 Server

```
listen on port 123 via ntp
Act as a stratum 1 NTP server
Use reference ID "GPS." to indicate GPS time source
Set precision to -20 (1 microsecond)
```

### Custom Stratum Server

```
listen on port 123 via ntp
Act as a stratum 3 NTP server
Reference identifier: "LOCL" (local clock)
Poll interval: 6 (64 seconds)
```

### High-Precision Server

```
listen on port 123 via ntp
Respond with:
  - Stratum 1
  - Reference ID: "ATOM" (atomic clock)
  - Precision: -30 (1 nanosecond)
  - Root delay: 0.0001 seconds
  - Root dispersion: 0.00001 seconds
```

## Performance Characteristics

### Latency

- **With Scripting**: Sub-millisecond (script handles requests)
- **Without Scripting**: 2-5 seconds (one LLM call per request)
- Packet construction: ~5-10 microseconds (very fast)
- Timestamp extraction: ~1-2 microseconds

### Throughput

- **With Scripting**: Tens of thousands of requests per second
- **Without Scripting**: Limited by LLM (~0.2-0.5 requests/sec)
- NTP traffic is very low volume (clients poll every 64-1024 seconds)

### Scripting Compatibility

NTP is excellent candidate for scripting:

- Extremely simple logic (just return current time)
- No state machine
- Deterministic responses
- Very high query rate potential

When scripting enabled:

- Server startup generates script (1 LLM call)
- All requests handled by script (0 LLM calls)
- Script can get system time and format NTP response instantly

### Time Accuracy

- Accuracy limited by system clock (typically ±1-100ms)
- No hardware clock integration
- No clock discipline or offset correction
- Good enough for testing, not for production time service

## References

- [RFC 5905: Network Time Protocol Version 4](https://datatracker.ietf.org/doc/html/rfc5905)
- [RFC 1305: Network Time Protocol Version 3](https://datatracker.ietf.org/doc/html/rfc1305)
- [NTP Packet Format](https://www.rfc-editor.org/rfc/rfc5905.html#section-7.3)
- [NTP Timestamp Format](https://www.rfc-editor.org/rfc/rfc5905.html#section-6)
- [NTP Stratum Levels](https://www.ntp.org/reflib/book/ch11/)
- [ntpd-rs (Rust NTP daemon)](https://github.com/pendulum-project/ntpd-rs)

## Failure behaviour

On `call_llm` returning `Err`, NTP sends a **Kiss-o'-Death** (RFC 5905 §7.4): LI 3, stratum 0,
and a four-character kiss code in the reference identifier — `RATE` when the backend is
saturated, `INIT` when it is unavailable. The client's transmit timestamp is echoed as the
origin timestamp, without which the reply is discarded as unrelated and we are back at
silence.

### Why this is a KoD and not the mechanical time response

For a long time this path sent the **static stratum-2 answer** — LI 0, LOCL, true current
time — and that was a fail-open. The argument for it was that the fallback is the server's
*own clock*, so it cannot be a lie in the operator's favour: an operator who opted into the
model in order to skew the time simply gets the truth instead.

That argument is about the *content* of the reply and misses what the reply **is**. A
stratum-2 packet is a positive assertion that this server is a usable time source, and the
client steps its clock from it. An operator who pointed NTP at a model asked for the model to
decide; answering anyway on the server's own authority when the backend is unreachable is
exactly the fail-open shape the root `AGENTS.md` calls the most dangerous pattern in this
codebase.

A KoD is the one reply NTP defines that is **not** a time sample. `chrony`, `ntpd` and
`ntpdate` all recognise it, refuse to take time from it, and back off — so it fails closed
while still being a *reply*, which matters: silence looks like a merely slow server and the
client keeps polling. `decision=fail_closed_*` is therefore honest here, and
`grep decision=fail_closed` finds an NTP backend outage.

This directory previously had the doc and the test contradicting each other — the doc
described a KoD the code did not send, `build_kod_packet` sat called by nothing, and
`llm_failure_test.rs` asserted `buf[1] == 2` with the comment "not a Kiss-o'-Death". The doc
was rewritten to match the code, and then the code was changed to match what the doc had
always said. **Both tests now assert the stratum, so the wire and the token cannot drift
apart again**: a change back to an affirmative answer fails the stratum assertion before it
reaches the token.

### Every terminal outcome

| Outcome | On the wire | Log |
|---|---|---|
| No operator policy at all (`operator_wants_dynamic` false) — no model call is made | mechanical stratum-2 time response | INFO `decision=static_default` |
| Model answered with `send_ntp_time_response` / `send_ntp_response` | that packet | INFO `NTP request from <peer> decision=model_answer` |
| Model answered `ignore_request` | **nothing** | INFO `decision=model_reject` |
| Model answered with no usable action | **nothing**; the client keeps polling | WARN `decision=model_silent` |
| Executor refused the model's action (bad hex, short packet, unknown action) | **nothing** | ERROR `decision=fail_closed_bad_action` naming the action and the reason |
| Backend was saturated | **Kiss-o'-Death**, kiss code `RATE` | ERROR `decision=fail_closed_llm_overloaded category=overloaded` with the full error |
| Backend failed | **Kiss-o'-Death**, kiss code `INIT` | ERROR `decision=fail_closed_llm_error category=unavailable` with the full error |
| The KoD itself could not be sent | nothing | ERROR `decision=fail_closed_write_error` |
| The server's own static action failed to encode | nothing | ERROR/WARN `decision=fail_closed_action_error` |

The static send carries the token on its own line too
(`NTP static time response to <peer> (48 bytes) decision=static_default`), as does the KoD
(`NTP Kiss-o'-Death (INIT) to <peer> (48 bytes) decision=…`), so a no-policy answer and a
backend failure are never conflated.

The error text never reaches the wire: an NTP reply is 48 fixed binary bytes with no free-text
field, so there is nothing to leak into. `WireFailure::classify` is used only to put
`category=overloaded` / `category=unavailable` in the log.

Covered by `tests/server/ntp/llm_failure_test.rs` (decodes LI, version, mode, stratum, kiss code, origin and
transmit by hand, and runs the pcap oracle) and
`tests/server/ntp/decision_tag_test.rs` (asserts the tag on the failure path).

## Two clients

`rsntp` (Rust, compiled into the test binary, `test.rs`) and `ntplib` (pure Python,
`ntplib_client_test.rs`, run as `python3 -I tests/server/ntp/ntplib_client.py`) are the two
independent peers. Neither shares a line with the other or with the server's hand-built packet,
and neither is `#[ignore]`d or skip-gated: ntplib's test fails when the module is missing.

ntplib is the one that measures. It computes the offset `((T2 - T1) + (T3 - T4)) / 2` from the
four timestamps, which caught two defects every byte-level assertion had passed: the receive
timestamp T2 was read when the reply was built, after the model answered, so the offset was half
the model's latency; and every timestamp had a zero fraction. The test makes the model take two
seconds and requires an offset under half a second and a non-zero fraction.

The reference C clients cannot be used. `sntp` and `ntpdate` (ntp 4.2.8) **accept no port** —
both reject `127.0.0.1:12345` as an unresolvable name, and both go to 123 — so aiming either at a
test's ephemeral port means running the server on 123 as root, the same shape as `dhcp`.

## Maturity: the six conditions

Re-derived against source on 14 December 2026. All six hold for the surface the server implements:
NTPv1-v4 client/server mode, one request and one reply, no authentication, no extension
fields, no control protocol.

| # | condition | holds? |
|---|---|---|
| 1 | two independent third-party clients, no skip, no `#[ignore]` | **yes** — `rsntp` (Rust, `test.rs`) and `ntplib` (pure Python, `ntplib_client_test.rs`, fails when absent). NTP has one verb, the client request, and both send it; ntplib sends versions 3 and 4. The server builds its packets by hand and links neither. |
| 2 | the pcap oracle is green over its wire traffic | **yes** — Wireshark's `ntp` dissector reads `test.rs`, `ntplib_client_test.rs`, `static_default_test.rs` and `llm_failure_test.rs` (the Kiss-o'-Death) |
| 3 | a fuzz target compiles and has run clean | **yes** — `ntp_packet`, a dev build, 30 minutes, 598k runs, clean. NTP does not nest, so there is no depth bomb; the corpus seeds the length axis instead (`header_less_one`, `one_byte`, `extension_field_chain`) |
| 4 | every declared bound has a test that fails without it | **yes** — the 48-byte header and the version/mode filter (`request_validation_test.rs`). Each was removed once and the test failed. The protocol is `.connectionless()`, so there is no idle bound or connection cap |
| 5 | both `AGENTS.md` files verified against source | **yes**, in this pass |
| 6 | no `#[ignore]`, no skip gate | **yes** |

**Condition 1 found two defects that no byte-level assertion could.** ntplib computes the
offset from the four timestamps. The receive timestamp was read after the model answered, so
the offset was half the model's latency, and every timestamp had a zero fraction. Both are fixed,
and the test makes the model take two seconds.

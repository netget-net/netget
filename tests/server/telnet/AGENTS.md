# Telnet Protocol E2E Tests

## Test Overview

Seven suites, all declared in `mod.rs`, none `#[ignore]`d, no skip gate:

| File | Peer | Model |
|---|---|---|
| `real_client_test.rs` | GNU inetutils `telnet` and PuTTY `plink -telnet`, through a recording relay, plus the pcap oracle | none — dead port; static greeting, Python script for lines |
| `line_bound_test.rs` | raw TCP | none — Python script |
| `connection_bounds_test.rs` | raw TCP | none — dead port, static or `manual` rules |
| `line_framing_test.rs` | raw TCP with a hand-built negotiation preamble | mock (1 call, the `open_server`), then a Python script |
| `decision_tag_test.rs`, `llm_failure_test.rs` | raw TCP | mock |
| `test.rs` | raw TCP | mock: echo, prompt, multiple lines, concurrent connections |

## Real clients (`real_client_test.rs`)

The maturity evidence. Each client is spawned with piped stdin/stdout and driven turn by turn —
write a line, wait for the answer on stdout — so the test waits on conditions, never on sleeps:

1. the greeting from the static `telnet_connection_opened` rule arrives before anything is typed;
2. `hello world` and `second line, 2+2=4` come back as `echo:[…]` from the script, which quotes
   exactly the `message` the handler was given — so the negotiation was stripped, not merely
   survived;
3. `quit` is answered `bye` and `close_connection`, and the client must exit on its own within
   20 s with its stdin still open.

inetutils is forced into telnet mode with `telnet -- 127.0.0.1 -PORT` (the `-` port prefix is
BSD telnet's "negotiate even on a non-23 port"; without it, on an explicit port, it sends no
options at all). plink negotiates on any port. The recording asserts each client did send
`IAC WILL/WONT/DO/DONT`, that the server sent no `IAC` byte, and that the server's last bytes
were `bye\r\n`; then Wireshark's `telnet` dissector reads the session.

**plink drops data that arrives in the same read as the server's FIN.** Against a plain Python
listener it printed a final line sent one second before the close and lost the same line sent
immediately before it; NetGet writes `bye` and closes at once, as telnetd does. So plink's `bye`
is asserted from the recording, not its stdout. inetutils prints it, and reports
`Connection closed by foreign host.` on stderr.

Installs: `brew install inetutils putty` / `apt-get install inetutils-telnet putty-tools`.

## `line_bound_test.rs`

A line of exactly `MAX_LINE_BYTES` + CRLF is answered with its full length; then a line one
byte longer, written in **one** piece so its newline arrives in the read that carries the bytes
past the bound — the case the old check let through — is refused with `[netget] line too long`
and never reaches the handler. Both walks are timed. A second test sends `a CR NUL b` and
asserts the handler got `a\rb` (hex `610d62`). Both failed with the bound check and the `NUL`
fold removed.

## Scripting Usage

The model-free suites answer lines with a Python script handler (it reports what the handler was
given — `[message]`, `echo:[message]`, or its length and hex), which is what lets them assert
the *content* that arrived rather than that something did.

## Model calls

Every suite runs against the in-process mock or a dead port; none needs Ollama. `test.rs`
expects 3 + 3 + 5 + 7 mock calls (the `open_server` call, one `telnet_connection_opened` per
connection, one per line); `real_client_test.rs`, `line_bound_test.rs` and
`connection_bounds_test.rs` make none.

## Test Cases

### 0. The `decision=` tags (`decision_tag_test.rs`, and `llm_failure_test.rs` beside it)

Three of Telnet's four endings write **nothing** to the socket, so from the peer's seat they
are the same thing. These pin the log lines that separate them.

| Test | Model answered | Asserted |
|---|---|---|
| `test_telnet_close_connection_is_logged_as_a_refusal` | `close_connection` | `read` returns 0 with **nothing** written first; `decision=model_reject`; **no** `decision=fail_closed` |
| `test_telnet_empty_answer_is_logged_as_model_silence` | `[]` | nothing written **and** the session left open; `decision=model_silent`; **no** `decision=model_answer` |
| `test_telnet_writes_a_notice_when_llm_fails` (`llm_failure_test.rs`) | nothing — the mock 500s | a `[netget] …` notice carrying no internal detail; `decision=fail_closed_llm_*` |

The second one asserts current behaviour rather than desirable behaviour: an empty answer
leaves a human at a terminal that looks hung, with no notice at all. It is pinned so that
changing it is deliberate.

### 1. Telnet Echo (`test_telnet_echo`)

**Tests**: Basic echo functionality

- **Prompt**: "listen on port {port} via telnet. Echo back any text you receive, line by line. Add '> ' prompt after
  each echo."
- **Client Actions**:
    1. Connect
    2. Send "Hello Telnet Server\n"
    3. Read response (10-second timeout)
- **Expected**: Response contains "Hello Telnet Server" or "Hello"
- **Purpose**: Tests basic text echo (most fundamental terminal operation)

**LLM Calls**: 1

**Notes**:

- Simple echo test validates core Telnet text I/O
- Uses `contains()` check (LLM might add prefix/suffix)
- Prompt asks for "> " but test doesn't validate (focus on echo)

### 2. Telnet Interactive Prompt (`test_telnet_prompt`)

**Tests**: Interactive command prompt

- **Prompt**: "listen on port {port} via telnet. Send a welcome message 'Welcome to NetGet Telnet' when clients connect,
  then show a '$ ' prompt. Echo commands back with 'You said: ' prefix."
- **Client Actions**:
    1. Connect
    2. Send "help\n"
    3. Read responses (up to 3 lines)
- **Expected**: At least one non-empty response received
- **Purpose**: Tests interactive session with welcome and command handling

**LLM Calls**: 1 (for "help" command; welcome might be sent on connection)

**Notes**:

- Test sends command but doesn't strictly validate welcome message (timing-dependent)
- Accepts any non-empty response (LLM might format differently)
- Focus is on interaction, not exact output

### 3. Telnet Multiple Lines (`test_telnet_multiple_lines`)

**Tests**: Multi-line input handling

- **Prompt**: "listen on port {port} via telnet. For each line received, respond with 'Line N: <content>' where N is the
  line number starting from 1."
- **Client Actions**:
    1. Connect
    2. Send "First line\n"
    3. Read response
    4. Send "Second line\n"
    5. Read response
    6. Send "Third line\n"
    7. Read response
- **Expected**: Receive response for each line sent
- **Purpose**: Tests stateful line counting and multi-turn interaction

**LLM Calls**: 3 (one per line)

**Notes**:

- Tests sequential message handling
- LLM must track line number (tests state management in conversation context)
- Small delay between lines to ensure sequential processing

### 4. Telnet Concurrent Connections (`test_telnet_concurrent_connections`)

**Tests**: Multiple simultaneous clients

- **Prompt**: "listen on port {port} via telnet. Handle multiple concurrent clients. Echo each message back with the
  client's message."
- **Client Actions**:
    1. Spawn 3 concurrent clients (tokio tasks)
    2. Each client:
        - Connects
        - Sends "Client N message\n"
        - Tries to read response (5-second timeout)
    3. Wait for all clients to complete
- **Expected**: At least some clients receive responses (reports success count)
- **Purpose**: Tests server's concurrency handling

**LLM Calls**: Up to 6 (3 clients × up to 2 operations), but concurrent so some parallelism

**Notes**:

- Tests concurrent connection handling (separate tokio tasks)
- Each client is independent
- Test reports how many succeeded (doesn't require all 3)
- Demonstrates Ollama lock serializing LLM calls

## Known Issues

### 1. Welcome Message Timing

`telnet_connection_opened` is raised for every connection, so every mocked test here carries a
rule answering it with no actions and expecting one call per connection (three in
`test_telnet_concurrent_connections`). Without it the call reaches the mock unmatched, the mock
answers 500, and three of those open the LLM circuit breaker — which is how the concurrent test
first failed when the event started firing.

### 2. Prompt Validation Not Strict

Tests request prompts (e.g., "> ", "$ ") but don't validate their presence or format. Focus is on text response content,
not exact formatting.

**Reason**: LLM output is variable; strict prompt validation would cause false failures.

### 3. Telnet Protocol Testing Covers Stripping, Not Negotiation

`real_client_test.rs` drives two real clients' negotiation end to end. `line_framing_test.rs`
sends the preamble a real `telnet(1)` client opens with — `IAC DO
TERMINAL-TYPE`, `IAC WILL NAWS`, `IAC DO NAOCRD` (whose option byte is `0x0A`, so it doubles
as the newline-splitting trap) and a subnegotiation containing an embedded `0x0A` — and
asserts the handler was given the typed line **alone**, quoted back in brackets. It also
asserts an 8 KiB run with no newline is refused rather than buffered.

What is still untested, because the server does not do it: answering `WILL/WONT/DO/DONT`,
terminal type (`TTYPE`), window size (`NAWS`), echo control. The server strips those sequences
and never replies, so a real client stays in its default line mode.

## Future Enhancements

Untested because the server does not do it: answering negotiation, TTYPE, NAWS, echo control,
character mode.

## Comparison to SSH Tests

Telnet tests are simpler than SSH tests because:

- **No encryption**: No TLS handshake overhead
- **No authentication**: No key exchange or password validation
- **Text-only**: No binary protocol complexity
- **No channels**: Single stream per connection

SSH provides security that Telnet lacks, but Telnet tests are faster to run.

## References

- [RFC 854: Telnet Protocol](https://datatracker.ietf.org/doc/html/rfc854)
- [RFC 855: Telnet Options](https://datatracker.ietf.org/doc/html/rfc855)
- [Wikipedia: Telnet](https://en.wikipedia.org/wiki/Telnet)

## `connection_bounds_test.rs` — 5 in-process tests, **0 LLM calls** (the backend is a dead port)

The read deadlines in `src/server/telnet/mod.rs` — `FIRST_LINE_READ_TIMEOUT` (300s) and `IDLE_BETWEEN_LINES_TIMEOUT` (600s) — driven from the wire. No
mock: these assert on *clocks*, not on answers, and a reachable backend would only add noise.
Loopback only.

**What each test is for.** A peer that has connected and said nothing must eventually be let go
of, because nothing else in the process will close that socket. A connection whose answer is
parked for a human must **not** be let go of, which is what stops the lazy fix of wrapping the
answer in the deadline as well as the read. The two bounds are different claims, so one test
drives a connection into the post-answer state and checks it is governed by `idle_timeout_secs`
rather than by the first-byte one; the connection past `MAX_CONNECTIONS` is refused and then a clean EOF.

**The last test is the regression, and it is deliberately the slow one.** The first-byte bound
was 120 seconds, and NetGet's own Telnet client is precisely a peer that bound stranded:
`src/client/telnet/mod.rs` writes nothing of its own until an action or `[ send message ]` says to, and a client made from the dashboard is routed `*` → manual — so it connects and
waits for a person, who gets 300 seconds (`src/state/intercepts.rs`). It is now 300s. Proving
that means holding a silent peer open **past 120 seconds with no startup parameters passed at
all**, so the wait cannot be made cheaper than the claim.

Every other test passes a short override instead of waiting the default out, which is also what
proves `first_byte_timeout_secs` and `idle_timeout_secs` are read rather than merely declared:
a parameter that was ignored would leave the 300-second default in force and the test would time
out. Each bound was verified by removing it and watching its test fail, and the default was
verified by putting 120 back and watching the regression test fail.

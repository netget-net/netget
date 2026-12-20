# Record a real server, replay it; turn an instruction into a script

Two ways to end up with a server that answers deterministically, with no model call, from
behaviour you did not have to write down rule by rule:

- **Record a real server and replay it.** Put NetGet in front of a real server as a recording
  proxy, send it your traffic, and export what the real server answered as static rules. A
  NetGet server loaded with those rules answers the same requests the same way after the real
  server is gone.
- **Turn an instruction into a script.** Let a server answer traffic under a natural-language
  instruction, then have the model write one script handler that reproduces those answers.
  NetGet runs the script on every recorded exchange and installs it only if it agrees with all
  of them.

Both work over MCP (`netget --mcp`) and from the command line.

## Record a real server

An `upstream` rule hands an event to a real server of the same protocol and answers the peer
with what that server said, translated into the protocol's own actions (an HTTP response
becomes `send_http_response {status, headers, body}`, a Redis reply `redis_bulk_string`,
`redis_integer`, …). The access log records each one as `answered_by: "upstream"`.

```json
{"event_pattern": "*", "handler": {"type": "upstream", "address": "127.0.0.1:6379", "timeout_secs": 10}}
```

Servers that can record a real server today: **HTTP** (`http_request`; `address` is
`host:port` or a base URL such as `http://127.0.0.1:8000`) and **Redis** (`redis_command`). An
upstream rule on any other protocol, on a client, or naming an event the protocol does not
forward is refused when the rules are given.

From the command line, record with `--export-rules` and replay with `--load`:

```bash
# 1. Record: every request goes to the real server; the recording is written when the run ends.
netget --server http --port 8080 \
  --server-handlers '[{"event_pattern":"*","handler":{"type":"upstream","address":"127.0.0.1:8000"}}]' \
  --export-rules recorded.netget --export-fallback fail --run-for 300

# 2. Replay: no real server, no model.
netget --load recorded.netget --ollama-url http://127.0.0.1:1
```

Over MCP: `start_server` with that `event_handlers`, send the traffic, then
`export_rules {"server_id": N, "fallback": "fail", "save_to": "recorded.netget"}`.

`export_rules` reads the real server's answers exactly as it reads a model's: each rule is
keyed on the request fields that explain why the answers differed (the Redis command and its
arguments, the HTTP method and path), replayed against its recordings before it is offered, and
a request answered differently at different times with nothing to tell the two apart is left to
the fallback and reported. The exported table never contains the upstream rule itself.
`--export-fallback fail` (MCP `"fallback": "fail"`) answers anything not recorded with the
protocol's own fail-closed reply (an HTTP 5xx, a Redis error reply), so the replay needs no model at all.

### What a recording can and cannot hold

- **Answers that are a function of the request.** A rule replays one answer per request. A
  real server whose answer depends on its state (`INCR counter` twice, a `GET` before and after
  a `SET` of the same key) shows two answers for one request; the export reports them as
  undetermined instead of picking one. Record each request in the state you want replayed.
- **Exactly, or not at all.** An answer the protocol's actions cannot carry exactly is refused
  and the request fails closed, so a recording never holds an approximation: a binary HTTP body,
  a response setting `Set-Cookie` more than once, a Redis value that is not UTF-8, or a nested
  Redis array.
- **HTTP:** redirects are passed through, not followed; the request is sent with
  `Accept-Encoding: identity`; `Date`, `Content-Length` and hop-by-hop headers are not
  recorded (NetGet's server writes its own). A repeated response header other than
  `Set-Cookie` is folded into one comma-separated value.
- **Redis:** each command goes to the real server on its own connection, speaking RESP2.
  Commands whose meaning is the connection's state — `SELECT`, `AUTH`, `HELLO`,
  `MULTI`/`EXEC`, `WATCH`, `RESET`, `QUIT`, `MONITOR`, subscriptions, replication — are refused
  rather than forwarded to a connection that would forget them. A null array (`*-1`) is
  replayed as a null bulk string (`$-1`).
- **An unreachable or slow upstream is an outage, not an answer.** The peer gets the protocol's
  fail-closed reply, the log says `decision=fail_closed_upstream`, and nothing is recorded.

## Verify an ordered HTTP scenario

The Python fixture SDK can drive a localhost recording proxy and verify its exported rules.
From the repository root, give it a JSON array of requests, for example
`[{"path":"/health"},{"path":"/missing"}]`. Start your HTTP service on `127.0.0.1:8000`,
then run:

```bash
PYTHONPATH=sdk/python python3 -m netget_fixture.http_scenario record \
  --upstream http://127.0.0.1:8000 --requests requests.json --output tmp/http-scenario
```

Each request opens a fresh connection. Supply `method` to override GET, `headers` as an
object, and `body` as UTF-8 text. The scenario records the status, UTF-8 response body,
and values of Content-Type and Location. Set `response_headers` to select other headers.
The runner also keeps the action from the HTTP event's access-log entry. It accepts up to
64 requests, 256 KiB per body, and 32 MiB per saved file. Use test traffic without credentials.

After recording, NetGet exports `rules.netget` with fail-closed behavior for unrecorded
requests. The SDK starts two fresh replays with `--no-model` and checks the action and
reply for every request. Once both agree, it writes `scenario.json` and `rules.netget`
into the output directory. The results can be checked again after the upstream stops:

```bash
PYTHONPATH=sdk/python python3 -m netget_fixture.http_scenario verify \
  tmp/http-scenario/scenario.json tmp/http-scenario/rules.netget
```

Give the same verifier a trusted HTTP script fixture, including one saved by
`--synthesize-script`, to check its behavior against the recording. Versioned fixtures
keep their original bind options. Use port 0 to let the OS pick an available port. Take
[the portable HTTP scenario](../../tests/fixtures/portable-http-scenario.json) and
[its portable fixture](../../tests/fixtures/portable-http.netget) as a small standalone
example. A divergence exits with a nonzero status and identifies the first differing
step, event, and action or reply field.

## Turn an instruction into a script

Start a server with an instruction, send it the traffic it should handle, then ask for a script:

```bash
# Command line: the script is synthesised when the run ends, and written only if it agrees.
netget --server http --port 8080 \
  "Greet people: GET /hello/<name> answers 'Hello, <name>!'; anything else is 404." \
  --run-for 120 --synthesize-script greeter.netget --script-language python

netget --load greeter.netget --ollama-url http://127.0.0.1:1
```

Over MCP: `synthesize_script {"server_id": N, "language": "python", "attempts": 2,
"apply": true, "save_to": "greeter.netget"}`.

What happens:

1. The server's model answers are read from its access log, less the ones no rule could replay
   either (empty answers, failures, credential-bearing events, answers that also wrote memory or
   scheduled tasks).
2. The model is given the instruction, the script contract, the protocol's actions and up to 24
   of the recorded exchanges, and asked for one Python or JavaScript script.
3. NetGet runs the script on every recorded exchange — the ones the model saw and the ones it
   did not — and compares its actions with the recorded answer exactly. The report gives the
   agreement rate, and separately the rate on exchanges the model was not shown.
4. A script that disagrees is sent back with what differed, up to `attempts` times (default 2,
   at most 4; each is one model call).

**Only a script that agrees with every recorded exchange is installed or saved.** Otherwise
nothing changes, the report lists the first disagreements, and the command line exits non-zero.
An installed script answers the recorded event types; other events still go to the instance's
fallback or the model.

What agreement proves, and what it does not: it proves the script reproduces what the model
did on the recorded traffic. Agreement on the exchanges the model was not shown is the only
evidence that it generalises, and only as much of it as the recording holds — record the kinds
of request you care about. The check runs each exchange without a connection and with the
server's memory as it is when you ask, so a script that depends on either can disagree with a
recording made under different memory.

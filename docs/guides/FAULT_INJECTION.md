# Fault injection: a server that misbehaves on purpose

NetGet can answer a client correctly. It can also answer it late, answer it with an error,
not answer it, or cut the connection half-way through the reply, on a schedule you choose.
That is how you find out what your client does when the thing it talks to has a bad day.

Faults are part of an instance's `event_handlers` rules. A rule says which events it matches
and who answers them (a fixed reply, a script, you, or the model); `faults` on the same rule
says what goes wrong with those answers.

```json
{ "event_pattern": "http_request",
  "handler": { "type": "static",
               "actions": [{ "type": "send_http_response", "status": 200, "body": "ok" }] },
  "faults":  { "delay_ms": 3000, "probability": 0.1 } }
```

"Answer every request with `200 ok`, and hold one answer in ten for three seconds."

The faults apply whoever answers. Put the same `faults` on an `llm` rule and the model writes
each reply while NetGet delays one in ten.

Rules are passed the same way everywhere: `--server-handlers` / `--client-handlers` on the
command line, `event_handlers` on the MCP `start_server` / `update_server` tools, and
`.netget` files.

## What can go wrong

Each fault block has two halves: what to do, and when.

### What to do

On **every** protocol, server or client:

| Key | What happens |
|---|---|
| `"delay_ms": 3000` | The answer is held for 3 seconds before it is sent. |
| `"delay_ms_range": [100, 2000]` | Held for a time drawn evenly from the range. |
| `"drop": true` | The event is answered with nothing. The handler is not run. |
| `"fail": true` | The event fails, exactly as if the model backend were down, and the protocol sends its own error. The handler is not run. |

`drop` and `fail` are not the same thing:

- **`fail`** is an outage. The protocol answers the way it answers when NetGet cannot produce a
  reply: HTTP sends `503` with `Retry-After`, DNS sends `SERVFAIL`, Redis sends `-LOADING`, a
  plain TCP server closes its side of the connection. `"fail": "unavailable"` picks the
  non-retryable flavour where the protocol has one (HTTP `500` instead of `503`).
- **`drop`** is silence. Nothing is sent for that event and the connection stays open: a Telnet
  or TCP client just hears nothing. A protocol that owes every request a reply still sends what
  it sends when a handler produces none, which on HTTP is the server's `default_response`, or
  `500`.

On the servers that support **transport faults** — `tcp`, `telnet`, `http` and `redis` today;
`get_protocol_docs` says so for each protocol — a block may instead shape the connection:

| Key | What happens |
|---|---|
| `"truncate_bytes": 20` | Only the first 20 bytes of the reply are written, then the connection is closed. |
| `"reset": true` | The connection is closed with a TCP reset (RST) instead of a normal close. Alone, it resets the connection instead of answering; with `truncate_bytes`, it resets after those bytes. |
| `"slow_drip": 100` | The reply is written at 100 bytes per second. |

A transport fault covers the connection from the event that fired it until the next event on
that connection. Under TLS the bytes counted are the encrypted ones on the wire. Any other
protocol refuses a rule that carries one of these keys when the rule is set, naming the key;
it is never accepted and ignored.

### When

Without any of these a block fires on every event its rule matches.

| Key | Fires |
|---|---|
| `"probability": 0.1` | on one event in ten, at random |
| `"seed": 7` | makes that randomness repeat: the same sequence of events fires the same faults every run |
| `"every_nth": 3` | on the 3rd, 6th, 9th … event the rule matches |
| `"after_n": 5` | from the 6th event on |
| `"first_n": 2` | on the first two events only |

Several of them together must all hold: `{"after_n": 2, "first_n": 3}` is "the third event
only". Events are counted per rule, from 1, and the count starts again when the instance's
rules are replaced.

`faults` may also be an array of up to eight blocks, each with its own schedule. Delays of
blocks that fire together add up; the first block with a `drop` or `fail`, and the first with a
transport fault, decide those.

## Seeing what fired

- The log and the dashboard's stream get a line per fault, tagged `decision=fault_delay`,
  `fault_drop`, `fault_fail`, `fault_truncate`, `fault_reset` or `fault_slow_drip`.
- The event's access-log entry (`list_access_logs`, `get_access_log`) carries a `fault` field
  with what fired and its numbers. An event a `drop`, a `fail` or a reset decided is recorded
  as answered by `fault`, with no actions.
- The dashboard's rule row shows `⚡` and a summary beside a rule that has faults.

## Worked examples

Each starts a server with no model at all. Stop it with Ctrl+C.

### A slow server

Every answer takes between half a second and four seconds.

```bash
netget --server http --port 8080 --server-handlers '[
  { "event_pattern": "http_request",
    "handler": { "type": "static",
      "actions": [{ "type": "send_http_response", "status": 200, "body": "eventually" }] },
    "faults": { "delay_ms_range": [500, 4000], "seed": 1 } }
]'
```

`time curl -s localhost:8080/` prints `eventually` after a wait somewhere in that range.

Point your client's timeout at it. Because of `seed`, the delays come in the same order every
run, so a timeout that trips on the fourth request trips on the fourth request next time too.

### A flaky server

Three requests in ten fail with `503`, and the eleventh is not answered properly at all.

```bash
netget --server http --port 8080 --server-handlers '[
  { "event_pattern": "http_request",
    "handler": { "type": "static",
      "actions": [{ "type": "send_http_response", "status": 200, "body": "fine" }] },
    "faults": [
      { "fail": true, "probability": 0.3, "seed": 42 },
      { "drop": true, "after_n": 10, "first_n": 11 }
    ] }
]'
```

```bash
for i in $(seq 12); do curl -s -o /dev/null -w '%{http_code} ' localhost:8080/; done
```

prints twelve status codes: mostly `200`, a `503` wherever the first block fired, and `500`
for the eleventh request, which the second block dropped (unless the first block failed that
one too — its `fail` comes first). Run it again after restarting the server and the `503`s are
in the same places, because of the seed.

The `503`s carry `Retry-After`, so this is the server to test a retry policy against. The
same works for any protocol: on a DNS server the failed queries come back `SERVFAIL`.

### A connection reset in the middle of a response

The first two requests are answered whole. From the third on, the client receives 60 bytes of
the response — the status line and part of the headers — and then a TCP reset.

```bash
netget --server http --port 8080 --server-handlers '[
  { "event_pattern": "http_request",
    "handler": { "type": "static",
      "actions": [{ "type": "send_http_response", "status": 200,
                    "body": "a body the client will never finish reading" }] },
    "faults": { "truncate_bytes": 60, "reset": true, "after_n": 2 } }
]'
```

Run `curl localhost:8080/` three times: the first two print the body, and the third fails
with curl's receive error for a connection reset by the peer.

Drop `"reset": true` and the connection is closed normally after the 60 bytes instead, which
most clients report as an unexpected end of the response. Use `"slow_drip": 20` in place of
both to deliver the whole response at 20 bytes a second.

## The model answers, the faults still apply

Faults are about delivery, not about who writes the reply. This server lets the model answer
every request and makes every fifth one arrive five seconds late:

```bash
netget --server http --port 8080 --server-handlers '[
  { "event_pattern": "http_request",
    "handler": { "type": "llm", "instruction": "Serve a small product catalogue as JSON." },
    "faults": { "delay_ms": 5000, "every_nth": 5 } }
]'
```

## Clients

A client's rules (`--client-handlers`, `start_client`) take `delay_ms`, `delay_ms_range`,
`drop` and `fail` with the same scheduling keys: a client that answers a server late, stays
silent on some events, or errors on them. Transport faults are a server's; a client rule
carrying one is refused.

## Limits

- Transport faults work on `tcp`, `telnet`, `http` and `redis` servers. Other servers write
  their bytes on paths NetGet's shared code does not see.
- A fault fires per event the rule matches, so a connection is broken when something arrives
  on it, not at accept time.
- An HTTP/2 connection carries several requests at once; a transport fault acts on the whole
  connection.
- A delay is at most ten minutes. The peer's own timeout usually ends things sooner.

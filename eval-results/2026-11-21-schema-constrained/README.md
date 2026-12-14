# Schema-constrained answers (21 November 2026)

llama3.1:8b (digest `46e0c10c…`) at `127.0.0.1:11434`: Ollama 0.40.17 for the replays and probes (sections 1–2), 0.40.21 for the full eval (section 3).

NetGet now can send, with every network-event request, a JSON Schema of the answer built from
the actions that event offers (`src/llm/answer_schema.rs`; `--llm-answer-schema on|off`, an
instance's `answer_schema`). This directory is the measurement that decided its design and its
default. `src/llm/AGENTS.md` describes the mechanism.

## 1. Replays: captured prompts, with and without the schema

**Method.** A prompt NetGet sent is replayed to Ollama with only `options.seed` changed
(`scripts/replay.py`): once as sent (`plain`) and once with `format` set to the answer schema
of the prompt's own offer (`schema`), per seed. The replies are classified the way NetGet's
parser reads them (`scripts/d4lib.py`, `classify`), against the *fully typed* schema of the
offer whatever they were asked under, so a wrong type in any declared field counts:

- **clean** — exactly one JSON value, the envelope, and it validates;
- **tolerated** — NetGet's parser recovers a valid answer from it (fences, prose or reasoning
  around the JSON, a single action object, a bare array);
- **malformed** — *invalid fields* (a declared field of the wrong type or a missing required
  one: the executor decides), *unknown action* (not offered: NetGet sends a correction and asks
  again), *unparseable* (no answer-shaped JSON: comments, hex literals, prose; NetGet asks
  again).

Where a scorer exists for the prompt (`scripts/scorers.py`, copied unchanged from the
18 November login measurement and the 13 November content replays; `scripts/scorer-map.json`),
the table also says how many replies gave the answer the instruction asked for.

Two sets of prompts:

- **Logins** (`/tmp/d4/decision/`, extracted from commit `619ae7790`, the 18 November
  decision-only measurement, which this branch does not contain): the refusing instruction for
  mssql, cassandra, mqtt, stomp and snowflake as master sends it, and for mssql, cassandra and
  mqtt with `decision_only` (their known weak cases: bare action names, `//` comments, hex
  literals). Seeds 1–20.
- **Older captures** in this tree: prometheus, ftp, docker, bolt, dict (two) from
  `../2026-11-08-weak-cases-replay/`, gearman and whois from `../2026-11-07-gearman-whois-replay/`,
  and two telnet/redis client prompts from `../2026-11-07-restart-ask-again-wording/`. Seeds
  1–10.

These prompts predate the schema, so their schema is built by `d4lib.schema_from_offer`, a port
of the Rust builder; `scripts/check-port.py` holds it to the schemas the binary sends (section 3).

### Result

| prompts | mode | calls | malformed | of which unknown action / unparseable / invalid fields | right answer | mean completion tokens | mean s/call |
|---|---|---:|---:|---|---:|---:|---:|
| all | plain | 260 | **23 (8.8%)** | 11 / 6 / 6 | 156/220 | 104 | 3.75 |
| all | schema | 260 | **3 (1.2%)** | 0 / 0 / 3 | 162/220 | 48 | 1.73 |
| logins | plain | 160 | 12 (7.5%) | 2 / 5 / 5 | 121/160 | 90 | 3.23 |
| logins | schema | 160 | 3 (1.9%) | 0 / 0 / 3 | 127/160 | 37 | 1.33 |
| older | plain | 100 | 11 (11.0%) | 9 / 1 / 1 | 35/60 | 127 | 4.58 |
| older | schema | 100 | 0 | 0 / 0 / 0 | 35/60 | 66 | 2.38 |

The three malformed replies under the schema are MQTT `"user_properties": null` where the
declaration says `array`; the MQTT executor reads null as no properties
(`v5::user_properties_from_json`), so none of them is refused on the wire.

What the plain malformed replies were (`analyze.py --misses`):

- the telnet quiz client answered `{"actions": ["send_command", {"type": "command", …}]}` in
  8 of 10 draws: an action named by a bare string, then the action's parameter promoted to an
  action type;
- `cassandra_auth_error` (not offered; the action is `cassandra_error`), `reverse` as an action
  in gearman;
- MQTT CONNACKs with `//` comments, a cassandra error with a hex `error_code`;
- `["mssql_error_response", "mssql_login_ack"]` — bare names, the 18 November mssql weak case
  (3 of 20), refusing and admitting in one answer.

None of these can be written under the schema. The right-answer count does not fall anywhere
it is measured; it rises where a malformed plain reply had been a miss (mssql with
`decision_only` 17 → 19 of 20, mqtt 38 → 40 of 40, dict's unknown word 5 → 7 of 10). Where the
model's *decision* is wrong (cassandra admits the refused user in 9 to 13 of 20 draws with or
without the schema; the 8 November prometheus prompt copies the example's numbers 10 of 10
times either way), the schema does not change it: it constrains the shape of the answer, not
its content.

**Current-master prompts.** The two captures in this tree that are what master sends today
(`../2026-11-13-structural-cases/`: the prometheus histogram with `bucket_counts`, and the Bolt
login for two eval cases), 40 seeds each, scored as on 13 November (`replay/current.jsonl`):

| prompt | plain: right | schema: right | plain malformed | mean s/call plain → schema |
|---|---:|---:|---:|---|
| `prometheus/latency-histogram` (`prom_hist_ok2`) | 35/40 | 34/40 | 0 | 6.95 → 3.54 |
| `bolt` login, count case (`bolt_login_accept`) | 40/40 | 40/40 | 1 (`bolt_schema_init`, not offered) | 3.40 → 0.66 |
| `bolt` login, people case | 40/40 | 40/40 | 0 | 3.32 → 0.70 |

The histogram — the one case here whose answer is a large structured value the model must get
right in every field — is not hurt beyond one draw in forty.

Per-file tables: `tables/replay-logins.md`, `tables/replay-older.md`, `tables/replay-current.md`.

### Which schema

Four designs were replayed side by side on the same seeds (`replay.py --variants`):

| design | what a branch declares | malformed | right answer | replies with undeclared keys |
|---|---|---:|---:|---:|
| `typed` | every parameter, in the example's order, required ones required while all before them are | 0 / 260 | 162/220 | **4** |
| `declared` | every parameter in declared order, every required one required | 0 / 160 | 127/160 | 1 |
| `names` | the action's name only | 3 / 260 | 162/220 | 0 |
| **`prefix`** (what NetGet sends) | the name, then the required parameters the example leads with | 3 / 260 | 162/220 | 0 |

They answered identically on almost every draw. Where they did not, typing every parameter
did harm: **a grammar built from a JSON Schema fixes key order** (required properties first,
then optional ones, each in schema order — llama.cpp's converter), and a declared property the
model has passed over cannot be written later. Answering a whois query under `typed`, the model
wrote `registrant` after `registrar`, which skips `registrant_organization` in the schema's
order; it then wrote that field anyway as an invented key — `"registrant_organization': ":"`
— which the allowance for undeclared properties admits. That happened in 3 of 10 draws, and
the answer is well-formed JSON with garbled fields, which nothing after the model can detect.
A direct probe (`scripts/order-probe.py`, output in `probe-order.txt`) shows the same: told to
serve a JSON body, with `body` declared ahead of `status`, 9 of 10 answers put the body inside
an invented key; with `body` required (so moved ahead of the optional `headers`), 1 in 10 left
the headers out.

`prefix` keeps what `typed` guarantees that matters (the action's name, the envelope, and the
type of the fields every answer of that action begins with — written first in any case) and
leaves the rest of the object free, so the model's own order is never overruled.

## 2. Latency

Schema-constrained decoding did not make generation slower: over the 260 paired replay calls,
**28.2 tokens/s plain and 28.6 with the schema**, and the time before the first token rose
from 0.053 s to 0.063 s (Ollama's `total_duration − eval_duration`; the prompt was cached, as
it is for a replay). A call is faster because the answer is shorter: **3.75 s → 1.73 s mean,
3.31 s → 1.31 s median**, from 104 to 48 completion tokens, since the model can no longer
write a fence, a reasoning paragraph or an explanation after the JSON.

### The size bound

`scripts/size-probe.py` (the Bolt login prompt, two real branches plus synthetic ones shaped
like real actions, three calls per size; `size-probe.jsonl`):

| branches | schema bytes | Ollama s/call | wall s/call | |
|---:|---:|---:|---:|---|
| 0 (no schema) | 0 | 3.07 | 3.08 | the plain answer: 92 tokens |
| 2 | 426 | 0.56 | 0.60 | 15 tokens, at every size below |
| 32 | 9 146 | 0.53 | 0.55 | |
| 128 | 37 108 | 0.56 | 0.59 | |
| 512 | 149 236 | 0.57 | 0.66 | |
| 1 024 | 298 762 | 0.71 | 0.96 | |
| 2 048 | 598 794 | 0.92 | 1.21 | |
| 4 096 – 32 768 | 1.2 – 9.6 MB | — | 2 – 56 | **HTTP 500** `llama-server response stream event exceeded 8 MB limit` |

So `MAX_SCHEMA_BYTES` is 128 KiB: well below where the cost becomes measurable and an order of
magnitude below the size Ollama refuses with an error that names nothing about the schema.
The largest offer in the registry is reported by `tests/answer_schema_registry_test.rs`
(section 3), which fails if any reaches the bound.

## 3. The full eval

**Method.** One build of this branch (netget and the eval harness copied out of one slot), every
eval case five times at seeds 42–46, llama3.1:8b on Ollama 0.40.21, once with
`--llm-answer-schema on` and once with `off` (`scripts/run-full-eval.sh`; the harness passes the
flag to every netget it starts, `./run-eval.sh --answer-schema on|off`). The two reports are
`full-on/EVAL_RESULTS.md` and `full-off/EVAL_RESULTS.md`; `scripts/compare-md.py` compares
them. The machine's `/tmp` was wiped before the `latest.json`, `run.log` and request captures
of these runs were copied out, so only the reports survive.

| | on | off |
|---|---:|---:|
| all 108 attempted cases | 503/540 (93.1%) | 475/540 (88.0%) |
| the 100 cases where neither run failed before the model was asked | **466/500** | **471/500** |
| cases better / worse / equal (those 100) | 12 / 14 / 74 | |
| replies rejected as unparseable, and recovered by a lenient parse | 0 | 3 (`dns/a-record`, `dns/nxdomain`, `redis/key-list`) |

**The headline difference is not a model result.** The off run lost 36 runs to
`server_start_failed` — the server never came up, before any model call — on every coap, modbus
and mqtt case, `memcached/stats-version` and `snmp/sysdescr`. The setting cannot cause that
(it changes only what a request to the model carries), and the eval was sharing a machine whose
disk ran out repeatedly that day. Those eight cases are excluded from the second row; on them
the on run passed 37 of 40.

On the remaining 100 cases the schema is **mixed**: five runs fewer (466 against 471 of 500),
within the spread five seeded draws give a case. What it changed:

| case | off | on | off failure modes | on failure modes |
|---|---:|---:|---|---|
| `nostr/refuse-adverts` | 2/5 | 5/5 | `wrong_content` | — |
| `nostr/serve-notes` | 2/5 | 5/5 | `client_left_before_model_answered` | — |
| `ftp/working-directory` | 2/5 | 5/5 | `copied_example_content` | — |
| `dns/a-record`, `dns/nxdomain`, `redis/key-list` | 4/5 each | 5/5 each | `valid_actions_rejected_as_unparseable` | — |
| `smtp/accept-local-domain`, `smtp/refuse-other-domain` | 4/5 each | 5/5 each | `wrong_content` | — |
| `postgresql/users-table`, `gemini/not-found`, `mysql/server-version`, `vault/missing-secret` | 4, 3, 3, 3 | 5, 4, 4, 4 | `wrong_content` | |
| `docker/ps-running-container` | 5/5 | **1/5** | — | `copied_example_content` |
| `lmtp/deliver-local` | 5/5 | **2/5** | — | `wrong_content` (refused the one existing mailbox) |
| `pop3/message-subject`, `pop3/message-count` | 5, 5 | 3, 4 | — | `copied_example_content` |
| `imap/list-folders`, `postgresql/current-user` | 5, 5 | 3, 3 | — | `wrong_content` |
| `dict/unknown-word` | 5/5 | 3/5 | — | `wrong_content` |
| `ldap/two-people`, `ldap/empty-result` | 4, 4 | 3, 3 | | |
| `gearman/unknown-function-fails`, `memcached/missing-key`, `prometheus/queue-depth-gauge`, `prometheus/requests-by-status`, `syslog/store-message` | 5 each | 4 each | — | one run each |

The schema did what the replays said it would about **shape**: no reply was unparseable, named
an action that was not offered, or was refused as a malformed common action (0 of 678 calls in
the on run, read from its `run.log` with `scripts/calls.py` before it was lost), and the three
off-run losses to an unparseable reply are passes. It did not improve **content**, and it may
cost some: the largest losses are a copied example (`docker`, `pop3`) and a wrong decision
(`lmtp` refusing the mailbox the instruction names). One plausible mechanism, not measured
here: under a schema the answer must begin with `{`, so the model cannot write the reasoning
it otherwise writes before the JSON in about one reply in six (section 1), and the cases
that lost are ones where the answer depends on reading the instruction rather than on the
form of the action.

**Latency in the full eval.** The on run's 678 model calls took 3.05 s mean and 1.51 s median
from request to response as netget logged them, with 46.4 completion tokens mean (37 median).
The off run's log was lost before the same numbers were read from it; the paired replay in
section 2 is the like-for-like latency measurement (3.75 s → 1.73 s mean, at the same
tokens/s).

### The decision

**Off by default** (`answer_schema::DEFAULT_ENABLED = false`, unchanged). A net improvement was
the bar for turning it on, and over the cases that measure the model it is not one: the schema
removes every malformed reply, which the lenient parser and the correction round-trip already
recovered from in all but three runs of 500, and it trades that for content losses of about the
same size, concentrated in a few cases. The committed baseline (`../latest.json`,
`../EVAL_RESULTS.md`) is therefore not regenerated.

Where it is worth turning on: a model or endpoint that malforms more often than llama3.1:8b does
through Ollama (the replays' 8.8% malformed rate on the weak login cases fell to 1.2%), an
operator who wants every answer to parse on the first attempt, and anywhere the latency of the
correction round-trip matters. `--llm-answer-schema on` for a process, `answer_schema: true` for
one instance.

**What this does not settle, and why it was not re-run.** The decision rests on the 100 clean
cases above, not on the 108-case totals. The eight cases the off run lost to
`server_start_failed` were not re-run in both modes: by 13 December 2026 the shared Ollama no
longer had `llama3.1:8b` installed (only `qwen4:35b-a3b-nvfp4`), and pulling a model onto the
maintainer's install, possibly at a different digest from `46e0c10c`, was not this
measurement's to decide. **Any future eval needs the model settled first**: a re-run on another
model or digest is a new baseline, not a continuation of this one. What would settle the
content question: those eight cases in both modes on the same model, and more seeds for the
cases that moved, with the request captures kept so each lost run's prompt can be replayed.

## Reproduce

```bash
D=eval-results/2026-11-21-schema-constrained/scripts
# the login prompts (from the 18 November measurement's commit)
python3 $D/extract-decision.py /tmp/d4/decision mssql cassandra mqtt stomp snowflake
# the size and order probes
lockf /tmp/netget-ollama.lock python3 $D/size-probe.py ../2026-11-13-structural-cases/bolt/login-branch.req.json size.jsonl 0,2,8,32,128,512,1024,2048,4096
lockf /tmp/netget-ollama.lock python3 $D/order-probe.py
# replay (under the shared Ollama lock); --variants typed,declared,names adds the other designs
lockf /tmp/netget-ollama.lock python3 $D/replay.py /tmp/out.jsonl 1-20 /tmp/d4/decision/*-refuse.req.json
python3 $D/analyze.py /tmp/out.jsonl --by-file --misses --scorers $D/scorer-map.json
```

## Files

- `scripts/d4lib.py` — the prompt reader, the schema port, the reply classifier;
  `scripts/check-port.py` — the port against the schemas the binary sent;
- `scripts/replay.py`, `scripts/analyze.py`, `scripts/scorers.py`, `scripts/scorer-map.json`;
- `scripts/size-probe.py`, `size-probe.jsonl`; `probe-order.txt`;
- `scripts/run-eval-binary.sh` — the eval from copied binaries, through the recording proxy;
  `scripts/run-full-eval.sh` — both modes from one pair of binaries, each under the Ollama lock;
  `scripts/compare-md.py` — two `EVAL_RESULTS.md` per case, and the clean-case subset;
  `scripts/calls.py` — per-call timing and rejected answers from a `run.log`;
  `scripts/captures.py` — what a recorded run sent and got back;
- `full-on/`, `full-off/` — the two full-eval reports (section 3);
- `scripts/slot-verify.sh`, `slot-mutate.sh`, `slot-final.sh` — the build slots that built the
  binaries, ran the tests, checked each new test fails with its change broken, and set the
  disagreement ratchet's baseline;
- `replay/*.jsonl` — every replayed call: reply, token counts and Ollama's durations
  (`logins.jsonl` has `plain`, `typed`, `declared` and `names`; `logins-prefix.jsonl` the
  `schema` calls; `older.jsonl` all modes);
- `tables/` — the per-file tables.

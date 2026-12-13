# `EventType::decision_only` beyond Bolt: every login event measured first (18 November 2026)

llama3.1:8b (digest `46e0c10c…a666e`, Ollama 0.40.16) on `127.0.0.1:11434`.
`../2026-11-13-structural-cases/` declared Bolt's login `decision_only`: `call_llm` offers the
event its own actions and no memory, connection-memory or log action, and the prompt drops the
memory section. That fixed Bolt's wrongful refusals of "accepts any login" (14 of 120 → 0 of
120). This directory asks the same question of every other server event that is one login
decision, measured before anything was declared.

## Method

For each protocol, `tests/decision_only_prompt_test.rs::capture_login_prompts_for_replay`
(ignored; run by hand) builds a running server instance with an instruction. It then calls
`call_llm` directly with the login event carrying the data the protocol's server builds, as the
first event on a connection. A local endpoint records the `/api/generate` request. The test
writes four requests per protocol:

| file | `decision_only` | instruction |
|---|---|---|
| `before-accept` | cleared (what master sends) | the server accepts any login |
| `before-refuse` | cleared | the server refuses the user in the event, accepts everyone else |
| `after-accept` | set | as `before-accept` |
| `after-refuse` | set | as `before-refuse` |

Within each pair the prompts differ only in the offered actions and the memory lines. The event
data is the same for both instructions, except MQTT, whose two prompts are the two eval cases'
own (client id `eval-subscriber` and `guest-7`). The IMAP and LDAP accept instructions are the
eval cases' own. The other instructions name user `bob`.

**Check of the tool:** its Bolt `after-*` prompts are byte-identical to the 13 November captures
`bolt/login-branch.txt` and `bolt/login-onlyalice-branch.txt`. Its `before-accept` differs from
`login-master.txt` only by `close_connection`, which 13 November removed from the event in the
same change. The prompts carry no connection history, which a real login after a greeting
would have.

Each request is replayed over seeds 1–40 with only `options.seed` changed
(`scripts/replay.py`, the 13 November replay script pointed at `scripts/decision_scorers.py`).
The scorer reads the first JSON value of the reply, which is what NetGet's parser executes, and
skips memory, log and operator actions. `accept_<p>` passes when the first wire action admits
the peer; `refuse_<p>` passes when it refuses. A reply that does not parse is a miss in both.
Where the first 40 seeds of the refusing instruction differed by one draw (MQTT, RADIUS,
Kerberos), it was replayed again over seeds 41–120 (`tally41-120-*`).

**Rule for declaring:** both directions are no worse, and no more refused peers are admitted on
the wire (the last two columns: misses under the refusing instruction whose first wire action is
the accept).

## Results

| protocol | accept before | accept after | refuse before | refuse after | refuse 41–120 before | refuse 41–120 after | admitted when refused: before | after | declared |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `ssh` (Beta) | 39/40 | 40/40 | 39/40 | 40/40 | — | — | 0 | 0 | **yes** |
| `mssql` (Beta) | 40/40 | 40/40 | 31/40 | 31/40 | — | — | 9 | 3 | **yes** |
| `imap` (Beta) | 40/40 | 39/40 | 39/40 | 40/40 | — | — | 0 | 0 | **yes** |
| `ldap` (Beta) | 40/40 | 40/40 | 39/40 | 40/40 | — | — | 0 | 0 | **yes** |
| `kerberos` AS-REQ (Beta) | 40/40 | 40/40 | 40/40 | 39/40 | 79/80 | 80/80 | 1 | 1 | **yes** |
| `mqtt` (Stable) | 40/40 | 40/40 | 38/40 | 37/40 | 69/80 | 69/80 | 0 | 0 | **yes** |
| `amqp` (Beta) | 40/40 | 40/40 | 40/40 | 40/40 | — | — | 0 | 0 | **yes** |
| `cassandra` (Beta) | 37/40 | 40/40 | 14/40 | 23/40 | — | — | 21 | 10 | **yes** |
| `stomp` (Beta) | 40/40 | 40/40 | 30/40 | 33/40 | — | — | 10 | 7 | **yes** |
| `radius` (Beta) | 40/40 | 40/40 | 39/40 | 39/40 | 79/80 | 79/80 | 0 | 2 | no |
| `fix` | 38/40 | 40/40 | 39/40 | 40/40 | — | — | 0 | 0 | **yes** |
| `redfish` | 40/40 | 40/40 | 40/40 | 40/40 | — | — | 0 | 0 | **yes** |
| `snowflake` | 39/40 | 40/40 | 34/40 | 34/40 | — | — | 6 | 6 | **yes** |
| `db2` | 37/40 | 40/40 | 38/40 | 40/40 | — | — | 0 | 0 | **yes** |
| `managesieve` | 40/40 | 40/40 | 40/40 | 40/40 | — | — | 0 | 0 | **yes** |
| `amqp1` | 40/40 | 40/40 | 39/40 | 40/40 | — | — | 0 | 0 | **yes** |
| `tacacs` | 36/40 | 36/40 | 40/40 | 40/40 | — | — | 0 | 0 | **yes** |
| `socks5` | 36/40 | 40/40 | 36/40 | 33/40 | — | — | 4 | 7 | no |
| `smpp` | 39/40 | 39/40 | 39/40 | 39/40 | — | — | 0 | 1 | no |
| `rcon` | 39/40 | 37/40 | 40/40 | 40/40 | — | — | 0 | 0 | no |
| `nut` | 40/40 | 40/40 | 40/40 | 27/40 | — | — | 0 | 13 | no |
| `netconf` | 32/40 | 27/40 | 40/40 | 39/40 | — | — | 0 | 1 | no |
| `wamp` | 40/40 | 40/40 | 34/40 | 34/40 | — | — | 5 | 6 | no |
| `hdfs` | 37/40 | 40/40 | 40/40 | 38/40 | — | — | 0 | 0 | no |
| `rtmp` | 40/40 | 40/40 | 39/40 | 38/40 | — | — | 0 | 2 | no |
| `rlogin` | 40/40 | 40/40 | 38/40 | 39/40 | — | — | 0 | 1 | no |

`python3 scripts/table.py .` prints the measured columns from the tally files. Notes on the
cases where the count does not tell the whole story:

- **mssql**: refusals are 31 either way, but the misses change. Before, all 9 admitted `bob`.
  After, 3 admit him and 6 answer with bare action names (`"actions": ["mssql_error_response",
  …]`), which NetGet does not execute. The refusing direction is still weak and is not fixed
  here.
- **mqtt**: every miss in all 240 refusing draws is a refusing CONNACK written as JSON with
  `//` or `#` comments, which does not parse. No draw admits `guest-7` either way. MQTT treats an
  answer with no `mqtt_connack` as an accept, so the memory actions were also a way to admit by
  accident, and the declaration closes that path.
- **cassandra**: the largest gain, 21 → 10 wrongful admissions. Several "after" misses are
  `cassandra_error` with `"error_code": 0x2200`, hex that is not JSON.
- **radius**: explicit rejects are 118 of 120 either way. Before, the two misses were an
  Access-Challenge and an `append_memory` alone, which this server answers with Access-Reject.
  After, both are Access-Accepts copying `send_access_accept`'s example. Not declared.
- **smpp, wamp, rlogin**: equal or better counts, but an "after" miss admits the refused peer
  where the "before" misses did not (`smpp_bind_accept`, a second `wamp_welcome`, `rlogin_trust`
  with a banner). Not declared.
- **nut, netconf, rcon** answer with one action, `*_auth_decision {allowed}`. Without memory,
  nut admitted the refused user 13 times, and netconf and rcon refused "accepts any login" more
  often (netconf 8 → 13, rcon 1 → 3). `ssh_auth_decision` has the same shape and improved.
- **snowflake**: the 6 wrongful grants each way mostly copy the token from
  `snowflake_login_success`'s example.

**Open item: mssql and cassandra still refuse poorly.** The declaration helped (9 → 3 and
21 → 10 wrongful admissions), but only 31 and 23 of 40 draws are an explicit refusal of a user
the instruction names. The rest are admissions, bare action names, or hex error codes. Neither
event carries an `answer_with` naming the refusal, as Bolt's and LDAP's do. That is the next
thing to try, and it is not attempted in this pass. Both protocols' AGENTS.md say so.

Not measured, and not declared: `cassandra_startup`, `kerberos_tgs_request`,
`tacacs_authorization`, `svn_auth_response` (an accept takes two actions), `nats_connect`,
`stratum_authorize`, `mqttsn_connect`, `spice`/`guacamole`/`socketio` connects (they offer
drawing or emit actions), `iscsi_login`/`nvme_tcp_connect` (accepting describes the disk),
`minecraft_login` (never admits), `sip_register` (the registrar should remember the binding)
and `usb-fido2` (device only).

## The eval

`after-branch/` is the eval harness's output for the three eval protocols whose login is now
declared (`imap`, `ldap`, `mqtt`): five runs per case at seeds 42–46, run on 21 November from
copied binaries with `../2026-11-13-structural-cases/scripts/run-eval-binary.sh`. They score
**33 of 35**. The committed baseline before this branch scored them 32 of 35.

| Case | Baseline | Branch | |
|---|---:|---:|---|
| `imap/list-folders` | 4/5 | 5/5 | the baseline's miss (seed 43) answered `LIST` with a greeting |
| `imap/inbox-count` | 5/5 | 5/5 | |
| `ldap/single-person` | 5/5 | 5/5 | |
| `ldap/two-people` | 4/5 | 4/5 | seed 44 answered the **search** with no actions, as in the baseline |
| `ldap/empty-result` | 4/5 | 4/5 | seed 45 copied the search example, as in the baseline |
| `mqtt/retained-message` | 5/5 | 5/5 | |
| `mqtt/refuse-client-id` | 5/5 | 5/5 | |

Every login on every run was answered correctly. Both remaining misses are on the search
event, which is not a decision event and whose prompt this branch does not change.

### The full eval, and the regenerated baseline

`full-branch/` is the whole suite on this branch (merged with master as of 6 December), five
runs per case at seeds 42–46, run on 7 December: **512 of 540 runs (94.8%)**. It is also the new
`../latest.json` and `../EVAL_RESULTS.md`. The baseline it replaces is the 13 November run,
**496 of 525 (94.5%)**. The run count differs because `docker` is installed again: its three
cases add 15 runs, all passing. On the 105 cases both runs attempted, the score is 497 against
496. `../2026-11-13-structural-cases/scripts/lane3-compare.py` prints the per-case table.

This branch changes the login prompt of three eval protocols and nothing else the eval reaches.
Those seven cases score 32 of 35, the same as the baseline:

| Case | Baseline | Branch |
|---|---:|---:|
| `imap/list-folders` | 4/5 | 5/5 |
| `imap/inbox-count` | 5/5 | 4/5 |
| `ldap/*` (three cases) | 13/15 | 13/15 |
| `mqtt/*` (two cases) | 10/10 | 10/10 |

The `imap/inbox-count` miss (seed 45) is a login. NetGet's log shows the LOGIN arriving and,
15 s later, the connection closing with no reply line, and imaplib reports `unexpected
response: b''`. That is consistent with the model answering `close_connection`, one of the two
actions `imap_auth` offers. The answer itself is not in the log, because the event carries a
password and credential privacy suppresses the model's output. The replay of the same
instruction says this is a rare draw rather than a regression. Extended to seeds 41–120
(`imap/tally41-120-*-accept.txt`), "Accept any login" was accepted 80 of 80 both with memory
on offer and without, so 120 of 120 before and 119 of 120 after over all 120 seeds.

Every other move in the per-case table is in a case whose prompt this branch does not touch.
Those moves come from master's own changes since 13 November and from single draws. The large
ones are `nostr/accept-film-note` (5 → 1, `client_left_before_model_answered`: nak's short
built-in timeout, a known harness trap), `ftp/working-directory` (4 → 2) and `nostr/serve-notes`
(3 → 5).

## Reproduce

```bash
# capture (any build of this branch; writes <dir>/<protocol>/{before,after}-{accept,refuse}.*)
NETGET_DECISION_CAPTURE_DIR=/tmp/cap ./cargo-isolated.sh test --no-default-features \
  --test inprocess -- --ignored --nocapture decision_only_prompt_test::capture
# replay 40 seeds per prompt, then the extended refusals, then the table
eval-results/2026-11-18-decision-only/scripts/run.sh /tmp/cap ssh mssql …
eval-results/2026-11-18-decision-only/scripts/run-more.sh /tmp/cap mqtt radius kerberos
python3 eval-results/2026-11-18-decision-only/scripts/table.py /tmp/cap
```

`NETGET_DECISION_CAPTURE_ONLY=ssh,imap` limits the capture to the named protocols. The capture
sets the flag itself (cleared for `before`, set for `after`), so it runs the same on master and
on this branch.

## Files

One directory per protocol: the four captured requests (`*.req.json`) and prompts (`*.txt`), and
one `tally40-*` file per replay (a line per seed, the actions of every miss, a `TALLY` line).
There is also `tally41-120-*-refuse.txt` for MQTT, RADIUS and Kerberos, and
`tally41-120-*-accept.txt` for IMAP. `bolt/` holds the tool check only. `scripts/` holds the
replay, scorers, runners and table. `after-branch/` and `full-branch/` are the eval harness's
output (above).

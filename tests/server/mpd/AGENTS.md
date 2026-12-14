# MPD server tests

`wire_test.rs` holds `PLAYER`, the script handler every suite here but `e2e_test.rs` uses: a
two-song library, a queue, play state, volume and random mode kept in the server's memory;
`password` accepts `s3cret`; `albumart` answers four PNG bytes; `echo` returns its arguments.

- `wire_test.rs` — a hand-written client: tokenizer cases, ACKs, binary responses, command
  lists (ok mode, a refusal stopping the list, idle refused inside one), idle with
  `mpd_idle_changed` pushed through `send_to_peer` (outside idle, a non-matching subsystem,
  a match, `noidle`, a forbidden command during idle), idle outliving the idle timeout, the
  idle timeout itself, every bound at the bound and one past it, the failure category with no
  handler / a silent handler / invalid answers, startup parameters.
- `real_client_test.rs` — the two independent clients; its header has the table of verbs.
- `e2e_test.rs` — the real binary with a mocked model: three model calls.

## Peers

`mpc` from the package manager (`brew install mpc`, `apt-get install mpc`).
`python3 tests/server/mpd/install_peers.py <root>` installs python-mpd2 3.1.1 in a virtualenv
and prints `NETGET_MPD_PYTHON`; the test fails naming that command when it is unset.
`python_mpd2_client.py` is its script: it prints `IDLING`, then one JSON line.

python-mpd2's `albumart` strips `size` from what it returns, and its sync client has no
`send_idle` in 3.x: the script blocks in `idle()` and the test pushes the change once the
server has the connection idling (`push_when_idling` retries until `Sent`).

The suite runs in `protocol-pairs.yml`'s `mpd-pairs` job.

## Model calls

None outside `e2e_test.rs`, which makes three.

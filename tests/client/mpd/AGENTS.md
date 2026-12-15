# MPD client tests

- `session_test.rs` — a hand-written server: the startup password, quoting and escapes,
  fragmented, ACK and binary responses, a chain decided by each response, a model-chosen
  `password` redacted, idle with `noidle` injected and commands refused while idling, the
  client's own words refused, the response-line and binary bounds at the bound and one past,
  a server that is not MPD, a refused password (and no password in the error), the handler
  chain stopped at `MAX_FOLLOWUP_DEPTH` while an `idle` chain (the control) runs past it.
- `real_server_test.rs` — the real `mpd` in a temporary directory with a null output and a
  password; four commands chained from the responses (`status` → `random` → `crossfade` →
  `save` → `play 99`, refused by mpd with its own ACK), then mpd's state read back with `mpc`
  and its playlist directory. Fails when `mpd` or `mpc` is absent
  (`brew install mpd mpc` / `apt-get install mpd mpc`).
- `e2e_test.rs` — the real binary with a mocked model: four model calls; the volume it sets is
  computed from the status the server sent.

The suite runs in `protocol-pairs.yml`'s `mpd-pairs` job.

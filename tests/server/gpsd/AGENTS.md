# gpsd server tests

- `wire_test.rs` speaks gpsd by hand: the banner, a JSON watch with reports repeating without
  a second handler call, a watch without JSON that asks nothing, polls, the NMEA relay with
  computed checksums, every command form and refusal, both sides of the 1024-byte command
  bound, `ERROR` with a category for a bad checksum, silence and an unreachable model, the
  idle deadline (and a watcher that is not idle), and startup refusals. Its helpers (`start`,
  `events`, `Client`, `MUNICH`, `assert_munich_*`) are shared by the other files.
- `nmea_test.rs` checks the NMEA reader directly.
- `e2e_test.rs`: mocked model, 3 calls (`open_server`, `gpsd_watch`, `gpsd_poll`).
- `real_client_test.rs` runs two independent Python client libraries through `peer.py`:
  gpsd-py3 0.3.0 (banner, WATCH without JSON, DEVICES, two POLLs) and gpsdclient 1.3.2
  (banner, WATCH with JSON, the TPV and SKY stream). Each asserts what the library itself
  parsed. Both fail, never skip, when `NETGET_GPSD_PYTHON` is unset.

Install the peers into a hash-pinned venv and export the variable it prints:

```bash
python3 tests/server/gpsd/install_peers.py /tmp/gpsd-peers
```

CI runs the suite in `protocol-pairs.yml`'s `gpsd-pairs` job. The model is unreachable in the
in-process tests (`http://127.0.0.1:1`), so anything a handler does not answer fails closed.

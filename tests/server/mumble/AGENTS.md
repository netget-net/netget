# Mumble server tests

- `wire_test.rs` speaks Mumble by hand over TLS (rustls with an accept-any verifier, prost for
  the messages): the login sequence and its order, the password kept out of events and logs,
  pings, a channel move and an unknown channel, channel and private text answered by a
  script handler, refused logins and their reject types (and names refused without a handler
  call, the 128-character name still asked), fail-closed Rejects and PermissionDenieds with a
  category, both sides of the 128 KiB frame bound, of the 5000-character text bound and of
  the 256-call handler cap, the idle deadline (and pings keeping a client alive), operator
  messages through the peer handle, and startup refusals. Its helpers (`start`, `events`,
  `wait_log`, `team`, `rule`, `Client`) are shared by the other files.
- `e2e_test.rs`: mocked model, 4 calls (`open_server`, two `mumble_authenticate`,
  `mumble_text_message`).
- `real_client_test.rs` runs pymumble 1.6.1 through `peer.py`: a login through ServerSync, the
  channel tree and its own user as pymumble recorded them, a move, a channel message and a
  private message each answered; and a refused login seen as pymumble's
  `ConnectionRejectedError`. It fails, never skips, when `NETGET_MUMBLE_PYTHON` is unset.

Install the peer into a hash-pinned venv with Python 3.11 or older (pymumble calls
`ssl.wrap_socket`) and libopus present, then export the variable it prints:

```bash
python3.11 tests/server/mumble/install_peers.py /tmp/mumble-peers
```

CI runs the suite in `protocol-pairs.yml`'s `mumble-pairs` job. The model is unreachable in the
in-process tests (`http://127.0.0.1:1`), so anything a handler does not answer fails closed.

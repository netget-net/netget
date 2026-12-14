# Chromecast server tests

`wire_test.rs` holds `RECEIVER`, the script handler every suite here but `e2e_test.rs` uses:
volume, the running app (only the Default Media Receiver, `CC1AD845`, launches) and one media
session, kept in the server's memory; `urn:x-cast:com.example.echo` echoes its payload (to
`payload.to` when given). It also holds `Sender`, a raw TLS sender built from the server's
`wire` module.

- `wire_test.rs` — connection, heartbeat and device-auth handled without the handler;
  receiver and media requests with `requestId` carried over; a text payload that is not JSON;
  an unprompted MEDIA_STATUS through `send_to_peer` and one without a namespace refused; a
  frame at 64 KiB answered and an answer one byte over refused; a length prefix one past the
  bound, a field longer than its frame, and a 129-byte id each closing the connection (128
  accepted); decoder refusals (groups, long varints, versions, a missing namespace); the idle
  timeout; the failure reply with no handler, a silent one and an invalid answer; startup
  parameters.
- `real_client_test.rs` — pychromecast 14.1.1; its header has the table of verbs. Its script
  is `pychromecast_sender.py`; `install_peers.py <root>` installs it in a virtualenv and prints
  `NETGET_CHROMECAST_PYTHON`, without which the test fails.
- `e2e_test.rs` — the real binary with a mocked model: three model calls.

pychromecast fetches `/setup/eureka_info` over HTTP from a device on port 8009 whose cast
type is unknown; the script builds its `CastInfo` with `cast_type="cast"`, so it goes
straight to the TLS socket on the test's port.

The suite runs in `protocol-pairs.yml`'s `chromecast-pairs` job.

## Model calls

None outside `e2e_test.rs`, which makes three.

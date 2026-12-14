# MPD client

Connects, checks the `OK MPD <version>` greeting, sends the `password` startup parameter if
one is set (a refusal fails the connection; the password is in no event and no log), raises
`mpd_connected`, then sends one `mpd_command` at a time and reports each response as
`mpd_response` (`command`, `args`, ordered `fields`, `binary_hex`, or the parsed `error`). The
handler's answer to each event is queued and sent by the session, so the chain continues
through the queue. `MAX_FOLLOWUP_DEPTH` (8) answers may follow one another; a command asked
for past that is refused (`decision=followup_depth`, `disconnect` still honoured). The
response to an `idle` starts a new chain, because it arrived when the player changed: a
handler that answers every change with another `idle` watches the player indefinitely. The
grammar is
`crate::server::mpd::wire`, shared with the server.

The action's argument list is `argv`, not `args`: the shared answer path treats `args`,
`arguments` and `parameters` as wrappers and flattens them, so an `args` array never reached
the protocol (the mocked e2e caught it as `setvol` with no value).

- `password` arguments are shown as `<redacted>` in events and the injected-action log.
- `command_list_*` and `close` are the client's own words and are refused as actions;
  `disconnect` sends `close`.
- `idle` waits with no deadline; while it waits only `noidle` (sent from outside with
  `send_to_client`) is accepted, and the idle's response then arrives as its `mpd_response`.

Bounds: response lines 64 KiB including the newline, a response 4 MiB and 65536 fields,
binary data 1 MiB (checked against the declared size before reading it), 30 s per reply.

Rated Beta: the real Music Player Daemon is the peer (`tests/client/mpd/real_server_test.rs`),
the handler's four chained commands change mpd's state, and that state is read back from mpd
with `mpc` and from its playlist directory.

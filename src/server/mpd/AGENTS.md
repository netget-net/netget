# MPD server

Music Player Daemon protocol (TCP 6600), hand-written: `wire.rs` is the grammar both roles
share (tokenizer, quoting, the bounded line reader, the response reader, ACK codes), `mod.rs`
the session, `actions.rs` what handlers are offered.

## What Rust does and what the handler does

- Rust: the `OK MPD <version>` greeting; MPD's tokenizer (bare words and `"…"` with `\"`/`\\`);
  `command_list_begin` / `command_list_ok_begin` / `command_list_end` with `list_OK` and
  `ACK [code@index]`, stopping at the first refusal; `ping`; `close`; `noidle` outside idle
  (ignored, no reply, as MPD does); `idle [subsystems]`.
- The handler: every other command, one `mpd_command` event each (`command`, `args`,
  `list_index`), answered by `mpd_response` (ordered `{key, value}` fields, optional `binary`
  in hex/utf8 for `albumart`/`readpicture`) or `mpd_error` (`code` by name or number, one-line
  `message`).
- Nothing about the player is stored. A handler that wants state keeps it in memory (the
  tests' `PLAYER` script does).

## idle

`idle` waits with no deadline (MPD exempts idling clients from its timeout) until the client
sends `noidle` (answered `OK`) or someone sends that connection `mpd_idle_changed` with
`send_to_peer` (answered `changed: …` lines, filtered by the subsystems the client named, then
`OK`). Any other line during idle closes the connection, as MPD does. A change that matches
none of the client's subsystems is refused to the sender, not written.

## Bounds

Lines 4096 bytes including the newline (`MAX_LINE`, the declared `max_inbound_bytes`); 64
arguments; 256 commands per list (the 257th is refused with `ACK [2@256]` and the connection
closed); a rendered response 4 MiB; `binary` 1 MiB. A line over the bound gets
`ACK [2@0] {} line too long` and the connection is closed.

## Failure

No usable answer — model error, invalid action, two answers, silence — is
`ACK [52@index] {command} <WireFailure text>`: 52 is MPD's `system` error, and the text is the
category, never the error. The log carries `decision=fail_closed_*` / `model_silent`; a
handler `mpd_error` is `decision=model_reject`. The connection stays usable.

## Limitations

No partitions, no `binarylimit` negotiation (the handler decides chunk size), no
`commands`/`notcommands` of its own (the handler answers them), no TLS, no Unix socket.

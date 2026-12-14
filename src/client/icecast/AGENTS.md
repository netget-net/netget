# Icecast client

Talks to an Icecast 2 server with the server module's `http.rs` (heads, Basic auth, ICY
metadata). Each action opens its own connection, as Icecast's own clients do.

## Actions

- `icecast_source` — `PUT <mount>` with `Expect: 100-continue`, Basic auth
  `source:<source_password>`, `Content-Type` and `ice-name`/`ice-genre`/`ice-description`.
  The data (hex or utf8, at most 1 MiB) is the handler's; it is sent at `bytes_per_sec`
  (1000–1000000, default 16000) and repeated for `loop_secs` (at most 600). The server's answer
  is `icecast_source_started`; the end (done, timed out, closed by the server) is
  `icecast_source_ended`. At most four sources run at once, each in an `AbortOnDrop` task.
- `icecast_listen` — `GET <mount>`, with `Icy-MetaData: 1` unless `icy_metadata` is false;
  reads up to `max_bytes` (default 65536, at most 16 MiB) or `max_secs` (default 10, at most
  600), strips ICY blocks and reports the titles seen, the `icy-*` headers, the audio byte
  count and the first 16 audio bytes in hex, as `icecast_listened`. Nothing is kept.
- `icecast_update_metadata` — `GET /admin/metadata?mode=updinfo&mount=…&song=…` with the
  source password, as `icecast_admin_answered` (with the XML `<message>`).
- `icecast_status` — `GET /status-json.xsl` (body at most 1 MiB), as `icecast_status_read`.
- `disconnect` — stops every source and ends the client.

Every follow-up action is chained through the client's queue. `MAX_FOLLOWUP_DEPTH` (8)
answers may follow one another from the connect or an injected action; an action asked for
past that is refused (`decision=followup_depth`; `disconnect` is still honoured). A source's
started and ended events count as one step after the `icecast_source` that raised them.

## Startup

`connect()` opens and closes one TCP connection to the server and refuses to start when that
fails. `source_password` is redacted in the client's public arguments and never appears in an
event.

## Limitations

No `SOURCE` method (only PUT, which Icecast 2.4 accepts), no TLS, no listener auth, no
relays; a listen is bounded and finite by design.

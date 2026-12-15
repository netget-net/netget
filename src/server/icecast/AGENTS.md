# Icecast server

Icecast 2 streaming (HTTP on TCP 8000), hand-written: `http.rs` is what both roles share (the
bounded head reader, Basic auth, ICY metadata framing and parsing, query and mount checks),
`mod.rs` the server, `actions.rs` what handlers are offered.

## What Rust does and what the handler does

- Rust: request heads; sources by `SOURCE <mount> ICE/1.0` (libshout, ezstream) and
  `PUT <mount> HTTP/1.1` with `Expect: 100-continue` (ffmpeg's `icecast://`); Basic auth
  against `source_password` (user ignored, as Icecast does), compared in constant time, 401
  with `WWW-Authenticate` otherwise; one source per mount (`403 Mountpoint in use`); the
  `ice-*`/`icy-*` source headers; the relay; `GET /admin/metadata?mode=updinfo` (same auth;
  `400 Source does not exist` for a mount that is not live); `GET /status-json.xsl` built from
  the live mounts; ICY metadata every 16000 bytes (`icy-metaint`) for a listener that sent
  `Icy-MetaData: 1`; 405 for any other method.
- The handler: `icecast_source` (a `decision_only` event: `icecast_accept_source` with an
  optional initial title, or `icecast_reject_source` with 401/403/404/409/503), and
  `icecast_listener` (`icecast_relay` the live source, `icecast_stream` a finite stream of its
  own — hex or utf8 `data`, at most 1 MiB, with a name and title — or `icecast_reject`).
- Nothing is stored. A source's bytes go to the listeners connected at that moment through a
  broadcast of 256 chunks of up to 16 KiB. The mount table holds who is live, its `ice-*`
  headers, its title, its listener count, and in memory for as long as the source is live:
  the last 64 KiB of stream (`BURST`, Icecast's default `burst-size`), which a new listener
  gets first, and for an Ogg stream its header pages (the granule-0 pages at its start, at
  most 64 KiB), which a listener needs before any audio page once the burst has moved past
  them. Without the burst a player joining an MP3 stream waits for a whole metadata interval
  before it sees a title; without the header pages an Ogg listener cannot decode at all
  (ffprobe reads to the end of the stream and fails). No dump file.

## Bounds

Heads 16 KiB with the blank line (`MAX_HEAD`, the declared `max_inbound_bytes`) and 64 header
lines (counted after the whole head is read, so the 400 is not lost to a reset); 30 s for the
head once a connection is open; `max_listeners` per mount (default 100, at most 10000), the
next listener gets `403 Too many listeners`; a source that sends nothing for
`source_timeout_secs` (default 10, at most 3600) is dropped; a listener that falls 256 chunks
behind is cut off rather than queued for; a listener that closes its side is dropped at
once, not at the next chunk; a handler's `icecast_stream` data 1 MiB; the burst and the Ogg
header pages 64 KiB each (a stream whose headers are larger gets none kept).

## Failure

No usable answer — model error, invalid action, two answers, silence — is `500 Internal Server
Error`, or `503 Service Unavailable` with `Retry-After` when the model is overloaded. A source
the handler cannot decide on is therefore never accepted. `icecast_relay` for a mount that is
not live is `404` with `decision=fail_closed_invalid_reply`. Handler refusals are
`decision=model_reject`. The status text is the category; the error stays in the log.

## Limitations

No relays from other servers, no fallback mounts, no listener auth, no on-demand files, no
XSL status pages other than `status-json.xsl`, no admin pages but `metadata`, no TLS. The
burst starts mid-frame (or mid-page); decoders resynchronise, as they do with Icecast's.

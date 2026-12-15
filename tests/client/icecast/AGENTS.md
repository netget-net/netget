# Icecast client tests

- `session_test.rs` — a hand-written server (its own head parsing, not the client's): a
  source's PUT head, auth and pacing with its started and ended events; a listen that strips
  ICY metadata and reports titles; the metadata update's encoding; the status page; the 1 MiB
  body bound at the bound and one past it; parameter bounds; an unreachable server refused at
  startup; the password in no event or log; the handler chain stopped after
  `MAX_FOLLOWUP_DEPTH` status reads. Its `client`, `event` and `log` helpers are shared
  with the other files.
- `real_server_test.rs` — the real Icecast 2.4 (`icecast`; Debian's binary is `icecast2`,
  set `NETGET_ICECAST`) from a temporary configuration. A script handler chains source →
  metadata update → status → listen from the events, and the test checks Icecast's side: its
  status page names the mount, stream name, genre and the title the handler set, and `ffprobe`
  decodes the MP3 Icecast relays from the client. Fails, never skips, when Icecast or ffmpeg is
  missing.
- `e2e_test.rs` — the real binary with a mocked model against a hand-written server: four
  model calls (`open_client`, `icecast_connected`, `icecast_status_read`,
  `icecast_admin_answered`); the title the model sets is derived from the status page.

The suite runs in `protocol-pairs.yml`'s `icecast-pairs` job (`brew install icecast ffmpeg`,
`apt-get install icecast2 ffmpeg`).

A real Icecast's configuration needs `<webroot>` and `<adminroot>` pointing at its installed
`web` and `admin` directories (Homebrew `share/icecast`, Debian `share/icecast2`), or its
status page answers 404.

# Icecast server tests

`wire_test.rs` holds `STATION`, the script handler every suite here but `e2e_test.rs` uses:
it accepts sources on any mount but `/private`, relays live mounts, serves a short ident on
`/ident` and refuses everything else.

- `wire_test.rs` — a hand-written source and listener: a PUT source relayed with ICY metadata
  and a title update through `/admin/metadata`, the status page; auth (none, wrong, right) and
  mount exclusivity; supplied streams and refusals; the head size and header-count bounds and
  the listener cap at the bound and one past it; a late listener's burst (the whole stream
  below `BURST`, the last `BURST` bytes above it); Ogg header pages across chunk boundaries
  and at their bound and one past it; the source timeout; the failure category with
  no handler, a silent handler and invalid answers; startup parameters.
- `real_client_test.rs` — the third-party clients; its header has the table of verbs.
- `e2e_test.rs` — the real binary with a mocked model: three model calls.

## Peers

`ffmpeg`/`ffprobe` and `ezstream` from the package manager (`brew install ffmpeg ezstream`,
`apt-get install ffmpeg ezstream`). ezstream 1.0 with libshout 2.4.6 refuses the MP3 format
("This libshout doesn't support the requested option"), so its session streams Ogg/Opus.
libshout opens with an unauthenticated `SOURCE` probe (`Content-Length: 0`,
`Prefer: return=minimal`); the server answers it 401, as Icecast does, and libshout logs in
again with credentials. The suite asserts both requests.

The suite runs in `protocol-pairs.yml`'s `icecast-pairs` job.

## Model calls

None outside `e2e_test.rs`, which makes three.

# HLS E2E Tests

## `e2e_test.rs` — `test_hls_playlist_and_segment`

Fetches `/stream.m3u8` then `/seg0.ts` over a real `TcpStream` (what curl/ffplay do at the protocol
level). Asserts:

- playlist → 200, `application/vnd.apple.mpegurl`, `#EXTM3U`, `#EXT-X-TARGETDURATION:6`,
  `#EXTINF:6.000,`, both segment URIs, `#EXT-X-ENDLIST`
- segment → 200, `Content-Type: video/mp2t`, `Content-Length: 4`, and the MPEG-TS sync byte `0x47`
  as the first decoded byte (the segment is supplied `encoding:"hex"` and decoded for real)

Mock: 1 startup + 1 playlist + 1 segment = **3 calls.** Ends with `verify_mocks().await?`.

## `curl_test.rs` — `curl_fetches_playlist_and_segment`

Real-client validation with `curl`. **Not `#[ignore]`d and it does not skip** — it fails, naming
the install command, when `curl` is absent.

```bash
./cargo-isolated.sh test --no-default-features --test server -- hls::curl_test --test-threads=100
```

Validated: curl retrieves the m3u8 (`#EXTM3U`, HLS content type, segment URIs) and the segment
(`video/mp2t`). Localhost only.

## `ffprobe_test.rs` — independent playback evidence

FFmpeg generates a four-frame MPEG-TS fixture. Static handlers serve a verbatim multivariant
playlist at `/master.m3u8`, a structured VOD media playlist at `/media/stream.m3u8`, and the
hex-encoded segment at `/media/clip.ts`. Each handler matches the exact path, so the player
must resolve both relative URLs. `ffprobe` must identify HLS and decode all four 32×24 MPEG-2
frames. An HTTP success with placeholder bytes cannot pass the frame assertion.

Both tools are required from the FFmpeg package. The blocking registry audit runs this test
with loopback only and no LLM calls.

```bash
./cargo-isolated.sh test --no-default-features --test server -- hls::ffprobe_test --test-threads=100
```

## `e2e_test.rs` — `hls_connection_stats_are_recorded`

In-process, **zero LLM calls** (a `*` static handler answers). Asserts the one read and one write
land in `update_connection_stats` (`bytes_received`/`bytes_sent`/`packets_*` all > 0) and that HLS
registers **no** peer handle — one-shot HTTP has no live window for `[ message this peer ]`.

## `e2e_test.rs` — the fail-closed pair

Both are in-process and point the LLM at `http://127.0.0.1:1` (a closed port), so no mock and no
Ollama is involved: the failure is real. `http_get_within` gives them a longer read deadline than
the mocked tests, because the answer only comes after the LLM client exhausts its own retries.

- `hls_llm_failure_answers_with_a_category_and_leaks_nothing` — a playlist GET and a segment GET
  with the backend down. Each must get **an answer** (silence is the failure mode: a player hangs
  until its own timeout), status 503 or 500, `Retry-After` present iff 503, body carrying the
  `netget: ` category. `assert_no_internal_leak` then rejects every token that leaked in the real
  incident — `LLM`, `Ollama`, `http://`, `11434`, `/Users/`, `retries`, `✗`, and the internal
  `hex`/`encoding` words the segment path used to echo.
- `hls_empty_segment_action_fails_closed_rather_than_serving_an_empty_200` — a static
  `hls_segment_response` with neither `data` nor `content`. Must not be `200` with
  `Content-Length: 0`; a player would accept that as a valid empty segment and play nothing.

Neither uses the mock server, so neither calls `verify_mocks()`.

## `inbound_limit_test.rs` — the declared `max_inbound_bytes`

In-process on `tests/helpers/inbound_limit.rs` (a mock model answering everything with no
actions and counting calls). A GET whose head is exactly `MAX_REQUEST_HEAD_BYTES` reaches the
model; one byte more is answered `431` and closed with zero model calls; a `POST` declaring a
body is answered `413` with zero model calls; a fresh GET is still served. Verified by removal:
with the head bound lifted the over-bound head reached the model (500 from the empty answer,
not 431), and with `declares_body` disabled the POST reached the model — which also fails the
generic `max_inbound_bytes_bound_plus_one_test`, whose HTTP-body probe is exactly that POST.

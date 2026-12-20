# HLS client tests

Two independent HLS writers, each served by Python's `http.server`, whose request log is read
back to see what NetGet fetched. The byte-range fixture uses an unprivileged nginx on an
ephemeral loopback port. FFmpeg, nginx and gst-launch-1.0 (with the good, bad and ugly plugin
sets) are required for their respective tests.

- `netget_plays_an_ffmpeg_vod_stream_with_variants`: ffmpeg's HLS muxer writes a 4 s VOD
  stream with a master playlist and two variants (320x240 and 160x120, H.264 + AAC, one-second
  segments). A chain reads the master playlist and plays the highest variant. Asserted: both
  variants with resolution, bandwidth order and codecs; the run chose variant 0, fetched
  segments 0–3 with no gap or reload, saw H.264 and AAC in MPEG-TS with no continuity errors,
  3.5–4.1 s by timestamps, and exactly the bytes ffmpeg wrote; the server log shows the
  variant's four segments fetched and nothing of the other. An injected `hls_get_segment`
  resolves against the media playlist and reports the file's size, packet count and PIDs; a
  URI on another origin is refused.
- `netget_follows_a_live_gstreamer_playlist_as_it_slides`: GStreamer's `hlssink2` writes a
  live stream (H.264 + MP3, one-second segments, a three-segment playlist window). A chain
  plays five segments: at least one reload, five consecutive sequence numbers with no gap, no
  `ENDLIST`, 4–5.6 s by timestamps, and the server log shows those five segments fetched.
- `netget_plays_ffmpeg_byte_ranges_against_nginx`: FFmpeg writes four VOD segments in one
  MPEG-TS file. A static handler reads a redirected media playlist. One loopback model
  mock uses that event's segment count to choose a playback URL and limit. The client log
  records the model's action, and nginx logs the selected URL and exact Range requests in
  the final media directory. nginx returns `206` with matching `Content-Range` and byte
  counts. NetGet reports decoded H.264 segments and their total size. With `max_ranges 0`,
  a static action plays the stream, nginx logs the same Range requests and responds `200`,
  and NetGet reports four failed segments and zero media bytes.
- `playlist_byte_range_…`: the parser tests an implicit offset on the same resource, invalid
  predecessors, missing and duplicate range tags, a ranged URI missing `EXTINF`, the exact
  length cap, and overflow.

The original VOD and live tests were checked by dropping their handler actions. The byte-range
test uses one loopback model mock call. No test requires a real model.

# gpsd server

The gpsd JSON protocol (TCP 2947) as a GPS receiver the handler describes in NMEA 0183.

- `mod.rs`: the accept loop, one session per client. Rust owns the VERSION banner (release
  3.25, proto 3.15), `?VERSION`, `?DEVICES`, `?DEVICE`, `?WATCH` and `?POLL`, with or without
  the `;` terminator (gpsd-py3 ends commands with a newline, libgps with `;`). Commands are
  capped at `MAX_COMMAND_BYTES` (1024); one byte more is answered with `ERROR "Request too
  long"` and the connection closes.
- `nmea.rs`: checks each sentence (a missing checksum is computed, a wrong one refuses the
  whole answer) and derives TPV and SKY from RMC, GGA, GSA, GSV and VTG as gpsd does: mode
  from GSA or GGA quality, `altMSL` from GGA and `altHAE` with the geoid separation, speed in
  m/s, satellites from GSV marked used from GSA.
- `actions.rs`: events `gpsd_watch` (a client turned on JSON or NMEA reports) and `gpsd_poll`,
  each answered by `gpsd_fix {sentences}` or `gpsd_no_fix`.

## Behaviour worth knowing

- A watch with neither `json` nor `nmea` asks nothing (gpsd-py3 connects that way and then
  polls). A JSON or NMEA watch asks once; the answer is repeated every
  `report_interval_secs` without a new model call. A POLL or a new WATCH asks again.
- Failure: a model error, silence or an unusable answer (bad checksum, unknown sentence, more
  than 16 sentences) is an `ERROR` object whose message is the `WireFailure` category, never
  a fix and never the error. The log carries `decision=` (`model_answer`,
  `model_answer_no_fix`, `model_silent`, `fail_closed_*`).
- `idle_timeout_secs` closes a client that sends nothing, but a watcher being sent reports is
  not idle.
- Each connection registers a peer handle: an injected `gpsd_fix` or `gpsd_no_fix` (the
  dashboard's "message this peer", or `send_to_peer`) replaces that client's answer and is
  sent to it at once when it is watching; a malformed one is refused and sends nothing.

## Rating

Beta, for the surface its two independent client libraries exercise: gpsd-py3 (the VERSION
banner, WATCH without JSON, DEVICES, POLL with TPV and SKY) and gpsdclient (the banner, WATCH
with JSON, the repeating TPV and SKY stream), each in a test that fails when the peer is absent
(see `tests/server/gpsd/AGENTS.md`). `scripts/beta_evidence_table.py` counts them as pinned-venv
peers: the test names `NETGET_GPSD_PYTHON` and `tests/server/gpsd/peer.py`, and the driver
imports a library on its `PYTHON_VENV_PROTOCOL_CLIENTS` list. The raw NMEA relay, `?DEVICE` and
`?VERSION` are outside the rating: only the hand-written wire test covers them. Not Stable: no
pcap oracle run and no fuzz target for `nmea.rs`.

## Limitations

One read-only device. `?DEVICE=` configuration and the raw, scaled, timing, split24 and pps
watch modes are refused or ignored; PPS, TOFF, ATT, GST and RTCM reports are never produced.

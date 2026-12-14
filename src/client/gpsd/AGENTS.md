# gpsd client

Connects to a gpsd (TCP 2947), reads its VERSION banner and refuses a peer whose first line
is anything else. Every object gpsd writes becomes an event; the model's answer goes back
through the session (dispatcher task → internal queue → session), so the chain continues one
event at a time.

- Actions: `gpsd_watch {enable, json, nmea}` (a watch with neither reports nothing and is
  refused), `gpsd_poll`, `gpsd_devices`, `gpsd_version`, `disconnect`.
- Events: `gpsd_connected {remote_addr, version}`; `gpsd_response {class, object}` for
  VERSION, DEVICES, DEVICE, WATCH, POLL and ERROR; `gpsd_report {class, object, suppressed}`
  for TPV, SKY, other report classes and raw NMEA.
- Reports are budgeted: after each watch the first `report_events` (default 2, at most 100)
  are raised and the rest counted; the count goes out as `suppressed` with the next raised
  report, so a 1 Hz stream is not a model call a second.
- Lines are capped at `MAX_LINE_BYTES` (16 KiB); a longer one ends the session with an error.
  Values are cleaned of control characters (256 characters per string, depth 8).

Experimental: tested against a hand-written gpsd and a mocked model only. Beta needs a real
gpsd daemon (`gpsd -N` with a fake device, e.g. `gpsfake`) as the peer in a test that fails
when it is absent.

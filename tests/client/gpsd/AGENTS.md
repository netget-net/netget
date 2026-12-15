# gpsd client tests

- `session_test.rs` runs the client against a hand-written gpsd: the model's watch in answer
  to `gpsd_connected`, two reports raised and four counted (TPV, SKY, NMEA; an empty line is
  nothing), the count told with the first report after a second watch the handler sends in
  answer to an ERROR, injected actions sent or refused, the 16 KiB line bound on both sides,
  and peers that are not gpsd refused at connect. Handlers are static rules and one Python
  script; the model is unreachable.
- `e2e_test.rs`: mocked model, 5 calls (`open_client`, `gpsd_connected`, `gpsd_report`,
  `gpsd_response` twice). The fixture asserts each command the answers put on the wire.

No real gpsd daemon is exercised; that is what the client's Beta rating would need.

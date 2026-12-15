# ISO 8583 client tests

- `session_test.rs`: a hand-written host reads the model's purchase (trace number filled
  in), answers it, sends its own 0800 echo test and reads the model's 0810; injected actions
  are refused when malformed and sent otherwise; an over-long or undecodable reply ends the
  session while a message at the bound is read. The card number is asserted absent from every
  event.
- `e2e_test.rs`: mocked model, 4 calls (`open_client`, `iso8583_connected`,
  `iso8583_message` twice): the model retries a declined purchase with a smaller amount and
  disconnects on the approval.
- `interop_test.rs`: pyiso8583 decodes what the client sends and encodes the host's answers
  (`tests/server/iso8583/peer.py server`). Fails, never skips, without
  `NETGET_ISO8583_PYTHON` (see `tests/server/iso8583/AGENTS.md`). A codec, not a host.

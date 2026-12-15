# ISO 8583 server tests

- `wire_test.rs` sends hand-encoded frames: a literal purchase (bytes written out, not
  produced by the codec) answered with the echoed elements and masked in its event; secondary
  bitmaps on both length headers and both bitmap encodings; both sides of the message bound
  and of an element bound; format errors (39=30) and an unreadable MTI closing the
  connection; network management with no model call; 91 or 96, never 00, when no handler
  answers usably; startup refusals. A Python issuer script approves up to 10.00. Its helpers
  are shared with the other files.
- `e2e_test.rs`: mocked model, 3 calls.
- `interop_test.rs` encodes requests with pyiso8583 4.0.1 on both length headers and decodes
  the answers with it (`peer.py client`). It fails, never skips, when
  `NETGET_ISO8583_PYTHON` is unset. pyiso8583 is a codec, so this is interoperability of the
  element table, not real-client evidence.

```bash
python3 tests/server/iso8583/install_peers.py /tmp/iso8583-peers   # prints the export
```

The card number, track data and PIN block are asserted absent from every event. CI runs the
suite in `protocol-pairs.yml`'s `iso8583-pairs` job.

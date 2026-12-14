# ISO 8583 server (issuer / host)

ISO 8583:1987 card messages over TCP. The handler decides each authorization; NetGet owns the
framing, the codec, the response MTI and the echoed elements.

- `codec.rs`: one element table, `iso8583-1987-ascii`, matching pyiso8583's `default_ascii`
  (ASCII MTI; primary and secondary bitmaps in hex or binary; fixed, LLVAR and LLLVAR
  elements; binary elements carried as hex digits). Every element is checked against its
  length and character class; a declared LL/LLL length is bounded before it is used to slice;
  field 65 (tertiary bitmap) and trailing bytes are refused. `masked` and `event_data` keep the
  card number to first six and last four and withhold track data, expiry and PIN block
  (`SENSITIVE`).
- `mod.rs`: framing (`length_header` 2-byte-binary or 4-byte-ascii, `bitmap_encoding` hex or
  binary, `max_message_bytes`), one session per connection, `read_message` and `response`
  (shared with the client and the tests).
- `actions.rs`: event `iso8583_request {mti, fields, pan_bin, pan_last4, stan}` answered by
  `iso8583_respond {fields}`, which must carry 39. The handler may not set the card number,
  track data, PIN block or bitmap elements (`RESPONSE_REFUSED`); elements 2, 3, 4, 7, 11,
  12, 13, 32, 37, 41, 42, 49 and 70 are echoed from the request (`ECHOED`).

## Behaviour worth knowing

- 08xx network management (sign-on, sign-off, echo) is answered 0810 with 39=00 by NetGet,
  without a model call.
- A message whose MTI is readable but whose body is not gets 39=30 (format error); an
  unreadable MTI closes the connection; a message over `max_message_bytes` closes it; a
  response (function digit odd) arriving at the server is logged and ignored.
- Failure: 39=91 (issuer or switch inoperative) when the backend is saturated, 96 (system
  malfunction) otherwise; never 00. The log carries `decision=`.

## Rating and limitations

Experimental. pyiso8583 is used in the tests as an independent codec, which the root bar says
is not real-client evidence; a channel implementation with its own session (jPOS) would be.
No registered port: one must be given. No MAC, no key exchange, no EBCDIC or BCD variants, one
element table.

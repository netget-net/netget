# ISO 8583 client (acquirer)

Connects to an ISO 8583 host and sends the messages the model asks for, on the server's codec
and framing (`crate::server::iso8583`): the same startup parameters (`spec`,
`length_header`, `bitmap_encoding`, `max_message_bytes`).

- Actions: `iso8583_send {mti, fields}` and `disconnect`. A request without field 11 gets the
  next trace number (from 000001).
- Events: `iso8583_connected {remote_addr, spec, length_header}`; `iso8583_message {mti,
  fields, stan, answers, pan_bin, pan_last4}` for every message the host sends, with `answers`
  true when its trace number matches one of ours still outstanding (at most 64 tracked). The
  card number is masked and track data, expiry and PIN block are withheld, as on the server.
- A host-initiated message (an 0800 echo, say) is raised like any other, so the model can
  answer it.
- A reply that is over `max_message_bytes` or does not decode ends the session with an error.

Experimental: the peers are a hand-written host and pyiso8583 as a codec on the host side.
Beta needs a host implementation with its own channel (jPOS) as the peer.

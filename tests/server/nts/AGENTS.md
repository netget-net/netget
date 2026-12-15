# NTS server tests

- `support.rs` starts the server in-process with a certificate for `localhost` and
  `127.0.0.1` (rcgen), collects its status log, and is a hand-driven NTS client: KE over
  rustls (TLS 1.3, ALPN `ntske/1`) with the exporter keys, and NTP requests built field by
  field (unique id, cookie, placeholders, unknown padding fields, authenticator). It uses the
  server's own codec, so it checks behaviour, not interoperability.
- `wire_test.rs`: the RFC 5297 A.1 AES-SIV vector (and a forgery refused); KE records,
  cookies, the port record and an authenticated reply with fresh cookies (one plus one per
  placeholder); the NTS NAK for a foreign cookie; a bad authenticator answered with nothing,
  with the unmodified request from the same socket as the control; KE refusals (handler,
  unknown critical record, no protocol in common); model failure as Error 2 and an
  authenticated `INIT`; and both sides of every bound — the KE request size (1024 answered,
  1025 closed), the handshake timeout (an idle socket closed after about 1 s, a client within
  it served, 0 and 301 refused at startup), the same deadline after a completed TLS
  handshake (a client that sends no request is closed after about 1 s), the KE connection cap
  (64 admitted with a connection row each, the 65th closed and logged, one released and a full
  KE completes), the datagram size (1500 answered, larger dropped),
  extension fields (16 read, 17 refused), cookies capped at 8, and pending requests (64 parked
  by a `manual` handler, the 65th answered `RATE`).
- `e2e_test.rs` runs the binary with a mocked model: `open_server`, `nts_ke_request`,
  `nts_ntp_request`. 3 model calls.
- `real_client_test.rs` runs `chronyd -Q` (chrony 4.x, GnuTLS) against the server with the
  test certificate as `ntstrustedcerts`: it must print "System clock wrong by", one KE must be
  seen with AEAD 15 offered, and authenticated requests answered. The control refuses KE and
  chrony must measure nothing. Fails when chronyd is absent (`brew install chrony`,
  `apt-get install chrony`); `find_binary` also looks in Homebrew's `sbin`.

The model is unreachable in the in-process tests (`http://127.0.0.1:1`), so an event no
handler answers takes the fail-closed path.

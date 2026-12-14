# NTS client (Network Time Security, RFC 8915)

Key establishment over TLS 1.3, then NTS-authenticated NTPv4 queries, on the server module's
codec (`server::nts::codec`), driven through `client::exchange_loop`.

## Key establishment (`connect` and `nts_rekey`)

TLS 1.3 only, ALPN `ntske/1`, the server verified against `ca_cert_path` (default: the public
web roots) under `server_name` (default: the host of `remote_addr`). The request offers NTPv4
and AEAD_AES_SIV_CMAC_256; the answer must select both and carry at least one cookie (at most
8 are kept). An Error record, a missing selection or no cookies fails the connect (or the
rekey, as a refusal). The NTPv4 Server and Port records are followed, so the NTP requests go
where the KE server says. Keys come from the TLS exporter.

## Queries (`nts_query`)

Each spends one cookie and asks for the rest to be refilled with placeholders. The reply must
be mode 4, echo the transmit timestamp and the unique identifier, and its authenticator must
verify under the S2C key; anything else is ignored as not the answer. The `nts_time` event
reports `result` (`time`, `kiss_o_death`, `nts_nak`, `no_answer`, `no_cookies`), stratum,
reference id, server time, offset and delay (RFC 5905's four-timestamp formulas), and the
cookies held. An unauthenticated KoD `NTSN` with the right unique identifier is an NTS NAK:
the cookies are dropped and the handler is expected to `nts_rekey`. Requests are retried 3
times, 2 s each.

No clock is adjusted; the offset is reported to the handler.

## Maturity

Beta: chronyd (`-U -x`, unprivileged, no clock control) is the NTS server in
`tests/client/nts/real_server_test.rs`, failing when absent; `chronyc serverstats` on its
command socket shows the key establishment and the authenticated NTP request from the
server's side, and the control (handler answers nothing) shows no NTP request. The NAK, the
rekey and a refused KE are driven against NetGet's server (`session_test.rs`), which is not
evidence.

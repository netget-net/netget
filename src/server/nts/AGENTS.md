# NTS server (Network Time Security, RFC 8915)

NTS-KE over TLS 1.3 on TCP 4460, and the NTS-protected NTPv4 it hands clients to, on a UDP
port of its own. `codec.rs` is the wire (KE records, the TLS exporter contexts, NTP extension
fields, cookies and AEAD_AES_SIV_CMAC_256 per RFC 5297 over the `lorawan` module's AES-CMAC;
shared with the client), `mod.rs` the two loops, `actions.rs` the handler vocabulary.

## Reusing the ntp server

The 48-byte NTP header of a time reply is built by the `ntp` protocol itself:
`NtpProtocol::for_request(origin, 4).execute_action(send_ntp_time_response)`, and the
Kiss-o'-Death packets by `ntp::actions::build_kod_packet`. The NTS event offers `ntp`'s own
`send_ntp_time_response` and `ignore_request` action definitions (made `pub` for this). No
shared code knows about NTS: the reuse is one protocol calling another's public functions.

## What Rust owns

- **NTS-KE**: TLS 1.3 only, ALPN `ntske/1` required, records read up to End of Message.
  Unknown critical records are Error 0; Error/Warning/New Cookie records from a client and a
  missing or non-critical Next Protocol record are Error 1 (bad request). No protocol in common
  is an empty Next Protocol record and no AEAD in common an empty AEAD record (RFC 8915
  §4.1.2, §4.1.5), without asking.
- **Keys**: C2S and S2C from the TLS exporter (`EXPORTER-network-time-security`, context
  protocol 0, AEAD 15, direction). **Cookies**: the two keys sealed with AES-SIV under a key
  made when the server starts (key id, 16-byte nonce, 104 bytes in all). They do not survive a
  restart: an old cookie gets an NTS NAK and the client runs KE again.
- **Negotiation records**: NTPv4 Port Negotiation whenever the NTP port is not 123, and the
  handler's NTPv4 Server / Port choices.
- **NTP**: requests must be NTPv4 mode 3 with a unique identifier (≥ 32 bytes), one cookie and
  an authenticator as the last field. A cookie this server cannot open gets an unauthenticated
  NTS NAK (KoD `NTSN` with the unique identifier); an authenticator that does not verify gets
  nothing (RFC 8915 §5.7). A reply echoes the unique identifier and carries one fresh cookie
  plus one per placeholder (inside the authenticator, so encrypted), at most 8.
- Unauthenticated NTP is not served on this port (`decision=fail_closed_not_nts`); use `ntp`.

## What the handler decides

| Event | Raised by | Answers |
|---|---|---|
| `nts_ke_request` | a completed TLS handshake and KE request | `nts_ke_accept {cookies, ntp_server, ntp_port}`, `nts_ke_reject {error}` |
| `nts_ntp_request` | an authenticated NTP request | `send_ntp_time_response` (ntp's), `nts_nak`, `ignore_request` (ntp's) |

## Failure modes and bounds

- KE: model failure (or an answer that is neither action) is Error 2, internal server error;
  `nts_ke_reject` is Error 1 or 2 as asked.
- NTP: model failure is an authenticated KoD — `RATE` when overloaded, `INIT` otherwise — so the
  client can tell it came from this server; `ignore_request` sends nothing
  (`decision=model_reject`).
- `MAX_KE_REQUEST` (1024 bytes): a longer request is closed without an answer.
  `handshake_timeout_secs` (default 10, 1-300) is one deadline that the TLS handshake and
  every read of the request race (`timeout_at`), so a client that finishes TLS and goes
  quiet is closed too. `MAX_CONNECTIONS` (64) KE connections at once through
  `accept_bounded`; one more is closed without a word (`CONNECTION_CAP_REFUSAL` is empty: the
  peer is waiting to start TLS) and logged `decision=fail_closed_connection_cap`.
- NTS-KE registers no peer handle: it declares `request_only` (one request, one answer, the
  server never speaks first). The NTP header comes from `NtpProtocol::time_response_header`,
  so this directory never handles a raw-output action.
- `MAX_NTP_DATAGRAM` (1500): a larger datagram is dropped (`decision=fail_closed_oversized`).
  `MAX_EXTENSION_FIELDS` (16) per packet. `MAX_PENDING_REQUESTS` (64) waiting on the handler;
  one more gets an authenticated KoD `RATE`.
- No decoder recurses. Connection rows exist for KE sessions only (TCP); NTP datagrams create
  none, which is why NTS is a `connectionless_audit_test` exception.

## Limits worth knowing

- NTPv4 and AEAD_AES_SIV_CMAC_256 only. No key rotation, no Warning records, no symmetric
  (server-to-server) mode. The time is the system clock at whole-second precision, as `ntp`'s
  `send_ntp_time_response` builds it.
- Without `cert_path`/`key_path` the server uses a fresh self-signed certificate for
  `localhost`, which a real client will not trust; give it a certificate the clients trust.

## Maturity

Beta: chrony's `chronyd -Q` (GnuTLS and chrony's own NTS code) establishes keys, follows the
port negotiation, completes authenticated exchanges and reports an offset in
`tests/server/nts/real_client_test.rs`, failing when absent; the control (KE refused) leaves it
with no measurement. Not Stable: one third-party client, no pcap oracle, no fuzz target.

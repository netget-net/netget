# OCSP client — Experimental

Asks the responder at `scheme://remote_addr` + `path` about certificates of one issuer
(`issuer_cert_path`, a PEM certificate). Nothing is sent at connect: `ocsp_connected` only
says the client is ready.

`ocsp_query` (`serials` as hex strings and/or `cert_path`, `nonce` default true, `method` POST
or GET, `hash_algorithm` sha1 or sha256) builds an unsigned OCSPRequest with RustCrypto's
`x509-ocsp`, computing the issuer name and key hashes from the issuer certificate; without
`issuer_cert_path` the action must carry `issuer_name_hash` and `issuer_key_hash`. Every query
that was sent ends in one `ocsp_response`:

- `response_status`: the responder's (`successful`, `try_later`, `unauthorized`, …) or
  `no_response` with `error` when it could not be reached, answered another HTTP status, sent
  more than `MAX_RESPONSE` (64 KiB) or something that does not decode.
- `responses`: per certificate `serial`, `status`, `revocation_time`, `revocation_reason`,
  `this_update`, `next_update`, `current` (now, within five minutes, is inside the window) and
  `asked` (the CertID is one this query sent).
- `signature`: `valid` when the response is signed by the issuer's key or by a certificate in
  the response that the issuer issued and that carries the OCSPSigning extended key usage
  (`signed_by` says which); `untrusted` otherwise; `unverified` without an issuer certificate.
  The signature is checked over the response's bytes as sent (`pki::first_element`), with ring.
- `nonce`: `matched`, `missing`, `mismatch` or `not_sent`.

A query that cannot be built (a bad serial, no hashes) is rejected to whoever injected it and
sends nothing. The model's follow-up queries are bounded: after `MAX_FOLLOWUPS` (4) chained
from one event its further actions are dropped with a WARN, `disconnect` excepted.

Not checked: the responder certificate's own validity period and revocation
(id-pkix-ocsp-nocheck is not read). Requests are never signed.

HTTP client: one per session (`pki::http_client`, which applies the process's endpoint
short-circuits), built at connect because `ca_file`'s trust anchors are its own; requests never
build another. See `pki::http_client_builder` for when a PKI client may build one.

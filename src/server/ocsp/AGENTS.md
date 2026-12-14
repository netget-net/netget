# OCSP responder — Experimental

RFC 6960 over hyper HTTP/1.1, plain HTTP only. `POST /` carries the DER OCSPRequest; `GET
/<base64 of the request, URL-encoded>` is the cacheable form (RFC 6960 A.1). The types are
RustCrypto's `x509-ocsp` over `der`; signing, digests and the handler-facing conversions are in
`src/utils/pki.rs`.

Rust owns:
- Decoding and bounds: a request of at most `MAX_REQUEST_BYTES` (16 KiB; a larger POST body is
  HTTP 413), 1 to `MAX_CERTS_PER_REQUEST` (32) certificates, issuer hashes of 1 to 64 octets,
  one nonce of 1 to `MAX_NONCE_BYTES` (128, RFC 9654). Anything else is an unsigned
  `malformedRequest` and raises no event.
- The response: one SingleResponse per certificate asked about, in request order, each echoing
  the request's CertID whole; `producedAt` now; `thisUpdate` now and `nextUpdate`
  `next_update_secs` later unless the handler names them; the responder identified by the SHA-1
  of its key; the nonce extension echoed byte for byte (a bare nonce, as clients older than
  RFC 8954 send it, included); the certificate chain attached; the signature.
- The responder identity: `cert_path` / `key_path` (the CA itself, or a certificate the CA
  issued with the OCSPSigning extended key usage, then any chain; the key unencrypted PKCS#8,
  ECDSA P-256 or P-384, Ed25519 or RSA), or a self-signed P-256 certificate generated at
  startup, served at `GET /responder.pem` so a client can be told to trust it
  (`openssl ocsp -VAfile`).

The handler answers `ocsp_request` (`method`, `certificates` with `serial`, `hash_algorithm`,
`issuer_name_hash`, `issuer_key_hash`, `nonce_present`, `signed`, `requestor_name`) with
`send_ocsp_response` (`responses` per serial: `good`, `revoked` with `revocation_time` and
`revocation_reason`, or `unknown`; `default_status` for the rest; `this_update`, `next_update`)
or `ocsp_refuse` (`try_later`, `internal_error`, `unauthorized`, `sig_required`,
`malformed_request`).

Failing closed: a certificate the handler neither lists nor covers with `default_status` is
`unknown`. An answer naming a serial that was not asked about, a model that answers nothing and
a handler error are an unsigned `internalError`; a model backend that is overloaded is
`tryLater`. Nothing but the handler's own answer produces `good`. The log line carries
`decision=` (`model_answer good=… revoked=… unknown=…`, `model_reject`, `model_silent`,
`fail_closed_llm_error`, `fail_closed_invalid_reply`, `malformed_request`,
`fail_closed_oversize`).

Nesting: `der` decodes into the request's own types and goes no deeper than they do; an
unknown extension stays an OCTET STRING and the hash algorithm's parameters stay an opaque
`ANY`. There is no depth counter because there is no recursion to bound, and
`tests/server/ocsp/bounds_test.rs` sends 3 000 nested SEQUENCEs both as the message and inside
that `ANY`.

Not implemented: HTTPS, verifying a signed request (`signed` reports its presence), response
caching headers, pre-produced responses, CRL references, archive cutoff and other single
extensions, more than one responder identity per server.

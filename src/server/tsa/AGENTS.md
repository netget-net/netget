# Time-stamping authority (RFC 3161) — Experimental

RFC 3161 over hyper HTTP/1.1 (§3.4), plain HTTP only: `POST` a DER TimeStampReq
(`application/timestamp-query`), get a DER TimeStampResp (`application/timestamp-reply`). The
socket transport on 318/tcp (§3.3) is not spoken. `token.rs` holds the RFC 3161 structures as
`der` types and builds the token; signing and digests are in `src/utils/pki.rs`.

Rust owns:
- Decoding and what is refused without asking: a request of at most `MAX_REQUEST_BYTES`
  (16 KiB; a larger body is HTTP 413); version 1; a digest algorithm it knows (SHA-1, SHA-256,
  SHA-384, SHA-512, else `badAlg`) with a digest of exactly that algorithm's length; a nonce of
  at most `MAX_NONCE_BYTES` (64) octets; no extensions (any is `unacceptedExtension`,
  RFC 3161 §2.4.1). Everything else malformed is `badDataFormat`. These raise no event.
- The token: a TSTInfo over the request's MessageImprint, echoing its nonce, with the policy
  (the handler's, else the request's, else `default_policy`), the serial number (the handler's,
  else 8 random octets), genTime in whole seconds (the handler's, else now) and
  `accuracy_secs`; wrapped in CMS SignedData version 3 (the `cms` crate) with one SignerInfo
  carrying contentType, messageDigest, signingTime and the ESS signingCertificateV2 attribute
  (SHA-256 of the TSA certificate, as RFC 5816 requires and OpenSSL checks), signed over the
  attributes as a DER SET. The certificate chain is attached exactly when the request's
  `certReq` asks.
- The TSA identity: `cert_path` / `key_path` (the signing certificate first, then any chain;
  key as unencrypted PKCS#8), or a self-signed P-256 certificate generated at startup whose
  only extended key usage is timeStamping, marked critical (rcgen writes that extension
  non-critical, so it is added through `pki::critical_extended_key_usage`), served at
  `GET /tsa.pem`. A `cert_path` certificate without the usage starts with a WARN.

The handler answers `tsa_request` (`hash_algorithm`, `digest` as hex, `policy`,
`nonce_present`, `cert_req`) with `tsa_grant` (optional `time`, `serial`, `policy`) or
`tsa_reject` (`failure`: a PKIFailureInfo name; optional `text`).

Failing closed: a model error, a model that answers nothing and an unusable answer are all
status `rejection` with `systemFailure` and no token; the text is `WireFailure`'s category or
a fixed sentence, never the error. The log line carries `decision=` (`model_answer granted
serial=… time=…`, `model_reject failure=…`, `model_silent`, `fail_closed_llm_error`,
`fail_closed_invalid_reply`, `malformed_request`, `fail_closed_oversize`).

Nesting: `der` decodes into the request's own types; the hash algorithm's parameters stay an
opaque `ANY` and are echoed in the token as they came. There is no recursion to bound, and
`tests/server/tsa/bounds_test.rs` sends 3 000 nested SEQUENCEs both ways.

Not implemented: HTTPS, the socket transport, request or TSTInfo extensions, the `tsa` name
and `ordering` fields, sub-second times, `granted_with_mods` and `waiting`. Serial numbers
are random unless the handler supplies them; uniqueness across restarts is not tracked,
because a protocol keeps no state.

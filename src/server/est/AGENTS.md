# EST server (RFC 7030) — Experimental

hyper HTTP/1.1 over rustls, HTTPS only. Routes under `/.well-known/est/`, with an optional CA
label segment (`/.well-known/est/<label>/<operation>`, 1 to 64 of `[A-Za-z0-9_-]`, reported
to the handler and otherwise ignored):

- `GET cacerts` — the CA certificate and any chain above it as a base64 PKCS#7 certs-only
  SignedData (`cms` crate), `Content-Transfer-Encoding: base64`.
- `GET csrattrs` — `csr_attributes` (dotted OIDs) as a base64 `SEQUENCE OF OBJECT IDENTIFIER`,
  or 204 when there are none.
- `POST simpleenroll` / `simplereenroll` — `application/pkcs10`, base64 with any whitespace;
  the issued certificate as base64 PKCS#7 certs-only.
- Anything else under the prefix is 404 (`fullcmc`, `serverkeygen` are not implemented), a
  wrong method 405.

Rust owns:
- TLS: the CA issues the server's certificate for `localhost`, `127.0.0.1` and `::1` at
  startup unless `tls_cert_path`/`tls_key_path` name one, so a client whose explicit trust
  anchor is the CA trusts the server. Client certificates are optional; those that verify
  against the CA or `client_ca_path` are kept for the request.
- The request (`csr.rs`): at most `MAX_BODY_BYTES` (64 KiB, else 413) of base64 and
  `MAX_CSR_BYTES` (16 KiB) of DER; `application/pkcs10` (else 415); decoded with RustCrypto's
  typed `x509-cert`, its signature verified with ring over the request info as sent; only the
  extensionRequest and challengePassword attributes (any other is refused naming its OID);
  DNS, IP, email and URI subject alternative names, at most 100; P-256, P-384, RSA or Ed25519
  keys. A refusal is a 400 naming what was wrong, and raises no event.
- Basic credentials are parsed (at most 256 characters each, no control characters, else
  400) and shown to the handler; Rust never judges them.
- simplereenroll (RFC 7030 4.2.2): the TLS client certificate must be one this CA issued
  (else 403) and the request must name exactly its subject and subject alternative names
  (else 400), before the handler is asked.
- Issuance (`ca.rs`, rcgen): the request's subject attribute by attribute and its names, a
  random 16-octet serial, `validity_days` (the handler's or the server's), digitalSignature,
  keyEncipherment, clientAuth and serverAuth, the authority key identifier. Other requested
  extensions are reported, not copied.

The handler answers `est_enroll` (`operation`, `label`, `subject`, `sans`, `key_type`,
`other_extensions`, `challenge_password`, `auth`, `username`, `password`,
`client_certificate`) with `est_issue` (`validity_days`), `est_reject` (`reason`:
`bad_request` 400, `unauthorized` 401 with `WWW-Authenticate: Basic realm="EST"`, `forbidden`
403; `text`) or `est_retry` (202 with `Retry-After`).

Failing closed: a model error is 500, or 503 with `Retry-After: 30` when the backend is
overloaded, with `WireFailure`'s category as text; a model that answers nothing or an unusable
answer is 500. Nothing but `est_issue` produces a certificate. The log line carries `decision=`
(`model_answer issued serial=…`, `model_reject`, `model_defer`, `model_silent`,
`fail_closed_llm_error`, `fail_closed_invalid_reply`, `fail_closed_unauthenticated`,
`malformed_request`, `fail_closed_oversize`).

Nesting: the request is decoded into `x509-cert`'s types; attribute values stay opaque `ANY`
until their OID is one of the two understood, and both of those decode into flat types. There
is no recursion to bound; `tests/server/est/protocol_test.rs` sends 3 000 nested SEQUENCEs as
the request and inside an attribute.

Not implemented: fullcmc, serverkeygen, TLS channel binding (`tls-unique` in the CSR), CA
labels that select different CAs, more than one CA level, plain-HTTP operation.

# EST server tests

In-process servers through `ServerForm`; `policy.rs` starts one whose CA is the throwaway CA
from `tests/helpers/pki.rs` (so the server's own TLS certificate is trusted by anything that
trusts `ca.pem`) under a script policy: reenrollment issued for 30 days; enrollment needs
`device` / `s3cret`; names under `.hold.test` deferred 7 seconds; only `.devices.test` names
issued.

Peers: globalsign/est's `estclient` 1.0.6, which `python3 tests/server/est/install_peers.py
ROOT` builds with `go install` (needs Go and a C compiler) and names in `NETGET_EST_CLIENT`
(the same script installs `estserver` for `tests/client/est`); OpenSSL and curl. Each test fails, never skips, without its peer.

- `real_client_test.rs` — estclient: cacerts read back equal to the CA, csrattrs, enroll with
  its own CSR and Basic credentials (verified by `openssl verify`, subject and SAN shown by
  `openssl x509`), the policy's 401, 403 and 202 texts, reenroll presenting the issued
  certificate. RFC 7030's curl and openssl recipe: `openssl req` → base64 → `curl` →
  `openssl pkcs7 -print_certs` → `openssl verify`, and a 202 with `Retry-After: 7`.
- `protocol_test.rs` — a raw rustls client (`wire.rs`): cacerts with and without a label,
  csrattrs, issuance details, 401/202/403, reenrollment and its two Rust-side refusals, a bad
  signature, an unknown attribute, a 3 000-level nesting bomb as the request and inside an
  attribute, `MAX_BODY_BYTES` from both sides, 415, 404, 405; an unreachable model and a
  handler with no action never issue.
- `e2e_test.rs` — a mocked model (three calls): issue with its validity, defer, refuse.

Not exercised: RSA and Ed25519 request keys, `client_ca_path`, `tls_cert_path`, the connection
cap and the TLS handshake timeout.

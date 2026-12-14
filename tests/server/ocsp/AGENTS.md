# OCSP responder tests

In-process servers through `ServerForm` (`tests/helpers/pki.rs`: forms, a throwaway rcgen CA
with leaf and responder certificates, peer runner, access-log waits).

Peers, all already on a developer machine and installed by the `pki-pairs` job in
`.github/workflows/protocol-pairs.yml`: OpenSSL's `openssl` (`brew install openssl` /
`apt install openssl`), GnuTLS's `ocsptool` (`brew install gnutls` / `apt install gnutls-bin`)
and python3 with pyca/cryptography (`pip install cryptography`). Each test fails, never skips,
without its peer.

- `real_client_test.rs` — `openssl ocsp` verifies good, revoked (time and reason) and unknown
  against the CA through a delegated responder certificate, one and three certificates per
  request, the nonce echoed, and accepts the generated self-signed responder only with
  `-VAfile`; `ocsptool --ask` verifies a revocation with its 23-octet nonce;
  `ocsp_get.py` (pyca/cryptography) asks over GET with a SHA-256 CertID, verifies the signature
  and the responder's OCSPSigning usage itself and reads the times. A script handler decides.
- `e2e_test.rs` — a mocked model (five calls): its good, revoked, partial, refused and stray
  answers on the wire, decoded with `x509-ocsp`; an unreachable model and a handler with no
  action are `internalError`, never `good`.
- `bounds_test.rs` — `MAX_REQUEST_BYTES`, `MAX_CERTS_PER_REQUEST` and `MAX_NONCE_BYTES` from
  both sides, a bare nonce, 3 000 nested SEQUENCEs as the message and inside an `ANY`, GET,
  `/responder.pem` and 405.
- `wire.rs` — the raw client those two use.

Not exercised: `tryLater` (needs an overloaded backend), RSA and Ed25519 responder keys, the
connection cap and the header read timeout.

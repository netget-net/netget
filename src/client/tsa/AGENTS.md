# Time-stamp client (RFC 3161) — Experimental

Requests time-stamp tokens from the authority at `scheme://remote_addr` + `path`. Nothing is
sent at connect: `tsa_connected` only says the client is ready. The RFC 3161 types are the
server's (`src/server/tsa/token.rs`).

`tsa_timestamp` takes exactly one of `digest` (hex), `text` (hashed here) or `file_path`
(hashed here in pieces, at most 256 MiB), with `hash_algorithm` (sha256 by default), `nonce`
and `cert_req` (both true by default) and an optional `policy`. Every request that was sent
ends in one `tsa_response`, and an injected request returns the same data to its caller
(`ClientSendOutcome::Probed`):

- `status`: the PKIStatus name, or `no_response` with `error` when the authority could not be
  reached, answered another HTTP status, sent more than `MAX_RESPONSE` (64 KiB) or something
  that does not decode; `failures` and `status_text` on a rejection.
- for a token: `time`, `serial`, `policy`, `hash_algorithm`, `accuracy_secs`, `certificates`,
  `imprint_matches` (the token is over the digest sent), `nonce` (`matched`, `missing`,
  `mismatch`, `not_sent`), `tsa` (the signer's subject), `token_pem` (the token itself, a CMS
  ContentInfo as PEM, at most `MAX_TOKEN_PEM` = 32 KiB; `token_omitted` instead for a larger
  one; nothing is written to disk) and `signature`:
  - `valid` — the signature over the signed attributes verifies (ring), the messageDigest
    attribute is the digest of the TSTInfo, the content type is TSTInfo, and the signer is
    `trust_cert_path`'s certificate or one it issued, carrying the timeStamping usage;
  - `untrusted` — all of that except the trust: no `trust_cert_path`, a signer it did not
    issue, a signer without the usage, or a token without certificates when the trusted
    certificate is a CA;
  - `invalid` — the signature, digest or content type does not hold.

The signed attributes are verified re-encoded as a DER SET, which reproduces what a DER
encoder (OpenSSL's included) signed. An RSA signer that names plain `rsaEncryption` is checked
with the SignerInfo's digest algorithm.

The model's follow-ups are bounded: after `MAX_FOLLOWUPS` (4) chained from one event its
further actions are dropped with a WARN, `disconnect` excepted.

Experimental because of its evidence, not its code: the peer in `tests/client/tsa` is
OpenSSL's TSA behind a test-written HTTP shim. Not checked: chains longer than one issuer,
validity periods, revocation, the ESS signing-certificate attribute.

HTTP client: one per session (`pki::http_client`, which applies the process's endpoint
short-circuits), built at connect because `ca_file`'s trust anchors are its own; requests never
build another. See `pki::http_client_builder` for when a PKI client may build one.

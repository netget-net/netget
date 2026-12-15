# SCEP server (RFC 8894) — Beta

hyper HTTP/1.1, plain HTTP (SCEP protects its messages with CMS, not TLS), any path. The
operation is the `operation` query parameter:

- `GetCACaps` — `CAPABILITIES` one per line: POSTPKIOperation, Renewal, SHA-1, SHA-256,
  SHA-512, AES, DES3, SCEPStandard.
- `GetCACert` — the CA certificate as `application/x-x509-ca-cert` DER (a lone CA, so no
  certs-only bundle).
- `PKIOperation` — POST (`Limited` at `message::MAX_MESSAGE_BYTES`, else 413) or GET with the
  message in `message=` (at most `MAX_GET_MESSAGE_CHARS` = 64 512 characters of base64
  before decoding, else 413: a URI is at most 65 534 bytes, so the base64 of a full
  `MAX_MESSAGE_BYTES` message could never arrive by GET, and percent-escaped `+`, `/` and `=`
  can still push a shorter one past the URI limit). Standard base64 first, then URL-safe, because micromdm's `scepclient` writes the
  URL-safe alphabet; a `+` read back as a space is restored. Any Content-Type is accepted:
  sscep sends `application/x-pki-message`, micromdm `application/octet-stream`.
- `GetCRL`, `GetNextCACert` and anything else: a FAILURE CertRep (`badRequest`) or 400.

## What Rust owns (`message.rs`)

- **Bounds before every decode.** `screen` = the byte cap (64 KiB) plus `der_depth`, an
  iterative walk refusing more than `MAX_DEPTH` (32) nested constructed values. RustCrypto's
  `der` recurses per nesting level, so this is the stack-overflow guard. It runs on the
  pkiMessage, on the envelope (`read_envelope`), and again on the **decrypted** content
  before `Csr::parse` / `read_issuer_and_subject` / `read_issuer_and_serial`: the envelope is
  where a requester hides a bomb the outer screen never sees.
- **The SignedData is walked field by field** (`tlv`/`tlvs`) instead of decoded with
  `cms::SignedData`, because a requester's self-signed certificate routinely breaks RFC 5280:
  **sscep's carries a 32-octet serial** (the ASCII of its transaction ID). RustCrypto's
  `Rfc5280` profile refuses serials over 20 octets, so the requester's certificates decode as
  `PeerCertificate` (`x509-cert`'s `Raw` profile, the `hazmat` feature). The signature is
  checked over the signed attributes **as sent** (`[0]` rewritten to SET), not re-encoded.
- `verify`: the messageDigest and contentType attributes, then the signature with the
  signer's key. MD5 (digest or md5WithRSA) is `badAlg`; any mismatch `badMessageCheck`.
- The envelope: RSA PKCS#1 v1.5 key transport only (OAEP is `badAlg`); AES-128/192/256-CBC
  and DES-EDE3-CBC. **Single DES is `badAlg` unless `allow_single_des`** — micromdm's
  `scepclient` (smallstep `pkcs7`'s default) only speaks single DES. A wrong key is replaced
  by a random one so key transport and content failures are the same `badMessageCheck`.
- The reply is encrypted with **the request's cipher** to the signer's certificate, the
  recipient named with the serial bytes as sent (`Recipient::of_peer`; OpenSSL's
  `PKCS7_decrypt` matches on them), signed by the CA (SHA-256), echoing the transactionID and
  the senderNonce as recipientNonce.
- RenewalReq must be signed with a certificate this CA issued (`fail_closed_unauthenticated`);
  a requester whose key is not RSA is `badAlg` (no reply could be encrypted to it).
- Issuance reuses EST's `Ca` and `Csr` (`src/server/est/`): RSA CA from `ca_cert_path` +
  `ca_key_path` (PKCS#1 or PKCS#8) or generated (`CA_KEY_BITS`), keyEncipherment set.

## The handler

`scep_enroll` (PKCSReq, RenewalReq, CertPoll: subject, sans, key type, challenge password,
signer facts, cipher, digest) is answered by `scep_issue` (`validity_days` ≤ 825),
`scep_reject` (`fail_info`, `text`) or `scep_pending`. `scep_get_cert` (issuer, serial,
`issuer_is_this_ca`) by `scep_send_certificate` (`cert_path`, a PEM the CA issued) or
`scep_reject`. Exactly one answer; anything else is a FAILURE CertRep, never a certificate:
`model_silent`, `fail_closed_invalid_reply`, `fail_closed_llm_error` (the failInfoText is
`WireFailure`'s category, the error goes to DEBUG). `decision=` tags on every outcome.

## Pending table (the only state)

A PENDING answer is remembered in memory, keyed by transactionID, holding the request DER and
the signer's SPKI: at most `max_pending` (default 64, ≤ 1024; a full table answers FAILURE
`fail_closed_pending_full`) for `pending_ttl_secs` from the first PENDING (default 86400,
≤ 604800; a poll does not extend it). A CertPoll must be signed with the same key
(`fail_closed_unauthenticated`); an unknown or expired one is `badCertId`
(`unknown_transaction`). Issue or reject removes the entry. Nothing survives a restart.

## Maturity

Beta for every verb above, on suites that fail without their peers: sscep 0.10.0 (C, OpenSSL) drives GetCACaps, GetCACert, PKCSReq
(AES-256 and 3DES), CertPoll and GetCert; micromdm/scep 2.3.0 `scepclient` (Go, smallstep
`pkcs7`) drives GetCACaps, GetCACert, PKCSReq and RenewalReq, issued certificates checked with
`openssl verify`. Neither shares NetGet's RustCrypto codec. Not Stable: no pcap oracle over
its traffic, and the connection cap and the header and body timeouts have no test (the fuzz
target `fuzz/fuzz_targets/scep_message.rs` exists, with depth bombs, and has run clean).
GetCRL and GetNextCACert are not implemented.

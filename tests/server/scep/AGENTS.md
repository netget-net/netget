# SCEP server tests

In-process servers through `ServerForm`. `policy.rs` starts one with an RSA CA generated at
startup under a script policy (no model calls): enrollment needs the challenge password
`s3cret`; subjects containing `hold` are left pending; only `.devices.test` names are issued;
RenewalReq is issued for 30 days and a polled request for 7; GetCert answers with
`<dir>/issued/<serial>.pem` when the test put the certificate there, else `badCertId`.

Peers: `python3 tests/server/scep/install_peers.py ROOT` builds certnanny sscep 0.10.0
(tarball pinned by SHA-256; CMake, a C compiler, OpenSSL headers) and micromdm/scep 2.3.0's
`scepclient` and `scepserver` (`go install`, Go checksum database; Go ≥ 1.21) and prints
`NETGET_SSCEP`, `NETGET_SCEPCLIENT` and `NETGET_SCEPSERVER` (the last is for
`tests/client/scep`). `openssl` must be on PATH. Every real-peer test fails, never skips.

- `real_client_test.rs` — sscep: getcaps, getca (equal to the server's CA), enroll with an
  OpenSSL CSR in AES-256 and Triple-DES (verified by `openssl verify`), a wrong password (exit
  72, badRequest), a held request polled (`-t 1 -T 20 -n 5`: "requesting certificate (#1)",
  7-day certificate), getcert by decimal serial and an unknown serial (exit 74, badCertId).
  scepclient: badAlg while it encrypts with single DES; under `allow_single_des` a wrong
  challenge refused, enrollment verified by `openssl verify`, RenewalReq signed with the
  issued certificate giving a 30-day certificate. Both check the events the server raised.
- `protocol_test.rs` — a requester built on NetGet's own message code (`wire.rs`): see the
  table at its top. Every bound from both sides: `MAX_MESSAGE_BYTES` and + 1 (POST and GET),
  depth `MAX_DEPTH` (issued) and + 1 (400), a 3 000-level bomb as the message and inside the
  envelope; the pending cap, key binding and TTL (one 2.5 s wait: the TTL under test); a CA
  loaded from files with a PKCS#1 key; an unreachable model and a handler with no action
  never issue.
- `e2e_test.rs` — a mocked model (three calls): issue, reject, pending, and the event fields.

Lessons:
- sscep's self-signed signer certificate has a **32-octet serial**. Anything that decodes the
  requester's certificate with RustCrypto's RFC 5280 profile fails with "malformed ASN.1 DER
  value for INTEGER": the server reads it as `message::PeerCertificate`.
- micromdm's `scepclient` only encrypts with single DES, POSTs `application/octet-stream`,
  writes GET messages in URL-safe base64 and sends RenewalReq whenever its `-certificate`
  file exists. It sleeps 30 s on PENDING, so its tests never leave a request pending. It also
  keeps its PKCS#10 in `csr.pem` beside the key and sends that file again on the next run, so a
  retry after a refused challenge carries the old challenge unless the test removes it.
- sscep's exit code is its failInfo: 70 badAlg, 71 badMessageCheck, 72 badRequest, 73
  badTime, 74 badCertId. `getcert -s` reads decimal unless the string has a–f.

Not exercised: GetCRL and GetNextCACert (unimplemented, refused), the connection cap, the
header and body timeouts.

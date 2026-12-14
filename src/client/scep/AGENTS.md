# SCEP client (RFC 8894) — Experimental

reqwest over HTTP to `<scheme>://<remote><path>` (`path` default `/cgi-bin/pkiclient.exe`;
micromdm's `scepserver` serves `/scep`). Refuses to start without a remote address. The
pkiMessages are built and read with the server's code (`crate::server::scep::message`), so
the bounds there (byte cap, iterative depth screen before every decode, including the
decrypted envelope) hold here too.

Actions: `scep_get_ca_caps`, `scep_get_ca_cert`, `scep_enroll` (`subject`, `dns_names`,
`challenge_password`, `key_path` or a generated 2048-bit key, `renew_cert_path` for a
RenewalReq, `cipher`, `key_out_path`/`cert_out_path` — never overwritten, the key 0600),
`scep_poll` (a transactionID the server left pending; at most `MAX_PENDING` = 16 remembered,
with the key and subject the poll must reuse), `scep_get_cert` (`serial`, hex; the issuer is the
CA), `disconnect`. The `challenge_password` startup parameter is the secret: named so
`utils::redact` masks it, it goes only into the PKCS#10 and never into an event or log line.

Trust: `ca_cert_path` pins the CA (`ca_file` is only for an https server's TLS); otherwise
the GetCACert answer is used and reported with `ca_trusted: false`. A CertRep's signature is reported as `valid` (verifies
with a CA certificate, or with a carried certificate a CA certificate issued), `untrusted`
(verifies only with a certificate it carries itself) or `invalid`; its transactionID and
recipientNonce are checked against the request. Replies in single DES are read (scepserver
answers in DES); the client itself sends AES-256 unless told `cipher`.

Every answer raises `scep_response` (status, failInfo, failInfoText, certificate summary and
PEM). The model's follow-up actions are performed up to `MAX_FOLLOWUPS` (4) per event; the
rest are dropped with a status line naming the limit. The command channel serves
`send_to_client`.

## Maturity

Experimental until `tests/client/scep` has run green; the evidence is written for Beta
on GetCACaps, GetCACert, PKCSReq and RenewalReq: micromdm/scep 2.3.0 `scepserver`
(Go, smallstep `pkcs7`) is the peer, and its depot is read to assert what was issued, renewed
and refused (`tests/client/scep/real_server_test.rs`). CertPoll and GetCert are tested only
against NetGet's own server (`own_server_test.rs`): scepserver implements neither, and no
other third-party SCEP server is installed by the suite. The model's answer is asserted from
scepserver's side (its depot holds the model's request), and emptying the loop over the
model's actions makes that test fail.

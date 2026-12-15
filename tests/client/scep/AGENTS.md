# SCEP client tests

The peer is micromdm/scep 2.3.0's `scepserver` (Go, smallstep `pkcs7`), built by
`python3 tests/server/scep/install_peers.py ROOT` and named in `NETGET_SCEPSERVER`; `openssl`
on PATH. `RealServer` runs `scepserver ca -init` into a temporary depot, then serves it at
`/scep` with a challenge password and `-allowrenew 0`. The tests fail, never skip, without it.

- `real_server_test.rs` — injected actions, each returning a `Probed` report: GetCACaps,
  GetCACert (trusted against the depot's CA), PKCSReq with the startup `challenge_password`
  (the depot holds the certificate the client reports; `openssl verify` accepts the event's
  PEM, and the `private_key_pem` returned to the caller is its key by `openssl pkey -pubout`),
  a wrong challenge (failure, badRequest), RenewalReq with `renew` for the certificate the
  session kept (a second depot entry, no key returned). The challenge password and the
  generated key appear in no access-log entry and no status line; the same search finds the
  key in the caller's report (the control). A mocked model enrolls on connect and disconnects on the answer (two calls; the depot
  shows `model-1`). A model that always asks again stops at `MAX_FOLLOWUPS`. The follow-up
  test opens with a different action than it repeats: the client restart check holds a
  repeat of the opening action.
- `own_server_test.rs` — against NetGet's own server, because scepserver implements neither
  CertPoll nor GetCert: pending (Triple-DES), the signature valid with the CA untrusted, a poll
  issued for 7 days with the generated key returned by the poll (not by the pending answer), a
  second poll refused, GetCert of a certificate written from the event's PEM, an unknown serial
  (badCertId). This is not maturity evidence. Also: a client with no target refuses to start.

scepserver's depot names files `<cn>.<decimal serial>.pem`; it checks the challenge on every
message type, RenewalReq included, and answers in single DES.

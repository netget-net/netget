# SCEP client tests

The peer is micromdm/scep 2.3.0's `scepserver` (Go, smallstep `pkcs7`), built by
`python3 tests/server/scep/install_peers.py ROOT` and named in `NETGET_SCEPSERVER`; `openssl`
on PATH. `RealServer` runs `scepserver ca -init` into a temporary depot, then serves it at
`/scep` with a challenge password and `-allowrenew 0`. The tests fail, never skip, without it.

- `real_server_test.rs` — injected actions: GetCACaps, GetCACert (trusted against the depot's
  CA), PKCSReq with the startup `challenge_password` (the depot holds the certificate the
  client reports; `openssl verify` accepts the file it wrote), a wrong challenge (failure,
  badRequest), RenewalReq signed with the issued certificate (a second depot entry), an
  existing `cert_out_path` refused; the secret appears in no access-log entry and no status
  line. A mocked model enrolls on connect and disconnects on the answer (two calls; the depot
  shows `model-1`). A model that always asks again stops at `MAX_FOLLOWUPS`. The follow-up
  test opens with a different action than it repeats: the client restart check holds a
  repeat of the opening action.
- `own_server_test.rs` — against NetGet's own server, because scepserver implements neither
  CertPoll nor GetCert: pending (Triple-DES), the signature valid with the CA untrusted, a poll
  issued for 7 days, a second poll refused, `cert_out_path`, GetCert and an unknown serial
  (badCertId). This is not maturity evidence. Also: a client with no target refuses to start.

scepserver's depot names files `<cn>.<decimal serial>.pem`; it checks the challenge on every
message type, RenewalReq included, and answers in single DES.

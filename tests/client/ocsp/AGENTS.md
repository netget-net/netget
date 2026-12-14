# OCSP client tests

`real_server_test.rs` starts OpenSSL's responder (`openssl ocsp -port … -index … -text`,
through `tests/helpers/real_server.rs`) over an index with serial 1000 valid and 1001 revoked
for key compromise, and drives NetGet's client at it. The test CA and its certificates come
from `tests/helpers/pki.rs`. Fails without `openssl`.

- Injected queries: three statuses in one response, POST and GET, SHA-1 and SHA-256 CertIDs, a
  certificate file; `signature` valid through a delegated responder, `nonce` matched; OpenSSL's
  own request dump shows the serials.
- A mocked model picks the serials from what OpenSSL answered (good for 1000, so 1001; revoked,
  so disconnect); OpenSSL's dump shows exactly those two requests in that order.
- The same statuses signed by the CA itself (`issuer`), by another CA's responder and by a
  certificate the CA issued without the OCSPSigning usage (both `untrusted`).
- A model that always asks again: `MAX_FOLLOWUPS` requests in OpenSSL's log, then the
  follow-up-limit WARN.

Two things about the peer: `openssl ocsp -port` takes no bind address, so it listens on every
interface of its ephemeral port; and a TCP connect that sends nothing makes it fail its next
request, so readiness is its log line only (`without_tcp_readiness`); and its `-text` dump of
each request goes to a block-buffered stdout, so each test starts it with `-nrequest` set to the
number of requests it sends and reads the dump once the responder has exited.

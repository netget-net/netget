# TSA tests

In-process servers through `ServerForm` (`tests/helpers/pki.rs`: forms, a throwaway rcgen CA
whose `Purpose::TimeStamping` certificate carries the critical timeStamping usage, the peer
runner and access-log waits).

Peers: OpenSSL's `openssl ts` (`brew install openssl` / `apt install openssl`) and sigstore's
rfc3161-client 1.0.9, which `python3 tests/server/tsa/install_peers.py ROOT` installs into a
virtual environment and names in `NETGET_TSA_PYTHON`. Both fail the test when absent.

- `real_client_test.rs` — `openssl ts -query` requests (SHA-256, SHA-512, with and without
  `-cert` and a nonce, a named policy, SHA-1) carried over HTTP by the test; `openssl ts
  -verify` accepts each token against its query and against the data, and refuses it for
  other data; `-reply -text` shows the handler's time, serial and policy, the accuracy, and a
  rejection's failure and text; the generated self-signed TSA certificate verifies as its own
  trust anchor. `tsp_client.py` (rfc3161-client) builds its own requests and verifies
  signature, chain, usage, digest and nonce, and refuses a wrong root. The two parse the
  protocol independently; rfc3161-client's CMS signature check is the OpenSSL bundled with its
  `cryptography` wheel.
- `e2e_test.rs` — a mocked model (three calls): a grant, a grant with chosen time, serial and
  policy, a rejection with text; an unreachable model and a handler with no action are
  `systemFailure` rejections without a token.
- `bounds_test.rs` — `MAX_REQUEST_BYTES` and `MAX_NONCE_BYTES` from both sides, digest length,
  an unknown algorithm, version 2, an extension, 3 000 nested SEQUENCEs as the message and
  inside an `ANY`, `/tsa.pem` and 405.
- `wire.rs` — the raw client those two use.

Not exercised: RSA and Ed25519 TSA keys, Java's `jarsigner -tsa`, the connection cap and the
header read timeout.

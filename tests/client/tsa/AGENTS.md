# TSA client tests

`openssl_tsa_test.rs` drives NetGet's client at OpenSSL's time-stamping authority.
`openssl_tsa.py` is the HTTP front: it hands each POST body to `openssl ts -reply` (with the
test CA's TSA certificate and OpenSSL's sample configuration, SHA-256 and stronger digests,
policies 1.2.3.4.1 and 1.2.3.4.5.6) and returns its output, printing OpenSSL's own reading of
each request (`openssl ts -query -text`). The time-stamping is OpenSSL's; the HTTP transport
is the test's, because OpenSSL ships no listener for its TSA. Needs `python3` and `openssl`;
fails without them.

- Injected requests: a grant (signature `valid` through the CA, nonce matched, policy,
  accuracy, two certificates) whose saved `response_path` file `openssl ts -verify` accepts
  against the same text; OpenSSL's rejections of SHA-1 (`bad_alg`, with its own status text)
  and of an unknown policy; a token without certificates judged `untrusted` against the CA and
  `valid` against the TSA's own certificate; another CA's trust `untrusted`; an existing
  `response_path` refused before anything is sent.
- A mocked model asks with SHA-1, is shown OpenSSL's rejection, asks again with SHA-512 and
  disconnects on the grant; OpenSSL's log shows those two requests in order.
- A model that always asks again: `MAX_FOLLOWUPS` requests in the log, then the
  follow-up-limit WARN.

# EST client tests

Peer: globalsign/est's `estserver` 1.0.6 (Go), which `python3 tests/server/est/install_peers.py
ROOT` builds with `go install` beside `estclient` and names in `NETGET_EST_SERVER`; OpenSSL. The
mock CA is the throwaway CA from `tests/helpers/pki.rs` (`mock_ca` in its JSON config), and its
TLS certificate is issued by the same CA, so `ca_file` is that CA. Each test fails, never skips,
without its peer.

The mock CA's own test hooks are the refusals: under the label `triggererrors` the subject
`CN=Trigger Error Forbidden` is answered 403 and `CN=Trigger Error Deferred` 202 with
`Retry-After: 600`; under `csrattrs`, /csrattrs answers RFC 7030 §4.5.2's example. estserver
accepts any Basic credentials (it checks them only for `/healthcheck`). Its log line per
request (`"URI": …, "Status": "200"`) is the server-side evidence.

- `real_server_test.rs` — injected actions, each returning a `Probed` report: cacerts (the
  event's PEM read back equal to the CA), csrattrs, enroll (the event's certificate PEM passes
  `openssl verify`, its serial is the reported one, and the `private_key_pem` returned to the
  caller is its key by `openssl pkey -pubout`), 403, 202, the 202 sent again with the key kept
  in the session (`key_source: deferred_request`, the same key returned), reenroll with the
  issued certificate as TLS client certificate (estserver refuses a renewal without one or with
  different names). The Basic password and both generated keys are in no access-log entry and
  no printed line; the same search finds the key in the caller's report (the control). A mocked model (two calls) enrolls and
  disconnects, shown by estserver's log; a model that always asks again stops at
  `MAX_FOLLOWUPS`.
- `bounds_test.rs` — a test-written TLS server answering a fixed body: `MAX_RESPONSE` from both
  sides, the depth screen at `MAX_DEPTH` and `MAX_DEPTH + 1` and a 3 000-level bomb, and a client
  without a server address.

Not exercised: `client_cert_path` at startup, `label` at startup, P-384 and `key_path` keys,
the 401 path (estserver never asks for credentials).

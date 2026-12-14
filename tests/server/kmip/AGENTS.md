# KMIP server tests

In-process servers through `ServerForm` (`fixture.rs`): the certificate is issued by the
throwaway CA in `tests/helpers/pki.rs` (`Ca::tls_pair`), which also issues `client.pem` /
`client.key` and is the server's `client_ca_path`. The stateless script `POLICY` in
`fixture.rs`: Create names a key `uid-<first name>` (`deny…` names are refused with Permission
Denied), Get returns SHA-256 of the identifier as an AES-256 key for `uid-…` identifiers and
Item Not Found otherwise, Locate finds `uid-<name>` per name asked for (or three keys), Destroy
destroys any `uid-…`.

Peer: PyKMIP 0.10.0 in a virtualenv, which `python3 tests/server/kmip/install_peers.py ROOT`
creates with pinned dependencies and names in `NETGET_PYKMIP_PYTHON` (needs Python 3.8–3.11:
PyKMIP calls `ssl.wrap_socket`, gone in 3.12; `NETGET_KMIP_BASE_PYTHON` picks the interpreter).
The same variable serves `tests/client/kmip`. Each test fails, never skips, without it.

- `real_client_test.rs` — `pykmip_client.py` drives PyKMIP's `ProxyKmipClient`: Create, Get
  (the key bytes, algorithm and length it decoded), Locate by name and with Maximum Items,
  Destroy, a Get refused Item Not Found and a Create refused Permission Denied (status, reason
  and message as PyKMIP raised them), then Discover Versions and Query through its `KMIPProxy`,
  over KMIP 1.2 and 2.0; what the handler was shown (version, attributes in both forms, the
  client certificate's subject). With `username`/`password` configured: PyKMIP with the right
  password is served, with a wrong one or none refused Authentication Not Successful before the
  handler; the password is in no event, no status line and no startup error.
- `bounds_test.rs` — no peer, a raw TLS client: `MAX_DEPTH` and `MAX_MESSAGE_BYTES` in the
  codec and from the wire, each at the bound (served) and one past it (refused); a 30 000-level
  nesting bomb refused in under 100 ms with the connection kept; an item declaring more than
  its parent holds; every TTLV type round-trips and fixed lengths are enforced; what Rust
  refuses without the handler (an unsupported operation, a private-key Create, no identifier,
  a non-Raw key format, an unknown version, a wrong Batch Count) and the ID Placeholder; an
  unreachable model and a silent handler both answer General Failure, never success.
- `e2e_test.rs` — a mocked model (four calls): Create in the 2.0 form, Get, Locate in the 1.x
  form with Located Items, a Destroy refused.

Not exercised: `require_client_certificate` without a client certificate, the self-signed
default certificate, `IDLE_TIMEOUT`/`BODY_TIMEOUT`, the connection cap.

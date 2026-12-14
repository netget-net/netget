# KMIP client tests

Peer: PyKMIP 0.10.0's `KmipServer`, run by `pykmip_server.py` (TLS 1.2 authentication suite,
client certificates required, its own SQLite database in the run's directory, log on stderr and
in `server.log`). Python from `NETGET_PYKMIP_PYTHON`, which
`tests/server/kmip/install_peers.py` prints; fails, never skips, without it. Certificates come
from the throwaway CA in `tests/helpers/pki.rs`; NetGet's client and PyKMIP's own client
(`pykmip_get.py`) present the same client certificate, so they are the same owner to PyKMIP.

- `real_server_test.rs`:
  - injected actions over KMIP 1.2 and 2.0: Discover Versions, Query, Create, Get, Locate by
    name, Destroy and a Get of the destroyed key (Item Not Found), each read from
    `kmip_response`; PyKMIP's log shows every operation in order, and PyKMIP's client reads the
    created key back with the same bytes NetGet's client reported; a refused action sends
    nothing.
  - a mocked model (three calls) creates a key on connect, fetches it and disconnects: PyKMIP's
    log shows Create then Get, and PyKMIP's client reads back the key the model fetched.
  - a model that always asks again (five calls) is cut off after `MAX_FOLLOWUPS` Locates,
    counted in PyKMIP's log.
- `startup_test.rs` — no third-party peer: no address, an unknown version and an undeclared
  parameter are refused (the password masked in the error); the Username and Password
  credential is checked on the wire by NetGet's own KMIP server (right password served, wrong
  one Authentication Not Successful) and is in no event and no status line.

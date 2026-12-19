# FastCGI client tests

`peer_test.rs` runs flup 1.0.3 (independent, unchanged). A connect handler sends a GET with a
query, header and custom param. A response handler uses the application's GET echo to choose
a header on a 100 KB POST, and the application's second echo must report that header. The test
also covers a 200 000-byte answer, a STDERR-writing request, a 404, a 302,
GET_VALUES (flup answers it, but its Python 3 lookup compares bytes with str keys, so the result
is empty) and a slow request the client aborts after one second — flup records the abort and
still completes. Set `NETGET_FASTCGI_PYTHON` using `tests/server/fastcgi/install_peers.py` for
the flup peer. The response handler also needs `python3` on `PATH`.

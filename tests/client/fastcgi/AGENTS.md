# FastCGI client tests

`peer_test.rs` runs flup 1.0.3 (independent, unchanged). A connect handler sends a GET with a
query, header and custom param. The mock model reads the application's GET echo and chooses
a header for a 100 KB POST. The access log attributes the action to the model, and the
application's second echo confirms the header and body it received. The test
also covers a 200 000-byte answer, a STDERR-writing request, a 404, a 302,
GET_VALUES (flup answers it, but its Python 3 lookup compares bytes with str keys, so the result
is empty) and a slow request the client aborts after one second — flup records the abort and
still completes. Set `NETGET_FASTCGI_PYTHON` using `tests/server/fastcgi/install_peers.py` for
the flup peer. The scripted follow-up bounds test also needs `python3` on `PATH`.

- `flup_followups_stop_at_the_depth_limit_for_connected_and_injected_roots` checks the initial
  and operator-initiated chains separately. Flup must echo each allowed step, and the access log
  must show that the final response reached the handler and proposed a further request. A later
  independent operator request must still make it to flup.
- `flup_action_queue_refuses_excess_and_keeps_serving_operator_requests` gives a connect handler
  17 requests on a single-threaded runtime. Flup must echo the first 16 in order and then
  echo an operator request. The action queue must report the refused request.

Run with:

```sh
./cargo-isolated.sh test --test client -- client::fastcgi:: --test-threads=100
```

In an isolated control checkout, suppress dispatch of `fastcgi_response` actions while
allowing the connected event's static GET. Rerun
`client::fastcgi::peer_test::client_sends_requests_to_flup`. After verifying the model's recorded
POST action, it must fail with `flup never echoed the POST produced by the model`.
To check the causal guard independently, remove
only the `next_depth > MAX_FOLLOWUP_DEPTH` rejection and run the depth test. The handler then
asks flup for the extra step and the expected refusal is absent.

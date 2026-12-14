# JetDirect client tests

- `session_test.rs`: the pair with NetGet's own JetDirect server (status query, a wrapped job
  with job status, START and END raised as events, disconnect on END; the server's job event
  checked too), a hand-written printer that receives the exact bytes of injected actions and
  the refusal of malformed ones, and both sides of the 64 KiB message bound. Handlers are
  static rules and one Python script; the model is unreachable.
- `e2e_test.rs`: mocked model, 4 calls (`open_client`, `jetdirect_connected`,
  `jetdirect_pjl_message`, `jetdirect_job_sent`). The printer asserts what reaches the wire.

The pair with NetGet's server shows only that the two agree; it is not third-party evidence.

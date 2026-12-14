# DAP client tests

- `session_test.rs` — against NetGet's own debug adapter, whose script invents a small
  debuggee: the capabilities in `dap_connected`, every command with the whole `dap_response`
  compared, the stop, output, exit and termination events, a refusal, the actions refused
  locally, `disconnect`; and a session driven by the handler alone, in which each request
  depends on the event before it.
- `real_server_test.rs` — against debugpy 1.8 (`debugpy --listen`) debugging a real Python
  program, failing rather than skipping when `NETGET_DAP_DEBUGPY` is unset. debugpy serves one
  session, so each test starts its own, and readiness is its log line. Assertions are from
  debugpy's side: what it answered about the live process (the frame the breakpoint stopped in,
  the locals, `a * b` evaluated in that frame), the requests its adapter log records handling,
  and the program's own stdout. The second test drives the client only through an event
  handler, on the path the model's answers take; its evaluation prints the frame's name from
  inside the debuggee.
- `e2e_test.rs` — the real binary with a mocked model on both sides: nine model calls.

`python3 tests/server/dap/install_peers.py <root>` installs debugpy (see
`tests/server/dap/AGENTS.md`). The suite runs in `protocol-pairs.yml`'s `dap-pairs` job.

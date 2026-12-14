# DAP server tests

`DAP_SCRIPT` (in `wire_test.rs`) is the debuggee for every suite here but `e2e_test.rs`:
`add(a, b)` stopped at line 3, one thread, two frames, a list variable with children, a step
to line 4, `sum is 42` and exit 0 on continue. It answers from each event's fields, so what a
debugger reads back shows what the adapter told the handler.

- `wire_test.rs` — a hand-written peer that checks the adapter's `seq` counts up by one on
  every message: a whole session with every response body compared; the three
  `initialized_event` modes and the `capabilities` parameter; `dap_error`, silence, a wrong
  action, an unparsable one and an event that does not check (none sent); no handler with an
  unreachable model; unsupported commands and missing arguments; events pushed with
  `send_to_peer`; the message and header bounds from the wire, malformed messages, the idle
  timeout; startup parameters refused.
- `real_client_test.rs` — nvim-dap in headless Neovim (`nvim_dap_client.lua`) and Microsoft's
  `DebugClient` on Node (`js/client.cjs`); its header says what each drives.
- `e2e_test.rs` — the real binary with a mocked model: six model calls.

## Peers

`python3 tests/server/dap/install_peers.py <root>` installs, pinned and unchanged, Neovim
0.12.6 and nvim-dap 0.10.0 (both archives SHA-256 checked), @vscode/debugadapter-testsupport
1.68.0 with `npm ci` from `js/package-lock.json`, and debugpy 1.8.22 (for the client suite),
and prints `NETGET_DAP_NVIM`, `NETGET_DAP_NVIM_DAP`, `NETGET_DAP_NODE_MODULES` and
`NETGET_DAP_DEBUGPY`. The real-client tests fail naming that command when a variable is
unset. The suite runs in `protocol-pairs.yml`'s `dap-pairs` job.

## Model calls

None outside `e2e_test.rs`, which makes six.

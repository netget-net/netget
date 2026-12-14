# LSP client tests

- `session_test.rs` — against NetGet's own LSP server, whose script answers from each
  event: the connected event's features, document sync and its versions, every request kind
  with the whole `lsp_response` compared, two requests in flight matched to their own
  answers, an error answer, a server message, the actions refused locally, `disconnect`; a
  chain in which each of the handler's actions depends on the event before it; and a peer
  that is not a language server failing the connect.
- `real_server_test.rs` — against python-lsp-server 1.15 (`pylsp --tcp`), which fails
  rather than skips when `NETGET_LSP_PYLSP` is unset. pylsp serves one connection and exits,
  so each test starts its own, and readiness is its log line (a probe connect would be that
  one connection). Assertions are from pylsp's side: its answers about the text the client
  sent (Jedi's hover out of the docstring, the definition's line, pyflakes' diagnostics),
  and its own `-vv` log of each request and notification it handled. The second test drives
  the client only through an event handler, on the path the model's answers take, and reads
  the resulting requests out of pylsp's log.
- `e2e_test.rs` — the real binary with a mocked model on both sides: five model calls.

`python3 tests/server/lsp/install_peers.py <root>` installs pylsp (see
`tests/server/lsp/AGENTS.md`). The suite runs in `protocol-pairs.yml`'s `lsp-pairs` job.

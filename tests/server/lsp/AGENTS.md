# LSP server tests

`LSP_SCRIPT` (in `wire_test.rs`) is the handler for every suite here but `e2e_test.rs`: it
answers each event from that event's own fields (the word, the line, the context lines, the
text), so what a client reads back shows what the server put in front of the handler.

- `codec_test.rs` — no socket: the `Content-Length` reader (split and pipelined messages,
  exactly the body bound and one past it, every malformed header, a truncated stream, the
  message deadline under a paused clock), JSON-RPC classification (including JSON nested
  100 000 deep), UTF-16 positions and line endings, and the document cache's three bounds.
- `wire_test.rs` — a hand-written peer (its own framing, not the server's codec):
  the lifecycle and its refusals; every feature's result compared whole; incremental and
  full changes with a character outside the BMP; `lsp_no_result`, `lsp_error`, silence, a
  wrong action and an unparsable one; no handler with an unreachable model (a category, never
  the error); `ask_on_initialize`; a cancelled request and superseded changes that never
  reach the handler; notifications pushed with `send_to_peer` and `close_connection`; the
  message and header bounds from the wire; the document bounds and the idle timeout;
  startup parameters refused.
- `real_client_test.rs` — the two independent clients. Its header has the table of which
  client drives which verb.
- `e2e_test.rs` — the real binary with a mocked model: four model calls.

## Peers

`python3 tests/server/lsp/install_peers.py <root>` installs, pinned and unchanged, Neovim
0.12.6 (the release tarball, SHA-256 checked), vscode-languageserver-protocol 3.18.6 with
`npm ci` from `js/package-lock.json`, and python-lsp-server 1.15.0 with Jedi and pyflakes
(for the client suite), and prints `NETGET_LSP_NVIM`, `NETGET_LSP_NODE_MODULES` and
`NETGET_LSP_PYLSP`. The real-client tests fail naming that command when a variable is unset.
`nvim_client.lua` and `js/client.cjs` are the peers' scripts; each prints one JSON line.

The suite runs in `protocol-pairs.yml`'s `lsp-pairs` job.

## Model calls

None outside `e2e_test.rs`, which makes four.

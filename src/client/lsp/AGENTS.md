# LSP client

A Language Server Protocol 3.17 client over TCP: it connects to a language server, opens
documents and asks for language features as the handler directs, and raises events for the
answers and for what the server pushes. **State**: Beta. It uses the server's `wire.rs`
(JSON-RPC), `actions.rs` (`Kind`, the eight request kinds) and `src/utils/content_length.rs`;
`normalize.rs` turns the server's results into flat event fields.

## What Rust does itself

- **The handshake, inside `connect()`.** `initialize` (with `clientInfo`, the `root_uri`
  parameter as `rootUri` and one workspace folder, `initialization_options` as given, and
  capabilities that claim only what `normalize.rs` reads), the wait for its answer (30 s),
  then `initialized`. A peer that is not a language server therefore fails the connect
  instead of leaving a client that reads as connected and can do nothing.
- **Ids and matching.** Requests are numbered; an answer is matched to its request by id and
  an answer to nothing is dropped. At most 64 requests may be awaiting answers.
- **Versions.** `lsp_open_document` is version 1 and each `lsp_change_document` the next
  (a full-text change). At most 64 documents may be open; a change or close of a document
  that is not open is refused locally.
- **The server's own requests**, which ask the editor for things this client does not have:
  `workspace/configuration` is answered with a `null` per item, `workspace/applyEdit` with
  `applied: false`, registration and progress creation with `null`, anything else
  `MethodNotFound`. The handler is not asked.
- **`disconnect`**: `shutdown`, up to 5 s for its answer, `exit`, close.

## What the handler decides

Actions: `lsp_open_document {uri, language_id, text}`, `lsp_change_document {uri, text}`,
`lsp_close_document {uri}`, `lsp_request {request, uri, …}` and `disconnect`. `request` is
`hover`, `completion`, `definition`, `references` or `rename` (with `line` and `character`;
rename also `new_name`), `code_action` (a range: `end_line`, `end_character` default to the
start), `document_symbol` or `formatting` (the `uri` alone; `tab_size`, `insert_spaces`).
Positions are zero-based with UTF-16 columns.

Events:

- `lsp_connected {remote_addr, server_name, server_version, features}` — `features` is what
  the server's capabilities advertise, by `request` name.
- `lsp_response {request, uri, line, character, ok, …}` — with `ok: false`, `error_code` and
  `error_message`; otherwise `found` and the field for that request: `contents` (hover, one
  string whichever of the three shapes the server used), `items` (completion: `label`,
  `kind` by name, `detail`, `insert_text`, and `is_incomplete`), `locations` (`Location`,
  `Location[]` or `LocationLink[]`, flattened), `symbols` (a `DocumentSymbol` tree or
  `SymbolInformation[]`, flattened, each naming its `container`), `edits` (formatting; for
  rename a `WorkspaceEdit`'s `changes` or `documentChanges`, each edit naming its `uri`),
  `code_actions` (`title`, `kind`, `edits`). Lists carry at most 50 entries, with `total`
  saying how many there were; a text is cut at 4 KiB.
- `lsp_diagnostics {uri, version, total, diagnostics}` from `textDocument/publishDiagnostics`.
- `lsp_server_message {level, message}` from `window/showMessage`.

`window/logMessage`, `$/progress` and telemetry are logged at DEBUG and raise nothing: a
server that narrates its work would otherwise cost a handler call per line.

Events go to the handler one at a time through a queue of 64; its actions come back to the
session, which stays free to read. An event that does not fit the queue is dropped with a
warning rather than holding the connection's reads back. A handler that answers every answer
with another request is bounded by the client's model-call budget (`llm_budget`), not by a
depth: an editor session has no natural last step.

## Bounds and failures

A message is at most 2 MiB (`wire::MAX_MESSAGE_BYTES`), its header block 4096 bytes, and it
must finish within 30 s of its first byte; any of those, or bytes that are not JSON-RPC, end
the session with `ClientStatus::Error`. An action that does not check (an unknown `request`,
a missing position, a text over 1 MiB) is refused before anything is written, and an injected
one is told why.

## Not implemented

stdio (so a server that speaks only stdio — rust-analyzer, typescript-language-server — is
not reachable; pylsp `--tcp` and gopls `-listen` are), incremental changes, signature help,
semantic tokens, pull diagnostics, completion resolve, and applying edits.

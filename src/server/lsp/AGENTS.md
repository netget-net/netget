# LSP server

A Language Server Protocol 3.17 server over TCP whose answers the handler supplies: a test
fixture for editor and IDE client code. **State**: Beta. **Stack**: `ETH>IP>TCP>LSP`. No port
is registered for LSP, so with no port given the server takes an OS-assigned one.

Hand-written over Tokio: `src/utils/content_length.rs` is the base-protocol framing (shared
with DAP), `wire.rs` JSON-RPC 2.0, `documents.rs` the per-connection text cache, `convert.rs`
the handler's flat actions turned into LSP JSON, `mod.rs` the session, `actions.rs` the
declarations. `wire.rs` and `actions.rs` are shared with the client.

## What Rust does itself

- **Lifecycle.** `initialize` is answered from the startup parameters (`features`,
  `completion_trigger_characters`, `server_name`) — or, with `ask_on_initialize`, from the
  handler's `lsp_initialize_result` to an `lsp_initialize` event, once per connection. Before
  `initialize` every other request is `ServerNotInitialized` (-32002) and every notification
  but `exit` is dropped; a second `initialize` and any request after `shutdown` are
  `InvalidRequest` (-32600); `exit` closes the connection.
- **Document sync.** `didOpen`, `didChange` (incremental, `textDocumentSync.change = 2`, and
  full-text changes) and `didClose` keep each open document's text so an event can show the
  line under the cursor. Positions are UTF-16 code units (`positionEncoding: "utf-16"`, the
  only one offered); a line ends at `\n`, `\r\n` or `\r`; a position past a line or past the
  text is clamped as the specification says.
- **Correlation.** Ids are echoed as received. A handler never sees or supplies one.
- **Anything else.** A request for a method outside the eight below, or for a feature left
  out of `features`, is `MethodNotFound` (-32601). Unknown notifications are ignored.
  `$/cancelRequest` is used as below; a response from the editor is ignored (this server
  sends no requests).

## What the handler decides

| Request | Event | Answer action |
|---|---|---|
| `textDocument/hover` | `lsp_hover` | `lsp_hover_result {contents, format?}` |
| `textDocument/completion` | `lsp_completion` | `lsp_completion_result {items, is_incomplete?}` |
| `textDocument/definition` | `lsp_definition` | `lsp_locations_result {locations}` |
| `textDocument/references` | `lsp_references` | `lsp_locations_result {locations}` |
| `textDocument/documentSymbol` | `lsp_document_symbol` | `lsp_symbols_result {symbols}` |
| `textDocument/formatting` | `lsp_formatting` | `lsp_formatting_result {new_text}` or `{edits}` |
| `textDocument/codeAction` | `lsp_code_action` | `lsp_code_actions_result {actions}` |
| `textDocument/rename` | `lsp_rename` | `lsp_rename_result {edits}` |
| `didOpen` / `didChange` | `lsp_diagnostics` | `lsp_publish_diagnostics {diagnostics}`, or nothing |

Every request event also takes `lsp_no_result` (answers `null`: nothing here) and
`lsp_error {message, code?}` (the handler's own refusal, `RequestFailed` unless `code` names
another), and may add `lsp_show_message` and `lsp_publish_diagnostics` beside its answer;
they are sent after the response.

Events carry structured fields, never the request's JSON: `uri`, `language_id`,
`document_known`, and for a position `line`, `character`, `line_text`, `word` (the identifier
under the cursor) and `context` (three lines either side, each `{line, text}`); for a whole
document `version`, `line_count`, `text` (the first 16 KiB, with `truncated`). Completion
adds `prefix`, `trigger_kind`, `trigger_character`; references `include_declaration`; rename
`new_name`; formatting `tab_size`, `insert_spaces`; code action `end_line`, `end_character`,
`only` and the request's `diagnostics` flattened to `{line, character, end_line,
end_character, severity, message, code, source}`. A line is cut at 512 bytes.

Answers are flat too. A range is `line`, `character`, optional `end_line`, `end_character`
(the end defaults to the start; a diagnostic or a symbol with no end runs to the end of its
line when the text is held). A kind is a name (`function`, `variable`, …); a name the table
does not have falls back (no kind for a completion item, `variable` for a symbol) rather than
failing the answer. A location or edit with no `uri` is about the request's document.
`lsp_formatting_result {new_text}` becomes one edit over the whole document as the server
holds it, so it needs the text to be held.

`lsp_publish_diagnostics`, `lsp_show_message` and `close_connection` are also the async
actions: `send_to_peer` (MCP, the dashboard's `[ message ]` and `[ disconnect ]`) runs them on
one connection. Outside an event a diagnostics action must name its `uri`. Such a send is
handled ahead of the editor's messages still waiting in the read-ahead, so it does not wait
behind a backlog of handler calls — and so it can overtake a `didOpen` the editor sent a moment
earlier, in which case the document is not held yet and the diagnostics go out without a
`version` and with no end-of-line extent.

## Read-ahead: cancellation and superseded changes

A reader task parses messages ahead of the one being answered (`QUEUE_MESSAGES` 64, and the
bytes they arrived as within `QUEUE_BYTES`; past either TCP holds the editor back). Requests
on a connection are still answered strictly in order, one handler call at a time. The
read-ahead is used twice:

- a request whose `$/cancelRequest` is already waiting behind it is answered
  `RequestCancelled` (-32800) without asking the handler (`decision=client_cancelled`);
- of several changes to one document waiting together, only the last raises
  `lsp_diagnostics`: diagnostics for a version the editor has already replaced are discarded
  by it anyway.

Both matter because a handler call can take seconds and an editor sends a request per cursor
move. A cancellation that arrives while its request is *being* answered has no effect: the
answer is sent.

## Failure modes

The peer gets a category (`WireFailure`), the log gets the error and a `decision=` tag:

| Outcome | Reply | Tag |
|---|---|---|
| The handler answered | its result | `model_answer` |
| `lsp_error` | that code and message | `model_reject` |
| No answer action | `RequestFailed` (-32803), category text | `model_silent` |
| Wrong, repeated or unparsable answer; result past 2 MiB | `InternalError` (-32603), category text | `fail_closed_invalid_reply` |
| Backend error | `InternalError`; saturated: `RequestFailed` with `data.retry` | `fail_closed_llm_error` |
| Cancelled while waiting | `RequestCancelled` (-32800) | `client_cancelled` |
| Malformed message or header | `ParseError` / `InvalidRequest` | `protocol_refusal` |

No path fabricates a result. `lsp_diagnostics` answers a notification, so a failure there
publishes nothing and shows only in the log.

## Bounds

| Bound | Value | Where |
|---|---|---|
| Header block | 4096 bytes | `content_length::MAX_HEADER_BYTES`; refused, connection closed |
| Message body | 2 MiB | `wire::MAX_MESSAGE_BYTES`, checked against the declared `Content-Length` before any of it is read; an error is written, then the connection closed |
| A message, first byte to last | 30 s | `content_length::MESSAGE_TIMEOUT` |
| Read ahead | 64 messages, 4 MiB as received | `QUEUE_MESSAGES`, `QUEUE_BYTES` |
| One document | `max_document_bytes`, default and at most 1 MiB | not held past it |
| Open documents | `max_open_documents`, default 64 | not held past it |
| A connection's documents together | 8 MiB | `documents::MAX_CACHE_BYTES` |
| Connections | 16 | `MAX_CONNECTIONS` |
| Idle, nothing owed | `idle_timeout_secs`, default 3600 | connection closed |
| A handler's list / text / symbol nesting | 1000 entries / 2 MiB / 8 levels | `convert.rs`; past them the answer is invalid |
| One write | 30 s | `content_length::WRITE_TIMEOUT` |

The byte bounds are on what arrives; parsed JSON can be several times its text. A document
that does not fit is not an error to the editor: its events say `document_known: false` and
carry no text, and a change that cannot be applied drops the document rather than keeping
text that no longer matches the editor's.

## Not implemented

stdio: NetGet's `stdio` server owns one process-wide stdin reader and a claim that are
private to it, and the CLI decides by protocol name whose status lines leave stdout, so an
LSP-over-stdio mode is not a small addition. An editor that spawns its server can bridge
(`cmd = { "nc", "127.0.0.1", "<port>" }`); Neovim connects directly with
`vim.lsp.rpc.connect`. Also absent: pull diagnostics, semantic tokens, signature help,
workspace symbols, completion resolve, prepare-rename, dynamic registration, work-done
progress, and every position encoding but UTF-16.

# DAP client (a debugger)

A Debug Adapter Protocol client over TCP: it connects to a debug adapter and, as the handler
directs, launches or attaches, sets breakpoints and inspects and steps the program at each
stop. **State**: Beta. It uses the adapter's `wire.rs` (messages and `Sequence`),
`src/utils/content_length.rs`, and `normalize.rs` for the flat event fields.

## What Rust does itself

- **`initialize`, inside `connect()`**: `clientID` and `adapterID` from the startup
  parameters (`adapter_id` matters to adapters that check it), lines and columns from 1, path
  format `path`, no `runInTerminal`. The answer must arrive within 30 s, so a peer that is not
  a debug adapter fails the connect. Messages that arrive before the answer (debugpy's
  telemetry, an early `initialized`) are kept and handled first once the session starts.
- **Sequence numbers and matching**: every request is numbered and its response matched by
  `request_seq`; a response to nothing is dropped. At most 64 requests may await responses —
  `attach` to debugpy, for one, is answered only after `configurationDone`, so requests are
  pipelined rather than one at a time.
- **The adapter's own requests** (`runInTerminal`, `startDebugging`) are answered with a
  failure without asking the handler.
- **`disconnect`** (with `terminate_debuggee` if given), up to 5 s for its answer, close. An
  adapter that closes its end ends the session `Disconnected`, not in error: debugpy does so
  after `terminated`.

## What the handler decides

`dap_request {command, …}`, where `command` is one of `launch`, `attach` (with `program`,
`args`, `cwd`, `stop_on_entry` and any adapter-specific `options`, sent as given; debugpy
refuses an `attach` whose arguments object is empty — "missing 1 required positional
argument: 'arguments'" — so give it at least one option, e.g. `justMyCode`),
`set_breakpoints` (`source_path`, `lines`), `configuration_done`, `threads`, `stack_trace`
(`thread_id`, `levels` 20 by default), `scopes` (`frame_id`), `variables`
(`variables_reference`), `evaluate` (`expression`, `frame_id`, `context` repl by default),
`continue`, `next`, `step_in`, `step_out`, `pause` (`thread_id`); and `disconnect`. An action
missing what its command needs is refused before anything is written.

Events:

- `dap_connected {remote_addr, features}` — the adapter's capabilities, `supportsFooBar` as
  `foo_bar`.
- `dap_response {command, ok, …}` — failed: `message` (the adapter's long form when it gave
  one); otherwise `breakpoints`, `threads`, `frames` (`source_path`, `line`, `column`),
  `scopes`, `variables` or `result`/`value_type`/`variables_reference`, with `total`. Lists carry
  at most 100 entries, texts 4 KiB.
- `dap_stopped`, `dap_continued`, `dap_output` (telemetry is left out), and `dap_session`
  `{state: initialized | exited (with exit_code) | terminated}`.

Process, thread, module, breakpoint and adapter-specific events are logged at DEBUG and raise
nothing. Events reach the handler one at a time through a queue of 64; one that does not fit is
dropped with a warning. A handler that answers every answer with another request is bounded by
the client's model-call budget.

## Bounds

A message is at most 1 MiB (`wire::MAX_MESSAGE_BYTES`), its header block 4096 bytes, and it
must finish within 30 s of its first byte; any of those, or a message that is not DAP, ends the
session with `ClientStatus::Error`.

## Not implemented

stdio (an adapter that speaks only stdio is not reachable; debugpy `--listen`, `dlv dap
--listen` and `codelldb --port` are), `runInTerminal`, function/exception/data breakpoints,
`setVariable`, `source`, `restart` and `terminate`.

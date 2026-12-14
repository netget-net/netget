# DAP server (a debug adapter)

A Debug Adapter Protocol adapter over TCP with no debuggee: the handler invents the program a
debugger is looking at — whether it launches, which breakpoints bind, where it stops, its
threads, stack, scopes, variables, expression values, output and exit. A test fixture for
debugger front ends. **State**: Beta. **Stack**: `ETH>IP>TCP>DAP`. No port is registered for
DAP (debugpy's 5678 is debugpy's own convention), so with no port given the adapter takes an
OS-assigned one.

Hand-written over Tokio: `src/utils/content_length.rs` is the base-protocol framing (shared
with LSP), `wire.rs` the three message shapes and the `Sequence` that numbers them,
`convert.rs` the handler's flat actions turned into response bodies and events, `mod.rs` the
session, `actions.rs` the declarations. `wire.rs`, `convert::int` and `actions::action` are
shared with the client.

## What Rust does itself

- **Sequence numbers and correlation.** Every message the adapter sends gets the next `seq`;
  every response names its request's `seq` and repeats its `command`. The handler never sees
  or writes either.
- **`initialize`**: answered from the `capabilities` startup parameter
  (`supportsConfigurationDoneRequest` always), once; before it every request is refused
  (`initialize first`), and a second one too. The `initialized` event goes out by
  `initialized_event`: `after_initialize` (default), `after_launch` (after a successful launch
  or attach response, as debugpy does), or `manual` (only when the handler sends
  `dap_initialized`).
- **Breakpoint ids**: each requested breakpoint gets an id, reported in the response and shown
  to the handler; the breakpoints the debugger was told are bound are kept per source file
  (64 files, 256 per file) and shown in `dap_configuration_done` and `dap_stack_trace`.
- **What the session knows of the debuggee**: the program from launch/attach, the thread and
  reason of the last `stopped` it sent (cleared by a successful continue or step, and by
  `continued`, `exited`, `terminated`). They are in the events so the handler can stay
  consistent; there is no other state.
- **`disconnect`** is answered and closes the connection. **`setExceptionBreakpoints`** is
  answered success without the handler: no exception filters are advertised. Every other
  command outside the list below is refused (`unsupported command`).

## What the handler decides

| Request | Event | Answer |
|---|---|---|
| `launch`, `attach` | `dap_launch` | `dap_ok` |
| `setBreakpoints` | `dap_set_breakpoints` | `dap_breakpoints_result {breakpoints}`, or `dap_ok` to bind all |
| `configurationDone` | `dap_configuration_done` | events (`dap_stopped`, or output/exited/terminated) |
| `threads` | `dap_threads` | `dap_threads_result {threads}` |
| `stackTrace` | `dap_stack_trace` | `dap_stack_trace_result {frames, total_frames?}` |
| `scopes` | `dap_scopes` | `dap_scopes_result {scopes}` |
| `variables` | `dap_variables` | `dap_variables_result {variables}` |
| `evaluate` | `dap_evaluate` | `dap_evaluate_result {result, value_type?, variables_reference?}` |
| `continue`, `next`, `stepIn`, `stepOut`, `pause` | `dap_execution` | events (`dap_stopped`, …) |

Every request also takes `dap_error {message}` (a failed response the debugger shows), and
any of the six event actions — `dap_stopped`, `dap_continued`, `dap_output`, `dap_exited`,
`dap_terminated`, `dap_initialized` — which are sent after the response. For the requests
whose answer is what the program does (launch, configurationDone, execution), event actions
alone answer the request with success; `dap_ok` alone means "it is running".

The handler's answers are flat: ids, lines and references are numbers (`3.0` is taken as 3);
a variable's `value` may be a string, number or boolean and is sent as text; a frame names
`source_path` and gets `source.name` from it; a frame's column defaults to the debugger's first
column. A `dap_breakpoints_result` entry is matched to a requested breakpoint by line; a
requested line it does not mention is reported unverified ("not bound"), and an entry for a
line nobody asked about makes the answer invalid. Event actions are also the async actions
(`send_to_peer`, the dashboard's `[ message ]`) with `close_connection`; they are refused
before `initialize`.

## Failure modes

| Outcome | Response | Tag |
|---|---|---|
| The handler answered | success with that body, then its events | `model_answer` |
| `dap_error` | failure with its message (`body.error.id` 1001) | `model_reject` |
| No action | failure, category text (1002) | `model_silent` |
| Wrong, repeated or unparsable answer, or an event action that does not check | failure, category text (1002); none of the events | `fail_closed_invalid_reply` |
| Backend error | failure, category text (1002; saturated 1003) | `fail_closed_llm_error` |
| A message that is not DAP | the connection is closed: there is no request to answer | `protocol_refusal` |

The response and its events are checked whole before anything is written, so a debugger
never sees a success followed by half of what the handler said happened. No path fabricates
program state.

## Bounds

| Bound | Value |
|---|---|
| Header block | 4096 bytes (`content_length::MAX_HEADER_BYTES`); connection closed |
| Message body | 1 MiB (`wire::MAX_MESSAGE_BYTES`), against the declared `Content-Length` before any of it is read; connection closed |
| A message, first byte to last | 30 s |
| Idle | `idle_timeout_secs`, default 3600 |
| Connections | 32 |
| Breakpoints | 64 source files, 256 per file |
| A handler's list / text | 1000 entries / 256 KiB (`convert.rs`) |
| Text from the debugger in an event | 4 KiB per string, 200 entries per list |

## Not implemented

stdio (a debugger that spawns its adapter needs a bridge; nvim-dap and VS Code both connect
to a `server` adapter on TCP), `runInTerminal`, function/data/instruction/exception
breakpoints, `setVariable`, `source`, `modules`, `completions`, `restart`, `terminate`,
`goto`, reverse execution, and progress events.

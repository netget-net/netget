# GDB remote stub tests

- `wire_test.rs` speaks packets by hand. The target is a script handler (`target_script`): NOPs
  at 0x400000-0x402000, "hello" on a zeroed page at 0x7ffe0000, threads 1 and 2, one software
  breakpoint, exit status 7; what it must remember between events (pc, breakpoint) lives in the
  server's memory through `append_memory`. Covered: acknowledgements, a corrupt packet
  answered `-`, no-ack mode, the description in chunks, the stop state reused by `?`, `qC`,
  `qfThreadInfo`, `H` and `T` (one `gdb_stop_query`), the register layout of both
  architectures with unavailable registers as `xx`, one register answer serving `g` and `p`
  until a write or resume, `G`/`P`, memory reads (hex, utf8, short, refused, capped at 8192),
  `M`/`X` with an escaped byte, breakpoints of each outcome, `vCont`/`c`/`s`/`C` and what they
  raise, the program's end, `qRcmd`, `D`, `k`, `vKill`; both sides of the packet-size bound,
  junk bytes, a bad checksum in no-ack mode, four refused retransmissions, the idle deadline;
  and `E01` for every request no handler answers or answers unusably.
- `e2e_test.rs` runs the binary with a mocked model: `open_server`, then one event each for
  the stop state, the registers, a memory read and a resume. 5 model calls.
- `real_client_test.rs` runs GNU gdb and LLDB, each on both layouts: attach, registers (given,
  unavailable, thread 2's), memory, a breakpoint, continue, threads, single step, a register
  write, a memory write, a monitor command, continue to exit. It asserts each debugger's own
  output and the events its packets raised, and prints the event counts per debugger. Both
  fail when the debugger is absent: `brew install gdb` or `apt-get install gdb`; lldb is in
  Xcode's command-line tools or `apt-get install lldb`.

The model is unreachable in the in-process tests (`http://127.0.0.1:1`), so anything a handler
does not answer fails closed rather than asking it.

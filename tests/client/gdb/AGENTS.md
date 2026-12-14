# GDB remote client tests

- `session_test.rs` runs the client against a scripted stub (`stub`) that checks every
  checksum and records every packet, so each test ends by comparing the exact request
  sequence. Covered: the handshake with no-ack mode and a description that includes a second
  file, registers over `p` with a run-length encoded reply, registers sliced from `g` for a
  stub without `p`, refusals before the wire (unknown register, value too wide, bad
  addresses and lengths), memory reads and writes split to a 256-byte packet size, a short
  read, breakpoints, a monitor command, a run with console output where a later action waits
  for the stop and the interrupt does not, detach, kill, and a corrupt reply retransmitted in
  ack mode. Bounds: a reply that expands past 256 KiB, a packet that never ends, bytes that
  are not a packet, and a description that never ends (given up at 1 MiB; registers then go by
  number). A plain test covers the description parser (250 000 nested elements, numbering,
  generic names, bad sizes), stop replies as debugserver writes them, and expansion.
- `e2e_test.rs` runs the binary with a mocked model against the scripted stub - `open_client`,
  then one action per event, each asserted as the packet the stub received (5 model calls) -
  and a NetGet client against NetGet's own stub, which shows only that the pair agrees.
- `real_server_test.rs` compiles a small C program and debugs it through Apple's
  `debugserver` (macOS; `NETGET_DEBUGSERVER` overrides the two LLDB.framework paths it looks
  in) or `gdbserver` (Linux). Static handlers read and overwrite a global, break on a
  function, overwrite its argument register and continue; the assertion that matters is the
  file the process itself wrote (`v=100`). It fails without the stub, `cc` or `nm`. Only the
  macOS branch has been run.

# GDB Remote Serial Protocol client

Connects to a debug stub - gdbserver, Apple's debugserver, QEMU's gdbstub, OpenOCD - and runs
one request per action. Framing is `crate::server::gdb::wire`; `description.rs` turns the
stub's target description into register names.

## Connect

`qSupported` (announcing `swbreak+;hwbreak+;vContSupported+`), then `QStartNoAckMode` when the
stub offers it, then - when it offers `qXfer:features:read` - `target.xml` and up to
`MAX_INCLUDES` (16) files it `xi:include`s, 1 MiB in all, then `?`. The connected event carries
the stub's features, the architecture and register names from the description, and the stop.
A description that cannot be fetched or parsed is logged and the session goes on without
names: registers are then `r0`, `r1`, ... by number, and cannot be written (no size is known).

`description.rs` scans the XML flat - elements in order, no tree - so nesting costs nothing.
Register numbers run on from the previous one unless `regnum` says otherwise, across included
files, as gdb counts them. `pc`, `sp` and `fp` resolve through lldb's `generic` attribute or
the usual names (`rip`, `rsp`, `rbp`, ...).

## Actions and events

| Action | Wire | Event |
|---|---|---|
| `gdb_read_registers {names?}` | `p<n>` each; one `g`, sliced by the description's layout, for a stub with no `p` | `gdb_registers` |
| `gdb_write_register {name, value}` | `P<n>=<le hex>` | `gdb_result` |
| `gdb_read_memory {address, length}` | `m`, split to the stub's `PacketSize` | `gdb_memory` (hex), or `gdb_result` when refused |
| `gdb_write_memory {address, data, encoding}` | `M`, split the same way | `gdb_result` |
| `gdb_insert_breakpoint` / `gdb_remove_breakpoint` | `Z`/`z` | `gdb_result` (`unsupported` for the empty reply) |
| `gdb_continue`, `gdb_step` | `c`, `s` | `gdb_stopped`, with the console output (`O` packets) of the run |
| `gdb_interrupt` | the 0x03 byte | (the stop it causes) |
| `gdb_monitor {command}` | `qRcmd` | `gdb_result` with `output` |
| `gdb_detach`, `gdb_kill`, `disconnect` | `D`, `k`, close | - |

While the program runs, `gdb_interrupt` and `disconnect` act at once and any other action
waits (up to `MAX_DEFERRED`, 64) for the stop; `gdb_interrupt` with nothing running is
refused. An action that cannot be put on the wire - a register the stub does not describe, a
value wider than its register - is refused and reported as a failed `gdb_result`; the
connection stays up. A read of several registers leaves out any the stub refuses or marks
unavailable.

## Bounds

Replies are checksum-verified until `QStartNoAckMode` succeeds and not after it: Apple's
debugserver stops computing checksums in no-ack mode and ends every packet `#00`, so a client
that kept verifying would reject its first reply (`framer.set_verify(false)` in `mod.rs`; no-ack
mode is the stub asserting the transport is reliable). In ack mode a corrupt reply is answered
`-`. Replies are run-length decoded up to `wire::MAX_EXPANDED` (256 KiB): a 4 KB reply that expands past it fails the
connection instead of allocating. Requests respect the stub's `PacketSize` (clamped to
64..=16384). Console output kept per run is 64 KiB; reads and writes are 4096 bytes per action;
connect, write and reply deadlines are 30 s, except the wait for a running program to stop,
which has none.

## Limits

Little-endian targets only. One request at a time, the stub's current thread only (no `H`),
all-stop only. No `vCont`, no file transfer, no tracepoints.

## Batching

Results of later actions queue while the model answers an earlier one; with batching on (the
default) the dispatcher answers everything waiting in one call, as the `rcon` client does.

## Maturity

Beta: `tests/client/gdb/real_server_test.rs` attaches to Apple's debugserver running a
compiled C program, and the handlers' actions change what that process writes to a file. The
gdbserver (Linux) branch of that test has not been run.

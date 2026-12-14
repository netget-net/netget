# GDB Remote Serial Protocol server (a fake debug stub)

What gdb's `target remote` and lldb's `gdb-remote` connect to. Hand-written over Tokio TCP:
`wire.rs` is the framing (shared with the client), `target.rs` the register layouts and the
target description, `mod.rs` the session, `actions.rs` the handler vocabulary.

## What Rust owns

- **Framing**: `$payload#cc`, modulo-256 checksum, `+`/`-` acknowledgements until
  `QStartNoAckMode`, the `}` escape for binary payloads. A corrupt packet is answered `-` in
  ack mode and closes the connection in no-ack mode; a `-` from the debugger retransmits the
  last reply, at most `MAX_RETRANSMITS` (3) times. Replies are never run-length encoded.
- **Negotiation**: `qSupported` answers `PacketSize=4000;QStartNoAckMode+;qXfer:features:read+;
  swbreak+;hwbreak+;vContSupported+` and records whether the debugger announced `swbreak+` /
  `hwbreak+`; `vCont?` answers `vCont;c;C;s;S`; `qAttached` answers `1`; `qSymbol` answers `OK`.
- **The target description**: `qXfer:features:read:target.xml` serves a fixed description for
  the `architecture` startup parameter - `x86_64` (the forty registers of
  `org.gnu.gdb.i386.core`, which gdb refuses to do without) or `aarch64` (`x0`-`x30`, `sp`,
  `pc`, `cpsr`). Describing the layout is plumbing; no register *value* is invented.
- **Unknown packets** get the empty reply, as the specification requires.

## What the handler decides

| Event | Raised by | Answers |
|---|---|---|
| `gdb_stop_query` | the first of `?`, `qC`, `qfThreadInfo`, `H<tid>`, `T`, `g`/`p`, `m`, `M`/`X`, `Z` in a stop | `gdb_stop_reply` |
| `gdb_resume` | `c`, `s`, `C`, `S`, `vCont;…` | `gdb_stop_reply` |
| `gdb_read_registers` | `g`, `p` | `gdb_registers`, `gdb_error` |
| `gdb_write_registers` | `G`, `P` | `gdb_ok`, `gdb_error` |
| `gdb_read_memory` | `m` | `gdb_memory`, `gdb_error` |
| `gdb_write_memory` | `M`, `X` | `gdb_ok`, `gdb_error` |
| `gdb_breakpoint` | `Z`, `z` | `gdb_ok`, `gdb_error`, `gdb_unsupported` |
| `gdb_monitor_command` | `qRcmd` | `gdb_monitor_output`, `gdb_error` |

`gdb_stop_reply {reason, signal, thread, threads, exit_code, watch_address}` is the whole stop
state: the reason (`signal`, `breakpoint`, `hardware_breakpoint`, `watchpoint`, `exited`,
`terminated`), the stopped thread and every thread. `?`, `qC`, `qfThreadInfo`, `H` and `T` are
answered from it until the next resume, so a debugger's attach costs one stop event, not five.
`breakpoint` is written `T05swbreak:;…` only to a debugger that announced `swbreak+`.

`gdb_registers {registers: {name: value}}` takes `0x` hex strings or non-negative numbers,
names from the event's `register_names` plus the aliases `pc`, `sp`, `fp`, `lr`, `flags`. One
answer per thread is kept until the program resumes or a register is written, and serves `g`
and every `p` (lldb reads registers one `p` at a time: forty calls otherwise). A register left
out is sent as `xx` (unavailable), never as zero; gdb prints `<unavailable>`, lldb prints the
bytes as `0xcc…`. A name the layout does not have, or a value wider than its register, fails
the whole answer.

`gdb_memory {data, encoding}`: `hex` (default) or `utf8`. More than was asked is cut; fewer is
passed on as the short read it is; nothing at all is an error (an empty reply would read as
"packet not supported"). One read is capped at 8192 bytes.

## Failure modes and bounds

- A request no handler answers - model error, an invalid action, two answers, an answer that
  belongs to another request - is answered `E01` and logged `decision=fail_closed_llm_error`,
  `fail_closed_invalid_reply` or `model_silent`. A handler's own refusal (`gdb_error {code}`)
  is `E<code>` and `decision=model_reject`. Nothing of the error reaches the wire.
- After `exited`/`terminated` there is no program: register, memory and breakpoint packets
  answer `E01` without an event, and a resume repeats how it ended.
- Packets are capped at `PACKET_SIZE` (16384 bytes, the advertised `PacketSize`) before their
  end arrives; a byte outside a packet closes the connection. Idle deadline
  (`idle_timeout_secs`, default 300), 30 s write deadline, and the shared connection cap apply.
- `D` answers `OK` and closes; `k` closes; `vKill` answers `OK` and closes.

## Limits worth knowing

The stub is always stopped: a resume is answered with the handler's next stop reply, so a
program that keeps running cannot be modelled, and the interrupt byte (Ctrl-C) is ignored
because there is nothing to interrupt. A `vCont` with several actions is reported as its first
thread-specific one. Not implemented: non-stop mode, multiprocess ids, extended-remote
(`!`, `vRun`, `R`), qXfer objects other than `features`, the binary `x` read, tracepoints,
`vFile`, reverse execution, thread-suffix packets. No well-known port: gdbserver and QEMU listen
wherever they are told.

## Maturity

Beta. GNU gdb 18.1 and LLDB (Apple's lldb-2103) each complete a session on both layouts in
`tests/server/gdb/real_client_test.rs`, which fails without them. No pcap oracle (Wireshark
has no dissector for the remote protocol) and no fuzz target yet.

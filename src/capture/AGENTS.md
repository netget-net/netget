# Packet capture (`src/capture/`)

**Packet capture: NetGet writes the pcap itself** (`src/capture/`), with no libpcap and no
privilege, because it owns the sockets. `capture` on an instance (`ServerForm`/`ClientForm`, MCP
`start_*`/`update_*`, `.netget` files) is `true` (`netget-<server|client>-<id>-<protocol>.pcap` in
the capture directory), a file name, or `false`; `--capture <dir>` records every instance the
process starts. Hot-applied: a connection already open is opened in the file (SYN, SYN-ACK, ACK) at
its next byte. The file is classic pcap, `LINKTYPE_RAW`, with IP/TCP/UDP headers synthesised from
the real 4-tuple and sequence numbers that advance by exactly the bytes carried, so "Follow TCP
Stream" reassembles it; a FIN per side closes it. The SYN and SYN-ACK carry an MSS option
(`pcap::SYN_MSS`, 65 495, an IPv4 loopback MSS no segment in the file exceeds): Wireshark 5
reports an option-less SYN at Warn severity as "Massive scanner detected (probably zmap)", and
`tests/capture_pcap_test.rs` fails on any Warn. The same holds for the oracle's own synthetic
handshake in `tests/helpers/pcap_oracle.rs`. Writes go through a bounded queue to a writer
thread (a full queue drops and counts, never blocks), and a file rotates to `<path>.1` at 256 MiB.
There is **no central seam carrying payloads** (`update_connection_stats` sees counts only), so a
protocol adopts it: wrap the stream in `capture::tcp::CapturedStream` before splitting it, or call a
`capture::udp::UdpTap` after each `recv_from`/`send_to`. Adopted today: servers `tcp`, `telnet`,
`http`, `redis`, `dns` (UDP and TCP), `udp`, `gopher`, `tftp` (listener and transfer TIDs); client
`tcp` (`capture::adopted` is the list; any
other protocol's file stays empty and `server_status` says so). Two guards: an existing file that
is not a pcap is never overwritten, and a `capture` read from an *action* (the model's
`open_server`, a `.netget` file, a replayed session) may only name a file inside the capture
directory. `tests/capture_pcap_test.rs` reads NetGet's files back with `tshark`.

**`CapturedStream` is also the seam for a rule's transport faults** (`src/faults/`), because it is
the one shared wrapper a server's bytes pass through. A server that calls
`.with_fault_slot(state, server_id, connection_id)` on it registers the connection in
`AppState::faults` (`src/faults/transport.rs`) and declares `.transport_faults()` in `metadata()`
— `tcp`, `telnet`, `http` and `redis` today. With nothing armed a write costs one atomic load and
the bytes are untouched. With a fault armed the wrapper writes at most `truncate_bytes` and closes,
paces `slow_drip` with a timer between chunks of a twentieth of a second's worth, and on `reset`
sets `SO_LINGER` 0 before dropping the socket so the close is a RST (recorded as `RST|ACK` in the
pcap). It closes the socket itself, taking it out of the wrapper, and wakes the task parked
reading so the protocol runs its own close path at once. `dns` adopted capture but answers mostly
over UDP and does not take a slot.

The dashboard's `[ wireshark ]` modal (`src/tui/wireshark.rs`, described in
`src/tui/AGENTS.md`) offers the file this module writes; MCP's `capture` parameter is in
`src/mcp_stdio/AGENTS.md`.

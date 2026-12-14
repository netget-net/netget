# ADB server (a fake Android device's adbd)

What `adb connect <host>:<port>` reaches: the device side of the ADB transport protocol over
TCP, hand-written. `wire.rs` is the framing, the sync sub-protocol and the shell protocol
(shared with the client), `keys.rs` Android's RSA key format and token signatures, `mod.rs`
the session, `actions.rs` the handler vocabulary.

Why the device and not the adb *server* (TCP 5037, the smart-socket protocol the `adb` CLI
speaks to its local daemon): the device side is what a real `adb` host, and every other host
library, connects to. A fake device is the realistic target - an exposed adbd on 5555 is a
well-known attack surface - and it is reachable by an unchanged `adb`.

## What Rust owns

- **Framing**: 24-byte headers, command XOR magic, payload checksums for hosts that speak
  protocol version 0x01000000 (adb-shell) and none for 0x01000001 (current adb). The first
  message must be CNXN and may be at most 4096 bytes; after it, 256 KiB (`MAX_PAYLOAD`, which
  the device's CNXN announces). The host's own maximum bounds every payload sent to it.
- **Authentication** (`auth`): `none` answers CNXN at once; otherwise a fresh 20-byte token is
  sent (`AUTH TOKEN`). A signature (`AUTH SIGNATURE`) is verified in Rust against each key in
  `authorized_keys`; one that verifies against none gets a new token, as adbd does, until the
  host presents its public key (`AUTH RSAPUBLICKEY`). With `auth: keys` a presented key is
  refused; with `auth: handler` (the default) it goes to `adb_connect` with its MD5
  fingerprint and `user@host` label - what a phone shows in its "Allow USB debugging?" prompt.
  A presented key proves nothing about possession, here as on a phone. Four rounds, then the
  connection closes.
- **Streams**: OPEN/OKAY/WRTE/CLSE with ids, one WRTE in flight per stream until the host's
  OKAY, a host's CLSE answered with the device's own, data for a closed stream answered CLSE.
- **Services**: `shell:<cmd>` and `exec:<cmd>` (output, then close); `shell,v2,…:<cmd>` with
  the shell protocol (stdout, stderr and the exit status in their own packets, each packet
  within the host's payload size); `sync:` version 1 - `STAT`, `LIST` (`DENT`… `DONE`), `RECV`
  (`DATA` chunks of 64 KiB, `DONE`, or `FAIL`), `SEND` (data collected, then one event), `QUIT`.
  The device announces only `shell_v2`, so a current adb uses exactly these.

## What the handler decides

| Event | Raised by | Answers |
|---|---|---|
| `adb_connect` | CNXN, after authentication | `adb_accept {product, model, device}`, `adb_refuse` |
| `adb_shell_command` | `shell:`, `shell,v2:`, `exec:` | `adb_shell_output {stdout, stderr, exit_code, encoding}`, `adb_refuse` |
| `adb_stat` | sync `STAT` | `adb_stat_result {exists, kind, size, permissions, mtime}` |
| `adb_list` | sync `LIST` | `adb_directory_listing {entries}` |
| `adb_pull` | sync `RECV` | `adb_file_content {data, encoding}`, `adb_fail {message}` |
| `adb_push` | sync `SEND` … `DONE` | `adb_ok`, `adb_fail {message}` |

The banner names may not contain the banner's own delimiters (`;`, `=`, `:`); spaces become
underscores, as adb shows them. A pushed file reaches the handler as text when it is UTF-8
and as hex otherwise.

## Failure modes and bounds

- Nobody admits the host (refusal, model error, invalid answer): no CNXN is sent and the
  connection closes - the host never sees a connected device.
- A shell command nobody answers: the stream is refused (CLSE), never an empty success.
  `STAT` and `LIST` have no failure reply, so a missing answer closes the stream rather than
  claiming "does not exist" or "empty". `RECV` and `SEND` fail with `FAIL` and the fixed
  category text of `WireFailure`. `decision=` tags as elsewhere; nothing of an error reaches
  the wire.
- 16 streams per host (`MAX_STREAMS`; the next OPEN is refused), a pushed file at
  `max_push_bytes` (default 1 MiB, ceiling 16 MiB), a binary one at 64 KiB (it is shown as
  hex), a pull at 1 MiB, shell output at 1 MiB per channel, a sync path at 1024 bytes, a
  listing at 1024 entries. A malformed sync request closes its stream; a bad header, an
  unknown command, a second CNXN or a bad checksum closes the connection. Idle deadline
  `idle_timeout_secs` (default 3600: adb keeps its transport open between commands).

## Not implemented

Interactive shells (`shell:` with no command, `pty`), sync v2 (`STA2`, `LIS2`, `SND2`, `RCV2`)
and compression, TLS (`STLS`), `tcp:`/`localabstract:` forwarding, `reboot:`, `root:`,
`remount:`, `jdwp`, and `adb install` (which needs `cmd`/`abb`). Each is refused with CLSE.

## Maturity

Beta. Android's own adb (platform-tools 37) and the Python adb-shell 0.4.4 each complete a
session in `tests/server/adb/real_client_test.rs`, which fails without them: authentication
(adb by a presented key, adb-shell by an authorized key's signature, with checksums), shell,
exec, list, stat, pull and push, and their failures. No pcap oracle in the suite (Wireshark's
adb dissector is for USB captures and the TCP transport only by heuristic) and no fuzz target.

# ADB client tests

- `session_test.rs` runs the client against a scripted device (`device`) that records every
  message: the CNXN it sends, shell over the v2 shell protocol with stderr and the exit
  status, a refused shell, STAT, LIST with a directory and a link, a pull delivered in two
  payloads split inside a chunk header, a refused pull, a push split to the device's
  4096-byte payloads (its SEND, DATA and DONE checked byte for byte) and a refused one, and
  actions refused before the wire. At connect: a device demanding authentication from a
  client without a key, a device not in the `device` state, an oversized first message, an
  unreadable key file, and the signature-then-public-key sequence with the signature verified
  against the device's token. Finally a NetGet pair with an authorized key, which shows only
  that the two agree.
- `e2e_test.rs` runs the binary with a mocked model against the scripted device:
  `open_client`, then a shell command, a pull of the file it printed, and a disconnect, each
  asserted as the message the device received. 4 model calls.

No real adbd: see `src/client/adb/AGENTS.md`.

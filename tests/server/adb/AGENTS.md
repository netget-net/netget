# ADB server tests

- `wire_test.rs` speaks messages by hand (`Host`). The device is a script handler
  (`DEVICE_SCRIPT`): a Pixel 8 with a hello.txt and a Download directory under /sdcard, a few shell
  commands, pulls of text, binary and a 300 000-byte file, pushes refused outside `/sdcard`,
  and anyone admitted whose key is not labelled `mallory@`. Covered: the v2 shell protocol and
  the legacy shell and exec, refused and unoffered services, a host's close answered, data for
  a closed stream; a 0x01000000 host with checksums both ways and 4096-byte payloads (600 000
  bytes in 147 writes), a corrupt checksum; every sync request and its replies, a push split
  across writes, binary pushes as hex, `max_push_bytes` and the 64 KiB binary limit, malformed
  sync requests; authentication by an authorized key's signature (a wrong signature re-asked,
  four failures closing), by the handler on a presented key, a presented key refused in
  `keys` mode, a malformed key, and bad startup parameters; the payload bound on both sides,
  a bad magic, an unknown command, a second CNXN, the 16-stream cap, the idle deadline; and
  what a host sees when no handler answers each request or answers unusably.
- `e2e_test.rs` runs the binary with a mocked model: `open_server`, then `adb_connect`,
  `adb_shell_command` and `adb_pull`. 4 model calls.
- `real_client_test.rs` runs Android's `adb` through a private server port and HOME, and the
  Python adb-shell library (`adb_shell_peer.py`), each through connect, shell, exec, list,
  stat, pull and push, asserting what each host itself returned, and printing the events its
  messages raised. Both fail when absent: `brew install android-platform-tools` /
  `apt-get install adb`, and `python3 tests/server/adb/install_peers.py <root>` for
  NETGET_ADB_PYTHON.

`test_adbkey.pem` is an RSA-2048 key generated for these tests; it authenticates nothing.

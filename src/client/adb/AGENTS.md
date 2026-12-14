# ADB client (an adb host)

Connects straight to a device's adbd over TCP - a phone after `adb tcpip 5555`, an emulator,
NetGet's own ADB server - not to a local adb server on 5037. Framing, sync and the shell
protocol are `crate::server::adb::wire`; keys and signatures `crate::server::adb::keys`.

## Connect

CNXN at version 0x01000001 with a 256 KiB maximum and `features=shell_v2`. A device that
answers `AUTH TOKEN` needs `private_key_path` (a PKCS#8 PEM RSA-2048 key, the format of adb's
own `adbkey`): the token is signed first, and when the device asks again the public key is
sent with the label `netget@netget` and the device has `APPROVAL_TIMEOUT` (60 s) to accept
it. A device without the key fails the connect. A banner that is not `device::…` (an
unauthorized, offline or recovery device) fails it too. The connected event carries the
product, model and device names and the features.

## Actions and events

One stream per action, one action at a time:

| Action | Service | Event |
|---|---|---|
| `adb_shell {command}` | `shell,v2,raw:` (with stderr and the exit status), or `shell:` without `shell_v2` | `adb_shell_result` |
| `adb_stat {path}` | sync `STAT` | `adb_stat_result` |
| `adb_list {path}` | sync `LIST` | `adb_directory` |
| `adb_pull {path}` | sync `RECV` | `adb_file` (text, or hex when not UTF-8), or `adb_result` for `FAIL` |
| `adb_push {path, data, encoding, permissions}` | sync `SEND` … `DONE` | `adb_result` |
| `disconnect` | - | - |

Writes respect the device's maximum payload and wait for each OKAY. A refused OPEN is an
`adb_result` with `ok: false`; anything malformed from the device ends the connection.

## Bounds

1 MiB per file and per shell output, 4096 listing entries, 256 KiB per payload (4096 before
the device's CNXN), 30 s deadlines.

## Maturity

Experimental: the suite runs against a scripted device and NetGet's own server only
(self-served). The real adbd on the development machine is inside an Android emulator image,
which CI runners cannot boot; driving it would be the evidence that makes this Beta.

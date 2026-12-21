# Manual hardware validation

Use a dedicated test host and explicitly selected test hardware. The local lanes below
leave host networking, device drivers and permissions as configured by the operator. They
run independently of hosted CI and supply evidence only for the operation exercised.

Run one lane at a time from the repository checkout. `NETGET_HARDWARE_FIXTURE=1` chooses the
dedicated fixture. The helper reports `VERIFIED` after exactly one selected hardware test
passes, `UNCOVERED` when a prerequisite is absent or no test ran, and `FAILED` when the test
command failed. The BlueZ lane is a preflight. Record the observed result and environment
when you run a lane. Keep fixture output local.

## BlueZ advertising

Use Linux with a running `bluetoothd`, permission to talk to BlueZ over D-Bus, a powered
controller that can advertise, and a second radio or scanner that shows iBeacon fields. The
NetGet binary needs the `bluetooth` feature. Run the local preflight against the default adapter.

```sh
NETGET_HARDWARE_FIXTURE=1 scripts/validate-hardware.sh bluez
```

A controller response leaves the radio coverage `UNCOVERED` until the scanner observes
the frame. On the dedicated host, use the adapter name for that fixture and a static reply
to emit a test-only UUID, major and minor. The process ends the advertisement after 30 seconds.

```sh
netget --server 'Bluetooth LE Beacon' --server-params '{"adapter":"hci0"}' \
  --server-handlers '[{"event_pattern":"beacon_started","handler":{"type":"static","actions":[{"type":"start_ibeacon","uuid":"0d7943b4-c6cb-41db-9ad9-90da154e475d","major":32,"minor":1,"measured_power":-59}]}}]' \
  --no-model --run-for 30
```

With scanning active on the second radio, match the full UUID, major `32`, minor `1`, and
the advertised measured power `-59` when the scanner exposes it. Then confirm that new
packets with that identifier stop arriving after NetGet exits. Record the adapter and
scanner used, the fields they observed, and any field the scanner omits. Startup status
alone gives no over-the-air evidence.

## USB bulk OUT

Connect a dedicated device whose firmware accepts the test bytes `de ad be ef` on a known
bulk OUT endpoint. Select its exact hexadecimal VID and PID, optional decimal interface number,
and decimal endpoint number from 1 to 15. The fixture needs permission to open and claim that
interface. Keep other devices with the same VID and PID disconnected for the run.

```sh
NETGET_HARDWARE_FIXTURE=1 NETGET_USB_TEST_DEVICE=1234:5678:0 \
  NETGET_USB_TEST_OUT_EP=2 scripts/validate-hardware.sh usb
```

Replace the example identifiers with those of the actual fixture. The test requires the
USB client to open the device, complete a four-byte OUT transfer, and detach. The run does
not measure USB/IP, other transfer types, or what the device firmware does with the bytes.

## Privileged loopback capture

Use a Unix host with libpcap development files and permission for the test process to open
a loopback capture handle. Linux needs `CAP_NET_RAW` or root. On macOS or BSD the process
needs access to the appropriate BPF device. Start the helper in an environment that already
has the necessary permission.

```sh
NETGET_HARDWARE_FIXTURE=1 scripts/validate-hardware.sh capture
```

The Ethernet server opens libpcap on `lo` or `lo0` with a filter on the fixture's assigned
UDP port. The access log must show the exact test payload from `127.0.0.1` and the static
handler's action for that frame. This lane covers passive loopback capture.

On 21 December 2026, the macOS 27 arm64 host opened `lo0` with BPF access through the
`access_bpf` group. The filtered loopback test verified the live packet and its recorded
rule action. The separate invalid-BPF test verified startup refusal.

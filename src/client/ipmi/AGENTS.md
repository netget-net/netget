# IPMI client (an RMCP+ console)

Talks to a BMC the way `ipmitool -I lanplus` does, on the server module's codec
(`server::ipmi::codec`), driven through `client::exchange_loop`.

## The session (`connect`)

Get Channel Authentication Capabilities (IPMI v1.5 framing) → Open Session with the
`cipher_suite` startup parameter (2, 3, 16 or 17; default 17) → RAKP 1/2, where the BMC's
RAKP 2 code is verified (a mismatch sends RAKP 3 with status 0x0F and fails the connect) →
RAKP 3/4, where the RAKP 4 integrity check value is verified → Set Session Privilege Level to
`privilege` (default administrator). Any refusal or timeout fails the connect with the status
by name; the password never appears in an event or a log line (`password` is redacted).

## What the handler does

| Action | Puts on the wire |
|---|---|
| `ipmi_get_device_id` | App 0x01 |
| `ipmi_get_chassis_status` | Chassis 0x01 |
| `ipmi_chassis_control {operation}` | Chassis 0x02 (power_down, power_up, power_cycle, hard_reset, pulse_diagnostic_interrupt, soft_shutdown) |
| `ipmi_raw {netfn, command, data, encoding}` | any request (data hex or utf8, at most 240 bytes) |
| `disconnect` | Close Session, then the client ends |

Each answer is an `ipmi_response` event: the completion code, the data as hex, and decoded
fields for Get Device ID (`firmware`, `manufacturer_id`, …) and Get Chassis Status
(`power_on`, `power_restore_policy`, faults). A request is retransmitted (3 attempts, 1 s
each); no answer is an `ipmi_response` with `error`. The chain action → event → action runs
through the exchange loop's queue (`QUEUE` 32), so the handler can continue a conversation as
long as it keeps answering.

## Maturity

Beta: pyghmi's BMC (pure Python, its own RMCP+ stack) is the peer in
`tests/client/ipmi/real_server_test.rs`, failing when `NETGET_IPMI_PYTHON` is unset; the BMC
records the power-on the handler asked for, and the control (handler answers nothing) leaves
the BMC untouched, read back by ipmitool. NetGet's own BMC covers the other suites and the
refusals (`session_test.rs`), which is not evidence.

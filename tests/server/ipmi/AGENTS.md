# IPMI server tests

- `support.rs` holds the BMC used by the real-client tests — a session script (`admin` /
  `s3cret-pass` at administrator, anyone else `unauthorized_name`) and a command script (Get
  Device ID and Get Chassis Status from named fields, Chassis Control kept in the server's
  memory, anything else 0xC1) — and the console runners.
- `wire_test.rs` speaks raw RMCP: ASF ping/pong; Get Channel Authentication Capabilities
  without a session (and without asking the handler); Open Session refusing authentication
  "none" (status 0x04) with suite 17 opening as the control; both sides of `max_sessions`
  (2 open, the 3rd 0x01), of `session_timeout_secs` (the slot freed after about a second, not
  before) and of `MAX_DATAGRAM` (1024 read, 1025 dropped); bad startup parameters refused.
- `e2e_test.rs` runs the binary with a mocked model and ipmitool as the console:
  `open_server`, `ipmi_session_request`, `ipmi_command` (Get Device ID, which ipmitool
  1.8.19's `mc info` reads twice), plus the three PICMG/VITA probes it sends (HPM.x
  capabilities, PICMG and VITA properties), answered 0xC1. At most 7 model calls.
- `real_client_test.rs` runs ipmitool (`-I lanplus`, suites 2, 3, 17: `mc info`,
  `chassis power on`, `chassis status`, `chassis power status`) and FreeIPMI (`bmc-info`,
  `ipmi-chassis`, suite 17, `host:port`), with a wrong password and a refused user as the
  controls. Both fail when absent: `brew install ipmitool freeipmi`,
  `apt-get install ipmitool freeipmi-tools`.

The model is unreachable in the in-process tests (`http://127.0.0.1:1`).

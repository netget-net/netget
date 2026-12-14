# IPMI client tests

- `real_server_test.rs` runs pyghmi's `Bmc` (pyghmi 1.6.20, the BMC virtualbmc uses) from a
  Python named by `NETGET_IPMI_PYTHON` — the test fails, never skips, when it is unset. Set it
  up with `python3 -m venv /tmp/ipmi-venv && /tmp/ipmi-venv/bin/pip install pyghmi==1.6.20`.
  The BMC binds `::1`: pyghmi's internal wakeup socket breaks on an IPv4 bind. The handler
  powers the chassis on and reads the status; the BMC prints `POWER_ON`, which is the
  server-side evidence. The control answers nothing: the BMC prints nothing and ipmitool
  (a third party, not this client) reads the power as off. A wrong password fails the connect.
- `session_test.rs` runs against NetGet's BMC: every cipher suite (2, 3, 16, 17), a decoded
  Get Device ID, a raw command's completion code, the password absent from every event and
  log line, and a wrong password and a refused user failing the connect. Not evidence for the
  rating.

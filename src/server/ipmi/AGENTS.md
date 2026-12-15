# IPMI server (a BMC over RMCP / RMCP+)

What `ipmitool -I lanplus`, FreeIPMI and other consoles talk to on UDP 623. Hand-written over
Tokio UDP: `codec.rs` is the wire (RMCP, ASF, the IPMI v1.5 and v2.0 session wrappers, the IPMI
message with its two checksums, Open Session, RAKP 1-4, HMAC and AES-CBC-128; shared with the
client), `mod.rs` the session machine, `actions.rs` the handler vocabulary.

## What Rust owns

- **ASF Presence Ping** is answered with a Pong that announces IPMI.
- **Sessionless channel commands** (IPMI v1.5 or v2.0 framing, session id 0): Get Channel
  Authentication Capabilities (IPMI v2.0 extended data, RMCP+ only, non-null user names),
  Get Channel Cipher Suites (the four suites below, paginated 16 bytes at a time). Get Session
  Challenge and Activate Session (IPMI v1.5 sessions) are answered `0xC1`: v1.5 authentication
  is MD5/password-in-clear and is not offered.
- **Cipher suites** 2 and 3 (RAKP-HMAC-SHA1, HMAC-SHA1-96, none or AES-CBC-128) and 16 and 17
  (RAKP-HMAC-SHA256, HMAC-SHA256-128, none or AES-CBC-128). Authentication "none" is refused
  at Open Session (status 0x04), so there is no session without a password.
- **The handshake**: Open Session (algorithm, role and session-count checks), RAKP 1 → the
  `ipmi_session_request` event → RAKP 2, RAKP 3 verification (status 0x0F on a bad code),
  RAKP 4. The session integrity key, K1 and K2 are derived as IPMI 2.0 §13.31-13.32 say; Kg is
  the user key (no BMC key).
- **Active sessions**: AuthCode verification, decryption, a 16-wide sequence window (replays
  and old sequence numbers are dropped), Set Session Privilege Level against the privilege the
  handler granted (0x81 above it), Close Session. Requests and responses carry the IPMB
  addresses and sequence numbers of the request.
- Sessions idle for `session_timeout_secs` are removed (checked on every datagram).

## What the handler decides

| Event | Raised by | Answers |
|---|---|---|
| `ipmi_session_request` | RAKP 1 (user name, requested privilege, negotiated algorithms) | `ipmi_accept_session {password, max_privilege}`, `ipmi_reject_session {reason}` |
| `ipmi_command` | every IPMI request in an active session that Rust does not own | `ipmi_response {completion_code, data, encoding}`, `ipmi_device_id {…}`, `ipmi_chassis_status {…}` |

The password is supplied per session by the handler, so a script or static rule is the BMC's
user table; NetGet stores none. `ipmi_command` names the command (`get_device_id`,
`chassis_control` with its `operation`, …) and carries the request bytes as hex.

## Failure modes and bounds

- RAKP 2 on a refusal: `ipmi_reject_session` maps its reason to the RAKP status
  (`unauthorized_name` 0x0D, `unauthorized_role` 0x0A, `insufficient_resources` 0x01);
  model failure is 0x01 when overloaded, 0x0D otherwise (`decision=fail_closed_llm_*`).
- A command the handler fails on is answered completion code 0xC0 (node busy) when overloaded,
  0xFF (unspecified) otherwise. More than `MAX_PENDING_COMMANDS` (4) in flight per session is
  answered 0xC0 without asking.
- `MAX_DATAGRAM` (1024): a larger datagram is dropped (`decision=fail_closed_oversized`).
  `max_sessions` (default 32, at most 256): one more Open Session is status 0x01.
  `session_timeout_secs` (default 60, 1-3600). Response data is at most 240 bytes.
- No decoder recurses; every length is checked against the datagram before it is used.

## Limits worth knowing

- No IPMI v1.5 sessions, no Serial over LAN (payload type 1), no OEM payloads, no Kg (BMC key),
  no "name-only lookup" distinction beyond reporting it.
- Port 623 is privileged; tests bind port 0.

## Maturity

Beta: ipmitool (lanplus, suites 2, 3 and 17) and FreeIPMI (`bmc-info`, `ipmi-chassis`, suite
17) each complete sessions with device id, chassis status and chassis control in
`tests/server/ipmi/real_client_test.rs`, failing when absent. Not Stable: no pcap oracle
(tshark's IPMI dissector cannot read encrypted RMCP+), no fuzz target.

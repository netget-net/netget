# PTP server (IEEE 1588 unicast grandmaster)

A PTPv2 (IEEE 1588-2019) grandmaster over UDP: the event port (319) carries Sync and
Delay_Req, the general port (320) Announce, Follow_Up, Delay_Resp and Signaling. `codec.rs` is
the wire, `mod.rs` the master, `actions.rs` the handler vocabulary.

## What Rust owns

- **Unicast negotiation** (§16.1): REQUEST_UNICAST_TRANSMISSION for Announce, Sync and
  Delay_Resp is answered with GRANT_UNICAST_TRANSMISSION; a renewal of what was granted (same
  port identity, message type, period and sender) is re-granted without asking, for no longer
  than the handler granted the first time;
  CANCEL_UNICAST_TRANSMISSION removes the grant and is acknowledged. Other message types
  (Pdelay, Management) are denied (a grant with duration 0).
- **Transmission**: every 20 ms the schedule sends what is due — Announce with the
  grandmaster dataset from the startup parameters, and two-step Sync followed by Follow_Up
  carrying the software send time. A Delay_Req from a port with a Delay_Resp grant (and from
  the same IP address) gets a Delay_Resp with the receive time; without one it is dropped
  (`decision=fail_closed_no_grant`, INFO).
- **Time**: the system clock plus `utc_offset` (TAI, `ptpTimescale` set).
- **Addressing**: a port's general messages go to the address its Signaling came from; its
  event messages to the port number before (319 beside 320). Tests bind such a pair.
- `domain` messages of another domain are ignored. The clock identity is random per start,
  EUI-64 shaped (`xxxxxx.fffe.xxxxxx`).

## What the handler decides

| Event | Raised by | Answers |
|---|---|---|
| `ptp_unicast_request` | a new request for unicast Announce, Sync or Delay_Resp | `ptp_grant_unicast {duration}`, `ptp_deny_unicast` |

## Failure modes and bounds

- Model failure, silence or an unusable answer is a denial — a grant with duration 0, PTP's
  own refusal — tagged `decision=fail_closed_llm_*`, `model_silent` or
  `fail_closed_invalid_reply`.
- Rate: `logInterMessagePeriod` below -4 (more than 16 a second) or above 6, or a duration of
  0, is denied without asking (`decision=fail_closed_rate`).
- `max_grants` (default 64, 1-1024) across all ports, counting requests waiting on the
  handler; `MAX_PENDING` (16) waiting at once; over either is a denial
  (`decision=fail_closed_capacity`). A grant never lasts longer than the port asked for, and
  `max_grant_secs` (default 300, 1-3600) caps every grant.
- `MAX_MESSAGE` (512): a larger datagram is dropped (`decision=fail_closed_oversized`);
  `MAX_TLVS` (8) per Signaling message.
- One connection row per Signaling datagram (connectionless); grants live in the master's own
  table and end by themselves.

## Limits worth knowing

- Unicast only: no multicast, no best master clock algorithm (always grandmaster), no peer
  delay, no management, no transparent or boundary clock. Software timestamps only, so the
  precision is the host's, not a NIC's.
- 319 and 320 are privileged ports.

## Maturity

Experimental. No third-party PTP peer runs in the suite: linuxptp's `ptp4l` is Linux-only and
binds the fixed ports 319/320, so it needs a Linux host or container with the server
reachable on those ports. The hand-written slave in `tests/server/ptp` checks the wire.

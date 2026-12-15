# PTP grandmaster tests

- `wire_test.rs` is a hand-written unicast slave on the server's codec: an event socket and a
  general socket on the next port, as 319/320 pair. Covered: grants for Announce (the
  grandmaster dataset from the startup parameters), Sync with its Follow_Up (granted for the
  30 s asked although the handler offered 60; two-step flag,
  TAI from the system clock) and Delay_Resp (sequence id and requesting port identity
  echoed); a renewal answered without a decision and for no longer than the first grant
  (60 s although 120 asked); cancel acknowledged; a handler denial and model failure as a grant of duration 0; a Delay_Req without a grant dropped; both sides of
  the rate bound (2^-5 s denied without asking, 2^-4 s granted), of `max_grants` (1 granted,
  the next denied), of `max_grant_secs` (a longer grant capped, its Announces ending with it)
  and of the datagram size (512 read, larger dropped); bad startup parameters refused.
- `e2e_test.rs` runs the binary with a mocked model: `open_server`, then one
  `ptp_unicast_request` granted for the model's duration, after which Sync and Follow_Up
  arrive. 2 model calls.

No third-party PTP peer runs here: linuxptp's `ptp4l` is Linux-only and binds the fixed ports
319/320 (privileged; on macOS a non-root process cannot bind them on loopback). Running it
needs a Linux host or a container with NetGet reachable on 319/320, which is why the protocol
is Experimental.

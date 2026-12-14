# NAT-PMP / PCP client tests

- `session_test.rs` runs the client against NetGet's gateway (in-process): the address, a map
  and its deletion under NAT-PMP with the gateway's own record of the request; a PCP MAP the
  gateway refuses, reported by result name; and a silent UDP socket, which must see exactly
  four attempts before the client reports `no_answer`. It also holds the test for the shared
  `client::exchange_loop` chain bound (`MAX_FOLLOWUP_DEPTH` = 8): a handler that answers every
  address with another query sees the connect event and seven addresses, and the eighth is
  logged ("the chain reached 8 answers") and not offered to it.

No third-party gateway is in the suite (miniupnpd needs a Linux firewall backend), so the
client is Experimental.

# NAT-PMP / PCP gateway

A home-gateway port mapper on UDP 5351: NAT-PMP (RFC 6886, version 0) and PCP (RFC 6887,
version 2) on the same socket, told apart by the first byte. Hand-written over Tokio UDP:
`codec.rs` is both wire formats (shared with the client), `mod.rs` the gateway, `actions.rs`
the handler vocabulary. No packet is forwarded: the gateway keeps a table of mappings and
answers as a real one would.

## What Rust owns

- **External address** (NAT-PMP opcode 0) from the `external_address` startup parameter
  (default 192.0.2.1, a documentation address). The epoch is seconds since the server started.
- **Renewals** (a request for a mapping the client already holds) and **deletions** (lifetime
  0; NAT-PMP internal port 0 deletes every mapping of that host and transport) are answered
  without asking. Lifetimes are capped at `max_lifetime_secs`.
- **PCP rules**: the client address field must be the sender's (`ADDRESS_MISMATCH`); an
  unknown mandatory option (code < 128) is `UNSUPP_OPTION`; a renewal or deletion with another
  nonce is `NOT_AUTHORIZED`; ANNOUNCE is answered with lifetime 0; error results carry a
  30-second lifetime. PEER requests are decided like MAP requests.
- **Duplicate suppression**: a retransmission of a request already waiting on the handler gets
  no second model call; the first answer serves it.
- Port allocation: the port the handler names, else the client's suggestion, else its internal
  port, moved up to the next one no other mapping of that transport holds.

## What the handler decides

| Event | Raised by | Answers |
|---|---|---|
| `nat_pmp_mapping_request` | a new NAT-PMP map, PCP MAP or PCP PEER request | `grant_mapping {external_port, lifetime, external_address}`, `refuse_mapping {reason}` |

`refuse_mapping`'s reason maps to both vocabularies: `not_authorized` (2 / 2),
`no_resources` (4 / 8), `network_failure` (3 / 7), `cannot_provide_external` (4 / 11),
`unsupported_protocol` (2 / 9) as (NAT-PMP result / PCP result).

## Failure modes and bounds

- Model failure: NAT-PMP 4 (out of resources) / PCP 8 when overloaded, NAT-PMP 3 (network
  failure) / PCP 7 otherwise; `decision=fail_closed_llm_*` in the log. A grant the handler
  wrote wrongly is a network failure (`decision=fail_closed_invalid_reply`).
- `MAX_MESSAGE` (1100, PCP's maximum): a larger datagram is dropped
  (`decision=fail_closed_oversized`). `MAX_OPTIONS` (16) PCP options; one more is
  `MALFORMED_OPTION`.
- `max_mappings_per_client` (default 64, at most 4096), counting mappings and requests waiting
  on the handler: one more is NAT-PMP 4 / PCP `USER_EX_QUOTA`. `MAX_PENDING` (64) requests
  waiting on the handler across all clients; `MAX_MAPPINGS` (16384) in the table.
- One connection row per datagram; the protocol is connectionless and the idle sweep reaps
  them.

## Maturity

Beta for NAT-PMP: libnatpmp's `natpmpc` reads the address, maps, deletes and reports a refusal
in `tests/server/nat_pmp/real_client_test.rs`, failing when absent. PCP has no third-party
client in the suite (only the hand-written one), so the rating does not cover it. Not Stable:
no pcap oracle run, no fuzz target.

# NAT-PMP / PCP client

Asks a gateway for its external address and for port mappings, on the server module's codec
(`server::nat_pmp::codec`), driven through `client::exchange_loop`. `protocol_version`
(`nat-pmp`, the default, or `pcp`) picks the wire format for the client's life.

| Action | Request | Answer event |
|---|---|---|
| `nat_pmp_get_external_address` | NAT-PMP opcode 0 (refused under PCP, which has no such request) | `nat_pmp_external_address` |
| `nat_pmp_map {transport, internal_port, suggested_external_port, lifetime}` | NAT-PMP map / PCP MAP | `nat_pmp_mapping` |
| `nat_pmp_delete {transport, internal_port}` | the same with lifetime 0 | `nat_pmp_mapping` |
| `disconnect` | — | — |

Results are reported by name (`success`, `not_authorized`, `no_resources`, …). Requests are
retransmitted from 250 ms, doubling, four attempts (3.75 s) — RFC 6886's schedule, cut short;
then the result is `no_answer`. Under PCP each mapping keeps one random nonce for the
client's life, so renewals and deletions match it. Nothing renews a mapping by itself.

The client needs no privilege: it sends from an ephemeral port, and NAT-PMP answers to the
sender.

## Maturity

Experimental: no third-party gateway runs in the suite (miniupnpd needs a Linux firewall
backend). `tests/client/nat_pmp/session_test.rs` drives it against NetGet's gateway and a
silent socket, which is not evidence for Beta.

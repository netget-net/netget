# PPPoE access concentrator (RFC 2516)

NetGet as the BRAS a PPPoE host dials. Rust owns the whole wire: discovery, the RFC 1661
automaton for LCP and IPCP, PAP and CHAP-MD5 verification. The model (or a rule) makes four
decisions and nothing else.

| File | What |
|---|---|
| `codec.rs` | Pure codec: Ethernet (one 802.1Q tag), PPPoE header and tags, PPP protocol field, control packets, options, PAP, CHAP-MD5, an IPv4 header summary |
| `fsm.rs` | The RFC 1661 §4 option-negotiation automaton (Restart timer, Max-Configure, Max-Terminate, Max-Failure), shared by both roles |
| `negotiation.rs` | What LCP and IPCP ask for and accept, for the concentrator and the host |
| `link.rs` | The `raw` and `udp` transports, shared with `src/client/pppoe/` |
| `actions.rs` | Events, actions, metadata, startup parameters |
| `mod.rs` | Discovery handling and one task per session |

## Where the codec came from

`codec.rs` started as an untracked file found in the main checkout (dated 11 December 2026,
origin unknown). It was read against the RFCs and kept: the PPPoE codes and tag numbers (RFC
2516 §5 and Appendix A), the LCP/IPCP/PAP/CHAP codes and option numbers (RFC 1661 §5–6, RFC
1332, RFC 1877, RFC 1334 §2, RFC 1994 §4), the 1492 MRU (RFC 2516 §7) and the CHAP digest order
`MD5(Identifier || secret || Challenge)` (RFC 1994 §2.2) are all as specified, every declared
length is checked before it is used, and no walker recurses. Added to it: FCS-Alternatives
(option 9, which RFC 2516 §7 says must be rejected), the session-id range, `AuthProtocol`,
`ipv4_option` and `summarise_ipv4`. Its tests are `tests/server/pppoe/codec_test.rs`.

## Transports

* `transport: "raw"` (default): EtherTypes 0x8863/0x8864 on the server's `interface`, through
  `server::profinet::l2::open_packet_socket` (pnet: `AF_PACKET` on Linux, BPF on macOS). It
  needs packet capture (`PrivilegeRequirement::PacketCapture`), not raw IP sockets, and no
  libpcap, so the protocol is gated only `not(target_arch = "wasm32")` and builds and tests
  without the `libpcap` feature. **The raw path has not been run against a real interface.**
* `transport: "udp"`: one whole Ethernet frame per datagram on `host:port`, with
  `startup_privilege_requirement` returning `None` for it. The concentrator learns which
  datagram source each MAC spoke from (bounded at `link::MAX_LEARNED_PEERS`). Real hosts reach
  it through `tests/server/pppoe/peer/relay.py`.

## Decisions, and failing closed

| Event | Answer | No answer | Backend failure |
|---|---|---|---|
| `pppoe_padi` | `offer_pppoe_service` → PADO; `ignore_pppoe_discovery` → nothing | nothing (`fail_closed_no_action`) | nothing (`fail_closed_llm_error`) |
| `pppoe_padr` | `accept_pppoe_session` → PADS with a session; `refuse_pppoe_session` → Generic-Error PADS | Generic-Error PADS, session 0 | AC-System-Error (overloaded) or Generic-Error PADS with the `WireFailure` text |
| `pppoe_auth_request` | `authenticate_peer {secret}` → NetGet checks; `reject_peer` | PAP Nak / CHAP Failure, then Terminate | same |
| `pppoe_ipcp_request` | `assign_ip_address`; `refuse_ip_address` | Terminate | Terminate |

All four are `EventType::decision_only`. There is no "accept" for authentication: the model
names the secret and NetGet compares the PAP password (`constant_time_eq`) or the CHAP-MD5
response (`chap_md5_matches`). A secret that does not match is `decision=credentials_mismatch`,
distinct from `model_reject` and the `fail_closed_*` tags.

Discovery is answered in Rust where the RFC leaves no choice: a PADR without this server's
AC-Cookie (`MD5(per-server key || host MAC)`) is dropped without asking; a PADR for a service no
current PADO offered (`OFFER_TTL`) gets Service-Name-Error; a repeated PADR whose PADS was lost
gets the same PADS again. Host-Uniq and Relay-Session-Id are echoed in PADO and PADS.

`send_lcp_echo_request` and `terminate_pppoe_session` are not answers to any event: each session
registers a peer channel, so `send_to_peer` (MCP, dashboard) pushes them into a live session.

## Bounds

| Bound | Parameter / constant | Behaviour |
|---|---|---|
| Sessions | `max_sessions` (`MAX_SESSIONS` 64) | PADI unanswered, PADR → AC-System-Error |
| Discovery per MAC | `discovery_per_mac` / `discovery_window_secs` (10 per 10 s) | dropped, `decision=dropped_rate_limit` |
| Discovery decisions in flight | `MAX_PENDING_DECISIONS` 32 | dropped, `decision=dropped_busy` |
| MACs tracked | `MAX_TRACKED_MACS` 4096 (rate table, offers) | oldest forgotten |
| Frame size | `codec::MAX_ETHERNET_FRAME` 1518 | larger datagrams skipped |
| PPP information vs MRU | the MRU this side negotiated (≤ 1492) | dropped, `decision=dropped_oversize` |
| Session queue | `SESSION_QUEUE` 64 | frames dropped |
| Authentication | `auth_timeout_secs` (30) | Terminate, `decision=fail_closed_auth_timeout` |
| Idle | `idle_timeout_secs` (300) | Terminate, `decision=idle_timeout` |
| Retransmission | `restart_timer_secs`, `max_configure`, `max_terminate`, `max_failure` (RFC 1661 defaults 3/10/2/5) | the automaton gives up; the session ends with PADT |

## In scope, and not

In: one PPPoE session per PADR, PAP, CHAP-MD5, IPCP with IP-Address and the RFC 1877 DNS
options, LCP Echo both ways, Code-Reject, Protocol-Reject (IPv6CP, CCP and anything else once
LCP is open), Terminate, PADT both ways, one 802.1Q tag (replies mirror it).

Out: session data is counted and summarised in a DEBUG line (`summarise_ipv4`), never routed and
never raised to the model; IPv6CP, CCP, MS-CHAP, EAP, multilink, QinQ, PADM/PADN (RFC 4039),
PPP-Max-Payload (RFC 4638, the tag is ignored). LCP renegotiation is handled by restarting the
session's phases (authentication and IPCP run again).

Two departures from the RFC 1661 table, both in `fsm.rs`: a Terminate-Request during
negotiation or in Opened ends the automaton at once rather than passing through Stopping, and
the session ends when Max-Configure requests go unanswered.

## Evidence

`tests/server/pppoe/AGENTS.md`. Maturity is Experimental: the real-host tests (pppd with the
kernel driver, pppd over rp-pppoe) pass locally but need a rootful container runtime, and no CI
job has run them yet; the raw transport has never run.

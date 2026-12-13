# PPPoE host (client)

NetGet dials an access concentrator: RFC 2516 discovery, then LCP, PAP or CHAP-MD5 and IPCP.
Everything on the wire is Rust, on the server's code: `src/server/pppoe/codec.rs`, `fsm.rs`
(the RFC 1661 automaton), `negotiation.rs` (`LcpPolicy::host`, `IpcpHost`) and `link.rs` (the
transports). This directory adds only the host's sequence and its vocabulary.

## Transports

`transport: "raw"` (default): `remote_addr` is the Ethernet interface, opened as a packet
socket (needs packet capture; **never run on a real interface**). `transport: "udp"`:
`remote_addr` is `HOST:PORT` of a link carrying one Ethernet frame per datagram — NetGet's own
PPPoE server on its udp transport, or `tests/server/pppoe/peer/relay.py` in front of a real
access concentrator. `local_mac` sets this host's address there.

## Sequence

1. PADI (Service-Name from `service_name`, an 8-octet random Host-Uniq), re-sent with the wait
   doubling from `restart_timer_secs`, `discovery_attempts` times.
2. PADOs carrying our Host-Uniq, an AC-Name and the Service-Name asked for are collected for
   `offer_window_ms` after the first (at most `MAX_OFFERS`).
3. **`pppoe_offers_received`** — the model chooses (`choose_access_concentrator {index,
   service_name?}`) or `disconnect`s. No usable answer ends the client
   (`decision=fail_closed_no_action` / `fail_closed_llm_error`); nothing is dialled by default.
4. PADR echoing AC-Cookie and Relay-Session-Id, re-sent like the PADI; a PADS with an error tag
   or session 0 ends the client with the tag's text.
5. LCP (MRU 1492, Magic-Number; ACCM/ACFC/PFC/FCS-Alternatives rejected). The host accepts an
   Authentication-Protocol of CHAP-MD5 or PAP when it has a `password`, Naks anything else
   toward CHAP-MD5, and rejects the option when it has no password.
6. PAP (Authenticate-Request re-sent on the restart timer, `max_configure` times) or CHAP
   (answers every Challenge with `MD5(id || password || challenge)` named `username`), bounded
   by `AUTH_TIMEOUT`.
7. IPCP asking for IP-Address 0.0.0.0 and, with `request_dns`, both DNS servers; Naks are
   adopted.
8. **`pppoe_session_up`** and, after an Echo-Request the model asked for,
   **`pppoe_echo_reply`**: `send_lcp_echo_request`, `terminate_pppoe_session`, `disconnect` or
   nothing (the session stays up). Chains are bounded by `MAX_FOLLOWUP_DEPTH`.

The same three actions arrive through the command channel (`send_to_client`). PADT and LCP
Terminate-Request from the access concentrator end the client; on any end with a session it
sends PADT unless the concentrator sent one.

`password` is masked by `utils::redact` (key name). It is sent to the peer only inside PAP or
hashed in CHAP, and never put in an event or a log line.

## Not done

No IPv6CP; IPv4 the concentrator sends is dropped (DEBUG line); one session per client; no
PADM/PADN; MS-CHAP and EAP are Nak'd toward CHAP-MD5.

## Evidence

`tests/client/pppoe/AGENTS.md`: rp-pppoe 4's `pppoe-server` with pppd 2.5, PAP and CHAP,
asserted from pppd's own log. Experimental: that evidence needs a rootful container runtime
and no CI job has run it.

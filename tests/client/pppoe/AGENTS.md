# PPPoE host tests

| File | Peer | What it proves |
|---|---|---|
| `e2e_test.rs` | NetGet's own access concentrator, in-process | The model's answers drive the host: it dials the AC the model picks, sends the Echo-Request it asks for, hangs up when told; and with no answer it dials nothing |
| `real_server_test.rs` | rp-pppoe 4 `pppoe-server` + pppd 2.5, in a container | A real session with PAP and with CHAP, asserted from pppd's and pppoe-server's own logs: the session is created, authentication succeeds (`PAP peer authentication succeeded`; for CHAP pppd logs only the `sent [CHAP Success` packet), the address is assigned, pppd answers the Echo-Request (pppd never logs LCP Echo packets, so the evidence is its Echo-Reply reaching NetGet), and pppd logs `LCP terminated by peer` after the model's terminate |

```bash
/Users/matus/dev/netget-build.sh cargo test --no-default-features \
    --features mcp-stdio,mcp-http,sqlite,terminal-snapshot --test client -- client::pppoe:: --test-threads=32
```

`real_server_test.rs` needs the image and the runtime described in
`tests/server/pppoe/AGENTS.md` (`NETGET_PPPOE_PEER_RUNTIME`, `install.sh`); it publishes the
container's relay on a free 127.0.0.1 UDP port and fails rather than skips without them.

## The client bar's fourth condition

Each real-server test is driven by a mock whose answers are the only way the session can
happen: without `choose_access_concentrator` no PADR is sent and pppoe-server never logs a
session; without `terminate_pppoe_session` pppd never logs `LCP terminated by peer`. The
in-process `without_a_choice_the_host_dials_nothing` is the control: the same offers with an
empty answer produce no PADS.

## LLM budget

`e2e_test.rs`: four calls (three, and one). `real_server_test.rs`: five (two, and three).

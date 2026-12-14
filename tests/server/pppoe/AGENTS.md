# PPPoE access concentrator tests

| File | Runs everywhere | What it proves |
|---|---|---|
| `codec_test.rs` | yes | The codec against literal RFC frames (three PPP literals copied from a pppd 2.5 trace), every peer-declared length on both sides of its bound, the CHAP-MD5 digest against Python-computed vectors, and the RFC 1661 automaton and LCP/IPCP policies packet by packet |
| `e2e_test.rs` | yes | The whole event → rule/model → action → frame path in-process over the udp transport, with a host played by the codec: a full CHAP session through a mocked model, every fail-closed exit, and the bounds |
| `real_client_test.rs` | needs the peer container | Real third-party hosts complete sessions: pppd 2.5 + the Linux kernel PPPoE driver (CHAP) and pppd over rp-pppoe 4's user-space `pppoe` (PAP) |

```bash
/Users/matus/dev/netget-build.sh cargo test --no-default-features \
    --features mcp-stdio,mcp-http,sqlite,terminal-snapshot --test server -- server::pppoe:: --test-threads=32
```

The suite needs no `libpcap` feature: the protocol's raw transport uses pnet, and every test
here uses the udp transport.

## LLM budget

Four calls, all in `a_chap_session_is_admitted_on_a_verified_secret` (PADI, PADR, auth, IPCP).
Every other test uses static rules, which cost no call, or `UNREACHABLE_LLM`
(`http://127.0.0.1:1`, where nothing listens), so an outcome there happened without a model.

## Why in-process

`server_startup`'s privilege gate would refuse `transport: "raw"` here, and the udp transport is
what the real peers reach anyway, so `e2e_test.rs` builds a `SpawnContext` and calls
`Server::spawn` directly, as `eapol` and `lldp` do. `real_client_test.rs` reuses its `start`.

## The real hosts

`peer/` holds the container: `Dockerfile` (Alpine 3.20: `ppp`, `ppp-pppoe`, `rp-pppoe`,
`python3`, `iproute2`), `run-host.sh` (a host dialling NetGet), `run-ac.sh` (rp-pppoe's
`pppoe-server` for `tests/client/pppoe/`), `relay.py` and `install.sh`.

The topology inside the container: a veth pair; the peer on `pe0`; `relay.py` on `pe1`
(promiscuous) copying every PPPoE frame, unmodified, between `pe1` and one UDP socket that talks
to NetGet's udp transport on the host's loopback (`host.containers.internal`). The relay is the
only code of ours in the container and it never parses past the EtherType.

Setting it up on this Mac (13 December 2026):

1. `docker` here is podman's CLI shim talking to a **rootless** podman machine, and a rootless
   container cannot open `/dev/ppp` (`Couldn't open the /dev/ppp device: Permission denied`).
   The same machine's root connection works, so the tests take the runtime from
   `NETGET_PPPOE_PEER_RUNTIME`:
   ```bash
   export NETGET_PPPOE_PEER_RUNTIME="podman --connection <machine>-root"   # podman system connection list
   NETGET_PPPOE_PEER_RUNTIME="$NETGET_PPPOE_PEER_RUNTIME" sh tests/server/pppoe/peer/install.sh
   ```
   (`install.sh` runs `docker build --load`; with podman, run `$NETGET_PPPOE_PEER_RUNTIME build
   -t netget-pppoe-peer:1 tests/server/pppoe/peer` instead.)
2. The kernel's `pppoe` module loads on demand inside the VM; nothing else is configured there.
3. `NETGET_PPPOE_PEER_HOST` overrides `host.containers.internal` (Docker Desktop:
   `host.docker.internal`). A Linux runner's bridge network cannot reach the host's 127.0.0.1,
   which is why CI lists these in the advisory group and has not run them.

Without the image or a runtime the tests fail with the command that fixes it; they never skip.

One rp-pppoe quirk worth knowing for `run-ac.sh`: `pppoe-server` starts pppd with its standard
streams closed, and pppd 2.5 started that way exits before logging anything, so each session
was "created" and "closed" in the same second. `run-ac.sh` points `pppoe-server -q` at a
two-line wrapper that gives pppd a stderr (`logfd 2`), which is also how the tests read pppd's
log.

## What is not covered

The raw transport (a packet socket on a real interface) has never run. No second, independent
PPP implementation: both hosts use pppd for LCP, PAP/CHAP and IPCP; only discovery and session
framing differ (pppd's plugin and the kernel driver, against rp-pppoe's user-space `pppoe`).
The pcap oracle is not wired in: it synthesises IP/TCP/UDP headers around a stream, and PPPoE
has no IP layer to synthesise.

# NetGet roadmap

NetGet's near-term goal is to make its existing protocol surface dependable as a test
fixture and as an operator-run service. Prioritize complete sessions against independent
peers, predictable headless execution, and reproducible releases. Choose new protocol work
where it completes a useful workflow and can inherit those same checks.

## First implementation

| Area | Work | Acceptance |
| --- | --- | --- |
| Headless lifecycle | Share connection retention across headless server runs, the dashboard and MCP. | The CLI metrics endpoint drops an expired datagram row while an equally idle TCP stream stays tracked and still echoes. |
| Fixture configuration | Preflight the action list before starting instances. | Malformed and unsupported entries fail with their position before a readiness report. Legacy aliases still work, including a wrapped STDIO action that keeps diagnostics off stdout. |
| Observability cost | Apply the access-log cutoff, owner and limit before formatting MCP results. | Polling preserves newest-first order and the existing output. Formatting borrows only the selected payloads. |
| Capture reporting | Distinguish an active MCP capture from a header-only file at startup. | A recording TCP client and a header-only Echo server report what each file contains. |
| HLS server | Exercise supplied multivariant and VOD media playlists against FFprobe. | FFprobe follows both playlists over loopback and decodes a supplied MPEG-TS segment. Beta covers serving supplied playlists and segments. |
| FastCGI client | Send a response-dependent request to an independent flup server. | The WSGI application observes parameters and a header derived from the previous response. Keep Experimental while completing the client evidence. |
| SMTP server | Exercise HELO, EXPN and HELP with smtplib, and capture both independent plaintext clients. | Both sessions complete mail delivery and pass the pcap oracle. Keep Beta while completing SMTPS and bounds evidence. |
| Fixture SDKs | Resolve explicit relative binary paths for Rust and Python callers. | Both launch the intended binary from their private working directory and preserve lookup for bare commands. |
| CI checks | Normalize rustfmt module paths before reachability comparison. | A shared snapshot module referenced through `..` is recognized and an undeclared Rust file still fails. |
| Container releases | Package the published Linux release archives through the tagged workflow. | Both archives pass their checksums and both digests pass version checks before manifest publication. Only the current GitHub release updates `latest`. |
| npm releases | Resume partial publication from archived tarballs. | The offline registry fixture interrupts after publishing a platform package. The retry verifies the published bytes against the archive, publishes the remaining packages with the launcher last, and refuses integrity mismatches. |

## Second implementation

| Area | Work | Evidence |
| --- | --- | --- |
| SMTP and TFTP | Exercise verified implicit TLS and SMTP command boundaries. Capture real TFTP transfers on the listener and transfer sockets, bound datagrams and keep the original final-ACK deadline. | Independent peers complete transactions. The tests check accepted and refused bounds, retry retirement, and the observed wire exchange. |
| FastCGI client | Bound response-driven requests per action chain and keep independent operator inputs usable. | Beta for Responder sessions. Flup echoes the POST chosen by a mocked model from its GET response. Removing response-action dispatch keeps the GET and loses the POST. |
| Portable fixtures | Load a versioned static HTTP document through CLI, MCP and WASM, with one shared validator. | The same artifact serves the fixture. Invalid fields and native-only capabilities fail before startup. |
| Ordered observability | Page MCP access-log summaries with an owner-scoped cursor and an explicit retention gap. | Tests drain interleaved owners past page boundaries and cover retention and state reset. Cursor polls and ID lookups seek directly into the retained ring. The [read-path timings](IMPROVEMENTS.md#23-architectural-ceilings-measured) use the dashboard projection and MCP tool router. |
| Dashboard rates | Sample lifetime traffic even when server history evicts a connection or a client counter resets. | A larger retired connection cannot mask live traffic, and a fresh instance starts at zero. |
| Model-free fixtures | Use `--no-model` in direct CLI runs and MCP fixtures. | With the same missing interpreter, the regular mode reaches the local mock backend and `--no-model` fails the event with zero model probes. Static requests succeed in both modes. |
| Capture and hardware | Record an independent Gopher client and TFTP transfers. Add local BlueZ, USB and privileged loopback lanes. | Capture tests read peer-visible traffic with Wireshark. The [hardware guide](../guides/HARDWARE_VALIDATION.md) defines prerequisites and what each lane can verify. |
| Deterministic scenarios | Record a local HTTP peer, export replay rules and compare ordered actions and replies on repeated fixture runs. | The [scenario runner](../guides/RECORD_AND_REPLAY.md) accepts rule and script fixtures and identifies the first divergence. |
| Protocol depth | Play HLS byte ranges with FFmpeg/nginx and send additional SSE headers against independent origins. | HLS validates exact partial responses across same-origin redirects. SSE tests confirm custom and resume headers reach the origin together. |

## Verification and remaining evidence

- SMTP and TFTP remain Beta. Curl and smtplib both deliver over verified implicit TLS. SMTP
  checks pipeline admission, decoded message size, event projection, DATA idle timeout, and
  the final reply before a handler-requested close. TFTP checks file and action boundaries, the two-second retry
  interval. Its listener fixture verifies recovery after 63 receive errors and an Error status
  after shutdown on the 64th consecutive error. Twelve SMTP and fifteen TFTP controls
  verified fixture sensitivity to tighter limits. Guard-removal evidence is still required. See the
  [SMTP test coverage](../../tests/server/smtp/AGENTS.md) and
  [TFTP test coverage](../../tests/server/tftp/AGENTS.md).
- SSDP keeps a bounded receive queue and reports dropped datagrams. SocketCAN bounds the
  transmit handoff and reports backpressure. The USB/IP handler tests cover LED coalescing,
  mass-storage telemetry drops, CDC overruns, and refusal of excess smartcard submissions.
- BlueZ advertising and USB bulk OUT need their dedicated fixtures. The libpcap lane filters
  one loopback destination port and checks the exact captured payload and handler action together.
- The archive-based release path passed on v0.3.14. Public checks found both container
  architectures and all seven npm packages. A clean npm install ran the packaged binary.

## Review and evidence

- Runtime and operator surfaces are anchored in [architecture](../agents/architecture.md),
  [CLI entry points](../../src/cli/AGENTS.md), [dashboard projection](../../src/tui/AGENTS.md),
  [MCP](../../src/mcp_stdio/AGENTS.md), and [AppState measurements](IMPROVEMENTS.md#23-architectural-ceilings-measured).
- Model and handler work follows the [action reachability](../agents/action-reachability.md)
  and [scripting](../../src/scripting/AGENTS.md) contracts. Browser and catalogue work follows
  the [WASM harness](../../web/README.md) and [site catalogue builder](../../site/build_catalog.py).
- Release and test changes use the [CI guide](../agents/ci.md),
  [test group map](../../tests/AGENTS.md), and [fuzz workspace](../../fuzz/README.md).
  See [server maturity](../agents/maturity-history.md) and
  [client maturity](../agents/client-maturity-history.md) for the protocol rating requirements.
- Derive the candidate list with `python3 scripts/beta_evidence_table.py --check` and
  `python3 scripts/beta_evidence_table.py --side client --check`. These are source screens.
  Check the peer implementation, run the evidence test, and read the packet assertions before
  changing a rating. See the [improvement backlog](IMPROVEMENTS.md) for individual defects.

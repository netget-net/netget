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
| Container releases | Package the published Linux release archives through the tagged workflow. | Both archives pass their checksums and both digests pass version checks before manifest publication. Only the current GitHub release updates `latest`. Validate the hosted path on the next tag. |
| npm releases | Resume partial publication from archived tarballs. | The offline registry fixture interrupts after publishing a platform package. The retry verifies the published bytes against the archive, publishes the remaining packages with the launcher last, and refuses integrity mismatches. |

## Next milestones

| Priority | Area and next change | Evidence to close it |
| --- | --- | --- |
| 1 | **Protocol quality.** Start with existing Beta servers whose two independent peers run locally. SMTP already exercises mail delivery with smtplib and libcurl. Complete coverage of implemented verbs and transport modes, including implicit TLS, and close each declared bound. TFTP is a follow-on after its real-transfer capture and fuzz coverage. | For each proposed Stable rating, record the two peers, the verbs they send, successful captures, a current fuzz run with the checked-in corpus, exact-bound and refusal controls, and both protocol documents. |
| 1 | **Client interoperability.** Finish the FastCGI action-follow-up and bounds checks. Use the same evidence pattern on Experimental clients with an independent peer already in CI. | Assert the requested operation and its result from the peer side, and remove action dispatch in a control run to prove the evidence detects it. Install and require the peer in the protocol's CI lane. |
| 2 | **Portable fixtures.** Carry a shared, versioned startup and handler vocabulary through CLI, SDKs, MCP and browser entry points. Begin with a saved static HTTP fixture that the browser can run. | The same artifact starts and serves the expected exchanges natively and in the browser. Unsupported runtime capabilities and misspelled fields fail before startup. |
| 2 | **Reliable observability polling.** Add an opt-in ordered cursor with an explicit retention-gap signal for MCP log consumers. Use the existing event journal as the reference for cursor semantics. Measure the actual dashboard and MCP hot paths before reorganizing `AppState`. | With more events than one page and two interleaved owners, a consumer drains every retained matching entry exactly once or sees a gap. Record latency and throughput on the production read paths. |
| 2 | **Dashboard rates.** Sample monotonic per-instance traffic counters so recent-connection eviction cannot hide new traffic. | Evict a large completed connection while a live stream sends new bytes. The dashboard shows the live stream's increment, and a new instance starts at zero. |
| 2 | **Model-free fixtures.** Give CLI and MCP a policy that prevents model calls even when a script interpreter is unavailable. | A missing runtime produces a bounded failure with zero model calls. A static rule works under the same policy. |
| 2 | **Capture and hardware.** Extend the existing tap to selected Beta protocols missing successful-wire evidence. Define separate BlueZ, USB and privileged network lanes with a documented prerequisite for each. | A real peer completes the fixture and an independent dissector confirms its exchange. Hardware tests report unavailable prerequisites explicitly and a rating lists which environment supplied the evidence. |
| 3 | **Deterministic scenarios.** Extend fixtures with reusable request-and-response recordings, starting with one useful capture-to-replay workflow. Validate rule and script replay through the same scenario entry point. | Run the fixture twice with no model and compare ordered actions and peer-visible replies. A divergent replay fails with the event and action that differ. |
| 3 | **Protocol additions.** Put feature depth ahead of catalogue growth. Candidates include HLS byte-range playback against a local media origin and configurable request headers for the SSE client. | Each addition has a use-case fixture, one independent peer, explicit unsupported operations, and a reproducible CI check. |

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

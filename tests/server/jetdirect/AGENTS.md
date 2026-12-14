# JetDirect server tests

- `wire_test.rs` speaks to the port by hand: INFO STATUS, ID and PAGECOUNT, INQUIRE and
  DINQUIRE from handlers (static rules and Python scripts), ECHO with no handler call; a PJL
  job with USTATUS JOB START and END, its settings, commands, SHA-256 and preview; a raw
  document reported when the sender closes; both sides of the 1024-byte PJL line bound and of
  `max_job_bytes`; the idle deadline; startup refusals; and the fail-closed answers (an
  out-of-range status code, silence, a value with a newline, an unreachable model). Its
  helpers (`start`, `events`, `Sender`, `laserjet`) are shared.
- `e2e_test.rs`: mocked model, 3 calls (`open_server`, `jetdirect_status_query`,
  `jetdirect_job_received`).
- `real_client_test.rs` prints through CUPS's `socket` backend, exactly as a CUPS queue on
  `socket://` does: a plain document and a PJL-wrapped PostScript job. It fails, never skips,
  when the backend is absent (`/usr/libexec/cups/backend/socket` on macOS,
  `/usr/lib/cups/backend/socket` from the `cups` package on Linux). The PJL in the second job
  is the test's own; the backend sends no queries.

CI runs the suite in `protocol-pairs.yml`'s `jetdirect-pairs` job.

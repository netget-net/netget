# JetDirect / AppSocket server

The raw print port (TCP 9100) with PJL. Rust owns the stream; the handler answers queries and
is told about each job.

- `wire.rs`: the constants and bounds (`UEL`, `FF`, `MAX_PJL_LINE` 1024, `MAX_MESSAGE_BYTES`,
  `DEFAULT_MAX_JOB_BYTES` 16 MiB), PJL option parsing, the reply format (`@PJL <header>`,
  lines, a closing form feed), the language sniffer and `parse_message`, which the client
  shares.
- `mod.rs`: one session per connection. A stream that opens with a UEL or `@PJL` is read as
  PJL lines until `ENTER LANGUAGE` or a non-PJL byte switches it to document data, which runs
  to the next UEL. The document is counted, hashed (SHA-256) and previewed (first 4096
  bytes), never kept.
- Events: `jetdirect_status_query` → `jetdirect_status {code, display, online}`;
  `jetdirect_info_query {category}` → `jetdirect_info {lines}`;
  `jetdirect_variable_query {variable, default}` → `jetdirect_variable {value, supported}`;
  `jetdirect_job_received {...}` → `jetdirect_job_done {pages}`. `ECHO` is answered by Rust.
- A job is one `JOB`/`EOJ` pair, or one per connection for a document sent without them.
  `USTATUS JOB=ON` gets `START` at `JOB` and `END` with the handler's page count at `EOJ`.

## Failure

A model error, silence or an unusable answer: `INFO STATUS` answers `ONLINE=FALSE` with
10002 (offline) or 10003 (warming up, when the backend is saturated) and the category as the
display text; `INFO` and `INQUIRE` answer `?`; a job gets no `END`, because every `END` says
the job printed. The log carries `decision=`.

## Bounds

A PJL line over 1024 bytes closes the connection; more than `max_job_bytes` received closes it
without reporting the job; 256 handler calls per connection; `idle_timeout_secs` per read.

## Rating

Experimental. CUPS's socket backend is a real AppSocket sender of jobs, but nothing
third-party sends PJL queries in the tests, and a server rated Beta must have its rating's
verbs exercised by a real client. A third-party PJL query client would be needed for the
status, INFO and INQUIRE verbs.

## Limitations

USTATUS DEVICE, PAGE and TIMED are accepted and never fire. No PJL file system commands, no
`OPMSG`/`STMSG` panel interaction, no SNMP.

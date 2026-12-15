# eSCL (AirScan) server

A network scanner over HTTP/1.1 (hyper) under `/eSCL`. Rust serves the resources; the handler
decides whether a job starts and supplies every page.

- `mod.rs`: `ScannerCapabilities` (platen, an optional feeder with `adf`; PDF, JPEG, PNG;
  75-600 dpi; three colour modes) and `ScannerStatus` with the job list come from Rust, as do
  `ScanImageInfo` and `DELETE` of a job. `POST /eSCL/ScanJobs` parses and checks the
  ScanSettings before asking anything: settings outside the capabilities are refused 409
  without a handler call.
- `xml.rs`: quick-xml reader bounded to 64 KiB of body, depth 16 and 4096 elements.
- `pdf.rs`: renders handler text into a one-page PDF with a correct cross-reference table;
  `extract_text` reads it back (the tests and the client use it).
- Events: `escl_scan_job` (`decision_only`) → `escl_accept_job` or `escl_reject_job {reason}`
  (busy 503, conflict 409, invalid 400); `escl_next_document {page, ...}` → `escl_document
  {text | data + encoding hex|utf8, content_type}` or `escl_no_more_pages` (404).
- Jobs live in memory: at most 16, forgotten after `job_timeout_secs`, at most 64 pages each.
  That is session state, not storage: nothing is written anywhere.

## Failure

A model error, silence or an unusable answer is 503 when the backend is saturated and 500
otherwise; never a fabricated page and never a job created without the handler's accept. The
log carries `decision=`.

## Rating

Experimental. No third-party eSCL client runs in the tests: sane-airscan needs
sane-backends, and the evidence must be a real scanning client completing a job.

## Limitations

Plain HTTP only (no `_uscans` TLS), no mDNS advertisement (point the client at the address),
one scan region, no ScanBufferInfo. Image pages must come from the handler as files; text is
rendered only into PDF. No well-known port: eSCL rides HTTP on whatever port the scanner
advertises.

# eSCL client

Scans from an eSCL (AirScan) scanner over HTTP, through the shared `http_fetch` client (no
redirects). Reuses the server's `xml` reader and `pdf::extract_text`.

- On connect it reads `ScannerCapabilities` and raises `escl_connected` with the make and
  model, input sources, sorted resolutions, document formats and maximum size; a target whose
  answer is not scanner capabilities is refused.
- Actions: `escl_get_capabilities`, `escl_get_status`, `escl_scan {color_mode,
  x_resolution, document_format, input_source, region, max_pages}`, `escl_cancel {job_id}`,
  `disconnect`.
- A scan posts ScanSettings, then asks `NextDocument` until 404 (a 503 is retried up to five
  times), raising `escl_page` for each page and `escl_job_finished` at the end. A `Location`
  naming another host is read as a path on the scanner the client connected to.
- Pages are never shown to the model or kept: an event carries the type, size and SHA-256,
  and the text of an uncompressed PDF. Pages are capped at 32 MiB; XML at 1 MiB, depth 16 and
  4096 elements.

Experimental: tested against a hand-written fixture, the pair with NetGet's own server, and a
mocked model. No third-party scanner or emulator.

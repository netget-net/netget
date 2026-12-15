# eSCL server tests

- `wire_test.rs` drives every resource with hand-written HTTP (reqwest, no eSCL library):
  capabilities and status from Rust; a whole job from settings through the handler's accept,
  a rendered PDF page (its cross-reference table checked) and the end of the job; a canceled
  job; the handler's refusals in eSCL status codes; settings outside the capabilities refused
  before the handler; both sides of the body, depth, element and page bounds; pages handed
  over as files; fail-closed answers with no handler; startup refusals; action bounds; the PDF
  renderer's line bound.
- `e2e_test.rs`: mocked model, 4 calls (`open_server`, `escl_scan_job`,
  `escl_next_document` twice).

No third-party eSCL client is exercised. The model is unreachable in the in-process tests.

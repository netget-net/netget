# eSCL client tests

- `session_test.rs`: a hand-written scanner fixture that records every request: the
  ScanSettings sent, a 503 retried, a foreign `Location` kept to the scanner's origin, PDF and
  JPEG pages summarised, the status after the job; the page limit, a cancel, a refused job and
  injected actions; a target that is not a scanner refused; and the pair with NetGet's own
  eSCL server, which shows only that the two agree.
- `e2e_test.rs`: mocked model, 4 calls (`open_client`, `escl_connected`, `escl_page`,
  `escl_job_finished`). The model picks a resolution from the capabilities it was shown and
  the fixture checks the ScanSettings carried it.

No third-party scanner is exercised.

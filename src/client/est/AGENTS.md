# EST client (RFC 7030) — Experimental

reqwest over rustls to `https://<remote>/.well-known/est[/<label>]/<operation>`. `ca_file` is
RFC 7030's explicit trust anchor: the server's TLS certificate is checked against it (beside the
system roots), and CA and issued certificates are judged against it. Nothing is sent at connect:
`est_connected` only says the client is ready, with the trusted subjects and how it
authenticates (`none`, `basic`, `certificate`, `basic_and_certificate`).

Startup: `ca_file`, `label` (the CA label every operation uses unless an action names another),
`username` + `password` (HTTP Basic, sent with enrollments; `password` is masked by
`utils::redact`), `client_cert_path` + `client_key_path` (the TLS client certificate on every
request).

Actions, each ending in one `est_response` once something was sent:

- `est_get_cacerts` — the certificates-only PKCS#7 (base64) read into `ca_certificates`
  (subject, serial, not_after, SHA-256 fingerprint, `pem`), `ca_trusted` (the first is a
  `ca_file` certificate or was issued by one).
- `est_get_csrattrs` — `csr_attributes` as `[{oid, values}]`; an attribute's values are listed
  when they are OIDs (RFC 7030 §4.5.2's example shape). 204 is an empty list.
- `est_enroll` — a PKCS#10 request built as x509-cert types and signed with a new P-256 (or
  P-384) key, or `key_path`'s: the RFC 4514 `subject`, DNS, IP and email subject alternative
  names in an extensionRequest, an optional challengePassword. A deferred (202) request keeps
  its generated key in the session, keyed by subject (at most `MAX_PENDING` = 16, oldest
  dropped), and the next `est_enroll` for that subject is sent with it (`key_source:
  deferred_request`).
- `est_reenroll` — renews the certificate this client enrolled last, or `cert_path` +
  `key_path`: the certificate is the TLS client certificate (a client built for that request)
  and the request repeats its subject and its subjectAltName extension byte for byte, as
  RFC 7030 §4.2.2 requires and globalsign's server checks.

Outcomes: `success`, `issued` (with `certificate`: subject, serial, not_after, sans,
`issued_by_ca`, `matches_key`, `pem`; and `key_source`), `pending` (HTTP 202, `retry_after_secs`), `unauthorized`
(401), `rejected` (any other status, `http_status` and the server's `text`), or `no_response`
with `error` when the server could not be reached, sent more than `MAX_RESPONSE` (64 KiB) or
something that does not decode.

Nothing is written to disk. Certificates travel as PEM in the event (each at most
`MAX_CERT_PEM` = 16 KiB; a longer one carries `pem_omitted` instead). A generated private key is
never in an event, so neither the model, the access log nor a status line sees it: the caller
of `send_to_client` gets the event data plus `private_key_pem` as a `ClientSendOutcome::Probed`
report (issued or pending only), and a model-driven enrollment's key lives only in the session
(`est_reenroll`, a deferred retry) and is gone when the client stops. `key_path`, `cert_path`,
`ca_file` and `client_*_path` are read, never written.

HTTP clients: one per session, built at connect with the startup TLS identity. `est_reenroll`
builds one more for each renewal, because the certificate being renewed must be the TLS client
certificate and reqwest fixes a client's identity when it is built; that is the only reason a
second client exists.

Bounds: the body is capped at `MAX_RESPONSE` while it is read; the DER inside is screened by
`crate::server::scep::message::screen` (iterative walk, at most `MAX_DEPTH` = 32 levels, definite
lengths that fit their container) before any typed decode, for /cacerts, the enrollment answer
and /csrattrs; at most `MAX_CSR_ATTRIBUTES` attributes. The model's follow-ups are bounded:
after `MAX_FOLLOWUPS` (4) chained from one event further actions are dropped with a WARN,
`disconnect` excepted. A client without a server address refuses to start.

Experimental: its suite (`tests/client/est`, globalsign/est's estserver) is written and has
not yet run. Not implemented: fullcmc, serverkeygen, TLS channel binding (tls-unique), chains
longer than the CA certificate and its direct issue, validity periods, revocation.

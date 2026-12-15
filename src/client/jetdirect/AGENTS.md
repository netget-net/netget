# JetDirect client

Sends to a raw print port (TCP 9100). Shares the server's `wire` module for the UEL, the form
feed, the message bound and `parse_message`.

- Actions: `jetdirect_print {document, encoding utf8|hex, job_name, language, job_status}`
  (raw unless a job name, language or job status asks for a PJL wrapper), `jetdirect_pjl_query
  {command INFO|INQUIRE|DINQUIRE|ECHO, argument}`, `disconnect`. Arguments are checked: no
  control characters, an INFO category is one word, a job name has no quote, a document is at
  most 1 MiB.
- Events: `jetdirect_connected`, `jetdirect_job_sent {bytes_sent, job_name, wrapped}`,
  `jetdirect_pjl_message {command, lines, fields}` for every form-feed-terminated message the
  printer writes.
- The model's answer to each event goes back through the session, so the chain continues
  (status → print → END → disconnect).
- `disconnect` half-closes, which is how a raw port learns the job ended, and keeps reading
  the printer's last messages for up to 30 s.
- More than 64 KiB without a form feed ends the session with an error.

Experimental: the peers are NetGet's own server and a hand-written printer. Beta needs a real
third-party printer emulator in a test that fails when it is absent.

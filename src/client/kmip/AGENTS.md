# KMIP client — Experimental

One TLS connection (rustls) to a KMIP server, one request message per action with one batch
item, sent in the version `kmip_version` names (1.4 by default; 1.0 to 1.4, 2.0, 2.1). The TTLV
codec, its bounds (`MAX_DEPTH`, `MAX_MESSAGE_BYTES`, declared lengths checked before
arithmetic) and the vocabulary are the server's (`crate::server::kmip::{ttlv, wire}`), and the
response is read with the server's `read_message` under `RESPONSE_TIMEOUT` (30 s).

Refuses to start without an address (there is no default server), with an unknown
`kmip_version`, or with half of a pair (`tls_cert_path`/`tls_key_path`, `username`/`password`).
The server's certificate is checked against `ca_file`, or the public web roots without it, for
`server_name` or the address's host. `username` and `password` go into every request header as
a Username and Password credential; `password` is masked by `utils::redact` wherever startup
parameters are printed and is in no event.

`kmip_connected` says the connection is up (nothing has been sent). Actions:
`kmip_discover_versions` (versions), `kmip_query` (functions; operations, objects and server
information by default), `kmip_create` (algorithm AES, length 256 and usage encrypt+decrypt by
default, name; 1.x writes a `TemplateAttribute`, 2.x an `Attributes` structure),
`kmip_get` and `kmip_destroy` (unique_identifier), `kmip_locate` (name, object_type, algorithm,
maximum_items), `disconnect`. An action that fails its checks is refused to whoever injected it
and sends nothing.

Every request that was sent ends in one `kmip_response`: operation, status (`success`,
`operation_failed`, …, or `no_response` with `error` when the connection broke or the answer
did not decode — the client then stops), reason, message, unique_identifier(s), located_items,
object_type(s), operations, vendor, versions, and for a Get the key block's algorithm, length and
`key_material` (hex, `key_material_encoding: "hex"`).

The model's follow-ups are bounded: after `MAX_FOLLOWUPS` (4) chained from one event its further
actions are dropped with a WARN, `disconnect` excepted.

Experimental: its only independent peer is PyKMIP's server (`tests/client/kmip`). Not
implemented: more than one batch item per request, Register and every other operation, key pairs
and certificates, KMIP's HTTPS/JSON/XML encodings.

# KMIP server (OASIS KMIP 1.0–1.4, 2.0, 2.1) — Experimental

TTLV over TLS (rustls), well-known port 5696. One connection carries any number of request
messages, each answered in order; every batch item gets its own result.

Rust owns:
- **TLS.** `tls_cert_path`/`tls_key_path`, or a self-signed certificate for localhost,
  127.0.0.1 and ::1 generated at startup. With `client_ca_path` the server asks for a client
  certificate and verifies it (`require_client_certificate` refuses a client without one); the
  verified subject is shown to the handler as `client_certificate`.
- **Framing and its two bounds** (`ttlv.rs`, shared with the client). `message_length` refuses
  a declared length over `MAX_MESSAGE_BYTES` (256 KiB) from the eight header bytes, before the
  body is read or allocated, answers Invalid Message and closes (the stream cannot be
  re-framed). `decode` compares every item's declared length with what is left of its parent
  before the padding is added, and refuses Structures nested deeper than `MAX_DEPTH` (16; real
  messages are at most seven deep), answering Invalid Message and keeping the connection.
  Each level costs the peer eight bytes and the decoder recurses once per level, so without
  `MAX_DEPTH` one in-bound message is ~32 000 frames: a `SIGSEGV` that ends the process.
  `IDLE_TIMEOUT` (120 s) between messages, `BODY_TIMEOUT` (30 s) for a body, 10 s for the
  handshake.
- **The request header**: Protocol Version (anything but Discover Versions in an unsupported
  version fails Invalid Message), Batch Count (must match, 1 to `MAX_BATCH_ITEMS` = 32), and a
  Username and Password credential. With the `password` startup parameter every item but
  Discover Versions fails Authentication Not Successful unless the request carries that
  password (and `username`, when set), compared in constant time, before the handler is asked.
  The password is never shown to the handler or logged; the username is.
- **Discover Versions** (2.1, 2.0, 1.4 … 1.0, intersected with the client's list) and **Query**
  (operations, objects, server information: `vendor_identification`).
- **Refusals without the handler**: any other operation (Operation Not Supported, naming it), a
  Create of anything but a symmetric key (Invalid Field), a Get or Destroy without a usable
  Unique Identifier (Invalid Field; the ID Placeholder — the identifier the previous batch
  item produced — fills in an absent one), a Get asking for a key format other than Raw (Key
  Format Type Not Supported).

The handler decides, per batch item, through four events:

| Event | Shown | Answers |
|---|---|---|
| `kmip_create` | version, username, client_certificate, object_type, algorithm, length, usage_mask (names), names, object_group, other_attributes | `kmip_created` (unique_identifier) |
| `kmip_get` | … unique_identifier, key_format_type | `kmip_key` (key_material, `encoding: "hex"`, algorithm; 1 to 512 bytes) |
| `kmip_locate` | … the Create fields as filters, maximum_items, offset_items | `kmip_located` (unique_identifiers, at most 1000; NetGet applies offset and maximum, and reports Located Items from 1.3 on) |
| `kmip_destroy` | … unique_identifier | `kmip_destroyed` |

and any of them with `kmip_fail` (reason: item_not_found, permission_denied, invalid_field,
illegal_operation, object_already_exists, feature_not_supported,
key_format_type_not_supported, cryptographic_failure, authentication_not_successful,
general_failure; message up to 200 characters). Attributes are read in both forms: KMIP 1.x
`Attribute` (name, value) items, directly or inside a `TemplateAttribute` (whose `Name` items
count too), and 2.x `Attributes` whose items are the attributes themselves. Get answers a Raw
key block with the length the material has.

**No storage.** Nothing the handler said is remembered: a later Get, Locate or Destroy of a
key is the handler's to answer consistently (derive the material from the identifier, as the
startup examples and the test policy do, or keep it in the model's memory).

Failing closed: a model error, an answer that does not parse, more than one answer, no answer,
or an action that answers a different operation (a `kmip_key` to a Create) is Operation Failed
with General Failure and `WireFailure`'s category (or "the key server could not decide this
request") as the Result Message — never a key, an identifier or a success. The log line carries
`decision=` (`model_answer created uid=…` / `key uid=… bits=…` / `located=…` /
`destroyed uid=…`, `model_reject reason=…`, `model_silent`, `fail_closed_llm_error`,
`fail_closed_invalid_reply`, `fail_closed_unauthenticated`, `malformed_request reason=…`,
`unsupported_operation operation=…`).

Not implemented: Register, Activate, Revoke, Get Attributes and every other operation; key
pairs, certificates, secret data and any key format but Raw; asynchronous responses, batch
error continuation options (every item is processed), message extensions, the HTTPS and JSON/XML
encodings of KMIP.

# Chromecast server

A Google Cast (CASTV2) receiver on TCP 8009, hand-written: `wire.rs` is the framing (four-byte
big-endian length, then a protobuf `CastMessage` encoded and decoded by hand: seven flat
fields, no nesting, so no recursion and no generated code), `mod.rs` the session,
`actions.rs` what handlers are offered.

## What Rust does and what the handler does

- Rust: TLS with a self-signed certificate (`tls_cert_manager::generate_default_tls_config`;
  Cast senders do not verify it); the `tp.connection` namespace (CONNECT/CLOSE accepted, no
  state kept, every message answered whether or not its channel was opened); `tp.heartbeat`
  (PING answered PONG); `tp.deviceauth` (any challenge answered with
  `DeviceAuthMessage { error: AuthError { INTERNAL_ERROR } }`, logged
  `decision=refused_no_device_certificate`); binary payloads on any other namespace are
  logged and ignored.
- The handler: every other message, as one `cast_message` event (`source_id`,
  `destination_id`, `namespace`, `type`, `request_id`, and the JSON `payload` or
  `payload_text`). It answers with `cast_send` actions, sent in order. By default a
  `cast_send` goes back to the sender, from the id it wrote to, on its namespace, and the
  request's `requestId` is added when the payload has none. `send_to_peer` with `cast_send`
  (namespace required; `receiver-0` and `*` by default) pushes an unprompted message, such as
  a MEDIA_STATUS broadcast.
- Nothing is stored: RECEIVER_STATUS, applications and media sessions are the handler's. The
  tests' `RECEIVER` script keeps them in the server's memory.

## Bounds

A message body is at most 64 KiB (`MAX_MESSAGE`, Chromium's `kMaxMessageSize`); the length
prefix is checked before anything is allocated, and a frame over it closes the connection, as
Cast has no error frame. A field that declares more bytes than remain, a varint over ten bytes,
a group wire type, a protocol version other than CASTV2_1_0, or an id or namespace over 128
bytes or with control characters closes the connection. The TLS handshake has 10 s, a frame
30 s once begun, and a sender that sends nothing (not even PING) for `idle_timeout_secs`
(default 60) is dropped. JSON payloads are parsed with serde_json, whose recursion limit
(128) bounds their depth. An answer that does not fit 64 KiB once its ids are known is refused
before anything is written.

## Failure

A request with a `requestId` that gets no usable answer — model error, invalid action, an
answer that does not fit, silence — is answered
`{"type":"INVALID_REQUEST","requestId":N,"reason":"APP_ERROR"|"NOT_AVAILABLE","customData":{"error":<category>}}`
(`NOT_AVAILABLE` when the model is overloaded); the log carries `decision=fail_closed_*` or
`model_silent`. A message without a `requestId` is owed nothing, so its failure is only
logged (`decision=model_no_reply` for silence). A handler payload whose type is an error
(`LAUNCH_ERROR`, `INVALID_REQUEST`, …) is `decision=model_reject`.

## Limitations

Receiver only: no mDNS advertisement (senders are given the address), no DIAL or
`/setup/eureka_info` on 8008 (pychromecast asks it only of a device on 8009 whose cast type
it does not know), no media playback. Device authentication is refused, so senders that
require it (Chrome, Android's Cast SDK) stop after the challenge; pychromecast does not
ask. No client: no real Cast receiver runs locally to test one against.

# Mumble server

The control channel of a Mumble (Murmur) server: TLS on TCP 64738, protobuf messages, logins,
a fixed channel tree and text chat. Voice is out of scope.

- `proto.rs`: the framing (2-byte big-endian type, 4-byte big-endian length, payload) and the
  messages the server reads or writes, as prost structs with `Mumble.proto`'s field numbers.
  Every struct is flat, so decoding cannot recurse. `read_frame` checks the declared length
  against `MAX_MESSAGE_BYTES` (128 KiB) before allocating, and reports `End`, `Idle` and
  `TooLong` apart from a frame.
- `mod.rs`: the accept loop, the TLS handshake (self-signed certificate from
  `tls_cert_manager`, 10 s deadline) and one session per client. Frames are read by a child
  task held in `AbortOnDrop` and handed over a channel, so the session can wait on frames and
  on injected actions at once without losing a half-read frame.
- `actions.rs`: events `mumble_authenticate` (answered by `mumble_accept {welcome_text?}` or
  `mumble_reject {reason, kind}`) and `mumble_text_message` (answered by
  `mumble_send_text {text, to}` or by nothing).

## Behaviour worth knowing

- The server sends its Version first, as Murmur does. A login it lets in gets, in order:
  a ChannelState per channel (root id 0, the `channels` startup names as its children),
  the user's UserState (session 1, root channel), ServerSync (which clients take as "logged
  in") and ServerConfig (plain text, 5000-character messages). No CryptSetup, CodecVersion
  or UDP: clients tunnel nothing and voice frames that arrive are counted and dropped.
- Every connection is its own world: one user, session 1. Users do not see each other and
  messages are not relayed between connections.
- A username that is empty, over 128 characters or holds a control character is rejected
  (`InvalidUsername`) without asking the handler. The password is never in an event: only
  `has_password` and the number of access tokens are.
- A channel move (UserState with `channel_id`) is confirmed by echoing it; an unknown channel
  is a PermissionDenied and the user stays. Self-mute and self-deafen are echoed.
- Text over 5000 characters is a PermissionDenied of type TextTooLong without a handler call.
  A connection may ask the handler 256 times (the login included); after that each message
  is a PermissionDenied "Too many messages on this connection" and the connection stays up.
- Failure: on a login, a model error, silence or an unusable answer is a Reject of type
  AuthenticatorFail whose reason is the `WireFailure` category, then a close. On a text
  message, a model error or an unusable answer is a PermissionDenied (type Text) with the
  category; silence is a real answer and sends nothing. The log carries `decision=`
  (`model_accept`, `model_reject`, `model_answer`, `model_no_reply`, `model_silent`,
  `refused_invalid_username`, `fail_closed_*`).
- A frame header declaring more than 128 KiB closes the connection at once
  (`decision=fail_closed_message_too_large`); the payload is never read.
- `idle_timeout_secs` (default 60) closes a client that sends nothing; Mumble clients ping
  every 5 to 30 seconds, so a live client is never idle.
- Each connection registers a peer handle: an injected `mumble_send_text` reaches the
  logged-in user at once; before the login, or for any other action, it is refused and sends
  nothing.

## Rating

Experimental. pymumble 1.6.1 (its own protobuf runtime and TLS socket) completes a real
session in `tests/server/mumble/real_client_test.rs`, which fails when the peer is absent, but
one client library is not two, and `scripts/beta_evidence_table.py --check` does not see a
Python peer run from a pinned venv through `peer.py`. Not Stable: no pcap oracle run and no
fuzz target for `proto.rs`. None of this code has been compiled or run yet (written while
builds were paused).

## Limitations

No voice, no UDP, no CryptSetup, no ACLs, no registered users, no channel creation or
removal, no user list beyond the one user, no images in text (HTML is not allowed). A second
Authenticate (new access tokens) after the login is ignored.

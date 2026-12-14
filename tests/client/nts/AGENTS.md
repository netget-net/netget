# NTS client tests

- `real_server_test.rs` runs chronyd as the NTS server: unprivileged (`-U -x`), its NTP on a
  port of its own so the client must follow the port negotiation record, a command socket in
  a private directory (chronyd refuses one owned by anyone else; `user` is set to `$USER` for
  that check) so `chronyc serverstats` reads chrony's own counters. The handler queries once:
  the time must be authenticated, stratum 8 (`local stratum 8`), with the cookie replaced, and
  chrony must count one KE and one authenticated NTP packet. The control answers nothing:
  one KE, no NTP. A certificate chrony does not hold fails the connect. Fails when chronyd or
  chronyc is absent (`brew install chrony`, `apt-get install chrony`).
- `session_test.rs` runs against NetGet's NTS server, for paths chrony cannot be made to take:
  an NTS NAK (cookies dropped, reported), the handler's rekey after it (a second
  establishment with new cookies), and a refused KE failing the connect with an accepting
  server as the control. Not evidence for the rating.

The module is `#[cfg(unix)]`: the chrony harness sets Unix permissions.

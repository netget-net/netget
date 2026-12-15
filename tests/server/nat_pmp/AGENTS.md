# NAT-PMP / PCP gateway tests

All servers are started in-process through `crate::helpers::in_process` with an unreachable
model, so an event no handler answers takes the fail-closed path.

- `wire_test.rs` sends hand-built datagrams through the shared codec: the external address;
  a map granted on the suggested port, renewed without a second decision, capped at
  `max_lifetime_secs`, deleted, and decided again after the deletion; a refusal and model
  failure as result codes, and an undefined opcode; PCP MAP with its nonce, a foreign nonce
  (`NOT_AUTHORIZED`), a wrong client address (`ADDRESS_MISMATCH`), a mandatory unknown option
  (`UNSUPP_OPTION`) and ANNOUNCE; both sides of the datagram bound (1100 served, larger
  dropped), of the option bound (16 read, 17 `MALFORMED_OPTION`) and of the per-client quota
  (2 granted, the 3rd refused in both vocabularies); bad startup parameters refused.
- `e2e_test.rs` runs the binary with a mocked model: `open_server`, then a NAT-PMP grant on the
  model's port and a PCP refusal; the renewal between them asks nobody. 3 model calls.
- `real_client_test.rs` runs libnatpmp's `natpmpc` (`brew install libnatpmp`,
  `apt-get install natpmpc`): address, map, delete, and a refused mapping as the control.
  natpmpc only talks to port 5351, so the gateway binds 127.0.0.1:5351 and everything is in
  one test; it fails if the port is taken.

No third-party PCP client is in the suite; PCP is covered by the hand-built datagrams only.

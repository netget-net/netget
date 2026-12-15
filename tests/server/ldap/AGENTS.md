# LDAP Protocol E2E Tests

## Test Overview

Tests the LDAP server with **two** real third-party clients, neither of which is the crate the
server frames with:

- `ldap3` 0.11 (Rust) drives bind, search, add, modify and delete, parsing entries back through
  its own `SearchEntry::construct` — so a reply it rejected would fail rather than be counted as
  bytes on a socket.
- OpenLDAP's tools (C, from the project that wrote the RFC): `ldapsearch` completes a bind and a
  search and *renders* the result, which is the half a deserialiser cannot check; `ldapadd`,
  `ldapmodify` and `ldapdelete` write; `ldapcompare`, `ldapmodrdn` and `ldapwhoami` read the
  three refusals.

Every write either client sends is acknowledged only when the event carries exactly what the
client sent, and the test asserts success — so both clients' add, modify and delete are
assertions about the request decoder, not just about a reply.

**`ldap3` used to be the only one, and the protocol's `e2e_testing` said so.** That field once
claimed "the ldapsearch/ldapadd command-line tools" as well while nothing asserting drove them:
`ldapsearch` appeared only in `tests/eval/`, the real-model harness, which skips unless
`NETGET_USE_OLLAMA=1` and reports rather than asserts. An eval probe is a useful signal and is
not maturity evidence. `real_client_test.rs` and `openldap_write_test.rs` are what that claim
always should have been.

## The files, and what each is for

This doc described `e2e_test.rs` alone until 22 September 2026 — the files beside it went
unmentioned, including the two that exist because of real defects. A test nothing points at is a
test nobody re-reads.

| file | what it holds |
|---|---|
| `e2e_test.rs` | the maturity evidence: `ldap3` binds, searches and parses entries through its own `SearchEntry::construct` |
| `llm_failure_test.rs` | what a client gets when the backend fails — `unavailable` (52) |
| `result_code_range_test.rs` | a narrowing cast that encoded LDAP **success** |
| `answer_with_test.rs` | the `ldap_bind` hint names the kind of bind (anonymous, a DN with or without a password, SASL), and the bind is offered `ldap_bind_response` alone |
| `connection_bounds_test.rs` | the read deadlines and the connection cap, driven from the wire |
| `real_client_test.rs` | the **second** client: OpenLDAP's `ldapsearch`, asserted on the LDIF it rendered, through the recording relay and the pcap oracle |
| `openldap_write_test.rs` | OpenLDAP's `ldapadd` (two entries, one multi-valued with a long-form length), `ldapmodify` (replace with two values, add, delete), `ldapdelete`, then `ldapcompare` and `ldapmodrdn` (`unwillingToPerform (53)`) and `ldapwhoami` (`Protocol error (2)`); six sessions through the relay and the oracle |
| `protocol_error_test.rs` | raw socket, no model: an abandon is not answered; compare, modify-DN and extended requests are refused under their own response tags and the session continues; five kinds of non-LDAP bytes get the Notice of Disconnection with `protocolError` and EOF; a message of exactly `MAX_LDAP_MESSAGE` is answered and one byte more is refused from its header alone |
| `ber_encoding_test.rs` | the BER encoders byte for byte (minimal INTEGER, ENUMERATED resultCode, long-form lengths through four octets — the 16 MiB case that used to lose its top byte — the executor's messageID), and `MAX_FILTER_DEPTH` on both sides with a 60 000-level bomb that must be rendered in under five seconds |

**`result_code_range_test.rs` is the one to read first.** A model-supplied `result_code` was
narrowed with `as u8`, and the wrap lands on the worst possible value: `256 as u8` is `0`, and
resultCode `0` is `success`. Every refusal the model could express sat a multiple of 256 away
from telling the client that a bind, a write or a search had completed — fail-open by
arithmetic, and silent, because the encoder produced a perfectly well-formed success.

**`llm_failure_test.rs` is the same shape one level up.** LDAP always answered *something* on
that path, but it answered the per-operation default: `invalidCredentials` for a bind, and an
empty **successful** result set for a search. Both report an outage as a decision the directory
made, and the search case is the dangerous one — resultCode 0 with no entries is a valid answer
meaning "nothing matched".

**`connection_bounds_test.rs`**: before September 2026 this server accepted without limit and
bounded no read, so a peer that connected and said nothing held a socket, a connection task and
an `AppState` entry forever — pre-authentication, which for LDAP means before any bind at all.

It drives the first-message bound through the **`first_byte_timeout_secs` startup parameter**
rather than waiting out the default, which is 300 seconds. That default is the window a `manual`
rule gives a human, and it is 300 rather than 30 because the peer this server usually has is
NetGet's own LDAP client: it opens the socket and sends nothing until the model or a person
supplies an operation, so at 30 seconds the server dropped the operator's own client while they
were still composing a bind. What the test asserts is that the deadline is applied to the
`read()` and to nothing else — the *value* is the operator's to choose, and is argued beside the
constant in `src/server/ldap/mod.rs`.

`an_answered_session_that_goes_quiet_is_closed_at_the_idle_bound` does the same for the idle
bound through `idle_timeout_secs: 3`, with the first-message bound held at a minute so it
cannot be what fires: a bind, its answer, then EOF with nothing written, no sooner than half
the bound. Verified by removal: with the idle deadline multiplied a thousandfold the connection
is still open after 30 s and the test fails.

## Test Strategy

- **Consolidated per operation** - Each test focuses on a specific LDAP operation
- **Multiple server instances** - 7 separate servers in `e2e_test.rs` (one per test)
- **Real LDAP client** - Uses `ldap3` Rust library for protocol correctness
- **No scripting** - Action-based responses only

## LLM Call Budget

- `test_ldap_bind_success()`: 1 startup call + 1 bind operation
- `test_ldap_bind_failure()`: 1 startup call + 1 bind operation
- `test_ldap_search()`: 1 startup call + 2 operations (bind, search)
- `test_ldap_search_filter()`: 1 startup call + 2 operations (anonymous bind, search)
- `test_ldap_add_entry()`: 1 startup call + 2 operations (bind, add)
- `test_ldap_modify_entry()`: 1 startup call + 2 operations (bind, modify)
- `test_ldap_delete_entry()`: 1 startup call + 2 operations (bind, delete)
- `ldapsearch_completes_a_session_against_the_ldap_server()`: 1 startup + 2 binds + 2 searches
  + up to 2 unbinds = **7** (one server, two `ldapsearch` invocations against it)
- `openldap_tools_add_modify_delete_and_read_the_refusals()`: 1 startup + 6 binds + 2 adds +
  1 modify + 1 delete + up to 6 unbinds = **up to 17**
- `protocol_error_test.rs`, `ber_encoding_test.rs`, `connection_bounds_test.rs`: **0** (dead LLM
  endpoint, or no server)
- `llm_failure_test.rs`: 1 startup, then calls the mock refuses on purpose
- Each `e2e_test.rs` test's `ldap.unbind()` also raises `ldap_unbind`, which no rule there
  matches; it is answered 500 and discarded, since nothing answers an unbind
- **Total: about 45 LLM calls**, all mocked

The unbind calls are why the `ldap_unbind` rule is `expect_at_most(2)` rather than
`expect_calls`: RFC 4511 forbids a response to an unbind and the event declares no actions, so
the server raises it on a tracked task whose result is discarded — and that task races the
test's own teardown. The rule exists so the mock is not asked to answer a request it has no rule
for (an unmatched request is an HTTP 500), not because anything asserts on it.

**Note**: Target was <10 calls but LDAP test coverage prioritizes completeness.

## Scripting Usage

**Scripting Disabled** (`NetGetConfig::new_no_scripts()`)

- LDAP protocol requires context-aware responses (authentication state, directory contents)
- Script generation not beneficial for stateful operations
- LLM interprets each operation with full session context

## Client Libraries

### `ldapsearch` — the second client (`real_client_test.rs`)

OpenLDAP's command-line tool, located by searching `PATH` first and then the places the
OpenLDAP tools hide when a distribution keeps them out of it (Homebrew's keg-only `openldap`,
`/usr/lib/openldap`, `/usr/libexec/openldap`). **The test fails rather than skips** when none is
found, naming `brew install openldap` / `apt-get install -y ldap-utils`: a
`println!("SKIP")` + `Ok(())` is a silent pass on every runner without the binary, and a
maturity rating resting on a test like that rests on nothing wherever the suite actually runs.

It asserts on what `ldapsearch` *rendered*, parsed back out of the LDIF rather than
substring-matched:

- one `dn:` per entry, in the order the `SearchResultEntry` messages were written
- every value of each multi-valued `SET OF` — the break that made this assertion fail was
  `for val in arr.iter().take(1)`, after which `ldapsearch` printed `objectClass: person` alone
- a `description` long enough that the entry's BER length needs the long form. Forcing
  `encode_ber_length` to the short form made `ldapsearch` print no LDIF at all and exit 254
  with `ldap_result: Local error (-2)`
- the bind `diagnosticMessage`, which `ldapsearch` prints as `ldap_bind: Success (0)` plus
  `additional info:`
- `noSuchObject` (32), read off `ldapsearch`'s own exit status — it exits with the resultCode

LDIF folding at 78 columns is real here (the long `description` folds), so the parser
reassembles continuation lines; a parser that ignored them would silently truncate.

### `ldap3` v0.11+ — Async LDAP client (`e2e_test.rs`)

- `LdapConnAsync::new()` - Connect to server
- `simple_bind()` - Authenticate with DN and password
- `search()` - Search directory with filters
- `add()` - Add new entry
- `modify()` - Modify existing entry
- `delete()` - Delete entry
- `unbind()` - Close connection
- Real LDAP library ensures protocol correctness

## Expected Runtime

Every model call is mocked, so the suite's time is the clients' and the deadlines': under a
minute, most of it `connection_bounds_test.rs` waiting out its first-message bound.

## Test Cases

1. **test_ldap_bind_success** - Tests successful bind with correct credentials
2. **test_ldap_bind_failure** - Tests bind rejection with wrong credentials
3. **test_ldap_search** - Tests search returning multiple entries with attributes
4. **test_ldap_search_filter** - Tests filtered search with specific criteria
5. **test_ldap_add_entry** - Tests adding new directory entry
6. **test_ldap_modify_entry** - Tests modifying existing entry attributes
7. **test_ldap_delete_entry** - Tests deleting directory entry

## Known Issues

- Anonymous bind test assumes LLM accepts empty DN/password
- No verification of entry persistence across operations

## Example Test Pattern

```rust
// Start server with --no-scripts flag
let server = start_netget_server(NetGetConfig::new_no_scripts(prompt)).await?;
sleep(Duration::from_secs(2)).await;

// Connect to LDAP server
let ldap_url = format!("ldap://127.0.0.1:{}", server.port);
let (conn, mut ldap) = LdapConnAsync::new(&ldap_url).await?;
ldap3::drive!(conn);

// Bind (authenticate)
let bind_result = ldap.simple_bind("cn=admin,dc=example,dc=com", "secret").await?;
assert_eq!(bind_result.rc, 0, "Bind should succeed");

// Perform operation (search example)
let (rs, _res) = ldap.search(
    "dc=example,dc=com",
    Scope::Subtree,
    "(objectClass=*)",
    vec!["cn", "mail"]
).await?.success()?;

// Validate results
assert!(rs.len() >= 2, "Should find at least 2 entries");

// Unbind
ldap.unbind().await?;
server.stop().await?;
```

## LDAP Protocol Notes

- **DN format**: `cn=username,dc=example,dc=com`
- **Bind types**: Simple (username/password), anonymous (empty DN)
- **Search scopes**: Base, OneLevel, Subtree
- **Result codes**: 0 = success, 49 = invalidCredentials, 32 = noSuchObject, 68 = entryAlreadyExists
- **Object classes**: person, inetOrgPerson, organizationalUnit, etc.

## Performance Considerations

- LDAP client connection has ~1-2 second overhead
- The model answers with structured actions; the server does all the BER encoding
- Test suite slower than protocols with simpler text-based formats

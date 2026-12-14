# The test tree: which file is compiled into which binary

Every test binary links the whole library, every protocol included, which is about 870 MB
unoptimised with debug info off. When each `tests/*.rs` file was a binary of its own there were
268 of them, a full sweep wrote about 200 GB of executables, and that filled the disk. So a
`tests/*.rs` file is a **module of a group binary**. `Cargo.toml` sets `autotests = false` and
lists every test target as a `[[test]]` entry; nothing is discovered.

## The targets

| Target | Root | What is in it |
|---|---|---|
| `ratchets` | `tests/ratchets.rs` | Checks that read the source tree, walk the protocol registries or pin a published fork. No NetGet server socket, no `netget` binary, no model. Builds with `--no-default-features`, which is how CI's `ratchets` job builds it. |
| `inprocess` | `tests/inprocess.rs` | Tests that drive the library inside the test process: pure functions, `AppState`, handlers and the LLM layer against the in-process mock model, servers and clients on loopback sockets. Also `tests/prompt/` (module `prompt`). |
| `cli` | `tests/cli.rs` | Tests that spawn the built `netget` binary (`CARGO_BIN_EXE_netget`). Also `tests/e2e/` with `tests/validators/`, `tests/examples/` and `tests/toolcall/` (modules `e2e`, `validators`, `examples`, `toolcall`). |
| `tui` | `tests/tui.rs` | The dashboard and other operator-facing output rendered in-process (ratatui's `TestBackend`). No pty. |
| `portable` | `tests/portable.rs` | The files CI also builds and runs on native Windows with `--no-default-features`. Every module must compile there. |
| `server`, `client` | `tests/server.rs`, `tests/client.rs` | The protocol suites, one module per protocol (`tests/server/mod.rs`, `tests/client/mod.rs`). |
| `eval`, `llm_live` | `tests/eval.rs`, `tests/llm_live.rs` | Suites that need a live model. |
| `terminal_snapshot` | `tests/terminal_snapshot.rs` | The real binary through a pty (`terminal-snapshot` feature, Unix). |

Nine files are a binary each, because each changes or measures something the whole process
shares. `Cargo.toml` and `tests/test_target_groups_test.rs` both carry the reason:

| Target | Why it cannot share a process |
|---|---|
| `client_credential_logging_test` | Installs the global tracing subscriber (`set_global_default`) and asserts on everything the process logs. |
| `connection_map_race_test` | Replaces the panic hook and counts every panic in the process. |
| `ollama_lock_is_a_noop_test` | Changes the working directory. |
| `ollama_model_test` | Installs a global tracing subscriber when a live model is asked for, and `test-models.sh` runs its binary directly, one test per model. |
| `protocol_startup_smoke_test` | Decides whether a stopped server released its port by probing the process's ports, and its watchdog ends the process with `process::exit`. |
| `scripting_env_secrets_test` | Sets `NETGET_API_KEY` in the environment; clap reads that variable for `--api-key` and every spawned child inherits it. |
| `scripting_environment_lazy_test` | Asserts the process-wide script-runtime detection has not run yet. |
| `startup_dependency_gate_test` | Rewrites `PATH`. |
| `xmpp_client_batching_test` | Sets `SSL_CERT_FILE`. |

`tests/snapshot_util.rs` is not a target: `tests/prompt/mod.rs` and
`tests/terminal_snapshot/mod.rs` include it with `#[path]`.

## Running

A file's tests are selected by its module path, which is the file stem:

```bash
./cargo-isolated.sh test --test inprocess -- pipe_test:: --test-threads=32
./cargo-isolated.sh test --test ratchets -- wire_failure_test:: startup_param_drift_test::
./cargo-isolated.sh test --test cli -- examples::          # tests/examples/
./cargo-isolated.sh test --test inprocess -- prompt::      # tests/prompt/
```

A libtest filter is a substring, and it applies to every binary the command names. Name the
target as well as the filter: `pipe_test::` alone would also select
`broken_stdout_pipe_test::`, which is in `cli`. Within one group no module name ends with
another's (the ratchet below holds that), so `--test <group> -- <stem>::` selects one file.

Several files of different groups go in one command, one `--test` per group and all the
filters after the `--`:

```bash
./cargo-isolated.sh test --test ratchets --test inprocess --test tui -- \
    event_emit_sites_test:: management_test:: dashboard_wireshark_test::
```

A file that is a target of its own has no module prefix, so those filters would select
nothing in it. Give it a command of its own: `--test client_credential_logging_test`.

The whole tree but the protocol suites, a few binaries at a time with each batch's executables
deleted before the next is built:

```bash
CARGO_INCREMENTAL=0 CARGO_PROFILE_TEST_DEBUG=0 scripts/test_batches.sh \
    --no-default-features --features mcp-stdio,mcp-http,sqlite,terminal-snapshot
TARGETS=inprocess scripts/test_batches.sh -- pipe_test::     # one group, filtered
EXCLUDE="inprocess cli" scripts/test_batches.sh              # everything but those two
```

Use `--test-threads=32` for a whole group. A group runs hundreds of tests in one process; the
one-file binaries they replace never had more than a few dozen running together.

## Adding a test file

Create `tests/<name>_test.rs` and add `mod <name>_test;` to the root of its group, in
alphabetical position. That is the whole change; `Cargo.toml` is not touched.
`python3 scripts/fold_test_file.py tests/<name>_test.rs` picks the group from the source, adds
the line and rewrites the helper imports; `--group` overrides its choice, and with no argument
it lists the files no root declares.

Which group: `cli` if it spawns the `netget` binary; `tui` if its subject is what the dashboard
shows; `ratchets` if it only reads source or walks a registry (and builds with no optional
feature); `inprocess` otherwise. `portable` is only for what must also pass on Windows.

A module is not a crate root, and four things differ:

- **Helpers are compiled once per binary.** Write `use crate::helpers;`, never `mod helpers;`,
  and `use crate::helpers::child_guard;`, never `#[path = "helpers/child_guard.rs"] mod …;`.
  `inprocess` and `cli` have the whole `tests/helpers/` tree. `ratchets` and `portable` compile
  only the helper modules their root names in `pub mod helpers { … }`; `tui` has none.
- **The file's own items are `crate::<stem>::…`**, not `crate::…`.
- **A test that re-executes its own binary** (`current_exe()` with `<name> --exact`) must name
  the test as libtest does. `crate::helpers::self_exec::test_path(module_path!(), "worker")`
  gives `<stem>::worker`. A bare `worker` matches nothing in a group binary: the child runs
  zero tests and exits 0.
- **Only `cfg` and lint attributes work as `#![…]` at the top of a module.** A file that needs
  a feature says `#![cfg(feature = "mcp-stdio")]` as before, and compiles to nothing without it.

A file may not change process-wide state inside a group: no `std::env::set_var` or
`remove_var`, no `set_current_dir`, no `panic::set_hook`, no `set_global_default`. Every other
test in the binary runs in the same process at the same time. Pass the value another way (a
parameter, a child process with its own environment), or make the file a target of its own:
a `[[test]]` entry in `Cargo.toml` and an `ISOLATED` entry in
`tests/test_target_groups_test.rs`, each with the reason. That costs a binary, so it is the
exception.

## What keeps this true

`autotests = false` has the hazard `tests/server/mod.rs` has always had: a file no root declares
is never compiled and never run, silently. Two checks make it loud.

- `tests/test_target_groups_test.rs` (in `ratchets`) fails on a `tests/*.rs` file no root
  declares and says which root to add it to; on a file declared twice; on a `[[test]]` target
  that is not on its list; on a grouped file that changes process-wide state or compiles its own
  copy of the helpers; on two module names in one group where one ends with the other; and on a
  workflow line whose `--test <name>` is a file rather than a target.
- `.github/scripts/check-module-reachability.sh` (CI's `orphaned-tests` job) fails on any `.rs`
  file under `tests/` or `src/` that no target reaches.

`scripts/test_inventory.py` is the equivalence check for moving files between targets. It
reads the test functions out of the source and compares them with a binary's `--list`:

```bash
python3 scripts/test_inventory.py                    # per target: files and test functions
./cargo-isolated.sh test --test ratchets -- --list > /tmp/ratchets.list
python3 scripts/test_inventory.py --check ratchets=/tmp/ratchets.list
```

A function behind a `cfg` the build left out is reported as gated, with the cfg, not as missing.

## Where CI runs each target

| Job (`.github/workflows/ci.yml`) | Targets |
|---|---|
| `test`, part `inprocess` | `inprocess` |
| `test`, part `cli` | `cli` |
| `test`, part `rest` | every other `[[test]]` target but `server` and `client`, computed by `scripts/test_batches.sh` (`EXCLUDE`), so a new target runs there without being named |
| `test`, part `suites` | `server` and `client`, filtered to `CI_PROTOCOL_TESTS` |
| `ratchets` | `ratchets`, with `--no-default-features` |
| `registry-audit` | eight registry audits out of `ratchets` and `protocol_startup_smoke_test`, with `--all-features` |
| `resource-lifecycles` | named files out of `portable`, `inprocess`, `cli`, `tui` and `ratchets`, and `client_credential_logging_test` |
| `windows-resource-checks` | `portable` |

`protocol-pairs.yml`'s jobs select their shared checks the same way, with
`--no-default-features`, so the groups have to build with no optional feature: a file that uses
a feature-gated part of the library gates itself (`#![cfg(feature = "…")]`) or the item.

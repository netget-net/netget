#!/usr/bin/env bash
# Run the test targets a batch at a time, deleting each batch's test executables before
# building the next.
#
# Why: every protocol is compiled into every build, so each test binary links the whole
# library — about 870 MB unoptimised even without debug info. The ~260 files under tests/ are
# modules of a few group binaries for that reason (Cargo.toml's [[test]] entries,
# tests/AGENTS.md), which leaves under twenty targets; built together they are still ~15 GB of
# executables on top of the shared ~7 GB of dependencies. A batch of 2 needs ~1.8 GB.
#
# Usage: scripts/test_batches.sh [cargo test options] [-- libtest options]
#   e.g. scripts/test_batches.sh --locked --no-default-features --features mcp-stdio,sqlite \
#          -- --skip eval::probe_check::
#   One group's files: TARGETS=inprocess scripts/test_batches.sh -- pipe_test:: outbox_test::
# Env:   TARGETS   space-separated target names (default: every [[test]] target in Cargo.toml
#                  but the protocol suites `server` and `client`)
#        EXCLUDE   space-separated target names to leave out of that list
#        SHARD     i/N — run only every Nth target starting at the i-th (1-based), so N CI jobs
#                  split the list between them
#        BATCH (default 2), TEST_THREADS (default 32), CARGO_TARGET_DIR (default target).
# Exits non-zero if any batch failed; every batch still runs.
set -uo pipefail
cd "$(dirname "$0")/.."

batch=${BATCH:-2}
threads=${TEST_THREADS:-32}
deps="${CARGO_TARGET_DIR:-target}/debug/deps"

cargo_args=()
libtest_args=()
while (($#)); do
    if [[ $1 == -- ]]; then
        shift
        libtest_args=("$@")
        break
    fi
    cargo_args+=("$1")
    shift
done

# The `name = "…"` line of every [[test]] table, in Cargo.toml's order.
declared_targets() {
    awk '/^\[\[test\]\]/ { in_test = 1; next }
         /^\[/ { in_test = 0 }
         in_test && /^name *= *"/ { gsub(/^name *= *"|"[[:space:]]*$/, ""); print }' Cargo.toml
}

all=()
if [[ -n ${TARGETS:-} ]]; then
    read -r -a all <<<"$TARGETS"
else
    excluded=" server client ${EXCLUDE:-} "
    while IFS= read -r t; do
        [[ $excluded == *" $t "* ]] || all+=("$t")
    done < <(declared_targets)
fi
if ((${#all[@]} == 0)); then
    echo "no test targets selected (Cargo.toml has no [[test]] entries, or EXCLUDE removed them all)" >&2
    exit 1
fi

targets=()
if [[ -n ${SHARD:-} ]]; then
    shard=${SHARD%/*}
    shards=${SHARD#*/}
    for ((i = shard - 1; i < ${#all[@]}; i += shards)); do targets+=("${all[i]}"); done
else
    targets=("${all[@]}")
fi

status=0
for ((i = 0; i < ${#targets[@]}; i += batch)); do
    chunk=("${targets[@]:i:batch}")
    args=()
    for t in "${chunk[@]}"; do args+=(--test "$t"); done
    echo "::group::tests $((i + 1))-$((i + ${#chunk[@]})) of ${#targets[@]}: ${chunk[*]}"
    cargo test --no-fail-fast ${cargo_args[@]+"${cargo_args[@]}"} "${args[@]}" -- --test-threads="$threads" ${libtest_args[@]+"${libtest_args[@]}"} || status=1
    echo "::endgroup::"
    # Test executables only: libraries and build-script outputs are shared by every batch.
    find "$deps" -maxdepth 1 -type f -perm -u+x ! -name 'lib*' ! -name '*.d' -size +20M -delete 2>/dev/null
done
exit $status

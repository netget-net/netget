#!/bin/bash
# One build slot (netget-build.sh bg <log> raw 'bash <this>'): build the eval harness and copy
# it and netget out for the Ollama runs, then run the tests this change touches, at most two
# test targets per cargo invocation, deleting the test executables between invocations.
# Run from the worktree. Output: $OUT/logs/*.log, binaries in $OUT/bin.
set -u
OUT=${OUT:-/tmp/d4}
mkdir -p "$OUT/bin" "$OUT/logs" "$OUT/schemas"
FEATURES="--no-default-features --features mcp-stdio,mcp-http,sqlite,terminal-snapshot"
DEPS="$CARGO_TARGET_DIR/debug/deps"
drop() { find "$DEPS" -maxdepth 1 -type f -perm -u+x ! -name '*.dylib' ! -name '*.so' -delete; }
summary() { grep -E "^test result|FAILED|panicked at|^error(\[|:)|^     Running " "$1" | head -80; }

run() { # run <name> <cargo test args...>
  local name=$1; shift
  echo "== $name $(date +%T)"
  ./cargo-isolated.sh test $FEATURES --no-fail-fast "$@" > "$OUT/logs/$name.log" 2>&1
  echo "== $name rc=$? $(date +%T)"
  summary "$OUT/logs/$name.log"
  drop
}

echo "== build: netget and the eval harness $(date +%T)"
./cargo-isolated.sh test $FEATURES --test eval --no-run > "$OUT/logs/build-eval.log" 2>&1
rc=$?
echo "== build rc=$rc $(date +%T)"
if [ $rc -ne 0 ]; then
  grep -E "^(error|warning)" -A14 "$OUT/logs/build-eval.log" | head -400
  exit $rc
fi
cp "$CARGO_TARGET_DIR/debug/netget" "$OUT/bin/netget.new" && mv -f "$OUT/bin/netget.new" "$OUT/bin/netget"
EVAL_BIN=$(find "$DEPS" -maxdepth 1 -type f -perm -u+x -name 'eval-*' ! -name '*.d' | head -1)
cp "$EVAL_BIN" "$OUT/bin/eval.new" && mv -f "$OUT/bin/eval.new" "$OUT/bin/eval"
git rev-parse HEAD > "$OUT/bin/built-from.txt"
git status --short >> "$OUT/bin/built-from.txt"
ls -la "$OUT/bin"
drop

NETGET_ANSWER_SCHEMA_DUMP_DIR="$OUT/schemas" run new \
  --test answer_schema_registry_test --test answer_schema_request_test -- --nocapture --test-threads=8
grep -E "answer schemas:|largest offers|declarations their own" -A16 "$OUT/logs/new.log" | head -70
run help-prompt --test cli_help_test --test prompt -- --test-threads=16
run management --test management_test --test startup_examples_actually_start_test -- --test-threads=16
run sampling-bridge --test llm_sampling_options_test --test llm_bridge_test -- --test-threads=16
run restart-reuse --test client_restart_check_test --test answer_reuse_test -- --test-threads=16
run logging --test llm_roundtrip_logging_test --test hand_rolled_dual_logging_ratchet_test -- --test-threads=16
run guards --test llm_log_prefix_guard_test --test doc_paths_exist_test -- --test-threads=16
run hygiene --test test_suite_hygiene_test --test doc_test_counts_test -- --test-threads=16
run eval-unit --test eval_probe_classification_test --test client_provide_feedback_test -- --test-threads=16
echo "== done $(date +%T)"

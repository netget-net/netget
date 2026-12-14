#!/bin/bash
# One build slot on the tree merged with master, where top-level tests are modules of group
# binaries (`tests/AGENTS.md`): each file below is run as `--test <group> -- <stem>::`, one
# cargo invocation per group, test executables deleted between them.
set -u
OUT=${OUT:-/tmp/d4}
mkdir -p "$OUT/logs"
FEATURES="--no-default-features --features mcp-stdio,mcp-http,sqlite,terminal-snapshot"
drop() {
  find "$CARGO_TARGET_DIR/debug/build/netget-tool" -path '*/out/*' -type f -perm -u+x -size +50M -delete 2>/dev/null
  [ -d "$CARGO_TARGET_DIR/debug/deps" ] && find "$CARGO_TARGET_DIR/debug/deps" -maxdepth 1 -type f -perm -u+x ! -name '*.dylib' ! -name '*.so' -delete 2>/dev/null
  return 0
}
STEMS="answer_schema_registry_test answer_schema_request_test test_target_groups_test
  event_example_actions_test executable_examples_test cli_help_test prompt management_test
  startup_examples_actually_start_test llm_sampling_options_test llm_bridge_test
  client_restart_check_test answer_reuse_test llm_roundtrip_logging_test
  hand_rolled_dual_logging_ratchet_test llm_log_prefix_guard_test doc_paths_exist_test
  test_suite_hygiene_test doc_test_counts_test"
# One file per group holding its filters (bash 3.2 has no associative arrays).
F="$OUT/merged-filters"; rm -rf "$F"; mkdir -p "$F"
for stem in $STEMS; do
  group=""
  for g in ratchets inprocess cli tui portable; do
    grep -qE "^(pub )?mod $stem;" "tests/$g.rs" 2>/dev/null && group=$g && break
  done
  if [ -z "$group" ]; then
    if grep -q "name = \"$stem\"" Cargo.toml; then : > "$F/$stem"; else echo "?? $stem in no group"; fi
    continue
  fi
  printf ' %s::' "$stem" >> "$F/$group"
done
git rev-parse HEAD; git status --short
for path in "$F"/*; do
  group=$(basename "$path"); filters=$(cat "$path")
  echo "== $group:$filters $(date +%T)"
  ./cargo-isolated.sh test $FEATURES --no-fail-fast --test "$group" -- $filters --test-threads=16 \
    > "$OUT/logs/merged-$group.log" 2>&1
  echo "== $group rc=$? $(date +%T)"
  grep -E "^test result|FAILED|panicked at|^error(\[|:)" "$OUT/logs/merged-$group.log" | head -30
  drop
done
./cargo-isolated.sh test $FEATURES --test server -- server::webrtc_signaling:: --test-threads=16 \
  > "$OUT/logs/merged-webrtc.log" 2>&1
echo "== webrtc rc=$? $(date +%T)"
grep -E "^test result|FAILED|panicked at|^error(\[|:)" "$OUT/logs/merged-webrtc.log" | head -10
drop
echo "== done $(date +%T)"

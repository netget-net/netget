#!/bin/bash
# One build slot: the two new test targets as committed, the example ratchets the WebRTC
# signaling example fix touches, and that server's own suite. At most two test targets per
# cargo invocation; test executables deleted between invocations.
set -u
OUT=${OUT:-/tmp/d4}
mkdir -p "$OUT/logs" "$OUT/schemas"
FEATURES="--no-default-features --features mcp-stdio,mcp-http,sqlite,terminal-snapshot"
drop() {
  find "$CARGO_TARGET_DIR/debug/build/netget-tool" -path '*/out/*' -type f -perm -u+x -size +50M -delete 2>/dev/null
  [ -d "$CARGO_TARGET_DIR/debug/deps" ] && find "$CARGO_TARGET_DIR/debug/deps" -maxdepth 1 -type f -perm -u+x ! -name '*.dylib' ! -name '*.so' -delete 2>/dev/null
  return 0
}
summary() { grep -E "^test result|FAILED|panicked at|^error(\[|:)|^     Running " "$1" | head -60; }
run() { # run <name> <cargo test args...>
  local name=$1; shift
  echo "== $name $(date +%T)"
  ./cargo-isolated.sh test $FEATURES --no-fail-fast "$@" > "$OUT/logs/$name.log" 2>&1
  echo "== $name rc=$? $(date +%T)"
  summary "$OUT/logs/$name.log"
  drop
}
git rev-parse HEAD; git status --short
NETGET_ANSWER_SCHEMA_DUMP_DIR="$OUT/schemas" run final-new \
  --test answer_schema_registry_test --test answer_schema_request_test -- --nocapture --test-threads=8
grep -E "answer schemas:|declarations their own" -A6 "$OUT/logs/final-new.log" | head -20
grep -E "refused by the schema" -A12 "$OUT/logs/final-new.log" | head -30
run final-examples --test event_example_actions_test --test executable_examples_test -- --test-threads=16
run final-webrtc --test server -- server::webrtc_signaling:: --test-threads=16
echo "== done $(date +%T)"

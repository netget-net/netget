#!/bin/bash
# One build slot: show the two new tests fail without the change they guard, then restore the
# source and run clippy over the library and the two new targets.
#
#   M1 src/llm/ollama_client.rs  failure_may_refuse_schema always false
#      -> the refusing-endpoint tests in answer_schema_request_test must fail
#   M2 src/llm/answer_schema.rs  branches closed ("additionalProperties": false)
#      -> the registry walk in answer_schema_registry_test must fail
#
# The two files are copied aside first and copied back whatever happens. Then the declaration
# disagreement ratchet gets its baseline from the verify slot's log, and is run once to confirm
# it holds.
set -u
OUT=${OUT:-/tmp/d4}
mkdir -p "$OUT/logs" "$OUT/backup"
FEATURES="--no-default-features --features mcp-stdio,mcp-http,sqlite,terminal-snapshot"
# Test executables: debug/build/netget-tool/<hash>/out/ (Cargo's build-dir layout) or, in the
# older layout, debug/deps. Only large executables are test binaries; build scripts stay.
drop() {
  find "$CARGO_TARGET_DIR/debug/build/netget-tool" -path '*/out/*' -type f -perm -u+x -size +50M -delete 2>/dev/null
  [ -d "$CARGO_TARGET_DIR/debug/deps" ] && find "$CARGO_TARGET_DIR/debug/deps" -maxdepth 1 -type f -perm -u+x ! -name '*.dylib' ! -name '*.so' -delete 2>/dev/null
  return 0
}

# The two new targets as committed, first: their result, and the disagreement count the
# baseline step below reads (new.log).
echo "== new (unmutated) $(date +%T)"
NETGET_ANSWER_SCHEMA_DUMP_DIR="$OUT/schemas" ./cargo-isolated.sh test $FEATURES --no-fail-fast \
  --test answer_schema_registry_test --test answer_schema_request_test -- --nocapture --test-threads=8 \
  > "$OUT/logs/new.log" 2>&1
echo "== new rc=$? $(date +%T)"
grep -E "^test result|FAILED|panicked at|^error(\[|:)|^     Running " "$OUT/logs/new.log" | head -40
grep -E "answer schemas:|largest offers|declarations their own" -A16 "$OUT/logs/new.log" | head -70
drop

cp src/llm/ollama_client.rs "$OUT/backup/ollama_client.rs"
cp src/llm/answer_schema.rs "$OUT/backup/answer_schema.rs"
restore() {
  cp "$OUT/backup/ollama_client.rs" src/llm/ollama_client.rs
  cp "$OUT/backup/answer_schema.rs" src/llm/answer_schema.rs
}
trap restore EXIT

python3 - <<'EOF'
import re
p = 'src/llm/ollama_client.rs'
s = open(p).read()
old = 'fn failure_may_refuse_schema(failure: &crate::llm::LlmBackendError) -> bool {\n'
assert s.count(old) == 1
s = s.replace(old, old + '    if true {\n        return false;\n    }\n')
open(p, 'w').write(s)
p = 'src/llm/answer_schema.rs'
s = open(p).read()
old = '"additionalProperties": true,'
assert s.count(old) == 1
s = s.replace(old, '"additionalProperties": false,')
open(p, 'w').write(s)
EOF
echo "== mutated $(date +%T)"
./cargo-isolated.sh test $FEATURES --no-fail-fast \
  --test answer_schema_registry_test --test answer_schema_request_test -- --test-threads=8 \
  > "$OUT/logs/mutated.log" 2>&1
echo "== mutated rc=$? (non-zero expected) $(date +%T)"
grep -E "^test |^test result" "$OUT/logs/mutated.log" | head -60
drop
restore
trap - EXIT
git diff --stat -- src/llm/ollama_client.rs src/llm/answer_schema.rs
echo "== restored (the diff above must be empty) $(date +%T)"

# The disagreement ratchet's baseline: the count the verify slot's registry walk printed.
N=$(grep -o 'declarations their own example disagrees with: [0-9]*' "$OUT/logs/new.log" | grep -o '[0-9]*$' | head -1)
if [ -n "$N" ]; then
  sed -i '' "s/^const DECLARATION_DISAGREEMENTS_BASELINE: usize = usize::MAX;/const DECLARATION_DISAGREEMENTS_BASELINE: usize = $N;/" tests/answer_schema_registry_test.rs
  grep -n "^const DECLARATION_DISAGREEMENTS_BASELINE" tests/answer_schema_registry_test.rs
  ./cargo-isolated.sh test $FEATURES --test answer_schema_registry_test -- --test-threads=8 \
    > "$OUT/logs/baseline.log" 2>&1
  echo "== baseline $N rc=$? $(date +%T)"
  grep -E "^test |^test result" "$OUT/logs/baseline.log" | head -20
  drop
else
  echo "== no disagreement count in $OUT/logs/new.log; baseline left as it is"
fi

./cargo-isolated.sh clippy $FEATURES --lib --test answer_schema_registry_test \
  --test answer_schema_request_test -- -D clippy::correctness -D clippy::suspicious \
  > "$OUT/logs/clippy.log" 2>&1
echo "== clippy rc=$? $(date +%T)"
grep -E "^(error|warning)" -A8 "$OUT/logs/clippy.log" | grep -B2 -A8 "answer_schema\|ollama_client\|conversation.rs\|action_helper\|restart_check\|management.rs\|mcp_stdio/tools" | head -120
echo "== done $(date +%T)"

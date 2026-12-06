#!/bin/bash
# One build slot: show the two new tests fail without the change they guard, then restore the
# source and run clippy over the library and the two new targets.
#
#   M1 src/llm/ollama_client.rs  failure_may_refuse_schema always false
#      -> the refusing-endpoint tests in answer_schema_request_test must fail
#   M2 src/llm/answer_schema.rs  branches closed ("additionalProperties": false)
#      -> the registry walk in answer_schema_registry_test must fail
#
# The two files are copied aside first and copied back whatever happens.
set -u
OUT=${OUT:-/tmp/d4}
mkdir -p "$OUT/logs" "$OUT/backup"
FEATURES="--no-default-features --features mcp-stdio,mcp-http,sqlite,terminal-snapshot"
DEPS="$CARGO_TARGET_DIR/debug/deps"
drop() { find "$DEPS" -maxdepth 1 -type f -perm -u+x ! -name '*.dylib' ! -name '*.so' -delete; }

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

./cargo-isolated.sh clippy $FEATURES --lib --test answer_schema_registry_test \
  --test answer_schema_request_test -- -D clippy::correctness -D clippy::suspicious \
  > "$OUT/logs/clippy.log" 2>&1
echo "== clippy rc=$? $(date +%T)"
grep -E "^(error|warning)" -A8 "$OUT/logs/clippy.log" | grep -B2 -A8 "answer_schema\|ollama_client\|conversation.rs\|action_helper\|restart_check\|management.rs\|mcp_stdio/tools" | head -120
echo "== done $(date +%T)"

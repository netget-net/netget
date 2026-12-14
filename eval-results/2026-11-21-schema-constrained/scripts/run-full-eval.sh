#!/bin/zsh
# usage: run-full-eval.sh <bindir> <outroot> [on|off ...]
# The full real-model eval with the answer schema on and off, from one pair of copied binaries
# (netget and the harness, built in one slot), each through the recording proxy so every
# request and Ollama's whole reply are kept (<outroot>/<mode>/cap). Each mode takes the shared
# Ollama lock on its own, so another agent can run between them. Run from the worktree whose
# tests/ the harness was built from.
BIN=$1; ROOT=$2; shift 2
MODES=("$@"); [ ${#MODES[@]} -eq 0 ] && MODES=(on off)
HERE=${0:A:h}
port=18434
for mode in "${MODES[@]}"; do
  lockf /tmp/netget-ollama.lock "$HERE/run-eval-binary.sh" "$BIN" "$ROOT/$mode" 5 42 "$mode" $port
  echo "== $mode: $(cat "$ROOT/$mode/started.txt" | tr '\n' ' ')"
  port=$((port + 1))
done

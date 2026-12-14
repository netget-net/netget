#!/bin/zsh
# usage: run-eval-binary.sh <bindir> <outdir> <runs> <seed> <on|off|default> <proxyport|-> [protocols...]
#
# Runs a copied real-model eval test binary (<bindir>/eval) against a copied netget
# (<bindir>/netget) with the environment run-eval.sh exports, so the long run holds no cargo
# lock. Run from the worktree whose tests/ the binary was built from, under the Ollama lock:
#   lockf /tmp/netget-ollama.lock scripts/run-eval-binary.sh /tmp/d4/bin /tmp/d4/eval-on 5 42 on 18434
#
# <on|off|default> is --llm-answer-schema for every netget the harness starts (`default`
# passes nothing). With a proxy port, every request goes through recproxy.py, which writes
# each request and Ollama's whole reply (token counts and durations included) to
# <outdir>/cap/; `-` talks to Ollama directly.
BIN=$1; OUT=$2; RUNS=$3; SEED=$4; SCHEMA=$5; PP=$6; shift 6
HERE=${0:A:h}
ALL=(http dns whois gopher finger dict gemini beanstalkd zabbix gearman nsq redis postgresql mysql
    ldap ipp syslog ntp telnet tcp ftp udp
    prometheus otlp docker vault bolt
    smtp pop3 imap nntp memcached mqtt coap modbus snmp sip websocket nostr
    lmtp rsync)
if [ $# -gt 0 ]; then P=("$@"); else P=("${ALL[@]}"); fi
LIST=${(j:,:)P}
mkdir -p "$OUT"
UPSTREAM=${OLLAMA_BASE_URL:-http://127.0.0.1:11434}
PROXY=""
if [ "$PP" != "-" ]; then
  python3 "$HERE/../../2026-11-06-seed-bisect/scripts/recproxy.py" "$PP" "$OUT/cap" "$UPSTREAM" > "$OUT/proxy.log" 2>&1 &
  PROXY=$!
  sleep 1
  UPSTREAM="http://127.0.0.1:$PP"
fi
export NETGET_USE_OLLAMA=1
export NETGET_LLM_TEST_MODEL=llama3.1:8b
export NETGET_EVAL_RUNS=$RUNS
export NETGET_EVAL_PROTOCOLS=$LIST
export NETGET_EVAL_SEED=$SEED
export NETGET_EVAL_TEMPERATURE=
export NETGET_EVAL_OUT_DIR=$OUT
if [ "$SCHEMA" = "default" ]; then unset NETGET_EVAL_ANSWER_SCHEMA; else export NETGET_EVAL_ANSWER_SCHEMA=$SCHEMA; fi
export OLLAMA_BASE_URL=$UPSTREAM
export CARGO_BIN_EXE_netget=$BIN/netget
date -u +%FT%TZ > "$OUT/started.txt"
"$BIN/eval" real_model_eval --exact --nocapture --test-threads=1 > "$OUT/run.log" 2>&1
echo "exit $?" >> "$OUT/started.txt"
date -u +%FT%TZ >> "$OUT/started.txt"
[ -n "$PROXY" ] && kill $PROXY

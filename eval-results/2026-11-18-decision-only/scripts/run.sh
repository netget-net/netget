#!/bin/zsh
# usage: run.sh <results-dir> <protocol>...
# For each protocol, replays the four captured prompts in <results-dir>/<protocol>/
# (before/after x accept/refuse) over seeds 1-40 and writes tally40-<variant>-<which>.txt
# beside them. SEEDS overrides the range (default 1-40).
DIR=$1; shift
HERE=${0:A:h}
SEEDS=${SEEDS:-1-40}
for p in "$@"; do
  for v in before after; do
    for w in accept refuse; do
      python3 "$HERE/replay.py" "$DIR/$p/$v-$w.req.json" "$DIR/$p/$v-$w.txt" "${w}_$p" "$SEEDS" \
        > "$DIR/$p/tally40-$v-$w.txt"
      echo "$p $v $w $(grep TALLY "$DIR/$p/tally40-$v-$w.txt" | awk '{print $4}')"
    done
  done
done

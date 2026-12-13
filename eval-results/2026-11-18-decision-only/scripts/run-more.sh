#!/bin/zsh
# usage: run-more.sh <results-dir> <protocol>...
# The refusing instruction only, before and after, over seeds 41-120: for protocols whose
# first 40 seeds differed by one draw. Writes tally41-120-<variant>-refuse.txt.
DIR=$1; shift
HERE=${0:A:h}
for p in "$@"; do
  for v in before after; do
    python3 "$HERE/replay.py" "$DIR/$p/$v-refuse.req.json" "$DIR/$p/$v-refuse.txt" "refuse_$p" 41-120 \
      > "$DIR/$p/tally41-120-$v-refuse.txt"
    echo "$p $v refuse(41-120) $(grep TALLY "$DIR/$p/tally41-120-$v-refuse.txt" | awk '{print $4}')"
  done
done

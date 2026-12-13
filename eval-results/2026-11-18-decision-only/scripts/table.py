#!/usr/bin/env python3
"""Print the before/after table from the tally files in a results directory.

usage: table.py <results-dir>

For each protocol directory: accept and refuse passes before and after over seeds 1-40, the
refusing instruction over seeds 41-120 where it was run, and how many misses admitted the peer
under the refusing instruction (the first wire action is the protocol's accept).
"""
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import decision_scorers  # noqa: E402
from replay import actions_of, first_json  # noqa: E402,F401

DIR = sys.argv[1]


def tally(path):
    if not os.path.exists(path):
        return None
    for line in open(path):
        if line.startswith("TALLY"):
            return line.split()[3]
    return None


def admits(path, proto):
    """Misses whose first wire action is the accept scorer's action."""
    if not os.path.exists(path):
        return None
    accept = getattr(decision_scorers, "accept_" + proto)
    n = 0
    for line in open(path):
        m = re.match(r"seed\s+\d+ fail (\[.*\])\s*$", line)
        if not m:
            continue
        try:
            acts = json.loads(m.group(1))
        except ValueError:
            # replay.py cuts a miss's action list at 300 characters: rebuild the first action
            # from its leading scalar fields, which is all a scorer reads.
            acts = [first_action_fields(m.group(1))]
        if accept(acts):
            n += 1
    return n


def first_action_fields(text):
    head = text.split("}", 1)[0]
    fields = {}
    for key, raw in re.findall(r'"([a-z_]+)":\s*("[^"]*"|true|false|-?\d+)', head):
        fields.setdefault(key, json.loads(raw))
    return fields

rows = []
for proto in sorted(os.listdir(DIR)):
    d = os.path.join(DIR, proto)
    if not os.path.isdir(d) or proto == "scripts":
        continue
    r = [proto]
    for v in ("before", "after"):
        r.append(tally(os.path.join(d, f"tally40-{v}-accept.txt")))
    for v in ("before", "after"):
        r.append(tally(os.path.join(d, f"tally40-{v}-refuse.txt")))
    for v in ("before", "after"):
        r.append(tally(os.path.join(d, f"tally41-120-{v}-refuse.txt")))
    for v in ("before", "after"):
        a = admits(os.path.join(d, f"tally40-{v}-refuse.txt"), proto)
        b = admits(os.path.join(d, f"tally41-120-{v}-refuse.txt"), proto)
        r.append(None if a is None else a + (b or 0))
    rows.append(r)

print("| protocol | accept before | accept after | refuse before | refuse after "
      "| refuse 41-120 before | refuse 41-120 after | admitted when refused: before | after |")
print("|---|---:|---:|---:|---:|---:|---:|---:|---:|")
for r in rows:
    print("| " + " | ".join("—" if x is None else str(x) for x in r) + " |")

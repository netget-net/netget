#!/usr/bin/env python3
"""Per-case comparison of two EVAL_RESULTS.md files (the harness's per-instruction table).

usage: compare-md.py <off EVAL_RESULTS.md> <on EVAL_RESULTS.md> [--all]

Prints the totals, then every case whose pass count differs (all cases with --all), with the
failure modes each side recorded, and the per-protocol sums.
"""
import collections
import re
import sys

ROW = re.compile(r"^\| `([a-z0-9_-]+/[a-z0-9_-]+)` \|.*?\| (\d+)/(\d+) \|[^|]*\| (.*?) \|\s*$")


def cases(path):
    out = {}
    for line in open(path):
        m = ROW.match(line)
        if m:
            out[m.group(1)] = (int(m.group(2)), int(m.group(3)), m.group(4).strip())
    return out


def main():
    a, b = cases(sys.argv[1]), cases(sys.argv[2])
    show_all = "--all" in sys.argv
    for name, c in (("off", a), ("on", b)):
        p, n = sum(v[0] for v in c.values()), sum(v[1] for v in c.values())
        print(f"{name}: {p}/{n} ({100 * p / n:.1f}%) over {len(c)} cases")
    up = down = 0
    print("\n| case | off | on | off failure modes | on failure modes |\n|---|---:|---:|---|---|")
    for k in sorted(set(a) | set(b)):
        x, y = a.get(k, (0, 0, "")), b.get(k, (0, 0, ""))
        if x[0] != y[0] or show_all:
            print(f"| `{k}` | {x[0]}/{x[1]} | {y[0]}/{y[1]} | {x[2]} | {y[2]} |")
        up += max(0, y[0] - x[0])
        down += max(0, x[0] - y[0])
    print(f"\nruns gained: {up}; runs lost: {down}; net {up - down:+d}")
    better = sum(1 for k in a if k in b and b[k][0] > a[k][0])
    worse = sum(1 for k in a if k in b and b[k][0] < a[k][0])
    print(f"cases better: {better}; worse: {worse}; equal: {len(a) - better - worse}")
    proto = collections.defaultdict(lambda: [0, 0])
    for k in a:
        p = k.split("/")[0]
        proto[p][0] += a[k][0]
        proto[p][1] += b.get(k, (0,))[0]
    # A case where either side failed before the model was asked (the server never started)
    # measures the harness, not the answer: the same totals without them.
    harness = {k for k in a if k in b and any(
        mode in v for v in (a[k][2], b[k][2]) for mode in ("server_start_failed", "harness_error"))}
    keep = [k for k in a if k in b and k not in harness]
    print(f"\nwithout the {len(harness)} case(s) where either side failed before the model was asked "
          f"({', '.join(sorted(harness))}):")
    print(f"  off {sum(a[k][0] for k in keep)}/{sum(a[k][1] for k in keep)}, "
          f"on {sum(b[k][0] for k in keep)}/{sum(b[k][1] for k in keep)} over {len(keep)} cases; "
          f"better {sum(1 for k in keep if b[k][0] > a[k][0])}, "
          f"worse {sum(1 for k in keep if b[k][0] < a[k][0])}")
    print(f"  the excluded cases: off {sum(a[k][0] for k in harness)}, on {sum(b[k][0] for k in harness)} "
          f"of {sum(a[k][1] for k in harness)}")
    print("\nper protocol (off -> on), where they differ:")
    for p, (x, y) in sorted(proto.items()):
        if x != y:
            print(f"  {p}: {x} -> {y}")


if __name__ == "__main__":
    main()

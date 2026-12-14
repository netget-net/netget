#!/usr/bin/env python3
"""Every model call of a full eval run, from the harness's run.log.

usage: calls.py <run.log>... [--json out.json]

netget's transport logs each request (`LLM request: model=…, format=answer schema|text`) and
its response (`LLM response: response_len=…, tokens=<in>i/<out>o/<total>t`) at DEBUG, with a
timestamp; one netget serves one case run at a time, so a request pairs with the next
response. The conversation layer logs each answer it rejects: an unparseable reply
(`✗ Invalid format`), an action that was not offered (`LLM returned unknown action(s)`) and a
common action with a malformed field (`LLM returned malformed action:`).

Prints, per run.log: calls, how many carried the answer schema, mean and median seconds per
call (request to response, as netget saw it: prompt evaluation included), mean completion
tokens, and the rejected answers by kind.
"""
import datetime
import json
import re
import statistics
import sys

ANSI = re.compile(r"\x1b\[[0-9;]*m")
TS = re.compile(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d+)Z")
REQ = re.compile(r"LLM request: model=\S+, prompt_len=(\d+) chars, format=(answer schema|text)")
RESP = re.compile(r"LLM response: response_len=(\d+) chars, tokens=(\d+)i/(\d+)o/")
REJECTS = {
    "unparseable": "✗ Invalid format (attempt",
    "unknown action": "LLM returned unknown action(s)",
    "malformed action": "LLM returned malformed action:",
}


def stamp(line):
    m = TS.search(line)
    return datetime.datetime.fromisoformat(m.group(1)) if m else None


def parse(path):
    calls, pending = [], None
    rejects = {k: 0 for k in REJECTS}
    for raw in open(path, errors="replace"):
        line = ANSI.sub("", raw)
        m = REQ.search(line)
        if m:
            pending = (stamp(line), int(m.group(1)), m.group(2))
            continue
        m = RESP.search(line)
        if m and pending:
            t1 = stamp(line)
            calls.append({
                "seconds": (t1 - pending[0]).total_seconds() if t1 and pending[0] else None,
                "prompt_chars": pending[1],
                "schema": pending[2] == "answer schema",
                "prompt_tokens": int(m.group(2)),
                "completion_tokens": int(m.group(3)),
                "response_chars": int(m.group(1)),
            })
            pending = None
            continue
        for kind, marker in REJECTS.items():
            if marker in line:
                rejects[kind] += 1
    return calls, rejects


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    out = None
    if "--json" in sys.argv:
        out = sys.argv[sys.argv.index("--json") + 1]
        args = [a for a in args if a != out]
    summary = {}
    for path in args:
        calls, rejects = parse(path)
        secs = [c["seconds"] for c in calls if c["seconds"] is not None]
        toks = [c["completion_tokens"] for c in calls]
        row = {
            "calls": len(calls),
            "with_schema": sum(c["schema"] for c in calls),
            "mean_s": round(statistics.mean(secs), 2) if secs else None,
            "median_s": round(statistics.median(secs), 2) if secs else None,
            "mean_completion_tokens": round(statistics.mean(toks), 1) if toks else None,
            "median_completion_tokens": statistics.median(toks) if toks else None,
            "rejected": rejects,
        }
        summary[path] = row
        print(path, json.dumps(row))
    if out:
        json.dump(summary, open(out, "w"), indent=2)


if __name__ == "__main__":
    main()

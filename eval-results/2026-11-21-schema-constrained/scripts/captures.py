#!/usr/bin/env python3
"""What a recorded eval run sent and got back: one row per model call, and the totals.

usage: captures.py <cap dir> <latest.json> [--rows] [--pick <out dir>]

`<cap dir>` is what `run-eval-binary.sh` wrote through `recproxy.py`: for every model call a
`NNNNN-api_generate.req.json` (the request NetGet sent) and `.resp.json` (Ollama's reply:
NDJSON, the last line carrying the token counts and durations). `<latest.json>` is the
harness's report of the same run; a request is matched to its case by the instruction in its
prompt.

Prints the number of calls, how many carried a schema, the mean completion tokens and the mean
time per call as Ollama reports it, and how the replies classify. `--rows` lists every call.
`--pick DIR` copies one request per (case, event) into DIR as `<case>--<event>.req.json`, for
`replay.py`.
"""
import collections
import glob
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import d4lib  # noqa: E402


def reply_of(path):
    """Ollama's reply: the concatenated text and the final object's counters."""
    text, last = "", {}
    if not os.path.exists(path):
        return text, last
    for line in open(path, errors="replace"):
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        text += obj.get("response", "")
        last = obj
    return text, last


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    rows_wanted = "--rows" in sys.argv
    pick = None
    if "--pick" in sys.argv:
        pick = sys.argv[sys.argv.index("--pick") + 1]
        args = [a for a in args if a != pick]
        os.makedirs(pick, exist_ok=True)
    cap, report = args[0], json.load(open(args[1]))
    by_instruction = {c["instruction"]: c["id"] for c in report["cases"]}

    rows = []
    for path in sorted(glob.glob(os.path.join(cap, "*api_generate.req.json"))):
        req = json.load(open(path))
        prompt = req.get("prompt", "")
        m = re.search(r"## Server Instruction\n(.*?)\n\n## Network Event Instructions", prompt, re.S)
        instruction = m.group(1).strip() if m else ""
        event = re.search(r"^Event ID: (\S+)", prompt, re.M)
        text, last = reply_of(path.replace(".req.json", ".resp.json"))
        schema = req.get("format") if isinstance(req.get("format"), dict) else None
        full = schema or d4lib.schema_from_offer(d4lib.offer_from_prompt(prompt))
        kind, note = d4lib.classify(text, full) if full and last else ("no_reply", "")
        rows.append({
            "file": path,
            "case": by_instruction.get(instruction, "?"),
            "event": event.group(1) if event else "?",
            "seed": (req.get("options") or {}).get("seed"),
            "schema": schema is not None,
            "schema_bytes": len(json.dumps(schema)) if schema else 0,
            "retry": "Your previous response:" in prompt,
            "tokens": last.get("eval_count", 0),
            "total_s": last.get("total_duration", 0) / 1e9,
            "eval_s": last.get("eval_duration", 0) / 1e9,
            "prompt_eval_s": last.get("prompt_eval_duration", 0) / 1e9,
            "load_s": last.get("load_duration", 0) / 1e9,
            "kind": kind,
            "note": note,
        })

    if rows_wanted:
        for r in rows:
            print(f"{os.path.basename(r['file'])[:5]} {r['case']:34s} {r['event']:28s} seed {r['seed']} "
                  f"{'schema' if r['schema'] else 'plain ':6s} {'retry' if r['retry'] else '     '} "
                  f"{r['tokens']:4d} tok {r['total_s']:6.2f}s {r['kind']} {r['note'][:60]}")
    n = len(rows)
    answered = [r for r in rows if r["kind"] != "no_reply"]
    kinds = collections.Counter(r["kind"] for r in rows)
    print(f"calls: {n}; with a schema: {sum(r['schema'] for r in rows)}; "
          f"asked again after a rejected reply: {sum(r['retry'] for r in rows)}")
    if answered:
        m = len(answered)
        print(f"mean completion tokens: {sum(r['tokens'] for r in answered) / m:.1f}; "
              f"mean s/call: {sum(r['total_s'] for r in answered) / m:.2f} "
              f"(generation {sum(r['eval_s'] for r in answered) / m:.2f}, "
              f"prompt {sum(r['prompt_eval_s'] for r in answered) / m:.2f}, "
              f"load {sum(r['load_s'] for r in answered) / m:.2f})")
        sizes = sorted(r["schema_bytes"] for r in rows if r["schema"])
        if sizes:
            print(f"schema bytes: min {sizes[0]} median {sizes[len(sizes) // 2]} max {sizes[-1]}")
    print("replies:", dict(kinds))

    if pick:
        seen = set()
        for r in rows:
            key = (r["case"], r["event"])
            if r["retry"] or key in seen or r["case"] == "?":
                continue
            seen.add(key)
            name = f"{r['case'].replace('/', '-')}--{r['event']}.req.json"
            with open(os.path.join(pick, name), "w") as f:
                json.dump(json.load(open(r["file"])), f)
        print(f"picked {len(seen)} request(s) into {pick}")


if __name__ == "__main__":
    main()

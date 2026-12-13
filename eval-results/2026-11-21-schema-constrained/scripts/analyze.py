#!/usr/bin/env python3
"""Tabulate replay.py's records: what each mode's replies were, and what they cost.

usage: analyze.py <records.jsonl>... [--by-file] [--misses] [--scorers scorers.json]

Prints, for each mode (`plain`, `schema` and any variants): how the replies classify
(`d4lib.classify`, against the fully typed schema of the offer, so a wrong type in any
declared field counts whatever the reply was asked under), the malformed rate (invalid
fields + unknown action + unparseable), mean completion tokens and
mean time per call as Ollama reports it. `--by-file` adds one row per captured request,
`--misses` prints every malformed reply's first 200 characters. `undeclared keys` counts the
replies in which an action carries a key its declaration does not list (the schema allows
them; a model that could not write a declared field where it wanted to invents one).

`--scorers` names a JSON object mapping a request file's base name to a scorer in
`scorers.py` ("refuse_mssql"); the table then carries how many replies gave the right answer,
read the way NetGet reads them.
"""
import collections
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import d4lib  # noqa: E402

KINDS = ["clean", "tolerated", "invalid_fields", "unknown_action", "unparseable"]
MALFORMED = {"invalid_fields", "unknown_action", "unparseable"}


def undeclared_keys(text, declared):
    """The keys a reply's actions carry that their declarations do not list."""
    actions, _ = d4lib.first_answer(text)
    out = []
    for a in actions or []:
        if isinstance(a, dict) and a.get("type") in declared:
            out += [k for k in a if k not in declared[a["type"]]]
    return out


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    by_file = "--by-file" in sys.argv
    misses = "--misses" in sys.argv
    scorers = {}
    if "--scorers" in sys.argv:
        path = sys.argv[sys.argv.index("--scorers") + 1]
        args = [a for a in args if a != path]
        scorers = json.load(open(path))
        import scorers as scorer_module
    records = []
    for path in args:
        records += [json.loads(line) for line in open(path) if line.strip()]

    schemas = {}
    declared = {}
    rows = collections.defaultdict(lambda: collections.defaultdict(list))
    for r in records:
        key = os.path.basename(r["file"])
        if key not in schemas:
            # Every reply is judged against the fully typed schema of its offer, whatever it
            # was asked under, so a wrong type in any declared field counts.
            req = json.load(open(r["file"])) if os.path.exists(r["file"]) else {}
            offer = d4lib.offer_from_prompt(req.get("prompt", ""))
            one = isinstance(req.get("format"), dict) and \
                req["format"]["properties"]["actions"].get("minItems") == 1
            schemas[key] = d4lib.schema_from_offer(offer, one, "typed")
            items = schemas[key]["properties"]["actions"].get("items", {})
            declared[key] = {b["properties"]["type"]["const"]: set(b["properties"])
                             for b in items.get("anyOf", [items]) if "properties" in b}
        schema = schemas[key]
        kind, note = d4lib.classify(r["response"], schema) if not r.get("http_error") else ("http_error", r["error"])
        r["kind"], r["note"] = kind, note
        r["undeclared"] = undeclared_keys(r["response"], declared[key])
        if key in scorers:
            actions, _ = d4lib.first_answer(r["response"])
            actions = [a for a in (actions or []) if isinstance(a, dict)]
            r["right"] = bool(getattr(scorer_module, scorers[key])(actions))
        rows[key][r["mode"]].append(r)
        rows["ALL"][r["mode"]].append(r)

    def line(name, mode, recs):
        n = len(recs)
        counts = collections.Counter(r["kind"] for r in recs)
        malformed = sum(counts[k] for k in MALFORMED) + counts["http_error"]
        tokens = sum(r.get("eval_count", 0) for r in recs) / n
        secs = sum(r.get("total_s", r.get("wall_s", 0)) for r in recs) / n
        eval_s = sum(r.get("eval_s", 0) for r in recs)
        rate = sum(r.get("eval_count", 0) for r in recs) / eval_s if eval_s else 0
        right = ""
        scored = [r for r in recs if "right" in r]
        if scored:
            right = f" | {sum(1 for r in scored if r['right'])}/{len(scored)}"
        cells = " | ".join(str(counts[k]) for k in KINDS)
        undeclared = sum(1 for r in recs if r["undeclared"])
        return (f"| `{name}` | {mode} | {n} | {cells} | {malformed} ({100 * malformed / n:.1f}%) | "
                f"{undeclared} | {tokens:.0f} | {secs:.2f} | {rate:.0f}{right} |")

    print("| request | mode | calls | clean | tolerated | invalid fields | unknown action | unparseable | "
          "malformed | undeclared keys | mean tokens | mean s/call | tokens/s | right answer |")
    print("|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
    names = (sorted(k for k in rows if k != "ALL") if by_file else []) + ["ALL"]
    for name in names:
        for mode in ["plain", "schema"] + sorted(m for m in rows[name] if m not in ("plain", "schema")):
            if rows[name][mode]:
                print(line(name, mode, rows[name][mode]))

    if misses:
        print()
        for r in records:
            if r["kind"] in MALFORMED or r["kind"] == "http_error":
                text = r["response"].replace("\n", " ")[:200]
                print(f"{os.path.basename(r['file'])} seed {r['seed']} {r['mode']} {r['kind']}: {r['note']}\n    {text}")


if __name__ == "__main__":
    main()

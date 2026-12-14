#!/usr/bin/env python3
"""Replay captured NetGet -> Ollama requests over seeds, with and without the answer schema.

usage: replay.py <out.jsonl> <seeds a-b> <req.json>... [--one-action] [--variants typed,declared,names] [--no-plain]

Each request is a `/api/generate` body NetGet sent (captured through `recproxy.py`). For every
seed it is sent twice with only `options.seed` changed between seeds:

- `plain`:  without `format` — the request NetGet sent before the schema existed;
- `schema`: with `format` set to the answer schema of the request's offer.

The schema is the request's own `format` when it was captured from a netget that sends one.
For an older capture it is built from the prompt by `d4lib.schema_from_offer`, the port
`check-port.py` holds to the Rust builder; the record says which (`schema_source`).

One JSON line per call: file, seed, mode, the reply, Ollama's own token count and durations.
`analyze.py` reads them. Run under the Ollama lock:  lockf /tmp/netget-ollama.lock replay.py …
"""
import json
import os
import sys
import time
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import d4lib  # noqa: E402

UP = os.environ.get("REPLAY_UPSTREAM", "http://127.0.0.1:11434")


def call(req, seed, fmt):
    r = {k: v for k, v in req.items() if k != "format"}
    r["options"] = dict(req.get("options") or {})
    r["options"]["seed"] = seed
    r["stream"] = False
    if fmt is not None:
        r["format"] = fmt
    rq = urllib.request.Request(UP + "/api/generate", data=json.dumps(r).encode(),
                                headers={"Content-Type": "application/json"})
    started = time.time()
    try:
        with urllib.request.urlopen(rq, timeout=900) as resp:
            d = json.load(resp)
    except urllib.error.HTTPError as e:
        return {"http_error": e.code, "response": "", "error": e.read().decode()[:300],
                "wall_s": round(time.time() - started, 3)}
    return {
        "response": d.get("response", ""),
        "eval_count": d.get("eval_count", 0),
        "prompt_eval_count": d.get("prompt_eval_count", 0),
        "wall_s": round(time.time() - started, 3),
        "total_s": round(d.get("total_duration", 0) / 1e9, 3),
        "load_s": round(d.get("load_duration", 0) / 1e9, 3),
        "prompt_eval_s": round(d.get("prompt_eval_duration", 0) / 1e9, 3),
        "eval_s": round(d.get("eval_duration", 0) / 1e9, 3),
        "done_reason": d.get("done_reason"),
    }


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    one_action = "--one-action" in sys.argv
    # --variants declared,names: also ask under the other schema designs d4lib can build.
    variants = []
    if "--variants" in sys.argv:
        value = sys.argv[sys.argv.index("--variants") + 1]
        variants = value.split(",")
        args = [a for a in args if a != value]
    out_path, seeds, files = args[0], args[1], args[2:]
    a, b = seeds.split("-")
    seeds = list(range(int(a), int(b) + 1))
    with open(out_path, "a") as out:
        for path in files:
            req = json.load(open(path))
            offer = d4lib.offer_from_prompt(req["prompt"])
            if isinstance(req.get("format"), dict):
                schema, source = req["format"], "captured"
            else:
                schema, source = d4lib.schema_from_offer(offer, one_action), "port"
            if schema is None:
                print(f"SKIP {path}: no offer found in the prompt", flush=True)
                continue
            modes = [("schema", schema)] if "--no-plain" in sys.argv else [("plain", None), ("schema", schema)]
            for variant in variants:
                modes.append((variant, d4lib.schema_from_offer(offer, one_action, variant)))
            # Load the prompt into the cache so the first timed call is not the odd one out.
            call(req, 0, None)
            for seed in seeds:
                for mode, fmt in modes:
                    rec = call(req, seed, fmt)
                    rec.update({"file": path, "seed": seed, "mode": mode, "schema_source": source,
                                "schema_bytes": len(json.dumps(schema)),
                                "offered": d4lib.offered_names(schema)})
                    out.write(json.dumps(rec) + "\n")
                    out.flush()
                    kind, note = d4lib.classify(rec["response"], schema)
                    print(f"{os.path.basename(path):40s} seed {seed:3d} {mode:6s} {kind:15s} "
                          f"{rec.get('eval_count', 0):4d} tok {rec.get('total_s', 0):6.2f}s  {note[:70]}",
                          flush=True)


if __name__ == "__main__":
    main()

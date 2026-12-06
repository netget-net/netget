"""How does Ollama's time to answer grow with the size of the answer schema?

usage: size-probe.py <captured req.json> <out.jsonl> <branch counts, e.g. 0,2,32,512>

The prompt is a captured NetGet request (the Bolt login, answered `accept_bolt_login`). The
schema is the two real branches plus N-2 synthetic ones shaped like real actions (a constant
`type`, four typed parameters, additional properties allowed). Each size is asked three times
with the same seed; the prompt is cached after the first call of the whole run, so what varies
is what the backend does with the schema.
"""
import json
import sys
import time
import urllib.request

UP = "http://127.0.0.1:11434"
req = json.load(open(sys.argv[1]))
out = open(sys.argv[2], "a")


def branch(name, props, required):
    return {"type": "object", "properties": {"type": {"const": name}, **props},
            "required": ["type"] + required, "additionalProperties": True}


def schema(n):
    branches = [
        branch("accept_bolt_login", {}, []),
        branch("reject_bolt_login", {"code": {"type": "string"}, "message": {"type": "string"}}, []),
    ]
    for i in range(max(0, n - 2)):
        branches.append(branch(f"send_synthetic_reply_{i}", {
            "status": {"type": "integer"},
            "headers": {"type": "object"},
            "body": {"type": "string"},
            "encoding": {"type": "string", "enum": ["utf8", "hex"]},
        }, ["status"]))
    return {"type": "object", "properties": {"actions": {"type": "array", "items": {"anyOf": branches}}},
            "required": ["actions"]}


def call(fmt, seed=42):
    r = dict(req)
    r["stream"] = False
    r["options"] = dict(req["options"])
    r["options"]["seed"] = seed
    if fmt is not None:
        r["format"] = fmt
    data = json.dumps(r).encode()
    rq = urllib.request.Request(UP + "/api/generate", data=data, headers={"Content-Type": "application/json"})
    t = time.time()
    try:
        with urllib.request.urlopen(rq, timeout=900) as resp:
            d = json.load(resp)
    except urllib.error.HTTPError as e:
        return {"http": e.code, "body": e.read().decode()[:300], "wall_s": round(time.time() - t, 3)}
    return {"response": d.get("response"), "eval_count": d.get("eval_count"),
            "wall_s": round(time.time() - t, 3),
            "total_s": round(d.get("total_duration", 0) / 1e9, 3),
            "load_s": round(d.get("load_duration", 0) / 1e9, 3),
            "prompt_eval_s": round(d.get("prompt_eval_duration", 0) / 1e9, 3),
            "eval_s": round(d.get("eval_duration", 0) / 1e9, 3)}


# Warm the model and the prompt cache.
call(None)
rows = []
for n in [int(x) for x in sys.argv[3].split(",")]:
    fmt = schema(n) if n else None
    size = len(json.dumps(fmt)) if fmt else 0
    for attempt in range(3):
        r = call(fmt)
        r.update({"branches": n, "schema_bytes": size, "attempt": attempt})
        out.write(json.dumps(r) + "\n")
        out.flush()
        short = {k: v for k, v in r.items() if k != "response"}
        print(short, (r.get("response") or "")[:60].replace("\n", " "), flush=True)

"""Does a schema's property order bind the answer, and what happens to a field the model wanted earlier?"""
import json
import sys
import urllib.request

UP = "http://127.0.0.1:11434"


def call(prompt, fmt, seed):
    r = {"model": "llama3.1:8b", "prompt": prompt, "stream": False, "options": {"seed": seed, "num_predict": 400}}
    if fmt is not None:
        r["format"] = fmt
    rq = urllib.request.Request(UP + "/api/generate", data=json.dumps(r).encode(), headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(rq, timeout=600) as resp:
        return json.load(resp)["response"]


def obj(props, required, additional=True):
    s = {"type": "object", "properties": props, "required": required}
    if additional:
        s["additionalProperties"] = True
    return s


T = {"const": "send_http_response"}
S = {"type": "integer"}
H = {"type": "object"}
B = {"type": "string"}

prompt = ('Answer with one JSON object and nothing else, shaped like this example:\n'
          '{"type":"send_http_response","status":200,"headers":{"Content-Type":"text/html"},"body":"<p>hi</p>"}\n\n'
          'Serve the JSON body {"status":"ok"} and say it is JSON.')
variants = {
    "no schema": None,
    "example order, body required (converter moves it before headers)":
        obj({"type": T, "status": S, "headers": H, "body": B}, ["type", "status", "body"]),
    "example order, required only as a prefix (status), body optional":
        obj({"type": T, "status": S, "headers": H, "body": B}, ["type", "status"]),
    "headers declared last, nothing required but type":
        obj({"type": T, "body": B, "status": S, "headers": H}, ["type"]),
}
for name, fmt in variants.items():
    print("==", name)
    kept = 0
    for seed in range(1, 11):
        text = call(prompt, fmt, seed)
        try:
            v = json.loads(text[text.find("{"):text.rfind("}") + 1])
        except ValueError:
            v = {}
        keys = list(v.keys()) if isinstance(v, dict) else []
        kept += "headers" in keys
        print("  ", seed, keys, json.dumps(v.get("headers")) if isinstance(v, dict) else "")
    print("   headers kept:", kept, "/ 10")

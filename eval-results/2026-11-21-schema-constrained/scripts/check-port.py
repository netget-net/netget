#!/usr/bin/env python3
"""Hold d4lib's schema port to the Rust builder.

usage: check-port.py <req.json>...

Each request was captured from a netget that sends the answer schema, so it carries the real
one as `format`. The port must rebuild exactly that schema — key order included, since the
order is what a grammar emits — from the request's prompt. Exits 1 on the first difference.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import d4lib  # noqa: E402

checked = skipped = 0
for path in sys.argv[1:]:
    req = json.load(open(path))
    real = req.get("format")
    if not isinstance(real, dict):
        skipped += 1
        continue
    offer = d4lib.offer_from_prompt(req["prompt"])
    one = real["properties"]["actions"].get("minItems") == 1
    port = d4lib.schema_from_offer(offer, one)
    if json.dumps(port) != json.dumps(real):
        print(f"DIFFERENT {path}")
        print("  port:", json.dumps(port)[:1500])
        print("  real:", json.dumps(real)[:1500])
        sys.exit(1)
    checked += 1
print(f"port == Rust for {checked} captured request(s); {skipped} carried no schema")

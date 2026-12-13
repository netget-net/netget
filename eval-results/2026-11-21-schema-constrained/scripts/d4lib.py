"""Shared pieces of the schema-constrained replay: reading a captured NetGet request, the
answer schema of its offer, and what NetGet's parser would make of a reply.

Three things here mirror Rust code and are held to it:

- `schema_from_offer` is a port of `src/llm/answer_schema.rs` (its default variant). A request captured from a
  netget that sends the schema carries the real one as `format`; `check-port.py` asserts the
  port builds the identical schema from that request's prompt. The port exists for captures
  made before the schema existed (and for offers a later branch narrows), which have a prompt
  and no `format`.
- `first_answer` follows `ActionResponse::from_str` (`src/llm/actions/mod.rs`): reasoning
  tags and a leading fence are stripped, and the first JSON value shaped like an answer is
  taken, whatever follows it.
- `classify` sorts a reply by what NetGet does with it next.
"""
import json
import re

# ---------------------------------------------------------------------------
# The offer, read back out of a prompt
# ---------------------------------------------------------------------------

SERVER_ACTION = re.compile(r"^## \d+\. (\S+)\s*$", re.M)
SERVER_PARAM = re.compile(r"^- `([^`]+)` \((.*?)\): ", re.M)
CLIENT_PARAM = re.compile(r"^- ([A-Za-z0-9_]+): (.*?) \((required|optional)\) - ", re.M)
EXAMPLE = re.compile(r"Example:\n```json\n(.*?)\n```", re.S)


def _example(block):
    m = EXAMPLE.search(block)
    if not m:
        return None
    try:
        return json.loads(m.group(1))
    except ValueError:
        return None


def offer_from_prompt(prompt):
    """The actions a prompt offers, in order: [{name, parameters: [{name, type, required}], example}]."""
    offer = []
    if "# Available Actions" in prompt:
        section = prompt.split("# Available Actions", 1)[1]
        section = re.split(r"^---\s*$|^# Response Format", section, maxsplit=1, flags=re.M)[0]
        marks = list(SERVER_ACTION.finditer(section))
        for i, m in enumerate(marks):
            block = section[m.end(): marks[i + 1].start() if i + 1 < len(marks) else len(section)]
            head = block.split("\nExample:\n", 1)[0]
            params = []
            for p in SERVER_PARAM.finditer(head):
                hint = p.group(2)
                required = hint.endswith(", required")
                if required:
                    hint = hint[: -len(", required")]
                params.append({"name": p.group(1), "type": hint, "required": required})
            offer.append({"name": m.group(1), "parameters": params, "example": _example(block)})
        return offer
    if "# Available actions\n" in prompt:
        section = prompt.split("# Available actions\n", 1)[1]
        section = section.split("\n\nEvent: ", 1)[0]
        # Each action is "name\n\ndescription\n[\nParameters:\n...]\nExample:\n```json\n...\n```".
        for block in re.split(r"(?<=\n```)\n\n", section):
            lines = block.split("\n")
            if not lines or not re.fullmatch(r"[A-Za-z0-9_]+", lines[0]):
                continue
            head = block.split("\nExample:\n", 1)[0]
            params = [{"name": p.group(1), "type": p.group(2), "required": p.group(3) == "required"}
                      for p in CLIENT_PARAM.finditer(head)]
            offer.append({"name": lines[0], "parameters": params, "example": _example(block)})
    return offer


# ---------------------------------------------------------------------------
# The schema (port of src/llm/answer_schema.rs)
# ---------------------------------------------------------------------------

ANY = ("any",)
PRIMITIVES = {
    "string": "string", "str": "string", "text": "string",
    "number": "number", "float": "number", "double": "number",
    "integer": "integer", "int": "integer",
    "boolean": "boolean", "bool": "boolean",
    "object": "object", "map": "object", "dict": "object",
    "null": "null",
}


def _segment(segment):
    s = segment.strip().lower()
    if s in PRIMITIVES:
        return ("prim", PRIMITIVES[s])
    if s in ("array", "list"):
        return ("array", ANY)
    if s.startswith("array of "):
        item = s[len("array of "):].strip().rstrip("s")
        return ("array", ("prim", item) if item in ("string", "number", "integer", "boolean", "object") else ANY)
    return ANY


def _choices(hint):
    parts = [p.strip() for p in hint.split("|")]
    if len(parts) < 2:
        return None
    out = []
    for p in parts:
        if len(p) < 3 or not (p.startswith('"') and p.endswith('"')):
            return None
        out.append(p[1:-1])
    return out


def kind_of(hint):
    choices = _choices(hint)
    if choices:
        return ("choices", tuple(choices))
    parts = [p.strip() for p in hint.replace(" or ", "|").split("|")]
    if len(parts) == 1:
        return _segment(parts[0])
    members = tuple(_segment(p) for p in parts)
    return ANY if ANY in members else ("oneof", members)


def accepts(kind, value):
    tag = kind[0]
    if tag == "any":
        return True
    if tag == "prim":
        name = kind[1]
        if name == "null":
            return value is None
        if name == "string":
            return isinstance(value, str)
        if name == "boolean":
            return isinstance(value, bool)
        if name == "number":
            return isinstance(value, (int, float)) and not isinstance(value, bool)
        if name == "integer":
            return (isinstance(value, int) and not isinstance(value, bool)) or \
                (isinstance(value, float) and value == int(value))
        if name == "object":
            return isinstance(value, dict)
    if tag == "array":
        return isinstance(value, list) and all(accepts(kind[1], v) for v in value)
    if tag == "choices":
        return isinstance(value, str) and value in kind[1]
    if tag == "oneof":
        return any(accepts(m, value) for m in kind[1])
    return False


def _primitive_name(kind):
    if kind[0] == "prim":
        return kind[1]
    if kind[0] == "array" and kind[1] == ANY:
        return "array"
    return None


def kind_schema(kind):
    tag = kind[0]
    if tag == "any":
        return {}
    if tag == "array" and kind[1] != ANY:
        return {"type": "array", "items": kind_schema(kind[1])}
    if tag == "choices":
        return {"type": "string", "enum": list(kind[1])}
    if tag == "oneof":
        names = [_primitive_name(m) for m in kind[1]]
        if all(names):
            return {"type": names}
        return {"anyOf": [kind_schema(m) for m in kind[1]]}
    return {"type": _primitive_name(kind) or "object"}


def action_branch(action, variant="prefix"):
    """One offered action's branch.

    `variant` is the design (README, "Which schema"):

    - "prefix"   — what NetGet builds: `type`, then the leading required parameters (in the
      example's order, while each is required and shown) typed and required; every other
      field left free — any key, in any order, with any value;
    - "typed"    — every parameter typed: the shown ones in the example's order, then the
      rest as declared; a required parameter marked required only while every one before it
      is (so the grammar's order is this order);
    - "declared" — every parameter typed in declared order, every required one marked (a
      grammar puts those first, whatever the order here);
    - "names"    — the action's name and nothing about its fields.
    """
    name = action["name"]
    example = action.get("example")
    if not (isinstance(example, dict) and example.get("type") == name):
        example = None
    properties = {"type": {"const": name}}
    required = ["type"]
    if variant == "names":
        return {"type": "object", "properties": properties, "required": required,
                "additionalProperties": True}
    params, seen = [], set()
    for p in action["parameters"]:
        if p["name"] == "type" or p["name"] in seen:
            continue
        seen.add(p["name"])
        params.append(p)
    if variant in ("typed", "prefix") and example is not None:
        by_name = {p["name"]: p for p in params}
        shown = [by_name[k] for k in example if k in by_name]
        params = shown + [p for p in params if p["name"] not in example]
    prefix = True
    for p in params:
        kind = kind_of(p["type"])
        shown = example is not None and p["name"] in example
        if shown and not accepts(kind, example[p["name"]]):
            kind = ANY
        is_required = p["required"] and (example is None or shown)
        if variant in ("typed", "prefix"):
            prefix = prefix and is_required
            is_required = prefix
        if variant == "prefix" and not prefix:
            break
        properties[p["name"]] = kind_schema(kind)
        if is_required:
            required.append(p["name"])
    return {"type": "object", "properties": properties, "required": required, "additionalProperties": True}


def schema_from_offer(offer, one_action=False, variant="prefix"):
    """The answer schema for an offer (no tools: network events offer none)."""
    seen, branches = set(), []
    for action in offer:
        if action["name"] in seen:
            continue
        seen.add(action["name"])
        branches.append(action_branch(action, variant))
    if not branches:
        return None
    array = {"type": "array", "items": branches[0] if len(branches) == 1 else {"anyOf": branches}}
    if one_action:
        array["minItems"] = 1
        array["maxItems"] = 1
    return {"type": "object", "properties": {"actions": array}, "required": ["actions"]}


def offered_names(schema):
    items = schema["properties"]["actions"].get("items", {})
    branches = items.get("anyOf", [items])
    return [b["properties"]["type"]["const"] for b in branches if "properties" in b]


# ---------------------------------------------------------------------------
# What NetGet's parser makes of a reply
# ---------------------------------------------------------------------------

RENAMED = {"show_message": "notify_operator"}


def strip_reasoning(text):
    a, b = text.find("<reasoning>"), text.find("</reasoning>")
    if a != -1 and b > a:
        return (text[:a] + text[b + len("</reasoning>"):]).strip()
    return text


def _first_answer_shaped(text):
    decoder = json.JSONDecoder()
    i = 0
    while i < len(text):
        j = min((k for k in (text.find("{", i), text.find("[", i)) if k != -1), default=-1)
        if j == -1:
            return None
        try:
            value, _ = decoder.raw_decode(text[j:])
        except ValueError:
            value = None
        if isinstance(value, dict) or (isinstance(value, list) and all(isinstance(v, dict) for v in value)):
            return value
        i = j + 1
    return None


def _normalise(item):
    if not isinstance(item, dict):
        return item
    name, from_name = None, False
    if isinstance(item.get("type"), str):
        name = item["type"]
    elif isinstance(item.get("function"), str):
        name = item["function"]
    elif isinstance(item.get("name"), str):
        name, from_name = item["name"], True
    else:
        return item
    out = {"type": RENAMED.get(name, name)}
    for k, v in item.items():
        if k in ("type", "function", "args", "arguments", "parameters") or (k == "name" and from_name):
            continue
        out[k] = v
    for wrapper in ("args", "arguments", "parameters"):
        if isinstance(item.get(wrapper), dict):
            for k, v in item[wrapper].items():
                out.setdefault(k, v)
    return out


def first_answer(text):
    """(actions, shape) as NetGet reads a reply, or (None, reason) when it asks again.

    `shape` is "envelope" for `{"actions": [...]}` and names the tolerated variant otherwise.
    """
    cleaned = strip_reasoning(text)
    cleaned = "".join(line.strip() for line in cleaned.splitlines())
    body = cleaned.strip()
    if body.startswith("```"):
        start = body.find("\n") if "\n" in body else 3
        end = body.rfind("```")
        if end > start:
            body = body[start:end].strip()
    value = _first_answer_shaped(body)
    if value is None:
        return None, "no JSON value shaped like an answer"
    if isinstance(value, dict) and ("actions" in value or "tools" in value):
        actions = value.get("actions", [])
        if not isinstance(actions, list):
            return None, "`actions` is not an array"
        return [_normalise(a) for a in actions] + [_normalise(t) for t in value.get("tools", []) or []], "envelope"
    if isinstance(value, dict) and ("tool_calls" in value or "tool_call" in value):
        calls = value.get("tool_calls", value.get("tool_call"))
        calls = calls if isinstance(calls, list) else [calls] if isinstance(calls, dict) else []
        return [_normalise(c) for c in calls], "tool_calls wrapper"
    if isinstance(value, dict) and any(k in value for k in ("type", "function", "name")):
        return [_normalise(value)], "single action object"
    if isinstance(value, list):
        return [_normalise(v) for v in value], "bare array"
    if value == {}:
        return [], "empty object"
    return None, "an object that is not an answer"


def classify(text, schema, validator=None):
    """One of: clean, tolerated, invalid_fields, unknown_action, unparseable — and a note.

    - clean: the reply is exactly one JSON value, the envelope, and it validates.
    - tolerated: NetGet's parser recovers a valid answer from it (a fence, prose or reasoning
      around the JSON, a single action object, a bare array, an offered action named by a
      bare string).
    - invalid_fields: offered actions, but a field of the wrong type, a missing required
      field or a value outside a closed set. NetGet executes it and the executor decides.
    - unknown_action: an action that was not offered. NetGet sends a correction and asks again.
    - unparseable: no answer-shaped JSON value (comments, hex literals, prose only). NetGet
      sends a correction and asks again.
    """
    import jsonschema
    validator = validator or jsonschema.Draft7Validator(schema)
    names = set(offered_names(schema))
    actions, shape = first_answer(text)
    if actions is None:
        return "unparseable", shape
    bare = False
    fixed = []
    for a in actions:
        if isinstance(a, str) and a in names:
            bare = True
            fixed.append({"type": a})
        else:
            fixed.append(a)
    for a in fixed:
        t = a.get("type") if isinstance(a, dict) else None
        if not isinstance(t, str):
            return "unknown_action", "an action with no type: " + json.dumps(a)[:80]
        if t not in names and t != "notify_operator":
            return "unknown_action", t
    envelope = {"actions": [a for a in fixed if a.get("type") in names]}
    errors = sorted(validator.iter_errors(envelope), key=lambda e: list(e.absolute_path))
    if errors:
        e = errors[0]
        return "invalid_fields", "/".join(str(p) for p in e.absolute_path) + ": " + e.message[:120]
    stripped = text.strip()
    exact = False
    try:
        exact = json.loads(stripped) == {"actions": envelope["actions"]} or \
            (isinstance(json.loads(stripped), dict) and "actions" in json.loads(stripped) and not bare)
    except ValueError:
        exact = False
    if exact and shape == "envelope" and not bare:
        return "clean", ""
    note = shape if shape != "envelope" else "text around the JSON"
    if bare:
        note = "an action named by a bare string"
    return "tolerated", note

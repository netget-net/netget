#!/usr/bin/env python3
"""Generate netget.net's protocol catalogue: one page per protocol, the landing page's protocol
list (protocols/index.json and two marked regions of index.html) and the sitemap.

The input is the JSON `netget --dump-protocol-catalog <dir>` writes (`src/protocol/catalog.rs`),
so every page says what the registry of that binary says. Two files are written by hand:
`protocol_about.json` (what each protocol is, and its Wikipedia article) and
`protocol_groups.json` (the landing page's groups). Rust source is read only for what a binary
cannot say: the declared rating of a protocol it does not compile, and the registries' names
for `--check`.

    site/build_catalog.py --netget target/release/netget   # dump with that binary, then build
    site/build_catalog.py --catalog /tmp/c/catalog.json    # build from an existing dump
    site/build_catalog.py --check                          # is what is in site/ fit to deploy?
    site/build_catalog.py --check-links DIR                # link-check any staged copy of the site

`--out DIR` writes somewhere other than site/ (DIR/protocols/, DIR/sitemap.xml, and the regions
of DIR/index.html when there is one).

The pages, index.json and the sitemap are not committed (see .gitignore); site/deploy.sh
refuses to run without them and runs `--check` first. The regions of index.html are committed
with the page. Only the standard library is used.
"""

import argparse
import html
import json
import re
import subprocess
import sys
import tempfile
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urlsplit

SITE = Path(__file__).resolve().parent
ROOT = SITE.parent
SITE_URL = "https://netget.net"
REPO_URL = "https://github.com/netget-net/netget"
SCHEMA_VERSION = 2
# What each protocol is, in reference prose, and its Wikipedia article: the one thing on these
# pages written by hand, since the registry says what NetGet does with a protocol, not what the
# protocol is. Keyed by page slug: {"about": "...", "wikipedia": "https://en.wikipedia.org/..." | null}.
ABOUT_FILE = SITE / "protocol_about.json"
# The groups of the landing page's protocol list, in order, each protocol by site id and slug.
GROUPS_FILE = SITE / "protocol_groups.json"
# Pages of the site that exist without this script, for the sitemap.
STATIC_PAGES = ["", "demo.html"]

MATURITY_MEANING = {
    ("Stable", "server"): "Measured against NetGet's six-condition bar for the surface it "
    "implements: two independent third-party clients complete a real session, a packet "
    "dissector reads the bytes that crossed, a fuzz target runs clean, every declared bound "
    "has a test, and no test is skipped.",
    ("Stable", "client"): "Measured against NetGet's bar for a stable implementation, for the "
    "surface it implements.",
    ("Beta", "server"): "Works against a real third-party client, in a test that runs and "
    "fails when that client is missing.",
    ("Beta", "client"): "Completes a real session against a third-party server and acts on "
    "the answer, in a test that runs and fails when that server is missing.",
    ("Experimental", "server"): "Compiles and has a test. Not fully reviewed: expect gaps "
    "against real clients.",
    ("Experimental", "client"): "Compiles and has a test. Not fully reviewed: expect gaps "
    "against real servers.",
    ("Incomplete", "server"): "Not functional yet, and hidden from the model.",
    ("Incomplete", "client"): "Not functional yet, and hidden from the model.",
}
MATURITY_ORDER = ["Stable", "Beta", "Experimental", "Incomplete"]


# --- text helpers ---------------------------------------------------------------------------


def esc(text):
    return html.escape(str(text), quote=True)


def rich(text):
    """Escaped text with `backticked` spans as <code>, the way the metadata writes them."""
    return re.sub(r"`([^`\n]+)`", r"<code>\1</code>", esc(text))


def paragraphs(text):
    blocks = [b.strip() for b in re.split(r"\n\s*\n", str(text)) if b.strip()]
    return "".join(f"<p>{rich(' '.join(b.split()))}</p>" for b in blocks)


def sentence(text):
    """`text` ending in a full stop, for prose stitched from one-line descriptions."""
    text = " ".join(str(text).split())
    return text if not text or text[-1] in ".!?" else text + "."


def pretty(value):
    return json.dumps(value, indent=2, ensure_ascii=False)


def one_line(value):
    return json.dumps(value, ensure_ascii=False)


def human_bytes(n):
    for unit, size in (("GiB", 1 << 30), ("MiB", 1 << 20), ("KiB", 1 << 10)):
        if n >= size and n % size == 0:
            return f"{n // size} {unit}"
    return f"{n:,} bytes"


# What each rating means, shown when the pointer rests on its badge.
RATING_HINTS = {
    "Experimental": "Protocol passes integration tests.",
    "Beta": "Server/client protocol confirmed against corresponding real client/server.",
    "Stable": "Comprehensive real client/server test, packet inspection, and integration tests.",
}


def badge(state):
    cls = re.sub(r"[^a-z0-9]+", "-", state.lower())
    hint = RATING_HINTS.get(state)
    title = f' title="{esc(hint)}"' if hint else ""
    return f'<span class="badge badge-{cls}"{title}>{esc(state)}</span>'


def table(headers, rows, cls=""):
    head = "".join(f"<th scope=\"col\">{h}</th>" for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in row) + "</tr>" for row in rows)
    return (
        f'<div class="cat-table-wrap"><table class="cat-table {cls}"><thead><tr>{head}</tr></thead>'
        f"<tbody>{body}</tbody></table></div>"
    )


def code_block(block_id, text):
    return (
        '<div class="code-block">'
        f'<button class="copy-btn" hidden data-target="{block_id}">Copy</button>'
        f'<pre id="{block_id}"><code>{esc(text)}</code></pre></div>'
    )


def anchor(*parts):
    return "-".join(re.sub(r"[^A-Za-z0-9_]+", "-", str(p)).strip("-") for p in parts)


# --- where a protocol's own notes live -------------------------------------------------------


def docs_for(role, side):
    """Repository paths of the AGENTS.md files for one role, deepest first match.

    `source_module` is the Rust module of the implementing type (`server::usb::serial::actions`).
    The notes sit in that module's directory or one above it; the tests' notes mirror the
    path under tests/.
    """
    parts = side["source_module"].split("::")
    found = {}
    for label, base in (("implementation", "src"), ("tests", "tests")):
        for depth in range(len(parts), 1, -1):
            candidate = Path(base, *parts[:depth], "AGENTS.md")
            if (ROOT / candidate).is_file():
                found[label] = candidate.as_posix()
                break
    directory = None
    for depth in range(len(parts), 1, -1):
        candidate = Path("src", *parts[:depth])
        if (ROOT / candidate).is_dir():
            directory = candidate.as_posix()
            break
    return found, directory


# --- page pieces ---------------------------------------------------------------------------


def page_shell(title, description, canonical, body, depth_prefix="../", scripts=()):
    script_tags = "".join(
        f'\n    <script src="{depth_prefix}js/{name}"></script>' for name in ("main.js", *scripts)
    )
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{esc(title)}</title>
    <meta name="description" content="{esc(description)}">
    <meta property="og:title" content="{esc(title)}">
    <meta property="og:description" content="{esc(description)}">
    <meta property="og:type" content="website">
    <meta property="og:url" content="{esc(canonical)}">
    <link rel="canonical" href="{esc(canonical)}">
    <link rel="icon" type="image/svg+xml" href="{depth_prefix}favicon.svg">
    <script>try {{ var t = localStorage.getItem('theme'); if (t) document.documentElement.setAttribute('data-theme', t); }} catch (e) {{}}</script>
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&amp;family=JetBrains+Mono:wght@400;500;700&amp;display=swap" rel="stylesheet">
    <link rel="stylesheet" href="{depth_prefix}css/style.css">
    <link rel="stylesheet" href="{depth_prefix}css/catalog.css">
</head>
<body class="catalog-page">
    <a class="skip-link" href="#main">Skip to content</a>
    <nav class="nav" aria-label="Main navigation">
        <a class="logo" href="{depth_prefix}index.html" aria-label="NetGet home"><svg class="logo-mark" viewBox="0 0 64 64" aria-hidden="true"><rect class="lm-top" x="4" y="5" width="56" height="13" rx="4"/><rect class="lm-layer" x="4" y="22" width="56" height="13" rx="4"/><rect class="lm-layer" x="4" y="39" width="56" height="13" rx="4" opacity=".65"/><rect class="lm-layer" x="4" y="55" width="56" height="5" rx="2.5" opacity=".35"/></svg><span class="logo-word">net<span>get</span></span></a>
        <div class="nav-right">
            <a class="nav-link" href="{depth_prefix}index.html#protocols">Protocols</a>
            <a class="nav-link" href="{REPO_URL}">GitHub ↗</a>
            <a class="button button-small" href="{depth_prefix}demo.html">Demo</a>
            <button class="theme-btn" hidden id="theme-toggle" aria-label="Toggle color theme">◐</button>
        </div>
    </nav>

    <main id="main" class="catalog">
{body}
    </main>
    <footer class="footer">
        <a href="{depth_prefix}index.html#protocols">Protocols</a>
        <span class="sep">/</span>
        <a href="{REPO_URL}">GitHub</a>
        <span class="sep">/</span>
        <a href="{REPO_URL}/blob/master/LICENSE">AGPL-3.0</a>
    </footer>{script_tags}
</body>
</html>
"""


def parameter_rows(parameters, with_example=False):
    rows = []
    for p in parameters:
        description = rich(p["description"])
        if with_example:
            description += f'<br><span class="eg">Example: <code>{esc(one_line(p["example"]))}</code></span>'
        row = [
            f'<code>{esc(p["name"])}</code>',
            f'<code>{esc(p["type"])}</code>',
            "yes" if p["required"] else "no",
        ]
        if with_example:
            row.append(f'<code>{esc(one_line(p["default"]))}</code>' if "default" in p else "—")
        row.append(description)
        rows.append(row)
    return rows


def quick_start_html(role, side, slug):
    quick = side.get("quick_start")
    name = side["name"]
    out = ['<h3 class="cat-h3" id="{0}-quick-start">Quick start</h3>'.format(role)]
    if not quick:
        # Only a client can lack one: no connect event, or nothing to send on it.
        out.append(
            '<div class="prose"><p>This client declares no connect event with an action to send '
            "on it, so there is no model-free one-liner to copy. Give it an instruction and "
            "a model answers each event:</p></div>"
        )
        out.append(
            code_block(
                f"{role}-quick-cli",
                f"netget --client {shell_word(cli_name(name))} --connect HOST:PORT "
                + shell_word(side["example_prompt"] or f"act as a {name} client"),
            )
        )
        return "".join(out)

    cli_id, mcp_id = f"{role}-quick-cli", f"{role}-quick-mcp"
    tool = quick["mcp"]["tool"]
    call = {"name": tool, "arguments": quick["mcp"]["arguments"]}
    out.append(
        '<div class="code-block tabs"><div class="tab-bar" role="tablist" hidden></div>'
        f'<button class="copy-btn" hidden data-target="{cli_id}">Copy</button>'
        f'<div class="tab-panel" data-tab="Command line" data-copy="{cli_id}">'
        '<p class="tab-note">Command line (any POSIX shell)</p>'
        f'<pre id="{cli_id}"><code>{esc(quick["shell"])}</code></pre></div>'
        f'<div class="tab-panel" data-tab="MCP" data-copy="{mcp_id}">'
        f'<p class="tab-note">MCP: call the <code>{esc(tool)}</code> tool with these arguments</p>'
        f'<pre id="{mcp_id}"><code>{esc(pretty(call["arguments"]))}</code></pre></div></div>'
    )

    notes = []
    event = quick.get("answered_event")
    if role == "server":
        if event:
            notes.append(
                f"It answers <a href=\"#{anchor(role, 'event', event)}\"><code>{esc(event)}</code></a> "
                "with the protocol's own example and every other event with nothing. No model is "
                "asked, so none has to be running."
            )
        else:
            notes.append(
                "It answers every event with nothing, which is enough to start the server "
                "and watch what arrives. No model is asked, so none has to be running."
            )
        notes.append("Port: " + rich(sentence(quick["port_note"])))
        notes.append(
            "To have a model answer instead, drop <code>--server-handlers</code> and end the "
            "command with an instruction in quotes."
        )
    else:
        notes.append(
            f"On <a href=\"#{anchor(role, 'event', event)}\"><code>{esc(event)}</code></a> it sends "
            "the protocol's own example action and answers every later event with nothing. "
            "No model is asked."
        )
        if not quick["remote_port_known"]:
            notes.append("Replace <code>PORT</code> with the port your server listens on.")
        notes.append(
            "To have a model drive the client, drop <code>--client-handlers</code> and end the "
            "command with an instruction in quotes."
        )
    if quick.get("startup_params"):
        notes.append(
            "The startup parameters shown are the ones this protocol requires, filled with "
            "its own example values."
        )
    out.append('<div class="prose">' + "".join(f"<p>{n}</p>" for n in notes) + "</div>")
    return "".join(out)


def cli_name(name):
    return name.lower().replace(" ", "-")


def shell_word(arg):
    if arg and re.fullmatch(r"[A-Za-z0-9_\-./:=@%+,]+", arg):
        return arg
    return "'" + arg.replace("'", "'\\''") + "'"


def maturity_html(role, side):
    maturity = side["maturity"]
    state = maturity["state"]
    rows = [
        ("Rating", f"{badge(state)} {esc(MATURITY_MEANING[(state, role)])}"),
        ("What it rests on", rich(maturity["e2e_testing"]) or "—"),
    ]
    if maturity.get("notes"):
        rows.append(("Notes", paragraphs(maturity["notes"])))
    rows.append(("Built on", rich(maturity["implementation"]) or "—"))
    rows.append(("You control", rich(maturity["llm_control"]) or "—"))
    body = "".join(f"<dt>{label}</dt><dd>{value}</dd>" for label, value in rows)
    return f'<h3 class="cat-h3" id="{role}-maturity">Maturity</h3><dl class="facts">{body}</dl>'


def glance_html(role, side):
    rows = [("Stack", f'<code>{esc(side["stack"])}</code>')]
    port = side.get("well_known_port")
    if role == "server":
        if side["binding"]["kind"] == "interface":
            rows.append(
                (
                    "Binds",
                    f'a network interface (default <code>{esc(side["binding"]["interface"])}</code>), not a port',
                )
            )
        elif port:
            rows.append(
                (
                    "Well-known port",
                    f'{port["port"]}/{esc(port["transport"])}. A server started without a port '
                    "listens here; below 1024 without privilege, or when the port is taken, it "
                    "starts on an OS-assigned port and says so.",
                )
            )
        else:
            rows.append(("Well-known port", "none. A server started without a port gets an OS-assigned one."))
    elif port:
        rows.append(("Well-known port", f'{port["port"]}/{esc(port["transport"])}'))
    rows.append(("Privilege", rich(side["privilege"]["description"])))
    if side.get("requires"):
        rows.append(("A build needs", rich(side["requires"])))
    if side["aliases"]:
        aliases = ", ".join(f"<code>{esc(a)}</code>" for a in side["aliases"])
        notes = "".join(
            f"<br><code>{esc(alias)}</code>: {rich(note)}" for alias, note in side["alias_notes"].items()
        )
        rows.append(("Also answers to", aliases + notes))
    rows.append(("History", rich(side["history"]["description"])))
    rows.append(("Batching", rich(side["batching"]["description"])))
    if role == "server":
        rows.append(("When no answer comes", rich(side["failure_mode"]["description"])))
        rows.append(
            (
                "Connections",
                "connectionless: each datagram stands alone"
                if side["connectionless"]
                else "connection-oriented: each peer has a connection that lasts until either side closes it",
            )
        )
        if side.get("max_inbound_bytes") is not None:
            rows.append(("Largest inbound message", human_bytes(side["max_inbound_bytes"])))
        if side.get("request_only"):
            rows.append(("Unprompted sends", rich(side["request_only"])))
    body = "".join(f"<dt>{label}</dt><dd>{value}</dd>" for label, value in rows)
    return f'<h3 class="cat-h3" id="{role}-facts">At a glance</h3><dl class="facts">{body}</dl>'


def startup_html(role, side):
    parameters = side["startup_parameters"]
    flag = "--server-params" if role == "server" else "--client-params"
    out = [f'<h3 class="cat-h3" id="{role}-parameters">Startup parameters</h3>']
    if not parameters:
        out.append('<div class="prose"><p>None.</p></div>')
        return "".join(out)
    out.append(
        f'<div class="prose"><p>Passed as a JSON object to <code>{flag}</code>, or as '
        "<code>startup_params</code> over MCP. A key the protocol does not declare is refused.</p></div>"
    )
    out.append(
        table(
            ["Parameter", "Type", "Required", "Default", "What it does"],
            parameter_rows(parameters, with_example=True),
        )
    )
    return "".join(out)


def events_html(role, side):
    events = side["events"]
    out = [f'<h3 class="cat-h3" id="{role}-events">Events</h3>']
    if not events:
        out.append(
            '<div class="prose"><p>This protocol declares no event types. A rule can only use '
            'the <code>"*"</code> pattern.</p></div>'
        )
        return "".join(out)
    out.append(
        '<div class="prose"><p>An event is something that happened on the wire. A rule\'s '
        "<code>event_pattern</code> names one of these ids; a script reads the fields as "
        "<code>data['event'][…]</code>, and a static rule refers to them as "
        "<code>{{event.field}}</code>.</p></div>"
    )
    action_names = {a["name"] for a in side["actions"]}

    def answers(event):
        if event["actions"]:
            return ", ".join(
                f"<a href=\"#{anchor(role, 'action', name)}\"><code>{esc(name)}</code></a>"
                if name in action_names
                else f"<code>{esc(name)}</code>"
                for name in event["actions"]
            )
        if event["answered_by_any_action"]:
            return f'any of the <a href="#{role}-actions">client\'s actions</a>'
        return "no protocol action (it is informational)"

    out.append(
        table(
            ["Event", "When", "Answer with"],
            [
                [
                    f"<a href=\"#{anchor(role, 'event', e['id'])}\"><code>{esc(e['id'])}</code></a>",
                    rich(e["description"]),
                    answers(e),
                ]
                for e in events
            ],
        )
    )
    for e in events:
        out.append(
            f"<h4 class=\"cat-h4\" id=\"{anchor(role, 'event', e['id'])}\"><code>{esc(e['id'])}</code></h4>"
        )
        tags = []
        if e["raised_on_every_connection"]:
            tags.append("Raised for every new connection, before the peer has sent anything.")
        if e["decision_only"]:
            tags.append("One decision: the model is offered only this event's own actions.")
        out.append(f'<div class="prose"><p>{rich(e["description"])} {" ".join(tags)}</p></div>')
        if e["fields"]:
            out.append(table(["Field", "Type", "Required", "What it carries"], parameter_rows(e["fields"])))
        else:
            out.append('<div class="prose"><p>No documented fields.</p></div>')
        out.append('<p class="eg-label">Example answer</p>')
        out.append(code_block(anchor(role, "event", e["id"], "example"), pretty({"actions": e["example_answer"]})))
        for i, alternative in enumerate(e["alternative_examples"]):
            out.append('<p class="eg-label">Or</p>')
            out.append(
                code_block(anchor(role, "event", e["id"], "alt", i), pretty({"actions": alternative}))
            )
    return "".join(out)


def actions_html(role, side):
    actions = side["actions"]
    out = [f'<h3 class="cat-h3" id="{role}-actions">Actions</h3>']
    if not actions:
        out.append('<div class="prose"><p>This protocol declares no actions of its own.</p></div>')
        return "".join(out)
    if role == "server":
        intro = (
            "What a rule, a script, a person or the model may answer with. A <em>response</em> "
            "action answers an event; an <em>instance</em> action is taken on the server's own "
            "initiative, or sent to one live connection."
        )
    else:
        intro = (
            "What the client can put on the wire. Any of them may answer any event, and any of "
            "them can be sent on demand."
        )
    out.append(f'<div class="prose"><p>{intro}</p></div>')
    out.append(
        table(
            ["Action", "Kind", "What it does"],
            [
                [
                    f"<a href=\"#{anchor(role, 'action', a['name'])}\"><code>{esc(a['name'])}</code></a>",
                    esc(a["kind"]),
                    rich(a["description"]),
                ]
                for a in actions
            ],
        )
    )
    for a in actions:
        out.append(
            f"<h4 class=\"cat-h4\" id=\"{anchor(role, 'action', a['name'])}\"><code>{esc(a['name'])}</code></h4>"
        )
        out.append(f'<div class="prose"><p>{rich(a["description"])}</p></div>')
        if a["parameters"]:
            out.append(table(["Parameter", "Type", "Required", "What it is"], parameter_rows(a["parameters"])))
        else:
            out.append('<div class="prose"><p>No parameters.</p></div>')
        out.append(code_block(anchor(role, "action", a["name"], "example"), pretty(a["example"])))
    return "".join(out)


def sources_html(role, side):
    docs, directory = docs_for(role, side)
    links = []
    if "implementation" in docs:
        links.append(
            f'<a href="{REPO_URL}/blob/master/{docs["implementation"]}">Implementation notes</a> '
            f'(<code>{esc(docs["implementation"])}</code>): library choice, limits and what is not implemented'
        )
    if "tests" in docs:
        links.append(
            f'<a href="{REPO_URL}/blob/master/{docs["tests"]}">Test notes</a> '
            f'(<code>{esc(docs["tests"])}</code>): what the suite drives it with'
        )
    if directory:
        links.append(f'<a href="{REPO_URL}/tree/master/{directory}">Source</a> (<code>{esc(directory)}</code>)')
    if not links:
        return ""
    items = "".join(f"<li>{link}</li>" for link in links)
    return f'<h3 class="cat-h3" id="{role}-source">Notes and source</h3><ul class="links">{items}</ul>'


def role_html(role, side, slug):
    title = "Server" if role == "server" else "Client"
    if not side["compiled"]:
        return (
            f'<section class="section" id="{role}"><h2>{title} {badge(maturity_state(role, side))}</h2>'
            f'<div class="prose"><p>NetGet has a {esc(side["name"])} {role}, but the build this '
            f'catalogue was generated from does not include it: it needs {rich(side["requires"] or "another platform")}. '
            "Its events and actions are therefore not listed here. A build that includes it prints "
            "them with <code>netget --docs</code>.</p></div></section>"
        )
    state = side["maturity"]["state"]
    parts = [
        f'<section class="section" id="{role}"><h2>{title} {badge(state)}</h2>',
        f'<div class="prose"><p>{rich(sentence(side["description"]))}</p></div>',
        quick_start_html(role, side, slug),
        maturity_html(role, side),
        glance_html(role, side),
        startup_html(role, side),
        events_html(role, side),
        actions_html(role, side),
        sources_html(role, side),
        "</section>",
    ]
    return "".join(parts)


_DECLARED = {}


def maturity_state(role, side):
    """The side's maturity. A protocol the dumping binary does not compile (FUSE on macOS) has
    no metadata in the dump, so its rating is read from its source: the `actions.rs` whose
    `protocol_name()` is this name, and the `DevelopmentState` it declares."""
    if side["compiled"]:
        return side["maturity"]["state"]
    if role not in _DECLARED:
        found = {}
        for path in sorted((ROOT / "src" / role).rglob("actions.rs")):
            source = path.read_text()
            names = re.findall(r'fn protocol_name\(&self\)[^{]*\{\s*"([^"]+)"', source)
            states = re.findall(r"DevelopmentState::(\w+)", source)
            if len(names) == 1 and len(set(states)) == 1:
                found[names[0]] = states[0]
        _DECLARED[role] = found
    return _DECLARED[role].get(side["name"], "Unknown")


def roles_of(entry):
    return [(role, entry[role]) for role in ("server", "client") if entry.get(role)]


def summary_of(entry):
    """One sentence saying what NetGet does with this protocol, from its own descriptions."""
    described = []
    for role, side in roles_of(entry):
        if side["compiled"] and side["description"]:
            text = sentence(side["description"])
            if text not in described:
                described.append(text)
    return " ".join(described)


_ABOUT = None


def about_of(entry):
    """{"about": ..., "wikipedia": ...} for this protocol, or {} when nobody has written it."""
    global _ABOUT
    if _ABOUT is None:
        _ABOUT = json.loads(ABOUT_FILE.read_text()) if ABOUT_FILE.is_file() else {}
    return _ABOUT.get(entry["slug"]) or {}


def first_sentence(text):
    return re.split(r"(?<=[a-z0-9)][.!?])\s+(?=[A-Z])", text.strip(), maxsplit=1)[0]


def what_this_is(entry):
    """The page's opening: what the protocol is. Without a written description, what NetGet's
    implementation of it is."""
    about = about_of(entry).get("about")
    return esc(about) if about else rich(summary_of(entry))


def meta_description(entry):
    states = ", ".join(
        f'{role} {side["maturity"]["state"]}' for role, side in roles_of(entry) if side["compiled"]
    )
    text = f'{entry["name"]} in NetGet'
    summary = about_of(entry).get("about") or summary_of(entry)
    if summary:
        text += ": " + summary
    else:
        text += "."
    if states:
        text += f" Maturity: {states}."
    text += " Events, actions, parameters and a quick start."
    text = " ".join(text.split())
    return text if len(text) <= 300 else text[:297].rsplit(" ", 1)[0] + "…"


def page_title(entry):
    roles = " and ".join(role for role, _ in roles_of(entry))
    return f'{entry["name"]} {roles} | NetGet protocols'


def protocol_page(entry):
    slug = entry["slug"]
    sides = roles_of(entry)
    stacks = []
    for _, side in sides:
        if side["compiled"] and side["stack"] not in stacks:
            stacks.append(side["stack"])
    wikipedia = about_of(entry).get("wikipedia")
    wiki_line = (
        f'<p class="wiki-link"><a href="{esc(wikipedia)}" target="_blank" '
        'rel="noopener noreferrer">Wikipedia ↗</a></p>'
        if wikipedia
        else ""
    )
    stack_line = (
        '<p class="proto-stack">' + " &nbsp;·&nbsp; ".join(f"<code>{esc(s)}</code>" for s in stacks) + "</p>"
        if stacks
        else ""
    )
    body = [
        f'        <p class="crumbs"><a href="../index.html#protocols">Protocols</a> <span aria-hidden="true">/</span> {esc(entry["name"])}</p>',
        f'        <header class="proto-head"><h1>{esc(entry["name"])}</h1>{stack_line}'
        f"{wiki_line}"
        f'<p class="lede">{what_this_is(entry)}</p></header>',
    ]
    for role, side in sides:
        body.append("        " + role_html(role, side, slug))
    return page_shell(
        page_title(entry),
        meta_description(entry),
        f"{SITE_URL}/protocols/{slug}.html",
        "\n".join(body),
    )


# --- the index: one list, three orderings ---------------------------------------------------

def described_side(entry):
    """The side whose description and stack the index shows: the server's, else the client's."""
    sides = dict(roles_of(entry))
    for role in ("server", "client"):
        side = sides.get(role)
        if side and side.get("stack"):
            return side
    return next(iter(sides.values()))


def search_words(entry):
    words = [entry["name"], entry["slug"]]
    for _, side in roles_of(entry):
        words.append(side["name"])
        words.extend(side.get("aliases", []))
        words.extend(side.get("search_terms", []))
        words.append(side.get("stack") or "")
        words.append(side.get("group") or "")
    words.append(index_summary(entry))
    return " ".join(" ".join(words).lower().split())


def index_summary(entry):
    about = about_of(entry).get("about")
    if about:
        return first_sentence(about)
    side = described_side(entry)
    if side.get("compiled") and side.get("description"):
        return sentence(side["description"])
    needs = next((s["requires"] for _, s in roles_of(entry) if s.get("requires")), None)
    return f"Not in the build this catalogue was generated from: needs {needs}." if needs else ""


def segment_key(segment):
    """One layer of a stack, spelled the way every protocol spells it: `HTTP/2` and `HTTP2`,
    `gRPC` and `GRPC`, `IP(89)` and `IP` are one layer."""
    text = re.sub(r"\(.*?\)", "", segment).strip().upper()
    if "TCP" in text and "UDP" in text:
        # Either transport (TCP|UDP, TCP/UDP): the tree files it under the first named.
        text = "TCP" if text.index("TCP") < text.index("UDP") else "UDP"
    key = re.sub(r"[^A-Z0-9]", "", text)
    return {"IPV6": "IP", "WS": "WEBSOCKET", "LLCSNAP": "LLC"}.get(key, key)


def segment_label(segment):
    return re.sub(r"\(.*?\)", "", segment).replace("_", " ").strip()


def stack_paths(entries):
    """Each entry's place in the stack tree: its stack as a list of (key, label) layers."""
    paths = {}
    for entry in entries:
        stack = described_side(entry).get("stack")
        if not stack:
            paths[entry["slug"]] = [("OTHER", "Other")]
            continue
        layers = [(segment_key(s), segment_label(s)) for s in stack.split(">") if s.strip()]
        # A stack that names the protocol and then what it carries (ETH>EAPOL>EAP, ETH>PPPoE>PPP)
        # places the protocol at its own name.
        names = {re.sub(r"[^A-Z0-9]", "", n.upper()) for n in (entry["name"], entry["slug"])}
        named = [i for i, (key, _) in enumerate(layers) if key in names]
        if named:
            layers = layers[: named[-1] + 1]
        if layers[0][0] == "IP":
            layers.insert(0, ("ETH", "ETH"))
        paths[entry["slug"]] = layers
    # A one-layer stack named after another one-layer stack (BLUETOOTH_BLE_BATTERY after
    # BLUETOOTH_BLE, "USB FIDO2/U2F Security Key" after USB) goes under it.
    single = {p[0][0]: p[0] for p in paths.values() if len(p) == 1}
    for slug, path in paths.items():
        if len(path) != 1:
            continue
        parents = [k for k in single if k != path[0][0] and path[0][0].startswith(k)]
        if parents:
            paths[slug] = [single[max(parents, key=len)], path[0]]
    return paths


def stack_tree(entries):
    """The stack tree. Every row is a protocol: a layer is shown as the protocol that is that
    layer (TCP, HTTP, and DataLink for ETH), wherever another protocol's stack names it, and a
    layer no protocol is (LLC, TPKT, USB HID) is left out, its protocols going to the nearest
    layer above that is one."""
    by_slug = {entry["slug"]: entry for entry in entries}
    paths = {slug: [key for key, _ in path] for slug, path in stack_paths(entries).items()}

    def named(entry, key):
        names = {entry["name"], entry["slug"]} | {side["name"] for _, side in roles_of(entry)}
        return key in {re.sub(r"[^A-Z0-9]", "", n.upper()) for n in names}

    def owners(paths):
        """{layer path: the protocol that is that layer}"""
        exact = {}
        for slug, path in paths.items():
            exact.setdefault(tuple(path), []).append(slug)
        found = {}
        for path, slugs in exact.items():
            by_name = [s for s in slugs if named(by_slug[s], path[-1])]
            if by_name:
                found[path] = by_name[0]
            elif len(slugs) == 1:
                found[path] = slugs[0]
        return found

    # Where each layer that is a protocol lives: one place per layer name. A protocol that
    # names the layer outranks one that merely has that stack; then the shorter path.
    home = {}
    for path, slug in sorted(owners(paths).items(), key=lambda kv: (not named(by_slug[kv[1]], kv[0][-1]), len(kv[0]))):
        home.setdefault(path[-1], path)
    # Hang every stack from the home of the deepest layer it names (etcd's TCP>gRPC goes under
    # gRPC, which lives at TCP>HTTP2>gRPC).
    for slug, path in paths.items():
        for i in range(len(path) - 2, -1, -1):
            if path[i] in home:
                paths[slug] = list(home[path[i]]) + path[i + 1 :]
                break

    owner_of = owners(paths)
    # Each protocol's parent: the protocol that is the nearest layer above it.
    children = {}
    roots = []
    for slug, path in paths.items():
        key = tuple(path)
        if owner_of.get(key) not in (None, slug):
            parent = owner_of[key]
        else:
            parent = next((owner_of[key[:i]] for i in range(len(key) - 1, 0, -1) if key[:i] in owner_of), None)
        if parent:
            children.setdefault(parent, []).append(slug)
        else:
            roots.append(slug)

    def node(slug):
        """[slug, children]: the protocols under it that hold none first, by name, then the
        ones that hold others, by name; a folded item names the first and lists the second."""
        kids = sorted(children.get(slug, []), key=lambda s: by_slug[s]["name"].casefold())
        kids.sort(key=lambda s: bool(children.get(s)))
        return [slug, [node(kid) for kid in kids]]

    # Ethernet first (almost everything sits on it), then the rest by name.
    roots.sort(key=lambda s: (paths[s][0] != "ETH", by_slug[s]["name"].casefold()))
    return [node(slug) for slug in roots]


def landing_groups():
    """The groups of the landing page's protocol list: [(heading, [catalogue slugs])], in order.
    `protocol_groups.json` names each protocol by its site id (scripts/site_protocol_ids.json,
    which tests/site_protocol_list_test.rs holds to the registries) and its page slug."""
    groups = []
    for group in json.loads(GROUPS_FILE.read_text()):
        slugs = []
        for protocol in group["protocols"]:
            if protocol["slug"] not in slugs:
                slugs.append(protocol["slug"])
        groups.append((group["group"], slugs))
    return groups


def group_view(entries):
    by_slug = {entry["slug"]: entry for entry in entries}
    groups = landing_groups()
    unknown = sorted({s for _, slugs in groups for s in slugs} - set(by_slug))
    if unknown:
        raise SystemExit(f"{GROUPS_FILE.name} names protocols with no catalogue entry: {unknown}")
    placed = {s for _, slugs in groups for s in slugs}
    # A protocol the landing page does not name (one of several sharing a module, like inetd's
    # services) goes with a protocol from its own module.
    module_group = {}
    for heading, slugs in groups:
        for slug in slugs:
            for _, side in roles_of(by_slug[slug]):
                module_group.setdefault(side.get("source_module"), heading)
    other = []
    for entry in entries:
        if entry["slug"] in placed:
            continue
        heading = next(
            (module_group[s.get("source_module")] for _, s in roles_of(entry) if s.get("source_module") in module_group),
            None,
        )
        target = next((g for g in groups if g[0] == heading), None)
        if target:
            target[1].append(entry["slug"])
        else:
            other.append(entry["slug"])
    if other:
        groups.append(("other", other))
    return [[heading, slugs] for heading, slugs in groups if slugs]


INDEX_VIEWS = ("stack", "group", "name")


def index_data(catalog):
    """protocols/index.json: what the landing page's protocol list (js/catalog.js) draws, once
    for all three orderings, and what --check reads back."""
    entries = catalog["protocols"]
    return {
        "netget_version": catalog["netget_version"],
        "servers": catalog["counts"]["servers"],
        "clients": catalog["counts"]["clients"],
        "protocols": {
            entry["slug"]: {
                "name": entry["name"],
                "about": index_summary(entry),
                "search": search_words(entry),
            }
            for entry in entries
        },
        "stack": stack_tree(entries),
        "group": group_view(entries),
        "name": [e["slug"] for e in sorted(entries, key=lambda e: e["name"].casefold())],
        # Which binary wrote this, and the names it knew.
        "meta": {
            "netget_version": catalog["netget_version"],
            "schema_version": catalog["schema_version"],
            "build": catalog["build"],
            "counts": catalog["counts"],
            "names": {
                role: sorted({entry[role]["name"] for entry in entries if entry.get(role)})
                for role in ("server", "client")
            },
            "known_names_without_an_entry": catalog["known_names_without_an_entry"],
        },
    }


# Regions of the landing page this script writes, between `<!-- catalog:NAME -->` and
# `<!-- /catalog:NAME -->`: the sentence over the protocol list, and the list as plain links in
# A-Z order, which is what a reader without JavaScript (or a crawler) sees and what
# js/catalog.js replaces with the three orderings.
def landing_regions(data):
    links = ",\n".join(
        f'                <a href="protocols/{slug}.html">{esc(data["protocols"][slug]["name"])}</a>'
        for slug in data["name"]
    )
    return {
        "lede": f'<p class="cat-lede">{data["servers"]} server and {data["clients"]} client protocols '
        f'NetGet supports on version {esc(data["netget_version"])}.</p>',
        "static": f'<p class="cat-static">\n{links}\n            </p>',
    }


def with_landing_regions(page, data):
    """The landing page with its generated regions rewritten; raises when a marker is missing."""
    for name, html in landing_regions(data).items():
        start_marker, end_marker = f"<!-- catalog:{name} -->", f"<!-- /catalog:{name} -->"
        start, end = page.find(start_marker), page.find(end_marker)
        if start < 0 or end < start:
            raise SystemExit(f"index.html has no {start_marker} ... {end_marker} markers")
        page = page[:start] + f"{start_marker}\n            {html}\n            " + page[end:]
    return page


def redirect_page():
    """protocols/index.html sends a visitor to the list on the landing page, keeping a search
    or view the link carried."""
    target = "../index.html#protocols"
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Protocols | NetGet</title>
    <meta name="description" content="Every protocol NetGet speaks is listed on the NetGet home page.">
    <meta name="robots" content="noindex">
    <link rel="canonical" href="{SITE_URL}/#protocols">
    <meta http-equiv="refresh" content="0; url={target}">
    <script>location.replace('../' + location.search + '#protocols');</script>
</head>
<body>
    <p>The protocol list is on the <a href="{target}">NetGet home page</a>.</p>
</body>
</html>
"""


def moved_page(entry):
    """protocols/<former slug>.html for a protocol that was renamed: a link to its old page
    lands on its page."""
    target = f'{entry["slug"]}.html'
    name = esc(entry["name"])
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>{name} | NetGet</title>
    <meta name="description" content="{name} is now at protocols/{target}.">
    <meta name="robots" content="noindex">
    <link rel="canonical" href="{SITE_URL}/protocols/{target}">
    <meta http-equiv="refresh" content="0; url={target}">
</head>
<body>
    <p>This protocol's page is <a href="{target}">{name}</a>.</p>
</body>
</html>
"""


def former_slugs(entries):
    """{former slug: entry}: the slugs `protocol_about.json` lists under `former_slugs` for a
    renamed protocol, none of them a current page."""
    current = {entry["slug"] for entry in entries}
    moved = {}
    for entry in entries:
        for old in about_of(entry).get("former_slugs", []):
            if old in current or old in moved:
                raise SystemExit(f"{ABOUT_FILE.name}: former slug {old!r} of {entry['slug']} is taken")
            moved[old] = entry
    return moved


def sitemap(entries):
    urls = [f"{SITE_URL}/{page}" for page in STATIC_PAGES]
    urls.extend(f'{SITE_URL}/protocols/{entry["slug"]}.html' for entry in entries)
    body = "".join(f"  <url><loc>{esc(u)}</loc></url>\n" for u in urls)
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n' + body + "</urlset>\n"
    )


# --- building ------------------------------------------------------------------------------


def load_catalog(path):
    path = Path(path)
    if path.is_dir():
        path = path / "catalog.json"
    catalog = json.loads(path.read_text())
    if catalog.get("schema_version") != SCHEMA_VERSION:
        raise SystemExit(
            f"{path}: catalogue schema {catalog.get('schema_version')}, this script reads "
            f"{SCHEMA_VERSION}. Rebuild netget, or update site/build_catalog.py."
        )
    return catalog


def dump_with(binary):
    with tempfile.TemporaryDirectory(prefix="netget-catalog-") as tmp:
        subprocess.run([str(binary), "--dump-protocol-catalog", tmp], check=True, stdout=subprocess.DEVNULL)
        return load_catalog(tmp)


def build(catalog, out):
    out = Path(out)
    pages = out / "protocols"
    pages.mkdir(parents=True, exist_ok=True)
    entries = catalog["protocols"]
    moved = former_slugs(entries)
    wanted = {"index.html"} | {f'{entry["slug"]}.html' for entry in entries} | {f"{old}.html" for old in moved}
    # A protocol that left the registry leaves no page behind.
    for stale in pages.glob("*.html"):
        if stale.name not in wanted:
            stale.unlink()
    (pages / "index.html").write_text(redirect_page())
    for old, entry in moved.items():
        (pages / f"{old}.html").write_text(moved_page(entry))
    data = index_data(catalog)
    (pages / "index.json").write_text(json.dumps(data, ensure_ascii=False, separators=(",", ":")))
    landing = out / "index.html"
    if landing.is_file():
        landing.write_text(with_landing_regions(landing.read_text(), data))
    missing_docs = []
    for entry in entries:
        (pages / f'{entry["slug"]}.html').write_text(protocol_page(entry))
        for role, side in roles_of(entry):
            if side["compiled"] and "implementation" not in docs_for(role, side)[0]:
                missing_docs.append(f'{role} {side["name"]} ({side["source_module"]})')
    (out / "sitemap.xml").write_text(sitemap(entries))
    total = sum(f.stat().st_size for f in pages.glob("*.html"))
    print(
        f"Protocol catalogue: {len(entries)} protocol pages + index.json in {pages} "
        f"({total / 1e6:.1f} MB), sitemap with {len(entries) + len(STATIC_PAGES)} URLs"
    )
    unwritten = [entry["slug"] for entry in entries if not about_of(entry).get("about")]
    if unwritten:
        print(
            f"  note: {len(unwritten)} protocols have no description in {ABOUT_FILE.name} and open with "
            "NetGet's own: " + ", ".join(unwritten[:8]) + (" …" if len(unwritten) > 8 else "")
        )
    if missing_docs:
        print(
            f"  note: {len(missing_docs)} roles have no AGENTS.md to link: " + ", ".join(missing_docs[:8])
            + (" …" if len(missing_docs) > 8 else "")
        )
    return entries


# --- checking ------------------------------------------------------------------------------

VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"}
# Elements a <p> cannot hold: a browser closes the paragraph in front of one, and the page's
# structure is then not the one that was written.
BLOCK = {
    "address", "article", "aside", "blockquote", "div", "dl", "fieldset", "figure", "footer", "form",
    "h1", "h2", "h3", "h4", "h5", "h6", "header", "hr", "main", "nav", "ol", "p", "pre", "section",
    "table", "ul",
}


class PageScan(HTMLParser):
    """Links, ids and tag balance of one page."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links, self.ids, self.problems, self.stack = [], [], [], []
        self.title, self.description = "", None
        self._in_title = False

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if "id" in attrs:
            self.ids.append(attrs["id"])
        for key in ("href", "src"):
            if attrs.get(key) is not None:
                self.links.append(attrs[key])
        if tag == "meta" and attrs.get("name") == "description":
            self.description = attrs.get("content", "")
        if tag == "title":
            self._in_title = True
        if tag in BLOCK and "p" in self.stack:
            self.problems.append(f"<{tag}> inside <p>")
        if tag == "a" and "a" in self.stack:
            self.problems.append("<a> inside <a>")
        if tag not in VOID:
            self.stack.append(tag)

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag not in VOID:
            self.stack.pop()

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False
        if tag in VOID:
            return
        if not self.stack or self.stack[-1] != tag:
            self.problems.append(f"</{tag}> closes {self.stack[-1] if self.stack else 'nothing'}")
            if tag in self.stack:
                while self.stack and self.stack.pop() != tag:
                    pass
            return
        self.stack.pop()

    def handle_data(self, data):
        if self._in_title:
            self.title += data


def scan(path):
    scanner = PageScan()
    scanner.feed(path.read_text())
    scanner.close()
    if scanner.stack:
        scanner.problems.append(f"unclosed: {scanner.stack}")
    duplicates = {i for i in scanner.ids if scanner.ids.count(i) > 1}
    if duplicates:
        scanner.problems.append(f"duplicate ids: {sorted(duplicates)[:5]}")
    return scanner


def check_links(site_dir):
    """Every internal link of every page under `site_dir` resolves to a file, and every
    fragment to an id on the page it points at. Returns (pages checked, links checked, problems).
    """
    site_dir = Path(site_dir)
    scans = {page: scan(page) for page in sorted(site_dir.rglob("*.html"))}
    problems, checked = [], 0
    for page, scanned in scans.items():
        rel = page.relative_to(site_dir)
        problems.extend(f"{rel}: {p}" for p in scanned.problems)
        if not scanned.title.strip():
            problems.append(f"{rel}: no <title>")
        if not (scanned.description or "").strip():
            problems.append(f"{rel}: no meta description")
        for link in scanned.links:
            parts = urlsplit(link)
            if parts.scheme or parts.netloc or link.startswith(("mailto:", "data:")):
                continue
            checked += 1
            target = page
            if parts.path:
                target = (page.parent / unquote(parts.path)).resolve()
                if target.is_dir():
                    target = target / "index.html"
                if not target.is_file():
                    problems.append(f"{rel}: broken link {link}")
                    continue
            if parts.fragment and target.suffix == ".html":
                target_scan = scans.get(target) or scan(target)
                if unquote(parts.fragment) not in target_scan.ids:
                    problems.append(f"{rel}: no #{parts.fragment} in {target.name}")
    return len(scans), checked, problems


def known_names(role):
    """The names in a registry's ALL_KNOWN_* table: every protocol of that role in the tree."""
    source = (ROOT / f"src/protocol/{role}_registry.rs").read_text()
    constant = "ALL_KNOWN_PROTOCOLS" if role == "server" else "ALL_KNOWN_CLIENT_PROTOCOLS"
    start = source.index(f"const {constant}: &[(&str, &str)] = &[")
    block = source[start : source.index("\n];", start)]
    # A row is `("Name", "what a build needs")`, which rustfmt may wrap over several lines.
    return {name for name, _ in re.findall(r'\(\s*"((?:[^"\\]|\\.)*)"\s*,\s*"((?:[^"\\]|\\.)*)"\s*,?\s*\)', block)}


def declared_names(role):
    """Names implementations of that role give themselves: `fn protocol_name` with a literal.

    The tables above have no row for some registered protocols, so a name is known to the
    tree when either says so. A name built by a macro has no literal and is found through
    its table row.
    """
    names = set()
    for path in (ROOT / "src" / role).rglob("*.rs"):
        names.update(
            re.findall(r'fn protocol_name\(&self\)[^{]*\{\s*"([^"]+)"\s*\}', path.read_text())
        )
    return names


def normalise(name):
    return name.strip().lower().replace("-", "_").replace(" ", "_")


def check(out):
    """Is the generated catalogue under `out` fit to deploy? Raises SystemExit when not."""
    out = Path(out)
    index = out / "protocols" / "index.json"
    how = "site/build_catalog.py --netget <path to a netget built from this tree>"
    if not index.is_file():
        raise SystemExit(f"{index} is missing: run {how}")
    problems = []
    try:
        data = json.loads(index.read_text())
        meta = data["meta"]
    except (ValueError, KeyError):
        raise SystemExit(f"{index} is not a catalogue index: run {how}")
    # Pages for a renamed protocol's former slugs only point at its page.
    former = {old for about in json.loads(ABOUT_FILE.read_text()).values() for old in about.get("former_slugs", [])}
    pages = {p.stem for p in (out / "protocols").glob("*.html")} - {"index"} - former
    slugs = set(data["protocols"])
    if slugs != pages:
        problems.append(
            f"pages and the index disagree: only on disk {sorted(pages - slugs)[:5]}, "
            f"only in the index {sorted(slugs - pages)[:5]}"
        )

    # Each ordering lists every page; the stack tree and A-Z list each exactly once.
    def flatten(nodes):
        for slug, kids in nodes:
            yield slug
            yield from flatten(kids)

    listed = {
        "stack": list(flatten(data["stack"])),
        "group": [slug for _, group in data["group"] for slug in group],
        "name": data["name"],
    }
    landing = out / "index.html"
    if landing.is_file() and with_landing_regions(landing.read_text(), data) != landing.read_text():
        problems.append("index.html's protocol count or plain protocol list does not match protocols/index.json")
    for key in INDEX_VIEWS:
        if set(listed[key]) != slugs:
            problems.append(f"the index's {key} ordering does not list exactly the protocols")
        if key != "group" and len(listed[key]) != len(set(listed[key])):
            problems.append(f"the index's {key} ordering lists a protocol twice")

    # The catalogue was generated by some binary. It is stale when the tree has since gained
    # or lost a protocol, which the registries' own name tables say without building anything.
    for role in ("server", "client"):
        in_catalog = {normalise(name) for name in meta["names"][role]}
        # Table rows the binary decided are not protocols of their own (an alias, a spelling).
        not_protocols = {normalise(row["name"]) for row in meta["known_names_without_an_entry"][role]}
        in_tables = {normalise(name) for name in known_names(role)}
        declared = {normalise(name) for name in declared_names(role)}
        missing = (in_tables - in_catalog - not_protocols) | (declared - in_catalog)
        gone = in_catalog - in_tables - declared
        if missing:
            problems.append(f"{role} protocols in the tree but not in the catalogue: {sorted(missing)[:8]}")
        if gone:
            problems.append(f"{role} protocols in the catalogue but no longer in the tree: {sorted(gone)[:8]}")

    sitemap_file = out / "sitemap.xml"
    if not sitemap_file.is_file():
        problems.append("sitemap.xml is missing")
    else:
        in_sitemap = set(re.findall(r"<loc>" + re.escape(SITE_URL) + r"/protocols/([a-z0-9-]+)\.html</loc>", sitemap_file.read_text()))
        if in_sitemap != slugs:
            problems.append("sitemap.xml does not list exactly the protocol pages")

    _, _, link_problems = check_links(out / "protocols") if not (out / "css").is_dir() else check_links(out)
    problems.extend(link_problems[:20])
    if problems:
        raise SystemExit(
            "The protocol catalogue is not fit to deploy:\n  " + "\n  ".join(problems) + f"\nRegenerate it: {how}"
        )
    build = meta["build"]
    print(
        f'Protocol catalogue: {len(slugs)} pages from netget {meta["netget_version"]} '
        f'({build["os"]}/{build["arch"]}), links and names check out'
    )
    absent = sorted(name for name, on in build["system_library_features"].items() if not on)
    if absent:
        print(
            "  WARNING: it was generated by a build without " + ", ".join(absent)
            + ": the protocols behind those features have no events or actions on their pages."
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--netget", metavar="BINARY", help="a netget binary to dump the catalogue with")
    source.add_argument("--catalog", metavar="PATH", help="catalog.json, or the directory holding it")
    source.add_argument("--check", action="store_true", help="verify the generated pages are fit to deploy")
    source.add_argument("--check-links", metavar="DIR", help="link-check every page under DIR")
    parser.add_argument("--out", metavar="DIR", default=str(SITE), help="site directory to write into (default: site/)")
    args = parser.parse_args()

    if args.check_links:
        pages, links, problems = check_links(args.check_links)
        for problem in problems:
            print(problem)
        print(f"{pages} pages, {links} internal links, {len(problems)} problems")
        raise SystemExit(1 if problems else 0)
    if args.check:
        check(args.out)
        return
    if args.netget:
        catalog = dump_with(args.netget)
    elif args.catalog:
        catalog = load_catalog(args.catalog)
    else:
        parser.error("give --netget BINARY or --catalog PATH (or --check)")
    build(catalog, args.out)
    # A page whose links do not resolve is not written and then forgotten: the build fails.
    scope = Path(args.out) if (Path(args.out) / "css").is_dir() else Path(args.out) / "protocols"
    pages, links, problems = check_links(scope)
    if problems:
        for problem in problems[:40]:
            print(problem, file=sys.stderr)
        raise SystemExit(f"{len(problems)} problems in the generated pages")
    print(f"  {pages} pages and {links} internal links checked")


if __name__ == "__main__":
    main()

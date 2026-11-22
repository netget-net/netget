#!/usr/bin/env python3
"""Generate netget.net's protocol catalogue: one page per protocol, an index and the sitemap.

The input is the JSON `netget --dump-protocol-catalog <dir>` writes (`src/protocol/catalog.rs`),
so every page says what the registry of that binary says. Nothing here is written by hand
per protocol, and nothing here reads Rust.

    site/build_catalog.py --netget target/release/netget   # dump with that binary, then build
    site/build_catalog.py --catalog /tmp/c/catalog.json    # build from an existing dump
    site/build_catalog.py --check                          # is what is in site/ fit to deploy?
    site/build_catalog.py --check-links DIR                # link-check any staged copy of the site

`--out DIR` writes somewhere other than site/ (DIR/protocols/*.html and DIR/sitemap.xml).

Output is not committed (see .gitignore); site/deploy.sh refuses to run without it and runs
`--check` first. Only the standard library is used.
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
SCHEMA_VERSION = 1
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
FAMILY_LABELS = [
    ("tcp", "TCP"),
    ("udp", "UDP"),
    ("http", "HTTP"),
    ("quic", "QUIC"),
    ("sctp", "SCTP"),
    ("ip", "Raw IP"),
    ("link", "Link layer"),
    ("usb", "USB"),
    ("bluetooth", "Bluetooth"),
    ("other", "Local and other"),
]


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


def badge(state):
    cls = re.sub(r"[^a-z0-9]+", "-", state.lower())
    return f'<span class="badge badge-{cls}">{esc(state)}</span>'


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
            <a class="nav-link" href="index.html">Protocols</a>
            <a class="nav-link" href="{REPO_URL}">GitHub ↗</a>
            <a class="button button-small" href="{depth_prefix}demo.html">Demo</a>
            <button class="theme-btn" hidden id="theme-toggle" aria-label="Toggle color theme">◐</button>
        </div>
    </nav>

    <main id="main" class="catalog">
{body}
    </main>
    <footer class="footer">
        <a href="index.html">Protocols</a>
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
        out.append(code_block(anchor(role, "event", e["id"], "example"), pretty({"actions": [e["example_answer"]]})))
        for i, alternative in enumerate(e["alternative_examples"]):
            out.append('<p class="eg-label">Or</p>')
            out.append(
                code_block(anchor(role, "event", e["id"], "alt", i), pretty({"actions": [alternative]}))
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
            f'<section class="section" id="{role}"><h2>{title} {badge("Not in this build")}</h2>'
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


def what_this_is(entry):
    name = entry["name"]
    sides = roles_of(entry)
    compiled = [role for role, side in sides if side["compiled"]]
    roles = " and ".join(f"a {role}" for role, _ in sides)
    lede = [f"NetGet speaks {esc(name)} as {roles}."]
    summary = summary_of(entry)
    if summary:
        lede.append(rich(summary))
    if compiled:
        lede.append(
            "NetGet owns the socket and the framing; what goes on the wire is decided per event "
            "by a static rule, a script, a person at the dashboard or a model. This page lists "
            "the events it raises, the actions that answer them and the parameters it starts with."
        )
    return " ".join(lede)


def meta_description(entry):
    states = ", ".join(
        f'{role} {side["maturity"]["state"]}' for role, side in roles_of(entry) if side["compiled"]
    )
    text = f'{entry["name"]} in NetGet'
    summary = summary_of(entry)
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
    badges = " ".join(
        f'<a class="role-chip" href="#{role}">{role} '
        + (badge(side["maturity"]["state"]) if side["compiled"] else badge("Not in this build"))
        + "</a>"
        for role, side in sides
    )
    stack_line = (
        '<p class="proto-stack">' + " &nbsp;·&nbsp; ".join(f"<code>{esc(s)}</code>" for s in stacks) + "</p>"
        if stacks
        else ""
    )
    body = [
        f'        <p class="crumbs"><a href="index.html">Protocols</a> <span aria-hidden="true">/</span> {esc(entry["name"])}</p>',
        f'        <header class="proto-head"><h1>{esc(entry["name"])}</h1>{stack_line}'
        f'<p class="role-chips">{badges}</p>'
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


def index_row(entry):
    sides = dict(roles_of(entry))
    families, states, roles, words = [], [], [], [entry["name"], entry["slug"]]
    cells = {}
    for role in ("server", "client"):
        side = sides.get(role)
        if not side:
            cells[role] = '<span class="none">—</span>'
            continue
        roles.append(role)
        words.append(side["name"])
        if not side["compiled"]:
            cells[role] = badge("Not in this build")
            continue
        state = side["maturity"]["state"]
        states.append(f"{role}:{state.lower()}")
        cells[role] = badge(state)
        words.extend(side["aliases"])
        words.extend(side["search_terms"])
        words.append(side["stack"])
        words.append(side["group"])
        for family in side["transport_families"]:
            if family not in families:
                families.append(family)
    described = next((s for s in sides.values() if s["compiled"]), None)
    stack = described["stack"] if described else ""
    port = next(
        (
            f'{s["well_known_port"]["port"]}/{s["well_known_port"]["transport"]}'
            for s in sides.values()
            if s["compiled"] and s.get("well_known_port")
        ),
        "",
    )
    summary = summary_of(entry)
    if not summary:
        needs = next((s["requires"] for s in sides.values() if s.get("requires")), None)
        summary = f"Not in the build this catalogue was generated from: needs {needs}." if needs else ""
    words.append(summary)
    attrs = {
        "data-search": " ".join(" ".join(words).lower().split()),
        "data-roles": " ".join(roles),
        "data-maturity": " ".join(states),
        "data-families": " ".join(families),
        "data-server": sides["server"]["name"] if "server" in sides else "",
        "data-client": sides["client"]["name"] if "client" in sides else "",
    }
    attr_text = " ".join(f'{k}="{esc(v)}"' for k, v in attrs.items())
    return (
        f"<tr {attr_text}>"
        f'<td><a href="{esc(entry["slug"])}.html">{esc(entry["name"])}</a></td>'
        f'<td>{cells["server"]}</td><td>{cells["client"]}</td>'
        f'<td><code>{esc(stack)}</code></td><td>{esc(port)}</td>'
        f"<td>{rich(summary)}</td></tr>"
    )


def index_page(catalog):
    entries = catalog["protocols"]
    counts = catalog["counts"]
    seen_families = {
        family
        for entry in entries
        for _, side in roles_of(entry)
        if side["compiled"]
        for family in side["transport_families"]
    }
    seen_states = {
        side["maturity"]["state"] for entry in entries for _, side in roles_of(entry) if side["compiled"]
    }
    family_options = "".join(
        f'<option value="{key}">{esc(label)}</option>' for key, label in FAMILY_LABELS if key in seen_families
    )
    state_options = "".join(
        f'<option value="{s.lower()}">{s}</option>' for s in MATURITY_ORDER if s in seen_states
    )
    legend = "".join(
        f"<dt>{badge(state)}</dt><dd>{esc(MATURITY_MEANING[(state, 'server')])}</dd>"
        for state in MATURITY_ORDER
        if state in seen_states
    )
    missing = (counts["servers"] - counts["servers_compiled"]) + (
        counts["clients"] - counts["clients_compiled"]
    )
    missing_note = (
        f" {missing} of them are not in the build this catalogue was generated from "
        f'({esc(catalog["build"]["os"])}/{esc(catalog["build"]["arch"])}); their pages say what a build needs.'
        if missing
        else ""
    )
    rows = "\n".join("            " + index_row(entry) for entry in entries)
    # What --check reads back: which binary wrote this, and the names it knew.
    meta = {
        "netget_version": catalog["netget_version"],
        "schema_version": catalog["schema_version"],
        "build": catalog["build"],
        "counts": counts,
        "names": {
            role: sorted({entry[role]["name"] for entry in entries if entry.get(role)})
            for role in ("server", "client")
        },
        "known_names_without_an_entry": catalog["known_names_without_an_entry"],
    }
    meta_json = json.dumps(meta, ensure_ascii=False).replace("<", "\\u003c")
    body = f"""        <header class="proto-head">
            <h1>Protocol catalogue</h1>
            <p class="lede">Every protocol NetGet speaks, generated from the registry of NetGet {esc(catalog["netget_version"])}: {counts["servers"]} server and {counts["clients"]} client implementations on {len(entries)} pages.{missing_note} Each page has the protocol's maturity and what that rating rests on, a quick start to copy, and its events, actions and parameters.</p>
        </header>
        <section class="section" aria-label="Maturity levels">
            <dl class="facts legend">{legend}</dl>
        </section>
        <section class="section" aria-label="Protocols">
            <form class="cat-filters" id="catalog-filters" hidden role="search" aria-label="Filter protocols">
                <label>Search <input type="search" id="filter-q" name="q" placeholder="name, alias, stack…" autocomplete="off"></label>
                <label>Role <select id="filter-role" name="role"><option value="">any</option><option value="server">server</option><option value="client">client</option><option value="both">server and client</option></select></label>
                <label>Maturity <select id="filter-maturity" name="maturity"><option value="">any</option>{state_options}</select></label>
                <label>Transport <select id="filter-family" name="family"><option value="">any</option>{family_options}</select></label>
                <output id="filter-count" for="filter-q filter-role filter-maturity filter-family" aria-live="polite"></output>
            </form>
            <div class="cat-table-wrap"><table class="cat-table cat-index" id="catalog-table">
            <thead><tr><th scope="col">Protocol</th><th scope="col">Server</th><th scope="col">Client</th><th scope="col">Stack</th><th scope="col">Port</th><th scope="col">What it is</th></tr></thead>
            <tbody>
{rows}
            </tbody></table></div>
            <p class="caption" id="filter-empty" hidden>No protocol matches. Clear a filter to see more.</p>
            <script type="application/json" id="catalog-meta">{meta_json}</script>
        </section>"""
    return page_shell(
        "Protocol catalogue | NetGet",
        f'Every network protocol NetGet speaks as a server or a client, {len(entries)} pages: '
        "maturity, well-known port, events, actions, parameters and a copy-paste quick start for each.",
        f"{SITE_URL}/protocols/index.html",
        body,
        scripts=("catalog.js",),
    )


def sitemap(entries):
    urls = [f"{SITE_URL}/{page}" for page in STATIC_PAGES]
    urls.append(f"{SITE_URL}/protocols/index.html")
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
    wanted = {"index.html"} | {f'{entry["slug"]}.html' for entry in entries}
    # A protocol that left the registry leaves no page behind.
    for stale in pages.glob("*.html"):
        if stale.name not in wanted:
            stale.unlink()
    (pages / "index.html").write_text(index_page(catalog))
    missing_docs = []
    for entry in entries:
        (pages / f'{entry["slug"]}.html').write_text(protocol_page(entry))
        for role, side in roles_of(entry):
            if side["compiled"] and "implementation" not in docs_for(role, side)[0]:
                missing_docs.append(f'{role} {side["name"]} ({side["source_module"]})')
    (out / "sitemap.xml").write_text(sitemap(entries))
    total = sum(f.stat().st_size for f in pages.glob("*.html"))
    print(
        f"Protocol catalogue: {len(entries)} protocol pages + index in {pages} "
        f"({total / 1e6:.1f} MB), sitemap with {len(entries) + 1 + len(STATIC_PAGES)} URLs"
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
        self.title, self.description, self.rows, self.meta = "", None, [], ""
        self._in_title = self._in_meta = False

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if "id" in attrs:
            self.ids.append(attrs["id"])
        for key in ("href", "src"):
            if attrs.get(key) is not None:
                self.links.append(attrs[key])
        if tag == "meta" and attrs.get("name") == "description":
            self.description = attrs.get("content", "")
        if tag == "tr" and "data-roles" in attrs:
            self.rows.append(attrs)
        if tag == "title":
            self._in_title = True
        if tag == "script" and attrs.get("id") == "catalog-meta":
            self._in_meta = True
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
        if tag == "script":
            self._in_meta = False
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
        if self._in_meta:
            self.meta += data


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
    index = out / "protocols" / "index.html"
    how = "site/build_catalog.py --netget <path to a netget built from this tree>"
    if not index.is_file():
        raise SystemExit(f"{index} is missing: run {how}")
    scanned = scan(index)
    rows = scanned.rows
    problems = []
    try:
        meta = json.loads(scanned.meta)
    except ValueError:
        raise SystemExit(f"{index} carries no catalogue metadata: run {how}")
    pages = {p.stem for p in (out / "protocols").glob("*.html")} - {"index"}
    slugs = listed = set(re.findall(r'<td><a href="([a-z0-9-]+)\.html">', index.read_text()))
    if pages != listed:
        problems.append(
            f"pages and index disagree: only on disk {sorted(pages - listed)[:5]}, "
            f"only in the index {sorted(listed - pages)[:5]}"
        )
    if len(rows) != len(listed):
        problems.append(f"{len(rows)} index rows for {len(listed)} links")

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
        if in_sitemap - {"index"} != slugs:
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

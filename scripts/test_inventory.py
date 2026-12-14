#!/usr/bin/env python3
"""Which test functions each top-level test file declares, and whether a built test binary
still contains all of them.

The top-level test files (`tests/*_test.rs`) are modules of a few group binaries
(`tests/ratchets.rs`, `tests/inprocess.rs`, `tests/cli.rs`, `tests/tui.rs`, `tests/portable.rs`;
see `tests/AGENTS.md`). This script is the equivalence check for moving files between
targets: it reads the test functions out of the source, and compares them with what
`<binary> --list` reports.

    scripts/test_inventory.py                       # per target: files and test functions
    scripts/test_inventory.py --json > before.json  # the inventory, to compare later
    scripts/test_inventory.py --check ratchets=/tmp/ratchets.list inprocess=/tmp/inprocess.list
    scripts/test_inventory.py --check ... --against before.json

`--check` takes `target=file` pairs, each file the output of
`cargo test --test <target> -- --list` (libtest's `path::to::name: test` lines; anything else in
the file is ignored). For every source file of the target it requires each test function to be
listed under the file's module (`<stem>::…::<name>`, or `…::<name>` for a target that is one
file). A function behind a `cfg` the build did not enable is reported as gated rather than
missing, with the cfg. With `--against`, the functions are taken from a saved inventory instead
of today's source, and the source's own inventory must not have lost any of them.

It reads source with regular expressions, so it sees a `#[test]` inside a comment or a string as
a test. A file where that happens shows up as "missing" and has to be read.
"""
import argparse
import collections
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
TESTS = ROOT / "tests"

TEST_FN = re.compile(
    r"#\[(?:tokio::)?test(?:\([^\]]*\))?\]"  # #[test], #[tokio::test], #[tokio::test(...)]
    r"(?:\s*(?:#\[[^\]]*\]|//[^\n]*))*"  # further attributes and comments
    r"\s*(?:pub(?:\([a-z]+\))?\s+)?(?:async\s+)?fn\s+([A-Za-z0-9_]+)",
    re.S,
)
INNER_CFG = re.compile(r"^#!\[cfg\((.*)\)\]\s*$", re.M)
MOD_DECL = re.compile(r"^\s*(?:#\[[^\]]*\]\s*)*(?:pub(?:\([a-z]+\))?\s+)?mod\s+([a-z0-9_]+)\s*;", re.M)


def strip_comments(text):
    """Drop `//` comment lines, so a commented-out `#[test]` is not counted."""
    return "\n".join(l for l in text.split("\n") if not l.lstrip().startswith("//"))


# Test functions that carry a `#[cfg(...)]` of their own: name -> the cfg. A function of that
# name a build does not list is reported as gated, not missing.
FN_CFG = {}
FN_CFG_ATTR = re.compile(r"#\[cfg\((.*?)\)\]\s*$")


GATED_MOD = re.compile(r"#\[cfg\((.*?)\)\]\s*\n\s*(?:pub(?:\([a-z]+\))?\s+)?mod\s+[a-z0-9_]+\s*\{")


def gated_spans(text):
    """(start, end, cfg) of every inline `mod x { … }` with a `#[cfg(...)]` on it."""
    spans = []
    for m in GATED_MOD.finditer(text):
        depth, i = 0, m.end() - 1
        while i < len(text):
            if text[i] == "{":
                depth += 1
            elif text[i] == "}":
                depth -= 1
                if depth == 0:
                    break
            i += 1
        spans.append((m.end(), i, m.group(1)))
    return spans


def tests_in(path):
    text = strip_comments(path.read_text(errors="ignore"))
    spans = gated_spans(text)
    names = []
    for m in TEST_FN.finditer(text):
        name = m.group(1)
        names.append(name)
        for start, end, cfg in spans:
            if start <= m.start() <= end:
                FN_CFG[name] = cfg
        # The attributes on either side of `#[test]`, up to the `fn`.
        before = text[: m.start()].rstrip().split("\n")
        attrs = [m.group(0)]
        while before and before[-1].strip().startswith("#["):
            attrs.append(before.pop().strip())
        for attr in "\n".join(attrs).split("\n"):
            cfg = FN_CFG_ATTR.search(attr.strip())
            if cfg:
                FN_CFG[name] = cfg.group(1)
    return names


def cfg_of(path):
    m = INNER_CFG.search(path.read_text(errors="ignore"))
    return m.group(1) if m else None


def cargo_test_targets():
    """`[[test]]` entries of the root Cargo.toml: name -> path."""
    text = (ROOT / "Cargo.toml").read_text()
    out = {}
    for block in re.split(r"^\[\[test\]\]\s*$", text, flags=re.M)[1:]:
        block = re.split(r"^\[", block, maxsplit=1, flags=re.M)[0]
        name = re.search(r'^name\s*=\s*"([^"]+)"', block, re.M)
        path = re.search(r'^path\s*=\s*"([^"]+)"', block, re.M)
        if name and path:
            out[name.group(1)] = path.group(1)
    return out


def top_level_modules(root_file):
    """Module names a target root declares with `mod x;`."""
    return MOD_DECL.findall(strip_comments(root_file.read_text(errors="ignore")))


def module_files(stem, root=None):
    """Source files of module `stem` declared in the root file `root`: `tests/<stem>.rs`, or
    every file of the directory `tests/<stem>/` (a root named `<stem>.rs` is not its own module)."""
    single = TESTS / f"{stem}.rs"
    directory = TESTS / stem
    if single.exists() and single != root:
        return [single]
    if directory.is_dir():
        return sorted(directory.rglob("*.rs"))
    return []


def inventory():
    """target -> {module stem -> {"tests": [...], "cfg": str|None}}.

    With no `[[test]]` entries (the layout before the groups existed) every `tests/*.rs` is a
    target of its own, and its directory of the same name belongs to it.
    """
    targets = cargo_test_targets()
    out = {}
    if not targets:
        for root in sorted(TESTS.glob("*.rs")):
            names = tests_in(root)
            for extra in sorted((TESTS / root.stem).rglob("*.rs")):
                names += tests_in(extra)
            if root.stem == "integration_toolcall":
                for extra in sorted((TESTS / "toolcall").glob("*.rs")):
                    names += tests_in(extra)
            if root.stem == "e2e":
                for extra in sorted((TESTS / "validators").glob("*.rs")):
                    names += tests_in(extra)
            out[root.stem] = {root.stem: {"tests": names, "cfg": cfg_of(root)}}
        return out
    for target, path in sorted(targets.items()):
        root = ROOT / path
        modules = {}
        own = tests_in(root)
        if own:
            modules[""] = {"tests": own, "cfg": cfg_of(root)}
        for stem in top_level_modules(root):
            if stem == "helpers":
                continue
            names, cfg = [], None
            for f in module_files(stem, root):
                names += tests_in(f)
                cfg = cfg or (cfg_of(f) if f.parent == TESTS else None)
            if names:
                modules[stem] = {"tests": names, "cfg": cfg}
        # Inline `mod toolcall { mod a; mod b; }` blocks name a directory the same way.
        for inline in re.findall(r"^(?:pub\s+)?mod\s+([a-z0-9_]+)\s*\{", strip_comments(root.read_text()), re.M):
            if inline in ("helpers", "eval") or inline in modules:
                continue
            names = []
            for f in module_files(inline, root):
                names += tests_in(f)
            if names:
                modules[inline] = {"tests": names, "cfg": None}
        out[target] = modules
    return out


def flatten(inv):
    """(stem, test name) pairs of a whole inventory, whichever layout it describes."""
    pairs = []
    for modules in inv.values():
        for stem, entry in modules.items():
            pairs += [(stem, name) for name in entry["tests"]]
    return pairs


def listed(path):
    return [
        line[: -len(": test")]
        for line in pathlib.Path(path).read_text(errors="ignore").split("\n")
        if line.endswith(": test")
    ]


def check(pairs, against):
    inv = inventory()
    status = 0
    if against:
        # By function name alone: a file's module name may differ between the two layouts.
        before = collections.Counter(name for _, name in flatten(json.loads(pathlib.Path(against).read_text())))
        now = collections.Counter(name for _, name in flatten(inv))
        lost = {name: count - now[name] for name, count in before.items() if now[name] < count}
        print(
            f"source inventory: {sum(before.values())} test functions before, {sum(now.values())} now, "
            f"{sum(lost.values())} lost"
        )
        for name, count in sorted(lost.items()):
            print(f"  LOST from source: {name} (x{count})")
            status = 1
    total_expected = total_found = total_gated = 0
    for pair in pairs:
        target, _, list_file = pair.partition("=")
        if target not in inv:
            print(f"{target}: not a [[test]] target in Cargo.toml")
            status = 1
            continue
        names = listed(list_file)
        name_set = set(names)
        expected = found = gated = 0
        missing, gated_fns = [], []
        for stem, entry in inv[target].items():
            prefix = f"{stem}::" if stem else ""
            compiled = any(n.startswith(prefix) for n in name_set) if stem else True
            for fn in entry["tests"]:
                expected += 1
                hit = any(
                    (n == prefix + fn or (n.startswith(prefix) and n.endswith("::" + fn)))
                    for n in name_set
                )
                if hit:
                    found += 1
                elif entry["cfg"] and not compiled:
                    gated += 1
                elif fn in FN_CFG:
                    gated += 1
                    gated_fns.append(f"{prefix}{fn} [{FN_CFG[fn]}]")
                else:
                    missing.append(f"{prefix}{fn}")
        gated_files = sorted(
            f"{stem} [{entry['cfg']}]"
            for stem, entry in inv[target].items()
            if entry["cfg"] and not any(n.startswith(f"{stem}::") for n in name_set)
        )
        print(
            f"{target}: {len(names)} tests listed; source declares {expected}, "
            f"{found} found, {gated} behind a cfg this build left out, {len(missing)} missing"
        )
        for g in gated_files + gated_fns:
            print(f"  gated out: {g}")
        for m in missing:
            print(f"  MISSING: {m}")
            status = 1
        total_expected += expected
        total_found += found
        total_gated += gated
    print(f"total: source declares {total_expected}, {total_found} found, {total_gated} gated out")
    return status


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--json", action="store_true", help="print the inventory as JSON")
    parser.add_argument("--check", nargs="+", metavar="TARGET=LISTFILE")
    parser.add_argument("--against", metavar="INVENTORY.json")
    args = parser.parse_args()
    if args.check:
        sys.exit(check(args.check, args.against))
    inv = inventory()
    if args.json:
        json.dump(inv, sys.stdout, indent=1, sort_keys=True)
        print()
        return
    grand = 0
    for target, modules in inv.items():
        count = sum(len(e["tests"]) for e in modules.values())
        grand += count
        print(f"{target}: {len(modules)} file(s), {count} test functions")
    print(f"total: {len(inv)} targets, {grand} test functions")


if __name__ == "__main__":
    main()

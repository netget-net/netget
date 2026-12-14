#!/usr/bin/env python3
"""Make a top-level test file a module of the group binary it belongs in.

    scripts/fold_test_file.py tests/new_thing_test.rs            # group chosen from the source
    scripts/fold_test_file.py tests/new_thing_test.rs --group cli
    scripts/fold_test_file.py --all                              # every file no root declares

A `tests/*.rs` file is not a test binary of its own (`autotests = false` in Cargo.toml; each
binary links the whole library, about 870 MB). It is compiled because one group root —
`tests/ratchets.rs`, `tests/inprocess.rs`, `tests/cli.rs`, `tests/tui.rs` or
`tests/portable.rs` — says `mod <stem>;`. This script adds that line in alphabetical position
and rewrites the two things that differ between a crate root and a module:

    mod helpers;                               ->  use crate::helpers;
    #[path = "helpers/x.rs"] mod x;            ->  use crate::helpers::x;

It refuses a file that changes process-wide state (environment, working directory, panic hook,
global tracing subscriber): that file needs a `[[test]]` entry of its own, and an `ISOLATED`
entry in `tests/test_target_groups_test.rs` saying why. It reports, without changing, the other
things a module cannot do the way a crate root does: `crate::<item>` naming the file's own
items, and a test that re-executes its binary with a bare `--exact <name>`.

Afterwards: `cargo test --test <group> -- <stem>::`, and replace any `--test <stem>` in CI or
docs with `--test <group> -- <stem>::`. For the workflows that is

    scripts/fold_test_file.py --workflows

which rewrites every multi-line `cargo test … --test a_test \\ --test b_test …` command under
`.github/workflows/` whose `--test` names are files into one `--test <group>` per group and a
`<stem>::` filter per file, keeps a file that is a target of its own in a command of its own,
and lists the lines it could not rewrite.
"""
import argparse
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
TESTS = ROOT / "tests"
GROUPS = ["ratchets", "inprocess", "cli", "tui", "portable"]
PROCESS_WIDE = [
    ("env::set_var(", "sets an environment variable"),
    ("env::remove_var(", "removes an environment variable"),
    ("set_current_dir(", "changes the working directory"),
    ("panic::set_hook(", "replaces the panic hook"),
    ("set_global_default(", "installs the global tracing subscriber"),
]


def code_of(source):
    return "\n".join(l for l in source.split("\n") if not l.lstrip().startswith("//"))


def declared(group):
    text = code_of((TESTS / f"{group}.rs").read_text())
    return re.findall(r"^(?:pub )?mod ([a-z0-9_]+);", text, re.M)


def cargo_targets():
    return set(re.findall(r'^path = "tests/([a-z0-9_]+)\.rs"', (ROOT / "Cargo.toml").read_text(), re.M))


def undeclared():
    owned = {m for g in GROUPS for m in declared(g)} | cargo_targets() | {"snapshot_util"}
    return sorted(p for p in TESTS.glob("*.rs") if p.stem not in owned)


def choose_group(code):
    if any(k in code for k in ("CARGO_BIN_EXE_netget", "start_netget", "helpers::netget", "NetGetWrapper")):
        return "cli"
    if "netget::tui" in code or "ratatui" in code:
        return "tui"
    if "tokio::test" not in code and "AppState" not in code and ("CARGO_MANIFEST_DIR" in code or "registry" in code):
        return "ratchets"
    return "inprocess"


def group_has_full_helpers(group):
    return re.search(r"^pub mod helpers;", (TESTS / f"{group}.rs").read_text(), re.M) is not None


def fold(path, group):
    stem = path.stem
    source = path.read_text()
    code = code_of(source)
    for call, what in PROCESS_WIDE:
        if call in code:
            print(
                f"{path.relative_to(ROOT)}: {what} (`{call}…`), which every other test in a shared binary "
                "would run under. Not folded. Remove that, or give the file its own target:\n"
                f'  Cargo.toml:  [[test]] name = "{stem}" path = "tests/{stem}.rs"  (with a comment saying why)\n'
                "  tests/test_target_groups_test.rs:  an ISOLATED entry with the same reason"
            )
            return False
    group = group or choose_group(code)
    if stem in declared(group):
        print(f"{path.relative_to(ROOT)}: already a module of tests/{group}.rs")
        return True

    new = re.sub(
        r'(?:#\[allow\([^)]*\)\]\n)?#\[path = "helpers/([a-z0-9_]+)\.rs"\]\n\s*(?:pub )?mod ([a-z0-9_]+);',
        lambda m: f"use crate::helpers::{m.group(1)};"
        if m.group(1) == m.group(2)
        else f"use crate::helpers::{m.group(1)} as {m.group(2)};",
        source,
    )
    new = re.sub(r"^(?:#\[allow\([^)]*\)\]\n)?(?:pub )?mod helpers;\n", "use crate::helpers;\n", new, flags=re.M)
    uses_helpers = "crate::helpers" in new
    if new != source:
        path.write_text(new)

    root = TESTS / f"{group}.rs"
    lines = root.read_text().split("\n")
    mods = [i for i, l in enumerate(lines) if re.fullmatch(r"mod [a-z0-9_]+;", l)]
    entry = f"mod {stem};"
    at = next((i for i in mods if lines[i] > entry), mods[-1] + 1)
    lines.insert(at, entry)
    root.write_text("\n".join(lines))
    subprocess.run(["rustfmt", "--edition", "2021", str(path)], check=False)

    print(f"{path.relative_to(ROOT)}: now `mod {stem};` in tests/{group}.rs")
    print(f"  run it:  cargo test --test {group} -- {stem}::")
    if uses_helpers and not group_has_full_helpers(group):
        print(
            f"  NOTE: it uses tests/helpers, and tests/{group}.rs compiles only the helper modules it names. "
            f"Add the one it needs to the `pub mod helpers {{ … }}` block there, or fold it into inprocess or cli."
        )
    own_items = sorted(set(re.findall(r"\bcrate::(?!helpers\b)([A-Za-z_][A-Za-z0-9_]*)", code_of(new))))
    if own_items:
        print(
            f"  NOTE: it names `crate::{own_items[0]}`"
            + (f" (and {len(own_items) - 1} more)" if len(own_items) > 1 else "")
            + f". As a module the file's own items are `crate::{stem}::…` (or `super::…` from a nested module)."
        )
    if '"--exact"' in new and "current_exe" in new:
        print(
            "  NOTE: it re-executes its own binary with `--exact`. The test's name is now "
            f"`{stem}::<function>`: build it with `crate::helpers::self_exec::test_path(module_path!(), …)`."
        )
    if re.search(r"^#!\[(?!cfg|allow|warn|deny|doc)", new, re.M):
        print("  NOTE: it has a crate-level attribute other than cfg/allow, which a module cannot carry.")
    return True


# Directories that used to be targets of their own: old target name -> (group, filter).
FOLDED_DIRS = {
    "examples": ("cli", "examples::"),
    "e2e": ("cli", "e2e::"),
    "integration_toolcall": ("cli", "toolcall::"),
    "prompt": ("inprocess", "prompt::"),
}


def rewrite_workflows():
    """Turn `--test <file stem>` lists in the workflows into group targets with module filters."""
    home = {m: g for g in GROUPS for m in declared(g)}
    targets = cargo_targets()
    arg = re.compile(r"^(\s+)--test ([a-z0-9_]+)( \\)?$")
    ok = True
    for path in sorted((ROOT / ".github" / "workflows").glob("*.yml")):
        lines = path.read_text().split("\n")
        out, i, rewritten = [], 0, 0
        while i < len(lines):
            m = arg.match(lines[i])
            if not m or m.group(2) in targets or not out:
                out.append(lines[i])
                i += 1
                continue
            j, names = i, []
            while j < len(lines) and arg.match(lines[j]):
                names.append(arg.match(lines[j]).group(2))
                j += 1
            cargo_line = out[-1]
            tail = None
            if lines[j - 1].endswith("\\") and lines[j].strip().startswith("-- "):
                tail = lines[j].strip()[3:]
                j += 1
            if "cargo test" not in cargo_line or not cargo_line.rstrip().endswith("\\"):
                out.extend(lines[i:j])
                i = j
                continue
            indent = m.group(1)
            groups, filters, own, unknown = [], [], [], []
            for n in names:
                if n in FOLDED_DIRS:
                    g, f = FOLDED_DIRS[n]
                elif n in home:
                    g, f = home[n], f"{n}::"
                elif n in targets:
                    own.append(n)
                    continue
                else:
                    unknown.append(n)
                    continue
                if g not in groups:
                    groups.append(g)
                filters.append(f)
            if unknown:
                print(
                    f"{path.relative_to(ROOT)}:{i + 1}: `--test {unknown[0]}` is neither a target nor a file "
                    "a group declares; command left alone"
                )
                ok = False
                out.extend(lines[i:j])
                i = j
                continue
            groups.sort(key=GROUPS.index)
            if groups:
                out.append(indent + " ".join(f"--test {g}" for g in groups) + " -- \\")
                for k, f in enumerate(filters):
                    out.append(indent + f + ("" if k == len(filters) - 1 and not tail else " \\"))
                if tail:
                    out.append(indent + tail)
            else:
                out.pop()
            for n in own:
                out.append(cargo_line)
                out.append(indent + f"--test {n}" + (" \\" if tail else ""))
                if tail:
                    out.append(indent + "-- " + tail)
            rewritten += 1
            i = j
        if rewritten:
            path.write_text("\n".join(out))
            print(f"{path.relative_to(ROOT)}: rewrote {rewritten} command(s)")
        # Whatever still names a file, on a line of another shape, needs a person.
        for number, line in enumerate(out, 1):
            if line.lstrip().startswith("#"):
                continue
            for name in re.findall(r'--test ([a-z0-9_]+)(?![\w/.$"-])', line):
                if name not in targets:
                    where = f"write `--test {home[name]} -- {name}::`" if name in home else "no such target"
                    print(f"{path.relative_to(ROOT)}:{number}: `--test {name}` is not a test target ({where})")
                    ok = False
    return ok


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("files", nargs="*", type=pathlib.Path)
    parser.add_argument("--group", choices=GROUPS)
    parser.add_argument("--all", action="store_true", help="fold every tests/*.rs file no root declares")
    parser.add_argument(
        "--workflows", action="store_true", help="rewrite `--test <file>` lists under .github/workflows"
    )
    args = parser.parse_args()
    if args.workflows:
        sys.exit(0 if rewrite_workflows() else 1)
    files = [p.resolve() for p in args.files]
    if args.all:
        files += undeclared()
    if not files:
        left = undeclared()
        if left:
            print("declared by no test target:", " ".join(str(p.relative_to(ROOT)) for p in left))
            sys.exit(1)
        print("every tests/*.rs file is a target root or a module of one group")
        return
    ok = True
    for path in files:
        if path.parent != TESTS or path.suffix != ".rs":
            print(f"{path}: not a tests/*.rs file")
            ok = False
            continue
        ok = fold(path, args.group) and ok
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()

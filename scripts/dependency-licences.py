#!/usr/bin/env python3
"""Licences of the control plane's Rust dependencies.

The control plane (API, worker, edge, relay, cellcrypt, netguard, docker
proxy) is StarMail's own code and is meant to stay licensable on its own
terms. This check fails when any crate in its dependency graph:

  * is under a copyleft licence (GPL, AGPL, LGPL, SSPL, EUPL, ...) or an
    unknown one, unless a permissive alternative is offered (`MIT OR GPL`);
  * comes from the Stalwart tree (a path dependency into `stalwart/`).

MPL-2.0 is accepted: its copyleft is per file and applies only to changes
to those files.

With --notices FILE it also writes the third-party notices shipped in the
image: every dependency with its licence and the licence and notice files
from its package.

Usage: dependency-licences.py [--notices FILE] [workspace-root]
"""
import json
import os
import re
import subprocess
import sys
from pathlib import Path

PERMISSIVE = {
    "MIT", "MIT-0", "Apache-2.0", "Apache-2.0 WITH LLVM-exception", "BSD-2-Clause",
    "BSD-3-Clause", "ISC", "Zlib", "0BSD", "CC0-1.0", "Unicode-3.0", "Unicode-DFS-2016",
    "BSL-1.0", "OpenSSL", "Unlicense", "CDLA-Permissive-2.0", "MPL-2.0",
}
NOTICE_FILE = re.compile(r"^(LICEN[CS]E|COPYING|NOTICE|COPYRIGHT)([-_.].*)?$", re.IGNORECASE)


def tokens(expression):
    expression = expression.replace("/", " OR ")
    return re.findall(r"\(|\)|[A-Za-z0-9.+-]+(?: WITH [A-Za-z0-9.+-]+)?", expression)


def satisfiable(expression):
    """Whether an SPDX expression can be met with permissive licences only."""
    items = tokens(expression)
    position = 0

    def term():
        nonlocal position
        if position >= len(items):
            raise ValueError(expression)
        item = items[position]
        position += 1
        if item == "(":
            value = disjunction()
            if position >= len(items) or items[position] != ")":
                raise ValueError(expression)
            position += 1
            return value
        return item in PERMISSIVE

    def conjunction():
        nonlocal position
        value = term()
        while position < len(items) and items[position] == "AND":
            position += 1
            value = term() and value
        return value

    def disjunction():
        nonlocal position
        value = conjunction()
        while position < len(items) and items[position] == "OR":
            position += 1
            value = conjunction() or value
        return value

    result = disjunction()
    if position != len(items):
        raise ValueError(expression)
    return result


def cargo():
    home = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo"))
    candidate = home / "bin" / ("cargo.exe" if os.name == "nt" else "cargo")
    return str(candidate) if candidate.exists() else "cargo"


def main():
    args = sys.argv[1:]
    notices = None
    if args[:1] == ["--notices"]:
        notices, args = args[1], args[2:]
    root = Path(args[0] if args else Path(__file__).resolve().parent.parent)
    manifest = root / "control-plane" / "Cargo.toml"
    metadata = json.loads(subprocess.run(
        [cargo(), "metadata", "--format-version", "1", "--locked", "--manifest-path", str(manifest)],
        check=True, capture_output=True, text=True).stdout)
    members = set(metadata["workspace_members"])
    resolved = {node["id"] for node in metadata["resolve"]["nodes"]}
    shipped = reachable(metadata, members, {None})
    stalwart = (root / "stalwart").resolve()
    problems, packages = [], []
    for package in metadata["packages"]:
        if package["id"] in members or package["id"] not in resolved:
            continue
        name = f'{package["name"]} {package["version"]}'
        manifest_dir = Path(package["manifest_path"]).resolve().parent
        if package["source"] is None and stalwart in manifest_dir.parents:
            problems.append(f"{name}: a crate of the Stalwart tree")
            continue
        licence = package.get("license")
        if not licence:
            problems.append(f"{name}: no SPDX licence (licence file: {package.get('license_file')})")
            continue
        try:
            if not satisfiable(licence):
                problems.append(f"{name}: {licence}")
        except ValueError:
            problems.append(f"{name}: unreadable licence expression {licence!r}")
        packages.append((package, manifest_dir))
    if notices:
        write_notices(Path(notices), [item for item in packages if item[0]["id"] in shipped])
    if problems:
        print("dependencies not cleared for the control plane:")
        for problem in sorted(problems):
            print(f"  {problem}")
        return 1
    print(f"{len(packages)} dependencies, all under permissive licences")
    return 0


def reachable(metadata, roots, kinds):
    """Packages reached from `roots` through dependencies of these kinds
    (`None`: normal, the ones linked into the binaries)."""
    nodes = {node["id"]: node for node in metadata["resolve"]["nodes"]}
    seen, stack = set(), list(roots)
    while stack:
        current = stack.pop()
        for dep in nodes[current]["deps"]:
            if any(kind["kind"] in kinds for kind in dep["dep_kinds"]) and dep["pkg"] not in seen:
                seen.add(dep["pkg"])
                stack.append(dep["pkg"])
    return seen


def write_notices(path, packages):
    """Each crate with its licence and the licence and notice files of its
    package; identical texts are written once, at the end."""
    texts, crates = {}, []
    for package, directory in sorted(packages, key=lambda item: (item[0]["name"], item[0]["version"])):
        # By name, case-sensitively: Windows paths compare ignoring case, and
        # the notices must come out the same on every system (CI runs Linux).
        files = sorted(
            (p for p in directory.iterdir() if p.is_file() and NOTICE_FILE.match(p.name)),
            key=lambda p: p.name,
        )
        refs = []
        for file in files:
            text = file.read_text(encoding="utf-8", errors="replace").strip()
            number = texts.setdefault(text, len(texts) + 1)
            refs.append(f"{file.name} (text {number})")
        crates.append((package, refs))
    out = ["# Third-party software in the StarMail control plane", "",
           "The StarMail control-plane binaries link the following Rust crates,",
           "listed with their licence and the licence and notice files of their",
           "package. The texts follow the list.", ""]
    for package, refs in crates:
        line = f'- {package["name"]} {package["version"]}: {package.get("license")}'
        if package.get("repository"):
            line += f' <{package["repository"]}>'
        if refs:
            line += "; " + ", ".join(refs)
        out.append(line)
    out.append("")
    for text, number in sorted(texts.items(), key=lambda item: item[1]):
        out.extend([f"## Text {number}", "", "```text", text, "```", ""])
    path.write_text("\n".join(out) + "\n", encoding="utf-8")


if __name__ == "__main__":
    sys.exit(main())

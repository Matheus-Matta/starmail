#!/usr/bin/env python3
"""Rebrand the webmail's translations: StarMail, not Bulwark or Stalwart.

StarMail's webmail is a modified Bulwark (AGPL-3.0-only). Its screens name
the service the user is using, StarMail; credit and licences stay where the
AGPL puts them (bulwark/LICENSE, the modified files' notices, Settings >
About and the source offer). See LICENSE_BOUNDARY.md.

A string is rewritten only where "Bulwark" or "Stalwart" means the service
in front of the user. It is kept where it names something else that really
is Bulwark's or Stalwart's, so that the text stays true:

- Bulwark's licence, mobile app, push relay, telemetry and desktop app;
- plugin and server version requirements;
- the administration and setup screens, which talk about the real server.

Run it after every upstream sync of bulwark/:

    python scripts/rebrand-webmail.py           # rewrite in place
    python scripts/rebrand-webmail.py --check   # exit 1 if anything is left
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LOCALES = ROOT / "bulwark" / "locales"
FILES = ("common.json", "plain.json")

# Key paths (dotted) left as they are: each names a real Bulwark or
# Stalwart product, service or version, or is for administrators.
KEEP = (
    "admin.",
    "desktop",
    "files_sync_extra.",
    "ux_p3_settings.",
    "email_viewer.license_activation.",
    "login.mobile_handoff.",
    "login.error.server_too_old",
    "settings.security.link_device.",
    "settings.notifications.push.",
    "plugins.settings.install_needs_version",
    "setup.server.",
    "setup.security.telemetry",
    # The credit the AGPL keeps in front of the user: it must say Bulwark.
    "settings.advanced.about.based_on",
)

# Longest first: "Bulwark Webmail" must not become "StarMail Webmail Webmail".
REPLACEMENTS = (
    ("Bulwark Webmail", "StarMail Webmail"),
    ("Bulwark Mail", "StarMail"),
    ("Bulwark", "StarMail"),
    ("Stalwart", "StarMail"),
)


def kept(path: str) -> bool:
    return path.startswith(KEEP)


def rewrite(value: str) -> str:
    for old, new in REPLACEMENTS:
        value = value.replace(old, new)
    return value


def walk(node, path: list[str], changes: list[str]):
    """Rewrites `node` in place; records each changed key in `changes`."""
    if isinstance(node, dict):
        for key, value in node.items():
            here = path + [key]
            if isinstance(value, str):
                dotted = ".".join(here)
                if not kept(dotted):
                    new = rewrite(value)
                    if new != value:
                        node[key] = new
                        changes.append(dotted)
            else:
                walk(value, here, changes)
    elif isinstance(node, list):
        for item in node:
            walk(item, path, changes)


def same_layout(raw: str, data) -> str:
    """`data` laid out as the file had it: two-space JSON, each line keeping
    its own ending (some files mix CRLF and LF). Only string values change,
    so the lines correspond one to one."""
    old = raw.splitlines(keepends=True)
    new = json.dumps(data, ensure_ascii=False, indent=2).split("\n")
    if len(new) != len(old):
        raise SystemExit("unexpected layout: the file is not two-space JSON")
    out = []
    for line, original in zip(new, old):
        ending = original[len(original.rstrip("\r\n")) :]
        out.append(line + ending)
    return "".join(out)


def main() -> int:
    check = "--check" in sys.argv[1:]
    left = 0
    for locale in sorted(p for p in LOCALES.iterdir() if p.is_dir()):
        for name in FILES:
            file = locale / name
            if not file.exists():
                continue
            raw = file.read_bytes().decode("utf-8")
            data = json.loads(raw)
            changes: list[str] = []
            walk(data, [], changes)
            if not changes:
                continue
            left += len(changes)
            if check:
                for key in changes:
                    print(f"{file.relative_to(ROOT)}: {key}")
                continue
            file.write_bytes(same_layout(raw, data).encode("utf-8"))
            print(f"{file.relative_to(ROOT)}: {len(changes)} strings")
    if check and left:
        print(f"{left} strings still name Bulwark or Stalwart as the service")
        return 1
    if check:
        print("webmail translations: rebranded")
    return 0


if __name__ == "__main__":
    sys.exit(main())

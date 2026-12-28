"""Every alert links a runbook section that exists in INCIDENT_RESPONSE.md.

Usage: python scripts/check-runbooks.py   (from the repository root)
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
BASE = "https://github.com/Matheus-Matta/starmail/blob/main/INCIDENT_RESPONSE.md#"


def slug(heading: str) -> str:
    """GitHub's anchor for a Markdown heading."""
    text = heading.strip().lower()
    text = re.sub(r"[^\w\- ]", "", text)
    return text.replace(" ", "-")


def main() -> int:
    doc = (ROOT / "INCIDENT_RESPONSE.md").read_text(encoding="utf-8")
    anchors = {slug(m.group(1)) for m in re.finditer(r"^#{1,6} (.+)$", doc, re.M)}
    problems = []
    alerts = 0
    for rules in sorted((ROOT / "observability/prometheus/rules").glob("*.yml")):
        text = rules.read_text(encoding="utf-8")
        for block in re.split(r"\n\s*- (?=alert:|record:)", text)[1:]:
            name = re.match(r"(alert|record): (\S+)", block)
            if not name or name.group(1) != "alert":
                continue
            alerts += 1
            alert = name.group(2)
            url = re.search(r"runbook_url: (\S+)", block)
            if not url:
                problems.append(f"{rules.name}: {alert} has no runbook_url")
            elif not url.group(1).startswith(BASE):
                problems.append(f"{rules.name}: {alert} runbook_url is not in INCIDENT_RESPONSE.md")
            elif url.group(1)[len(BASE):] not in anchors:
                problems.append(f"{rules.name}: {alert} links #{url.group(1)[len(BASE):]}, which has no section")
    for link in re.findall(r"\]\(#([^)]+)\)", doc):
        if link not in anchors:
            problems.append(f"INCIDENT_RESPONSE.md links #{link}, which has no section")
    for problem in problems:
        print(problem)
    print(f"{alerts} alerts checked, {len(problems)} problems")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())

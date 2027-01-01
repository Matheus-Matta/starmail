#!/usr/bin/env python3
"""Every image StarMail deploys is pinned, and the pins agree.

* Every `image:` in the Compose files (base, HA overlay, extra cell host, production overlay) names a fixed tag or digest, never
  `latest` or no tag at all.
* The default cell image is the Stalwart version in the tree: the tag in
  Compose, the control plane's built-in default and `stalwart/crates/main`
  all say the same version.
* Bulwark's `VERSION` file matches its `package.json`.

Run from the repository root: `python scripts/check-pins.py`.
"""
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
problems = []


def pinned(image):
    name = image.rsplit("/", 1)[-1]
    return ("@" in image or ":" in name) and not image.endswith(":latest")


compose = (ROOT / "compose.control-plane.yml").read_text(encoding="utf-8")
images = []
for name in (
    "compose.control-plane.yml",
    "compose.ha.yml",
    "compose.cell-host.yml",
    "compose.production.yml",
):
    text = (ROOT / name).read_text(encoding="utf-8")
    found = re.findall(r"^\s*image:\s*(\S+)\s*$", text, re.MULTILINE)
    # Defaults of `${VAR:-image}` references count too.
    found += re.findall(r"\$\{[A-Z_]+_IMAGE:-([^}]+)\}", text)
    for image in found:
        if not pinned(image):
            problems.append(f"{name}: {image} is not pinned to a tag or digest")
    images += found

stalwart = re.search(
    r'^version\s*=\s*"([^"]+)"',
    (ROOT / "stalwart/crates/main/Cargo.toml").read_text(encoding="utf-8"),
    re.MULTILINE,
)
stalwart = stalwart.group(1) if stalwart else None
cell_defaults = set(re.findall(r"starmail/stalwart-oss:([\w.\-]+)", compose))
config = (ROOT / "control-plane/src/config.rs").read_text(encoding="utf-8")
built_in = re.search(r'"STARMAIL_DOCKER_IMAGE",\s*"starmail/stalwart-oss:([\w.\-]+)"', config)
if built_in:
    cell_defaults.add(built_in.group(1))
else:
    problems.append("control-plane/src/config.rs: no built-in STARMAIL_DOCKER_IMAGE default found")
if cell_defaults != {stalwart}:
    problems.append(
        f"cell image tags {sorted(cell_defaults)} do not all match Stalwart {stalwart} "
        "(stalwart/crates/main/Cargo.toml)"
    )

version_file = (ROOT / "bulwark/VERSION").read_text(encoding="utf-8").strip()
package = json.loads((ROOT / "bulwark/package.json").read_text(encoding="utf-8"))["version"]
if version_file != package:
    problems.append(f"bulwark/VERSION {version_file} does not match bulwark/package.json {package}")

for problem in problems:
    print(problem)
print(f"{len(images)} images, Stalwart {stalwart}, Bulwark {version_file}: {len(problems)} problems")
sys.exit(1 if problems else 0)

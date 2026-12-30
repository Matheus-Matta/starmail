#!/usr/bin/env bash
# The corresponding source of StarMail's AGPL components, for the offer
# AGPL section 13 requires (STARMAIL_SOURCE_URL, GET /source, the webmail's
# SOURCE_CODE_URL).
#
# Writes, for the committed state of this workspace:
#   stalwart-<version>-starmail-<commit>.tar.gz  the community build of
#       Stalwart as the cell image is built from it (stalwart/, with its
#       Dockerfile and licences);
#   bulwark-<version>-starmail-<commit>.tar.gz   Bulwark with StarMail's
#       changes (bulwark/, with its Dockerfile and licence);
#   SOURCES.md                                   what each archive is, how
#       it is built, and its SHA-256.
#
# Publish the three files where STARMAIL_SOURCE_URL points, for as long as
# the matching images run. Only committed files are archived: commit first
# (the script refuses to run with uncommitted changes under stalwart/ or
# bulwark/). The control plane is not included: it is StarMail's own code.
#
# Usage: scripts/source-bundle.sh <output-directory> [workspace-root]

set -euo pipefail

OUT="${1:?usage: source-bundle.sh <output-directory> [workspace-root]}"
ROOT="${2:-$(cd "$(dirname "$0")/.." && pwd)}"
cd "$ROOT"

if [ -n "$(git status --porcelain -- stalwart bulwark)" ]; then
    echo "uncommitted changes under stalwart/ or bulwark/: commit them first" >&2
    exit 1
fi

commit=$(git rev-parse --short=12 HEAD)
stalwart_version=$(sed -nE 's/^version[[:space:]]*=[[:space:]]*"([^"]+)".*/\1/p' stalwart/crates/main/Cargo.toml | head -1)
bulwark_version=$(sed -nE 's/^[[:space:]]*"version":[[:space:]]*"([^"]+)".*/\1/p' bulwark/package.json | head -1)
mkdir -p "$OUT"

stalwart_archive="stalwart-${stalwart_version}-starmail-${commit}.tar.gz"
bulwark_archive="bulwark-${bulwark_version}-starmail-${commit}.tar.gz"
git archive --format=tar.gz --prefix="stalwart-${stalwart_version}-starmail/" \
    -o "$OUT/$stalwart_archive" HEAD -- stalwart LICENSE_BOUNDARY.md
git archive --format=tar.gz --prefix="bulwark-${bulwark_version}-starmail/" \
    -o "$OUT/$bulwark_archive" HEAD -- bulwark

sha() { sha256sum "$1" | cut -d' ' -f1; }

cat > "$OUT/SOURCES.md" <<EOF
# Corresponding source of StarMail's AGPL components

StarMail commit \`$commit\`. Both components are licensed under the GNU
Affero General Public License, version 3 (AGPL-3.0-only); each archive
holds its licence.

## Stalwart Mail Server $stalwart_version (community build)

The mail server of every tenant cell. Built from the upstream
\`v$stalwart_version\` release after the upstream
\`resources/scripts/ossify.py crates\` step, which removes the code under
the Stalwart Enterprise licence, and with the \`enterprise\` Cargo feature
removed from the default features (see \`LICENSE_BOUNDARY.md\`).

- Archive: \`$stalwart_archive\`
- SHA-256: \`$(sha "$OUT/$stalwart_archive")\`
- Build the cell image (\`starmail/stalwart-oss:$stalwart_version\`):
  \`docker build -t starmail/stalwart-oss:$stalwart_version stalwart-${stalwart_version}-starmail/stalwart\`

## Bulwark Webmail $bulwark_version (with StarMail's changes)

The webmail and the StarMail administration screens.

- Archive: \`$bulwark_archive\`
- SHA-256: \`$(sha "$OUT/$bulwark_archive")\`
- Build: \`docker build bulwark-${bulwark_version}-starmail/bulwark\`
EOF

echo "wrote $OUT/$stalwart_archive, $OUT/$bulwark_archive and $OUT/SOURCES.md"

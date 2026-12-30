#!/usr/bin/env bash
# StarMail licence gate (Phase 0).
#
# Fails when SEL-only material could enter the StarMail build context:
#   1. a Stalwart Rust file licensed only under LicenseRef-SEL;
#   2. proprietary code that the upstream ossify.py tool would still remove;
#   3. the `enterprise` Cargo feature enabled by default or by a build file;
#   4. a StarMail-owned component depending on Stalwart's enterprise code;
#   5. a control-plane dependency under a copyleft or unknown licence, or
#      third-party notices that no longer match its dependencies.
#
# Usage: scripts/license-gate.sh [workspace-root]
# Exit status: 0 when every check passes, 1 otherwise.

set -uo pipefail

ROOT="${1:-$(cd "$(dirname "$0")/.." && pwd)}"
STALWART="$ROOT/stalwart"
# Pick a working interpreter (on Windows `python3` may be a Store stub).
PYTHON="${PYTHON:-}"
if [ -z "$PYTHON" ]; then
    for candidate in python3 python; do
        if "$candidate" -c 'import sys' >/dev/null 2>&1; then
            PYTHON="$candidate"
            break
        fi
    done
fi
failures=0

pass() { printf '[pass] %s\n' "$1"; }
fail() { printf '[FAIL] %s\n' "$1"; failures=$((failures + 1)); }

if [ ! -d "$STALWART/crates" ]; then
    fail "Stalwart checkout not found at $STALWART"
    exit 1
fi

# 1. SPDX headers: SEL-only files are forbidden. Dual-licensed
#    "AGPL-3.0-only OR LicenseRef-SEL" files are used under the AGPL.
sel_only=$(grep -rlE --include='*.rs' \
    'SPDX-License-Identifier:[[:space:]]*LicenseRef-SEL[[:space:]]*$' \
    "$STALWART/crates" 2>/dev/null || true)
if [ -n "$sel_only" ]; then
    fail "SEL-only source files present:"
    printf '       %s\n' $sel_only
else
    pass "no SEL-only Rust sources under stalwart/crates"
fi

# Any other licence identifier that is not AGPL-compatible needs review.
unknown=$(grep -rhoE --include='*.rs' 'SPDX-License-Identifier:[^*]*' "$STALWART/crates" \
    | sed -E 's/SPDX-License-Identifier:[[:space:]]*//; s/[[:space:]]+$//' \
    | sort -u \
    | grep -vxE 'AGPL-3.0-only|AGPL-3.0-only OR LicenseRef-SEL|Apache-2.0 OR MIT|MIT|Unlicense OR MIT' \
    || true)
if [ -n "$unknown" ]; then
    fail "unreviewed SPDX identifiers: $(echo "$unknown" | tr '\n' ';')"
else
    pass "all SPDX identifiers are on the reviewed allow-list"
fi

# 2. The upstream OSS extraction must be a no-op on the checkout.
if [ -n "$PYTHON" ] && [ -f "$STALWART/resources/scripts/ossify.py" ]; then
    summary=$(cd "$STALWART" && "$PYTHON" resources/scripts/ossify.py --dry-run crates 2>&1)
    if echo "$summary" | grep -q '^- 0 files would be completely removed' \
        && echo "$summary" | grep -q '^- 0 crate roots would be emptied' \
        && echo "$summary" | grep -q '^- 0 proprietary snippets would be removed'; then
        pass "ossify.py --dry-run reports nothing left to remove"
    else
        fail "ossify.py would still remove proprietary code:"
        echo "$summary" | tail -6 | sed 's/^/       /'
    fi
else
    fail "python or resources/scripts/ossify.py unavailable; cannot verify extraction"
fi

# 3a. `enterprise` must not be a default feature of the server binary.
default_line=$(grep -E '^[[:space:]]*default[[:space:]]*=' "$STALWART/crates/main/Cargo.toml" || true)
if echo "$default_line" | grep -q 'enterprise'; then
    fail "crates/main/Cargo.toml enables enterprise by default: $default_line"
else
    pass "enterprise is not a default feature"
fi

# 3b. No build file in the StarMail build context may request it.
build_files=$(find "$ROOT" \
    \( -path '*/node_modules' -o -path '*/target' -o -path '*/.git' -o -path "$STALWART/.github" \) -prune -o \
    -type f \( -name 'Dockerfile*' -o -name '*.yml' -o -name '*.yaml' -o -name '*.hcl' -o -name '*.sh' -o -name '*.ps1' \) \
    -print 2>/dev/null | grep -v 'scripts/license-gate' || true)
offenders=""
for file in $build_files; do
    if grep -nE -- '--features[^#]*enterprise|features[[:space:]]*=[^#]*"enterprise"|--all-features' "$file" >/dev/null 2>&1; then
        offenders="$offenders $file"
    fi
done
if [ -n "$offenders" ]; then
    fail "build files enable enterprise or --all-features:"
    printf '       %s\n' $offenders
else
    pass "no build file enables the enterprise feature"
fi

# 4. StarMail-owned code must not link Stalwart crates (it talks to cells
#    over their supported HTTP/JMAP API only).
if [ -f "$ROOT/control-plane/Cargo.toml" ]; then
    if grep -nE '^(common|directory|jmap|registry|store|smtp|http)[[:space:]]*=' \
        "$ROOT/control-plane/Cargo.toml" >/dev/null; then
        fail "control-plane depends on Stalwart crates directly"
    else
        pass "control-plane does not link Stalwart crates"
    fi
fi

# 5. The control plane's own dependencies: permissive licences only, so it
#    stays licensable on StarMail's terms; and the notices shipped in its
#    image list exactly them.
if [ -f "$ROOT/control-plane/Cargo.toml" ] && [ -n "$PYTHON" ]; then
    notices=$(mktemp)
    if report=$("$PYTHON" "$ROOT/scripts/dependency-licences.py" --notices "$notices" "$ROOT" 2>&1); then
        pass "$report"
    else
        fail "control-plane dependency licences:"
        echo "$report" | sed 's/^/       /'
    fi
    if [ -s "$notices" ] && diff -q --strip-trailing-cr "$notices" "$ROOT/control-plane/THIRD_PARTY_NOTICES.md" >/dev/null 2>&1; then
        pass "control-plane/THIRD_PARTY_NOTICES.md is current"
    else
        fail "control-plane/THIRD_PARTY_NOTICES.md is stale: run scripts/dependency-licences.py --notices control-plane/THIRD_PARTY_NOTICES.md"
    fi
    rm -f "$notices"
fi

if [ "$failures" -gt 0 ]; then
    printf '\nLicence gate failed with %d problem(s).\n' "$failures"
    exit 1
fi
printf '\nLicence gate passed.\n'

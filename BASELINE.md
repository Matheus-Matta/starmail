# Baseline validation — 2026-12-22

## Revisions

- Bulwark: `3a51c4425d43f090176b9d6146b0c3928f8242f8`
  (`1.24.0-189-g3a51c4425`).
- Stalwart: `afc56f6ed00d7cf58a03fff6d44afeff26f24ce4`
  (`v1.3.2`).

## Environment

`scripts/check-env.ps1` passes with Git 2.55.0, Docker 29.6.2, Compose
5.3.1, Node 24.18.0, npm 11.16.0, Rust/Cargo 1.100.1 and Python 3.12.10.

`npm ci` installed 455 packages and reported zero known vulnerabilities. npm
also reported four dependency install scripts awaiting explicit approval;
none was approved automatically during setup.

## Stalwart OSS baseline

- `ossify.py --dry-run` after preparation reports zero remaining files or
  snippets to remove.
- `cargo check -p stalwart --no-default-features --features sqlite` passes.
- There is one non-blocking unused-import warning in
  `crates/common/src/network/listen.rs`, resulting from the OSS removal.

## Bulwark baseline

- `npm run typecheck` passes with `NODE_OPTIONS=--max-old-space-size=8192`.
  The default 4 GB heap runs out of memory on this machine.
- `npm run lint` passes with zero errors and 22 existing warnings.
- The full Vitest run completed 36,280 tests: 36,258 passed, 18 skipped and 4
  failed when run with the 8 GB heap override.
- A targeted rerun without the heap override made the health-threshold test
  pass. Three reproducible baseline failures remain on Windows:
  - stale `plugin-storage` logout snapshot;
  - service-worker Blob text representation mismatch;
  - POSIX file-mode assertion (`0644`) on Windows.

These failures predate StarMail feature work: the Bulwark source tree has no
tracked modifications. CI should run the canonical suite on Linux; Windows
developer checks should either account for platform-specific expectations or
document these three baseline exceptions.

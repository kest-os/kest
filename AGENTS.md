# Working on Kest

Read [PRINCIPLES.md](PRINCIPLES.md) and [README.md](README.md) first.

## Layout & Tooling

- `./kest` dispatches to `tools/kest/` (Python + QEMU on the Linux host).
- Only the disposable FreeBSD builder VM executes `tools/kest/build.sh`.
- OS build config lives in `tools/kest/src.conf` (external compiler, minimal
  userland) and `sys/amd64/conf/KEST` (`INVARIANTS`, `WITNESS`, `NO_MODULES=yes`).
- Kest is an independent OS bootstrapped from FreeBSD 15.2 (`188a89823921`).
  Do not preserve legacy FreeBSD compatibility, unused architectures, or dead
  subsystems just to keep upstream diffs narrow.

## Workflow

- Start with the smallest check that distinguishes broken from fixed.
- Run `./kest check` after any change to `./kest` or `tools/kest/`.
- `./kest try <dir>` builds and tests one standalone userland directory on the
  release VM (other libraries and kernel still come from the release).
- `./kest build` builds and boot-verifies the full OS; `./kest build kernel`
  rebuilds and boot-verifies only the kernel.
- `./kest test` and `./kest exec` run against the last verified image in
  `.cache/kest/system.raw`. Rebuild after edits before testing, and report
  exactly what ran and what was skipped.

## Review Rules

- Flag any path that can false-pass (stale disk, unmatched test, skipped install,
  swallowed exit status, or unclean guest shutdown).
- Flag any path where a failed build can overwrite `.cache/kest/system.raw`.
- Flag any VM tooling that writes to host devices or shared reference images.
- Flag unnecessary complexity, legacy bloat, or outdated documentation.

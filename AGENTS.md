# Working on Kest

Read [PRINCIPLES.md](PRINCIPLES.md) and [README.md](README.md) first (command
syntax lives in `README.md`).

## Tree & Config Map

- `./kest` dispatches to `tools/kest/` (host Python + QEMU/KVM on Linux).
- `tools/kest/build.sh` runs only inside the disposable FreeBSD builder VM.
- `tools/kest/src.conf` controls userland build options (external compiler,
  minimal `amd64` userland).
- `sys/amd64/conf/KEST` is the sole kernel config (`NO_MODULES=yes`, `DEBUG=-g`,
  `INVARIANTS`, `WITNESS`, `KDB`, `KDB_TRACE`, `KDB_UNATTENDED`, `DDB`,
  `VIMAGE`).
- Guest boot and runtime config (`/etc/fstab`, `/etc/rc.conf`,
  `/boot/loader.conf`, `/etc/motd.template`) is generated inline by
  `tools/kest/build.sh`, not maintained as static files in `etc/`.
- See [sys/README.md](sys/README.md) for active kernel subsystems and
  [tests/README](tests/README) for Kyua test layout and metadata rules.
- `releng/15.2` (`188a89823921`) stays in Git history as a read-only baseline
  reference. Do not keep dead architectures, drivers, or unused compatibility
  layers just to preserve small diffs against upstream FreeBSD.

## Verification Rules

Choose the smallest loop that actually proves your change:

- **Tooling, Makefiles, `src.conf`, `KEST`, or pruning edits:** run
  `./kest check` (must pass with 0 skips on a full checkout).
- **Standalone userland directory edit:** `./kest try <dir> [filter ...]`
  (uses `tools/kest/src.conf`, but shared libraries and kernel still come from
  the release VM).
- **Kernel edit:** `./kest build kernel && ./kest test <relevant-filter>`.
- **Cross-cutting, library, `etc/`/`rc.d/`, or build-system edit:**
  `./kest build && ./kest test <relevant-filter>` (run `./kest test --all`
  before large structural merges).
- `./kest test` and `./kest exec` always run against `.cache/kest/system.raw`.
  Rebuild after edits before testing.
- For oracle, test-harness, or verification fixes, run a negative control first
  to prove the failure mode is caught before trusting a green run.
- Always report the exact commands run and exact `passed / xfail / skipped /
  failed / broken` counts; never present skipped tests as passing coverage.

## Review Checklist

- Flag any path that can false-pass (stale disk, unverified running
  `kern.build_id`, zero executed tests, skipped install, swallowed exit status,
  hung panic/DDB prompt, silently skipped checks, or unclean guest shutdown).
- Flag any path where a failed build can overwrite `.cache/kest/system.raw` or
  advance `.stamp` files before publishing the disk.
- Flag any VM tooling that writes to host devices or shared reference images.
- Flag unnecessary complexity, dead seams, or documentation that contradicts
  the repository.

# Kest

Kest is a modern `amd64` operating system engineered for maximum agentic
development velocity. Bootstrapped from FreeBSD 15.2-RELEASE (`188a89823921`),
it prunes down from a working system rather than rebuilding decades of
fundamentals from scratch—iterating rapidly toward a clean, minimal,
high-performance OS.

Read [PRINCIPLES.md](PRINCIPLES.md) and [AGENTS.md](AGENTS.md) before making
changes. See [sys/README.md](sys/README.md) for the kernel map and
[tests/README](tests/README) for the test layout.

## Requirements

An `amd64` Linux host with `/dev/kvm`, Git, GNU tar, Python 3.11+, `pexpect`,
QEMU, and `x86_64` OVMF firmware (`curl`, `xz`, `sha256sum` for the initial
reference VM download):

```sh
sudo apt-get install curl git ovmf python3-pexpect qemu-system-x86 xz-utils
```

If OVMF lives outside `/usr/share/edk2/x64/OVMF.4m.fd` or
`/usr/share/ovmf/OVMF.fd`, set `OVMF=/absolute/path/to/OVMF.fd`.

## Commands

```sh
./kest check                              # Run offline tooling and OS tree coherence checks (~3s)
./kest try <dir> [filter ...]             # Build and test one userland dir on the release VM
./kest build                              # Build, install, and boot-verify the full OS
./kest build kernel                       # Rebuild, install, and boot-verify only the kernel
./kest test [--list] [--all | filter ...] # Run or list Kyua tests on the last verified system
./kest exec <cmd> [arg ...]               # Run a command on a disposable copy of the verified system
./kest run [disk.raw]                     # Boot the reference VM or a built disk interactively
```

- **Default smoke vs. full suite:** Bare `./kest test` runs the fast smoke
  selection (`bin/cat` and `sys/kern/pipe/pipe_kqueue_test`). Pass Kyua filters
  (e.g., `./kest test sys/kern/pipe`) to target a subset, `--all` to run the
  entire shipped suite, or `--list` to inspect matching cases.
- **Verification contract:**
  - Every build checks that the newly built kernel matches the installed
    `/boot/kernel/kernel`, boots the new disk, and verifies both the running
    kernel's `sysctl -n kern.build_id` and `/boot/kernel/kernel` SHA-256 before
    atomically replacing `.cache/kest/system.raw`.
  - Every `./kest test` and `./kest try` reads exact `passed / xfail / skipped /
    failed / broken` counts from Kyua's SQLite database and fails if zero cases
    executed.
  - Automated VM runs fast-fail on kernel panics (`KDB_UNATTENDED`) and DDB
    prompts rather than hanging; interactive `./kest run` retains `DDB` (enable
    break-on-panic with `sysctl debug.debugger_on_panic=1`).
- **Cache & knobs:** Set `JOBS=N` to override builder CPU/RAM budget (default
  scales to host resources, max 16). Logs live in `.cache/kest/` (`build.log`,
  `test.log`, `exec.log`, `try.log`). Remove `.cache/kest/work.raw` while no
  build is running for a clean rebuild.

## Parallel Worktrees

Use separate Git worktrees for parallel work or parallel agents. Each worktree
keeps its own `.cache/kest/` build state while sharing the read-only reference
VM under `${XDG_CACHE_HOME:-$HOME/.cache}/kest/`:

```sh
git worktree add -b my-change ../my-change main
```

## Sparse Tooling Checkout

For tooling-only work without fetching the OS source tree:

```sh
git clone --filter=blob:none --depth 1 --sparse https://github.com/kest-os/kest.git
cd kest && git sparse-checkout set tools/kest && ./kest check
```

In a sparse checkout, `./kest check` runs host tooling tests and explicitly
skips OS-tree coherence checks. Run `git sparse-checkout disable` before
building the OS or running full coherence checks.

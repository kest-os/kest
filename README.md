# Kest

Kest is a modern operating system engineered for maximum agentic development
velocity. We bootstrapped from FreeBSD 15.2-RELEASE (`188a89823921`) so we can
prune down from a working system rather than rebuild decades of fundamentals
from scratch—and transform it rapidly into a clean, minimal, high-performance OS.

Read [PRINCIPLES.md](PRINCIPLES.md) and [AGENTS.md](AGENTS.md) before making changes.

## Requirements

An `amd64` Linux host with `/dev/kvm`, Git, GNU tar, Python 3.11+, `pexpect`,
QEMU, and x86_64 OVMF firmware (`curl`, `xz`, `sha256sum` for first download):

```sh
sudo apt-get install curl git ovmf python3-pexpect qemu-system-x86 xz-utils
```

If OVMF lives outside `/usr/share/edk2/x64/OVMF.4m.fd` or `/usr/share/ovmf/OVMF.fd`,
set `OVMF=/absolute/path/to/OVMF.fd`.

## Commands

```sh
./kest check                      # Run offline host checks for the tooling (~2s)
./kest try bin/cat                # Build and test one userland dir on the release VM
./kest build                      # Build, install, and boot-verify the full OS
./kest build kernel               # Rebuild and boot-verify only the kernel
./kest test [filter ...]          # Run Kyua tests on the last verified system
./kest exec <cmd> [arg ...]       # Run a command on a disposable copy of the verified system
./kest run [disk.raw]             # Boot the reference VM or a built disk interactively
```

- Set `JOBS=N` to override builder CPU/RAM budget (default scales to host resources, max 16).
- Every build boots the resulting disk and verifies the running kernel SHA-256
  before atomically replacing `.cache/kest/system.raw`.
- Logs live in `.cache/kest/` (`build.log`, `test.log`, `exec.log`, `try.log`).
- For a clean rebuild, remove `.cache/kest/work.raw` while no build is running.

## Parallel Worktrees

Use separate worktrees for parallel work or parallel agents. Each worktree
keeps its own `.cache/kest/` build state while sharing only the read-only
reference VM under `${XDG_CACHE_HOME:-$HOME/.cache}/kest/`:

```sh
git worktree add -b my-change ../my-change main
```

## Sparse Tooling Checkout

For tooling-only work without fetching the OS source tree:

```sh
git clone --filter=blob:none --depth 1 --sparse https://github.com/kest-os/kest.git
cd kest && git sparse-checkout set tools/kest && ./kest check
```

Run `git sparse-checkout disable` before building the OS.

# Contributing to Kest

[README.md](README.md) defines what Kest is, [ARCHITECTURE.md](ARCHITECTURE.md) defines
its system design, and [GitHub Milestones](https://github.com/kest-os/kest/milestones) track planned releases. Core
architectural changes or milestone reordering require an explicit decision issue
(`needs-decision`). Everything within those boundaries is open to simplify, improve, and
ship, keeping documentation accurate alongside the code.

---

## Engineering Principles

1. **Question requirements, then delete before adding.** Remove dead code, unshipped
   abstractions, external patch-stacks, and stale docs in the same change.
2. **One of everything.** One supervisor (PID 1), one typed state store (`kest-state`), one
   unified CLI (`kest`), one declarative package lockfile (`packages/core.json`), one
   build/verification CLI (`./kest`). Any replacement deletes what it replaces in the same change.
3. **Own the spine; pin commodities cleanly.** Kest Core stays small, auditable, and
   zero-dependency in Rust (`<=25` direct / `<=120` transitive third-party crate caps,
   currently `0/0`). Upstream Linux userland and desktop components (such as Niri/Mesa) are pinned declaratively
   with SHA-256 + GPG verification and replaced only when a Kest implementation beats them.
4. **Respect the PAL boundary (`kest-pal`).** Only `crates/kest-pal` may call Linux
   syscalls, `ioctl`s, `libc`/`rustix`/`nix`, `/proc`, `/sys`, or contain audited `unsafe`.
5. **Verify at every tier.** A change is complete only when it passes `check` -> `sim` ->
   `test` / `core test` / `image` -> `bench` (when performance-sensitive). Zero silent skips,
   zero swallowed errors, zero flaky retries.
6. **Measure every claim.** Speed, memory, and footprint numbers must cite the exact command,
   git revision, and measured outputs.
7. **Keep `main` green and legible.** High-quality code, short 1-page crate contracts, and
   sub-second checks make both human and agentic engineering dramatically faster.

---

## Coding Standards

- **Strict low-dependency Rust:** `#![deny(warnings)]`, `clippy::all = deny`, and
  `[lints] workspace = true` on every workspace crate.
- **Audited `unsafe`:** Strictly confined to `crates/kest-pal/src/**` (enforced by
  `tools/kest/budgets.toml`), with adjacent `// SAFETY:` proofs on every occurrence.
- **Direct, simple designs:** Explicit state machines, flat data structures, exhaustive
  `match`, zero async runtime bloat (`tokio`, `async-std`, `smol`, `dbus`, `systemd`, GTK/Qt
  remain banned in Core Rust crates).
- **No runtime shell glue inside `crates/`:** System logic belongs in Rust in its owning crate.
- **Host tooling:** `tools/kest/` and `kernel/` use zero-dependency Python 3.11+ standard library.

---

## Workflow & Verification

See [docs/VERIFICATION.md](docs/VERIFICATION.md) for details.

```sh
./kest status                  # Live scorecard: release gates, queue, workspace metrics
./kest check                   # Tier 0 (<1s): compile, clippy, dep caps, PAL seam, unsafe, LOC
./kest check --self-test       # Host CLI & packaging unit test suite
SEED=42 ./kest sim             # Tier 1 (<5s): deterministic simulation & power-cut/crash fuzzing
./kest test [filter]           # Tier 2 (<15s): KVM boot, durability, A/B rollback & escape tests
./kest look [scene]            # Tier 2: visual & audio scene verification under KVM
./kest core build|run|test|release  # Reproducible Core 0.1 bundle, KVM release test & tarballs
./kest run                     # Shortcut to launch Kest Core 0.1 interactively in KVM
./kest image --verify-uefi --verify-install  # Bootable UEFI GPT A/B disk image & OVMF install proof
./kest bench [suite]           # Tier 3: head-to-head benchmarks vs pinned Ubuntu 24.04 VM
./kest profile [target]        # Machine-readable boot stage timeline
./kest land                    # Rebase, verify, open/update PR, submit to merge queue
```

### Review Policy

Independent fresh-context review is required before landing changes touching:
- boot / kernel / A-B updates (`kernel/`, `kest-init`, `kest-store`, `kest-installer`)
- persistent `/data` durability (`kest-state`, `kest-store`)
- capability sandboxing (`kest-cap`)
- the PAL boundary (`kest-pal`)
- packaging & verification tooling (`packages/`, `tools/kest/`)

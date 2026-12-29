# Contributing to Kest

[README.md](README.md) defines what Kest is, [ARCHITECTURE.md](ARCHITECTURE.md) defines
its system design, and [ROADMAP.md](ROADMAP.md) sets the milestone order. Core
architectural changes or roadmap reordering require an explicit decision issue
(`needs-decision`). Everything within those boundaries is open to simplify, improve, and
ship, keeping documentation accurate alongside the code.

---

## Engineering Principles

1. **Delete before adding.** Question requirements before writing code. Remove dead code,
   unnecessary indirection, stale docs, and flawed abstractions in the same change.
2. **One of everything.** One supervisor (PID 1), one typed state store, one IPC protocol,
   one GPU compositor and shell, one build/test CLI (`./kest`). Any replacement must
   delete what it replaces in the same change.
3. **Keep the codebase small and auditable.** Every crate has a 1-page `CONTRACT.md`
   defining its responsibility, invariants, non-goals, and LOC budget. Framework sprawl
   (`tokio`, GTK, Qt, D-Bus, systemd, Sway, Waybar, GNU userland) is excluded from Kest
   core, and workspace dependency counts are capped by `./kest check`.
4. **Respect the PAL boundary (`kest-pal`).** Only `crates/kest-pal` may call Linux
   syscalls, `ioctl`s, `libc`/`rustix`/`nix`, or access `/proc` and `/sys`. Every other
   crate depends solely on `kest-pal` traits.
5. **Verify at every tier.** A change is complete only when it compiles cleanly and passes
   all relevant checks (`check` → `sim` → `test`/`look` → `bench`). When adding or editing
   a check, verify that it fails on a planted violation first. Zero silent skips, zero
   swallowed errors, zero stale builds.
6. **Measure performance claims.** Any claim about speed, memory, or size must cite the
   exact command, git revision, and before/after numbers (including against the pinned
   Linux baseline when applicable).
7. **Keep `main` green.** Clean rewrites of a crate are welcome; broken or flaky changes
   never land. If `main` breaks, revert first, then investigate.

---

## Coding Standards

- **Strict low-dependency Rust:** The workspace enforces `#![deny(warnings)]`,
  `clippy::all = deny`, and `[lints] workspace = true` on all member crates.
- **Audited `unsafe`:** Zero `unsafe` outside modules explicitly allowlisted in
  `tools/kest/budgets.toml` (`kest-pal`, GPU/Wayland FFI shims, `kest-term`/shm
  primitives), and every `unsafe` occurrence must have an adjacent `// SAFETY:` proof
  comment.
- **Direct, simple designs:** Prefer explicit state machines, direct `io_uring`/epoll
  loops, flat data structures, and exhaustive `match` over async runtime bloat,
  trait-object indirection, or proc-macro magic.
- **No runtime shell glue:** System logic running inside Kest must be written in Rust in
  the owning crate, not shell scripts.
- **Host tooling:** Build and verification scripts under `tools/kest/` and `kernel/` use
  zero-dependency Python 3.11+ standard library so the tooling stays small and portable.

---

## Workflow & Verification

See [docs/VERIFICATION.md](docs/VERIFICATION.md) for details.

```sh
./kest status            # Live scorecard: phase progress, queue, metrics
./kest work [next|claim] # Inspect or claim unblocked issues in the active phase
./kest check             # Tier 0 (<2s): compile, clippy, dep caps, PAL seam, LOC budgets
./kest sim               # Tier 1 (<5s): host deterministic simulation & property tests
./kest test [filter]     # Tier 2 (<15s): KVM integration, sandbox, & durability tests
./kest look [scene]      # Tier 2: visual & audio scene verification under KVM
./kest bench [suite]     # Tier 3: head-to-head benchmarks vs pinned Ubuntu 24.04 VM
./kest profile [target]  # Machine-readable boot timelines, frame timings, flamegraphs
./kest run               # Boot Kest interactively in a desktop window
./kest land              # Rebase, verify, open/update PR, submit to merge queue
```

### Parallel Collaboration Rules

- **Work on the lowest unfinished phase** in [ROADMAP.md](ROADMAP.md) (or fix any
  `p0-broken` issue first).
- **One active issue per crate/area:** Claim with `./kest work claim <id>` before editing.
  Every PR closes its issue via `Closes #<id>`.
- **Contract first for new crates:** The first change for any new crate defines its
  1-page `CONTRACT.md`, public types, and Tier 1 simulation tests before implementation.
- **One branch, one clear responsibility:** Avoid global conflict files (no repo-wide
  checklists or ledgers). Each crate owns its own contract, tests, scenes, and benchmarks.
- **Flaky tests are P0 bugs:** Never retry a flaky test to pass CI — fix the underlying
  race or synchronize on the real event instead of sleeping.

### Review Policy

- Ordinary changes are gated by the automated verification ladder and merge queue.
- **Independent fresh-context review is required before landing** for changes touching:
  - boot / kernel / A-B updates (`kernel/`, `kest-init`, `kest-store`)
  - persistent `/data` durability (`kest-state`, `kest-store`)
  - capability sandboxing (`kest-cap`)
  - the PAL boundary (`kest-pal`)
  - verification tooling (`tools/kest/`)

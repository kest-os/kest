# Working on Kest

**Kest is an operating system, not an AI product.** The goal is the best, cleanest, and
fastest operating system in the world. Agents build it at high velocity, so the codebase,
architecture, tools, and tests are designed specifically for many frontier agents working
in parallel without losing quality or coherency.

[README.md](README.md) states what Kest is, [ARCHITECTURE.md](ARCHITECTURE.md) defines how
it is built, and [ROADMAP.md](ROADMAP.md) sets the order. **Never change Kest's core
architecture, goal, or roadmap order without asking the owner.** Everything inside those
boundaries is yours to design, simplify, and ship — and every document must stay true to
the code.

---

## The Seven Laws

1. **Delete first.** Question every requirement before writing code. Remove dead code,
   unnecessary indirection, stale docs, and wrong abstractions in the same change that
   finds them. Then simplify, then optimize.
2. **One of everything.** One supervisor (PID 1), one typed state store, one IPC protocol,
   one GPU compositor and shell, one visual language, one build/test tool (`./kest`). Any
   replacement must delete what it replaces in the same change.
3. **Stay Tinygrad-small.** The entire Kest codebase must remain legible in context. Every
   crate has a 1-page `CONTRACT.md` defining its responsibility, invariants, non-goals,
   and line-count budget. No framework bloat: `tokio`, GTK, Qt, D-Bus, systemd, Sway,
   Waybar, and GNU userland sprawl are banned from Kest core. Keep direct third-party
   Rust dependencies strictly under the workspace cap enforced by `./kest check`.
4. **Honor the Starship Seam (`kest-pal`).** Only the `kest-pal` crate may call Linux
   syscalls, `ioctl`s, `libc`, or read `/proc` and `/sys`. Every other Kest crate talks
   exclusively to `kest-pal` traits. This enables millisecond in-process simulation tests
   today and clean kernel replacement in the future.
5. **Prove it at every tier.** A change is done only when the edited code compiled cleanly
   and passed all relevant checks across the verification ladder (`check` → `sim` →
   `test`/`look` → `bench`). When adding or editing a check, first verify it fails on a
   planted bug. Zero silent skips, zero swallowed errors, zero stale builds.
6. **Measure every claim.** Nothing may be called faster, lighter, or smaller without the
   exact command, git revision, and before/after numbers (including against the pinned
   Linux benchmark baseline when relevant).
7. **Keep `main` fast and green.** Big simplifications and clean rewrites of a crate are
   always welcome; broken or sloppy changes never land. If `main` breaks, revert first,
   then investigate.

---

## How We Work in Parallel

- **Work on the lowest unfinished phase in [ROADMAP.md](ROADMAP.md)**, or fix something
  that is broken or flaky.
- **Live queue lives in GitHub Issues, never in markdown checklists.**
  - **Rolling-wave only (hard cap: ~20 open issues):** only the *current* phase has
    issues. Future phases stay high-level in [ROADMAP.md](ROADMAP.md) until unlocked.
  - **Only 4 labels:** `p0-broken` (preempts all work), `ready` (unblocked, proof named),
    `in-progress` (claimed by one agent), and `needs-owner` (blocked on a founder
    decision with plain-English options).
  - **One active issue per crate:** claim with `./kest work claim <id>` before editing so
    parallel agents never collide on the same crate. Every issue names its exact proof
    and closes automatically via `Closes #<id>` on merge.
  - **Contract first, parallel code second:** Issue #1 for any new crate is always its
    1-page `CONTRACT.md`, public types, and Tier 1 simulation tests before implementation.
- **Progress is computed, never hand-written.** A phase is complete only when `./kest
  status` proves every automated Phase Gate green on `main` and the owner signs off.
- **One branch, one worktree, one clear responsibility.** Keep changes focused so many
  agents can land in parallel without stepping on each other.
- **Zero global conflict files.** Never introduce a single repo-wide file that every PR
  has to edit (such as a global test-count ledger, task list, or monolithic config file).
  Each crate owns its own `CONTRACT.md`, tests, scenes, and benchmarks, auto-discovered
  by `./kest`.
- **Rewrite cleanly instead of patching around bad abstractions.** Because every crate is
  small and contract-tested, deleting and rewriting a messy crate in one PR is preferred
  over layering workarounds on top of it.
- **Flaky tests are P0 bugs.** A test that fails non-deterministically is broken. Never
  retry it to pass CI — fix the race or wait on the real event instead of sleeping.

## Verification Ladder

See [docs/FACTORY.md](docs/FACTORY.md) for full details.

```sh
./kest status            # Live machine-computed scorecard: phase gates, metrics, queue
./kest work [next|claim] # Inspect or claim unblocked issues in the current phase
./kest check             # Tier 0 (<2s): compile, clippy, crate-cap, PAL boundary, LOC budgets
./kest sim               # Tier 1 (<5s): host deterministic simulation & property tests (no VM)
./kest test [filter]     # Tier 2 (<15s): KVM integration, sandbox, & visual/audio tests
./kest look [scene]      # Tier 2: render and inspect real desktop screenshots / audio
./kest bench [suite]     # Tier 3: head-to-head speed, boot, RAM, & latency vs pinned Linux VM
./kest profile [target]  # Machine-readable boot timeline, frame timings, & CPU flamegraph
./kest run               # Boot Kest interactively in a desktop window on this machine
./kest land              # Rebase, verify, open/update PR, and submit to the merge queue
```

## Review & Anti-Entropy Policy

- **No human approval bottleneck** for ordinary changes: the verification ladder and merge
  queue gate `main`.
- **Require a fresh-context agent review before landing** for changes touching boot/A-B
  updates, persistent `/data` durability, capability sandboxing (`kest-cap`), `kest-pal`,
  or the verification tools themselves.
- **Automated Owner / Simplifier audit every 10 landings:** A fresh-context agent inspects
  `main` as its owner — screenshots, benchmark trends vs Linux, total LOC, dependency
  count, and crate contracts. It deletes duplicates, reverts regressions without debate,
  and turns any complaint made twice into a permanent Tier 0 or Tier 1 check.

## Coding Standards (Strict Low-Dependency Rust)

- Workspace enforces `#![deny(warnings)]`, `#![deny(clippy::all)]`, and zero `unsafe`
  outside explicitly audited modules (`kest-pal`, GPU/Wayland FFI shims, and `kest-term`/
  shared-memory primitives, each with a `// SAFETY:` proof comment).
- Prefer small, explicit state machines, direct `io_uring`/epoll event loops, flat data
  structures, and exhaustive `match` over trait-object indirection, async runtime bloat,
  or proc-macro magic.
- Keep shell scripts out of the running OS. If a piece of system logic runs inside Kest,
  write it in Rust as part of the owning crate.
- Host orchestration tools in `tools/kest/` use zero-dependency Python 3.11+ standard
  library (or a single static Rust helper) so the factory itself stays tiny and readable.

# Build & Verification (`./kest`)

`tools/kest/` implements Kest's build, verification, and benchmarking CLI (`./kest`). It
provides fast, reproducible correctness and performance oracles on standard `x86_64` Linux
hosts without external build frameworks.

---

## Design Principles

1. **Native host compilation.** The development host is `x86_64` Linux and Kest is native
   Linux-target Rust. Compilation runs directly on host CPUs (`cargo`/`rustc`), targeting
   **<2 seconds** incremental and **<500 MB RAM** per build. KVM is used exclusively to
   boot and test the resulting OS.
2. **Direct kernel boot and VM snapshots.** Development and test VMs boot with
   `qemu-system-x86_64 -kernel vmlinuz -initrd ...` (avoiding UEFI/GRUB firmware overhead)
   and snapshot the booted VM once per build. Parallel tests fork from saved memory in
   ~100 ms with fresh entropy. Full UEFI boot is tested separately via `./kest image`.
3. **Hermetic, content-addressed caches.** The compiled Linux kernel (`vmlinuz` and
   modules), Mesa/firmware slice, and pinned Linux benchmark rival image are built or
   fetched once per lockfile hash under `~/.cache/kest/` and shared read-only across local
   worktrees and CI runners.
4. **Zero silent skips.** No check may pass on a stale build, zero executed tests, a
   swallowed exit status, a kernel oops/`BUG:`/`WARNING:`/panic, a sanitizer report, or an
   unclean shutdown.
5. **Zero global conflict files.** Every crate owns its own `CONTRACT.md`, unit/sim tests,
   KVM tests, visual scenes, and benchmarks, discovered automatically by `./kest`.

---

## The 4-Tier Verification Ladder

### Tier 0 — Static & Architectural Checks (`./kest check`, target <2 s)
Runs offline on the host before any VM starts:
- `cargo check --workspace --all-targets` and `cargo clippy --workspace --all-targets -- -D warnings`.
- **Dependency budget:** fails if direct or transitive crate counts exceed caps in
  `tools/kest/budgets.toml`, or if a banned crate is referenced.
- **PAL boundary guard (`kest-pal`):** fails if any crate outside `crates/kest-pal`
  imports `libc`, `rustix`, `nix`, or accesses `/proc` or `/sys`.
- **Unsafe audit guard:** fails if `unsafe` appears outside allowlisted modules in
  `tools/kest/budgets.toml` or without an adjacent `// SAFETY:` explanation.
- **Contract & LOC guard:** every workspace crate must have a `CONTRACT.md` and stay
  within its declared LOC budget.
- **No-shell-glue guard:** rejects runtime shell scripts inside Kest OS crates (`crates/`).

### Tier 1 — Deterministic Simulation (`./kest sim`, target <5 s)
Runs on the host using `SimPal` (no VM, 100% deterministic from a seed):
- Power-cut durability fuzzing for `kest-state` and `kest-store` (crash at any write/sync
  point, verify atomic recovery and zero data loss).
- Supervisor crash-loop, restart backoff, and dependency ordering tests for `kest-init`.
- Capability policy enforcement tests for `kest-cap`.
- Wayland protocol state machine, window tiling/layout, focus, keybinding, and WCAG
  contrast property tests for `kest-wayland`, `kest-compositor`, and `kest-shell`.
- `SEED=<n> ./kest sim` reproduces any failure identically in milliseconds.

### Tier 2 — Live KVM, Security, Visual & Audio Tests (`./kest test` & `./kest look`, target <15 s)
Boots the freshly built Kest image on the pinned Linux kernel inside KVM:
- **Changed-scope selection:** `./kest test` runs Tier 0 + Tier 1 + KVM tests and scenes
  affected by the current branch; `./kest test --all` runs the full suite (used by CI and
  the merge queue).
- **Kernel & boot health:** inspects serial logs for any kernel panic, oops, `BUG:`,
  `WARNING:`, lockdep/KASAN/KCSAN report, or service startup error; writes symbolized
  crash output to `.cache/kest/crash.log`.
- **Visual & audio scenes (`./kest look`):** drives the GPU-rendered desktop
  (`virtio-gpu`) via QMP keyboard/pointer/resize commands, asserts exact rendered frames
  or pixels (`same`, `pixel`), asserts audio output frequencies (`hear`), and emits
  side-by-side diff contact sheets on failure or `--update`.
- **Security escape tests:** launches sandboxed test binaries under `kest-cap` and proves
  they cannot read unauthorized paths, open raw sockets, or escape namespaces.
- **Power-cut durability test:** terminates QEMU with `SIGKILL` 1 second after a save to
  `/data/home` and verifies the file survives intact on reboot.

### Tier 3 — Head-to-Head Benchmarks & Profiling (`./kest bench` & `./kest profile`)
Measures Kest performance against a pinned stock Linux baseline:
- Runs Kest side-by-side against a pinned Ubuntu 24.04 LTS minimal VM on identical KVM
  CPU, RAM, disk, and GPU configuration.
- Emits structured JSON and a summary table covering:
  - Cold boot to shell (ms) and cold boot to first compositor frame (ms)
  - Idle RAM after boot and with browser + terminal open (MB)
  - Base `/system` image size (MB)
  - Input-to-photon latency and p99 compositor frame time (ms)
  - Terminal launch and Firefox launch time (ms)
  - IPC round-trip latency, `io_uring` throughput, and scheduler wakeup jitter
  - Incremental and clean build times (s) and total Kest LOC
- `./kest profile <target>` produces machine-readable boot timelines (kernel entry →
  PID 1 → mount → compositor ready → first frame) and CPU flamegraphs.

---

## Crate Contract Convention

Every crate in `crates/<name>/` contains:
- `CONTRACT.md` (1 page max):
  1. **Responsibility** (one sentence)
  2. **Public interface & invariants**
  3. **Allowed dependencies & PAL traits used**
  4. **Explicit non-goals**
  5. **LOC budget**
- `src/` — implementation
- `tests/` — Tier 1 simulation tests and Tier 2 KVM/scene tests owned by the crate

Any crate may be cleanly rewritten if it upholds `CONTRACT.md`, passes Tiers 0–2, and
maintains or improves Tier 3 metrics.

---

## Issue Queue & Executable Phase Gates (`./kest work`, `./kest status`)

- **Rolling-wave GitHub Issues (`./kest work`):**
  - One GitHub Milestone per Roadmap phase; only the active phase has open issues (cap:
    ~20 open issues repo-wide).
  - Strictly **4 labels**: `p0-broken`, `ready`, `in-progress`, `needs-decision`.
  - Every issue declares its **Area** (at most one active issue per crate/area) and its
    exact **Done Proof**.
  - `./kest work next` lists `p0-broken` first, then unblocked issues whose dependencies
    are closed and whose area has no active `in-progress` claim. `./kest work claim <id>`
    records branch, timestamp, and nonce (stale claims expire automatically). PRs close
    issues via `Closes #<id>`.
- **Executable Phase Gates (`./kest status`):**
  - Phase completion is computed from real build, test, and benchmark outputs defined in
    `tools/kest/gates.toml`, not manual checklists.
  - `./kest status` prints active phase gates, queue state, `needs-decision` items, and
    workspace metrics.

---

## Concurrency & Maintenance

- **Shared cache:** Local worktrees share `~/.cache/kest/` for compiled Linux kernels,
  base driver/firmware slices, Cargo caches, and benchmark rival images.
- **Memory-slot arbitration:** `flock`-based memory slots prevent concurrent KVM test runs
  from exhausting host RAM.
- **Merge queue (`./kest land`):** Rebases on `main`, runs Tiers 0–2 locally, opens or
  updates the PR, and submits to CI (target <3 minutes end-to-end).
- **Periodic architecture & regression audit:** Every 10 merged PRs, a fresh-context audit
  checks LOC/dependency deltas, benchmark trends vs Linux, desktop visual sheets, and
  cross-crate boundary leaks, opening cleanup PRs and converting recurring bugs into
  permanent Tier 0/1 checks.

# The Kest Factory (`./kest`)

SpaceX's real product is the factory that builds the rocket. Tinygrad's `slopkernels` only
works because agents get a fast, exact correctness and speed oracle in a tiny, legible
codebase.

`tools/kest/` is Kest's factory. Its job is to make **20–50 frontier agents working in
parallel** produce cleaner, faster, safer OS code than a 1,000-person human organization.

---

## Design Principles of the Factory

1. **Never compile inside a VM.** The development host is `x86_64` Linux and Kest is
   native Linux-target Rust. Compilation runs directly on host CPUs (`cargo`/`rustc`),
   taking **<2 seconds** incremental and **<500 MB RAM** per agent. KVM is used *only*
   to boot and test the resulting OS.
2. **Direct kernel boot + instant snapshots.** Dev and test VMs boot with
   `qemu-system-x86_64 -kernel vmlinuz -initrd ...` (skipping UEFI/GRUB firmware delays)
   and snapshot the booted machine once per build. Parallel test copies fork from saved
   memory in ~100 ms with fresh `/dev/random`. Full UEFI boot is tested separately by
   `./kest image`.
3. **Hermetic, content-addressed artifacts.** The Linux kernel (`vmlinuz` + modules),
   Mesa/firmware base slice, and pinned Linux benchmark rival image are built or fetched
   once per lockfile hash and shared read-only across all local worktrees and CI runners.
4. **Zero silent lies.** A check never passes on an old build, zero executed tests, a
   swallowed exit status, a kernel oops/BUG/panic, a sanitizer report, or an unclean
   shutdown.
5. **Zero global merge-conflict files.** Every crate owns its own contract, unit/sim
   tests, KVM tests, visual scenes, and benchmarks. `./kest` discovers them dynamically.

---

## The 4-Tier Verification Ladder

### Tier 0 — Static & Architectural Checks (`./kest check`, target <2 s)
Runs offline on the host before any VM starts:
- `cargo check --workspace --all-targets` and `cargo clippy -- -D warnings`.
- **Dependency budget:** fails if direct or transitive crate counts exceed the workspace
  cap in `tools/kest/budgets.toml` (prevents accidental Cargo bloat).
- **Starship Seam (`kest-pal`) guard:** fails if any crate outside `kest-pal` imports
  `libc`, `rustix`, `nix`, or accesses `/proc` or `/sys`.
- **Unsafe audit guard:** fails if `unsafe` appears outside allowlisted modules or without
  an adjacent `// SAFETY:` explanation.
- **LOC & contract guard:** every workspace crate must have a `CONTRACT.md` and stay
  within its declared LOC budget (raise a budget only with explicit justification).
- **No-shell-glue guard:** rejects runtime shell scripts inside Kest OS targets.

### Tier 1 — Deterministic Simulation (`./kest sim`, target <5 s)
Runs on the host using `SimPal` (no VM, 100% deterministic from a seed):
- Power-cut durability fuzzing for `kest-state` and `kest-store` (crash at any write/sync
  point, verify atomic recovery and zero data loss).
- Supervisor crash-loop, restart backoff, and dependency ordering tests for `kest-init`.
- Capability policy enforcement tests for `kest-cap`.
- Wayland protocol state machine, window tiling/layout, focus, keybinding, and WCAG
  contrast property tests for `kest-wayland`, `kest-compositor`, and `kest-shell`.
- `SEED=<n> ./kest sim` reproduces any failure identically in milliseconds.

### Tier 2 — Live KVM, Security, Visual & Audio Oracles (`./kest test` & `./kest look`, target <15 s)
Boots the freshly built Kest image on the real Linux kernel inside KVM:
- **Changed-scope selection:** `./kest test` runs Tier 0 + Tier 1 + the KVM tests and
  scenes affected by the current branch; `./kest test --all` runs everything (and is what
  the merge queue runs across parallel runners).
- **Kernel & boot health:** inspects serial logs for any kernel panic, oops, `BUG:`,
  `WARNING:`, lockdep/KASAN/KCSAN report (when enabled), or service startup error;
  auto-symbolizes any crash trace into `.cache/kest/crash.log`.
- **Visual & audio scenes (`./kest look`):** drives the real GPU-rendered desktop
  (`virtio-gpu`) via QMP keyboard/pointer/resize commands, asserts exact rendered frames
  or pixels (`same`, `pixel`), asserts real audio output frequencies (`hear`), and writes
  side-by-side diff contact sheets on `--update`.
- **Security escape tests:** spawns real sandboxed test binaries inside `kest-cap` and
  proves they *cannot* read unauthorized paths, open raw sockets, or escape namespaces.
- **Power-cut durability test:** hard-kills QEMU (`SIGKILL`) 1 second after a save to
  `/data/home` and proves the file survives intact on reboot.

### Tier 3 — Head-to-Head Benchmarks & Profiling (`./kest bench` & `./kest profile`)
Turns operating system performance into a closed-loop hill-climbing game:
- Runs Kest **side-by-side against a pinned stock Linux VM** (Ubuntu 24.04 LTS minimal
  desktop/server images) on identical KVM CPU/RAM/disk/GPU settings.
- Emits structured JSON + a concise comparison table:
  - Cold boot to shell (ms) and cold boot to first compositor frame (ms)
  - Idle RAM after boot and with browser + terminal open (MB)
  - Base `/system` image size (MB)
  - Input-to-photon latency and p99 compositor frame time (ms)
  - Terminal launch and Firefox launch time (ms)
  - IPC round-trip latency, `io_uring` I/O throughput, and scheduler wakeup jitter
  - Incremental and clean build times (s) and total Kest LOC
- `./kest profile <target>` produces machine-readable boot timelines (millisecond stamps
  from kernel entry → PID 1 → mount → compositor ready → first frame) and CPU flamegraphs
  so agents diagnose real bottlenecks instead of guessing.

---

## Crate Contract Convention

Every crate in `crates/<name>/` contains:
- `CONTRACT.md` (1 page max):
  1. **Responsibility** (one sentence)
  2. **Public interface & invariants** (what callers can rely on)
  3. **Allowed dependencies & PAL traits used**
  4. **Explicit non-goals**
  5. **LOC budget**
- `src/` — implementation
- `tests/` — Tier 1 simulation tests and Tier 2 KVM/scene tests owned by this crate

Any agent may cleanly rewrite a crate from scratch if it upholds `CONTRACT.md`, passes
Tiers 0–2, and maintains or improves Tier 3 metrics.

---

## Work Queue & Executable Phase Gates (`./kest work`, `./kest status`)

Project management is built directly into the factory with zero external tools and zero
markdown task lists:

- **Rolling-wave GitHub Issues (`./kest work`):**
  - One GitHub Milestone per Roadmap phase. Only the active phase has issues (hard cap:
    ~20 open issues repo-wide).
  - Strictly **4 labels**: `p0-broken`, `ready`, `in-progress`, `needs-owner`.
  - Every issue declares its **Crate/Area** (at most one active issue per crate) and its
    exact **Done Proof** (test, visual scene, or benchmark).
  - `./kest work next` lists `p0-broken` first, then `ready` issues whose crate has no
    active `in-progress` claim. `./kest work claim <id>` adds `in-progress` and records
    branch + timestamp (stale claims expire automatically). PRs auto-close issues via
    `Closes #<id>` in the merge queue.
- **Executable Phase Gates (`./kest status`):**
  - Phase completion is never a manual checkbox. Each phase defines concrete, machine-
    checked gates in `tools/kest/gates.toml` (e.g., `check_pass`, `cold_boot_ms < 500`,
    `sim_powercut_10k`, `all_crates_within_loc_cap`).
  - `./kest status` prints a 10-second founder overview from real `main` artifacts and
    GitHub state: active phase gates (green/red), health/speed ratchets vs Linux, active
    and ready queue, `needs-owner` decisions waiting on the founder, and PR count since
    the last 10-landing Owner Audit.

---

## Multi-Agent Scaling & Governance

- **Worktree sharing:** All local worktrees share one content-addressed cache
  (`~/.cache/kest/`) for the compiled Linux kernel, Mesa/firmware base, Cargo target
  cache (`sccache`/shared target), and benchmark rival VM images.
- **Memory-slot arbitration:** Lightweight `flock`-based memory slots prevent concurrent
  test VMs across many agent worktrees from OOMing the host, while reserving slots so
  quick edits never stall behind `--all` or benchmark runs.
- **Merge queue (`./kest land`):** Rebases on `main`, runs Tier 0–2 locally, opens/updates
  the PR, and enters the GitHub merge queue. Because Kest builds natively in seconds,
  full CI verification targets **<3 minutes**.
- **Periodic Owner / Simplifier Audit:** Every 10 merged PRs, a scheduled/triggered
  fresh-context audit checks:
  - Total LOC and dependency delta over the last 10 landings
  - Benchmark delta vs pinned Linux (flags any regression in boot, RAM, size, or latency)
  - Desktop visual sheet across light/dark modes
  - Duplicate concepts or leaky abstractions across crates
  It opens a cleanup PR (or reverts regressions) and converts repeated bugs into Tier 0/1
  checks.

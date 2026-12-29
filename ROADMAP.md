# Roadmap

Work always targets the lowest unfinished phase (or a broken/flaky invariant in an
earlier phase). Every phase ends with objective, machine-verified proof: deterministic
simulations, KVM integration/visual/audio checks, real hardware boots, or head-to-head
benchmarks against stock Linux.

---

## Phase 0 — Build & Verification

Establish the build, testing, and benchmarking infrastructure before OS features:
- Minimal Rust workspace (`Cargo.toml`, strict lints, dependency cap, `CONTRACT.md`
  template).
- `./kest` CLI implementing the 4-tier verification ladder:
  - `./kest check` (Tier 0, <2s): compile, clippy, crate-count cap, `kest-pal` boundary,
    per-crate LOC budgets.
  - `./kest sim` (Tier 1, <5s): host deterministic simulation runner.
  - `./kest test` & `./kest look` (Tier 2, <15s): direct `-kernel` KVM boot, snapshot
    forking, visual/audio scene runner, automatic panic/crash diagnostics.
  - `./kest bench` & `./kest profile` (Tier 3): automated side-by-side comparison against
    a pinned Ubuntu 24.04 LTS VM on identical KVM hardware.
- External pinned minimal Linux kernel build (`kernel/kernel.lock`, `kernel/Kconfig.kest`),
  content-addressed and cached across worktrees and CI.
- Fast GitHub CI + merge queue (<3 min end-to-end) and `./kest land`.

**Exit criteria:** Editing a Rust file compiles natively in <2s, the pinned Linux kernel
and Kest init stub boot under KVM in <1s, Tiers 0–3 pass cleanly, and PRs land through CI
and the merge queue.

---

## Phase 1 — Core OS & Boot

Build PID 1, system state, storage durability, and capability sandboxing from scratch:
- `kest-proto` + `kest-pal` (`LinuxPal` and `SimPal`).
- `kest-init` (PID 1 supervisor, early mount, structured logging, clean power-off).
- `kest-state` (single transactional config/state store with atomic writes and live
  subscriptions).
- `kest-store` (read-only EROFS base image + persistent `/data` with <1s write durability
  and atomic A/B rollback).
- `kest-cap` (capability sandbox using namespaces, Landlock, and seccomp, verified by
  negative escape tests attempting unauthorized file, network, and namespace access).

**Exit criteria:** Kest cold-boots to an interactive shell in **<500 ms** under KVM,
survives 10,000 simulated power cuts and crash loops in `./kest sim`, survives real
`SIGKILL` QEMU power-cut tests without losing data saved >1s prior, and passes all
sandbox escape tests.

---

## Phase 2 — GPU Compositor, Shell & Terminal

Implement the entire graphics and desktop stack in Rust:
- `kest-wayland` (custom minimal Wayland server generated from protocol XML).
- `kest-gfx` (GPU-accelerated renderer via DRM/KMS + GBM + Vulkan/GLES targeting
  `virtio-gpu` in QEMU and Intel Iris Xe on bare metal).
- `kest-compositor` (window tiling/floating, workspaces, smooth animations, HiDPI/scaling,
  window resize, native clipboard history, screenshots).
- `kest-shell` (in-process bar, launcher, notifications, wallpaper, keybinding guide,
  quick settings, lock screen, permission prompts — light/dark themes with automated WCAG
  contrast enforcement).
- `kest-term` (GPU-native terminal emulator).

**Exit criteria:** `./kest run` opens a GPU-accelerated desktop in <1s, all theme and
setting changes render on the next frame with zero process restarts, and all visual scenes
in `./kest look` pass deterministically.

---

## Phase 3 — Applications, Networking & Audio

Make Kest viable for everyday desktop and development workflows under KVM:
- `kest-apps` (content-addressed sandboxed Linux app bundles and native developer
  workspaces).
- `kest-net` (wired/VM networking, DNS, zero-config connectivity) + `kest-audio`
  (isolated minimal PipeWire backend, volume controls, automated audio tone verification).
- Real applications (Firefox, a code editor such as VS Code or Neovim, and developer
  toolchains: `git`, `rustc`/`cargo`, `clang`, `python`) running natively with GPU
  acceleration and audio, surviving atomic OS updates intact.

**Exit criteria:** Complete a 7-day continuous desktop and development soak with zero data
loss across atomic OS updates (files, browser state, settings, and installed apps all
preserved).

---

## Phase 4 — Reference Laptop Enablement (Dell Latitude 5420)

Bring Kest onto bare-metal hardware:
- Bootable UEFI USB image and safe NVMe A/B installer for the **Dell Latitude 5420**.
- Full hardware enablement: Intel Iris Xe GPU acceleration and display scaling, Intel
  AX201/AX210 Wi-Fi 6 and Bluetooth, Intel SOF speakers/microphone/headphone jack,
  I2C HID Precision touchpad multi-touch gestures, brightness/volume media keys, battery
  reporting, and low-power S0ix (`s2idle`) sleep/resume.
- Repeatable bare-metal Hardware-in-the-Loop (HIL) verification checklist.

**Exit criteria:** Kest runs reliably unplugged on the Dell Latitude 5420 with hardware
GPU acceleration, Wi-Fi 6, audio, multi-touch input, and stable S0ix sleep/resume.

---

## Phase 5 — Performance & Benchmarking

Drive measurable improvements via `./kest bench` and `./kest profile` against stock Linux
(Ubuntu 24.04 LTS / Arch) on identical KVM and Dell Latitude 5420 hardware:
- Cold boot to desktop, wake from sleep, idle RAM, disk footprint, and power draw.
- Input-to-photon latency, p99 compositor frame time, and application launch latency.
- Custom `sched_ext` scheduler, `io_uring` I/O, IPC round-trip latency, and storage
  throughput.
- Hardware matrix expansion and smooth installation for external users.

**Exit criteria:** Kest measurably outperforms stock Linux across boot time, idle memory,
base image footprint, frame latency, and power efficiency on identical hardware.

---

## Phase 6 — Clean-Slate Kernel Transition

Once Kest userspace is mature and battle-tested above `kest-pal`:
- Implement a clean-slate, memory-safe Rust kernel behind the existing `kest-pal`
  interface (with a Linux syscall ABI lane for third-party applications and an optional
  minimal driver microVM where needed).
- Migrate subsystem by subsystem against the same simulation, KVM, visual/audio, and
  benchmark suites, cutting over only where Kest's kernel matches or beats Linux.

---

## Deferred

- Supporting a wide laptop matrix before the Dell Latitude 5420 target is solid.
- Building a custom web browser engine.
- Starting the clean-slate kernel before Phases 1–5 deliver a daily-usable OS.

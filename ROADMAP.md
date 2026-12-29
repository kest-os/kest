# Roadmap

**Kest should be the best, cleanest, and fastest operating system in the world.**

Work always targets the lowest unfinished phase (or a broken/flaky invariant in an
earlier phase). Every phase ends with an **un-gameable, observable proof** — tests,
visual/audio scenes, real hardware boots, or head-to-head benchmark numbers against Linux.

Only the owner changes the goal or the order of phases.

---

## Phase 0 — The Factory (Sub-Second Agentic Loop)

Build the machine that builds Kest before building OS features:
- Minimal Rust workspace (`Cargo.toml`, strict lints, dependency cap, `CONTRACT.md`
  template).
- `./kest` CLI implementing the 4-tier verification ladder:
  - `./kest check` (Tier 0, <2s): compile, clippy, crate-count cap, `kest-pal` isolation,
    per-crate LOC budgets.
  - `./kest sim` (Tier 1, <5s): host deterministic simulation runner.
  - `./kest test` & `./kest look` (Tier 2, <15s): direct `-kernel` KVM boot, snapshot
    forking, visual/audio scene runner, automatic panic/crash diagnostics.
  - `./kest bench` & `./kest profile` (Tier 3): side-by-side automated race against a
    pinned Ubuntu 24.04 VM on identical KVM hardware.
- External pinned minimal Linux kernel build (`kernel/kernel.lock`, `kernel/Kconfig.kest`),
  cached by SHA-256 across worktrees and CI.
- Fast GitHub CI + merge queue (<3 min end-to-end) and `./kest land`.

**Done when:** An agent can edit a Rust file, compile natively in <2s, boot the minimal
Linux kernel + Kest init in KVM in <1s, run Tiers 0–3, and land through the merge queue.

---

## Phase 1 — Core OS & Bulletproof Boot

Own PID 1, system state, storage, and sandboxing cleanly from scratch:
- `kest-proto` + `kest-pal` (`LinuxPal` and `SimPal`).
- `kest-init` (PID 1 supervisor, early mount, structured logging, clean power-off).
- `kest-state` (single transactional config/state store with atomic writes + live watches).
- `kest-store` (read-only EROFS base image + persistent `/data` with <1s write durability
  and atomic A/B rollback).
- `kest-cap` (capability sandbox primitive using namespaces, Landlock, and seccomp, proven
  by negative security tests that attempt forbidden reads/writes/network access).

**Done when:** Kest cold-boots to an interactive shell in **<500 ms** in KVM, survives
10,000 simulated power cuts and crash loops in `./kest sim`, survives real QEMU kill
power-cut tests losing nothing saved >1s prior, and passes all sandbox escape tests.

---

## Phase 2 — Custom GPU Compositor, Shell & Terminal

Own every pixel and every frame in one coherent Rust stack:
- `kest-wayland` (100% custom minimal Wayland server from protocol XML).
- `kest-gfx` (GPU-accelerated renderer via DRM/KMS + GBM + Vulkan/GLES working on
  `virtio-gpu` in QEMU and Intel Iris Xe on bare metal).
- `kest-compositor` (window tiling/floating, workspaces, smooth animations, HiDPI/scaling,
  window resize, native clipboard history, screenshots).
- `kest-shell` (in-process bar, launcher, notifications, wallpaper, keybinding guide,
  quick settings, lock screen, permission prompts — Tally light/dark palette with
  WCAG contrast enforcement).
- `kest-term` (GPU-native terminal emulator).

**Done when:** `./kest run` opens a GPU-accelerated desktop in <1s, every setting and
light/dark toggle applies on the very next frame with zero process restarts, and all
desktop visual scenes in `./kest look` pass deterministically.

---

## Phase 3 — Real Apps, Audio & 7-Day Daily Use (KVM)

Make Kest genuinely livable every day:
- `kest-apps` (content-addressed sandboxed Linux app bundles + frictionless developer
  workspaces).
- `kest-net` (wired/VM networking, DNS, zero-config connectivity) + `kest-audio`
  (isolated minimal PipeWire backend + volume keys + audio tone verification).
- Firefox, a code editor (e.g., VS Code / Neovim), and full developer toolchains
  (`git`, `rustc`/`cargo`, `clang`, `python`) running natively with GPU acceleration and
  sound, surviving atomic OS updates intact.

**Done when:** We work inside Kest for **7 consecutive days** and lose nothing — files,
bookmarks, settings, and installed apps survive every OS update, and everyday tasks take
one step.

---

## Phase 4 — Bare Metal on Dell Latitude 5420

Move out of the VM onto a real laptop:
- Bootable UEFI USB image + safe NVMe A/B installer for the **Dell Latitude 5420**.
- Full hardware enablement: Intel Iris Xe GPU acceleration & display scaling, Intel
  AX201/AX210 Wi-Fi 6 & Bluetooth, Intel SOF speakers/microphone/headphone jack,
  Precision touchpad multi-touch gestures, brightness/volume media keys, battery readout,
  and low-power S0ix (`s2idle`) sleep/resume.
- Automated Hardware-in-the-Loop (HIL) test checklist / rig for bare-metal verification.

**Done when:** The owner can daily-drive Kest directly on the Dell Latitude 5420 —
unplugged on Wi-Fi, sleeping and waking reliably with healthy battery life and smooth
GPU-accelerated graphics.

---

## Phase 5 — Surpass Linux (Continuous Speed & Quality Campaign)

Turn `./kest bench` and `./kest profile` into a relentless `slopkernels`-style
hill-climbing loop against stock Linux (Ubuntu / Arch) on both KVM and the Dell Latitude
5420:
- Cold boot to desktop, wake from sleep, idle RAM, disk footprint, battery draw.
- Input-to-photon latency, 99th-percentile frame time, app launch speed.
- Custom Kest `sched_ext` scheduler, async I/O, IPC, and storage throughput.
- Broaden hardware support & smooth onboarding for external early adopters.

**Done when:** Kest measurably beats mainstream Linux across boot, memory, latency,
battery, and everyday responsiveness on the same laptop — and people outside the project
choose to use Kest every week.

---

## Phase 6 — Long-Term: The Starship Transition (Kest's Own Kernel)

Once Kest is loved, daily-driven, and battle-tested above `kest-pal`:
- Begin building Kest's own clean-slate, memory-safe Rust kernel behind the exact same
  `kest-pal` interface (plus a Linux syscall ABI lane for third-party apps and an optional
  minimal driver microVM for exotic hardware).
- Migrate subsystem by subsystem using the exact same tests, visual scenes, and
  benchmarks — proving Kest's kernel beats Linux before cutting over.

---

## Not Now

- Supporting dozens of random laptops before the Dell Latitude 5420 is flawless.
- Writing a custom web browser engine.
- Starting the clean-slate kernel before Phases 1–5 deliver a daily-driven, widely used
  OS that beats Linux.

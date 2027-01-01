# Kest Architecture

Kest is a single-codebase operating system engineered from first principles for clarity,
speed, security, and high-velocity development (for both humans and AI agents). Every Core
subsystem is small enough to read and audit in full, verified deterministically at multiple
tiers, and isolated behind explicit contracts.

## Vertical Integration Strategy (Own the Spine, Pin Commodities Cleanly)

Kest owns 100% of the operating system spine, state model, security boundary, and
verification factory, and pins upstream commodities declaratively **until** our own
implementation measurably beats upstream on real usability and `./kest bench`:

1. **Core OS Spine (Owned):**
   An externally pinned, minimal Linux kernel (`6.18.71`) runs beneath `kest-pal` strictly
   as a hardware-driver and syscall engine. Above `kest-pal`, Kest Core is 10
   zero-dependency Rust crates (~20k LOC) paired with a single declarative, GPG+SHA-256
   verified POSIX/developer userland manifest (`packages/core.json`).
2. **Optional Desktop Layer (Decoupled from Core):**
   Kest Core stays standalone and open: usable headless or with any zero-systemd Wayland
   compositor (Niri, Sway, Hyprland, labwc). The flagship **Kest Desktop** edition layers on
   top of Core using **Niri** (Rust Wayland compositor with scrollable tiling, built-in
   Overview, mainline `ext-background-effect` blur, and `$NIRI_SOCKET` IPC) + Mesa/Vulkan,
   paired with Kest's unified `kest-state` design system and layer-shell chrome compiled and
   live-reloaded from one transactional typed source of truth, with no dotfile-patching shell
   sprawl.
3. **Progressive Ownership & Replaceable Kernel:**
   Because all OS syscalls, `ioctl`s, `/proc`, `/sys`, and `unsafe` operations are isolated strictly inside `kest-pal`, Kest can replace upstream subsystems one
   by one (and ultimately adopt a clean-slate memory-safe kernel with a Linux ABI lane)
   strictly where measured benchmarks prove a clear win.

*(Note: The earlier experimental custom Wayland compositor/renderer prototype is preserved
intact in git tag `archive/custom-desktop-proto`.)*

---

## System Layers

```
┌──────────────────────────────────────────────────────────────────────────┐
│  DESKTOP LAYER (Optional; Core Stays Standalone & Decoupled)             │
│  Flagship: Niri (Rust Wayland, scrollable tiling, Overview, blur, IPC)   │
│  + Kest unified `kest-state` design system & layer-shell chrome          │
│  + Mesa/Vulkan + PipeWire + Wayland Apps (or Sway/Hyprland/labwc)        │
├──────────────────────────────────────────────────────────────────────────┤
│  PINNED POSIX / DEV USERLAND  (`packages/core.json`, GPG + SHA-256)      │
│  bash · coreutils · git (HTTPS) · curl · make · tcc · diff · tar · gzip  │
│  + Offline transactional catalog (`/system/usr/share/kest/catalog`)      │
├──────────────────────────────────────────────────────────────────────────┤
│  KEST CORE  (10 zero-dep Rust crates, ~20k LOC, zero `unsafe` above PAL) │
│  kest-init · kest-state · kest-store · kest-cap · kest-net · kest-apps   │
│  kest-cli · kest-installer · kest-proto                                  │
│  • PID 1 supervisor + `/run/kest-init.sock` control IPC (~115 ms boot)   │
│  • Single typed transactional state store (CRC-32 + A/B atomic `fsync`)  │
│  • Immutable A/B EROFS `/system` + persistent `/data` + auto-rollback    │
│  • Capability broker (Landlock + seccomp + namespaces)                   │
│  • Pure-Rust RTNETLINK + RFC 2131 DHCPv4 + atomic `/etc/resolv.conf`     │
│  • Unified `/usr/bin/kest` CLI + content-addressed tool generations      │
├══════════════════════════════════════════════════════════════════════════┤
│  KEST PAL (`crates/kest-pal`: sole crate with raw syscalls/FFI/`unsafe`) │
│  `LinuxPal` + `SimPal` + pure-Rust BPF `sched_ext` (`kest_scx`)          │
│  Traits: Clock · Process · Sandbox · AsyncIO · Ipc · Display · Input ·   │
│          Storage · Power · Net                                           │
├──────────────────────────────────────────────────────────────────────────┤
│  EXTERNAL KERNEL ENGINE  (`kernel/`, not vendored in git)                │
│  Pinned minimal Linux 6.18.71 (`kernel.lock` + `Kconfig.kest`)           │
│  Content-addressed cache shared across worktrees and CI                  │
└──────────────────────────────────────────────────────────────────────────┘
```

---

## Core Crates & Enforced Contracts

Every crate in `crates/` maintains a 1-page `CONTRACT.md` (<=80 lines), `#![deny(warnings)]`,
`clippy::all = deny`, zero third-party crates, and a hard LOC ratchet checked by `./kest check`:

| Crate | Role | LOC Budget |
|---|---|---|
| `kest-proto` | Shared wire framing, state schema, error types (`no_std` core) | 1,500 |
| `kest-pal` | Platform Abstraction Layer (`LinuxPal` + `SimPal` + pure-Rust BPF `kest_scx`); **only** crate allowed syscalls, `ioctl`s, `/proc`, `/sys`, or audited `unsafe` | 4,950 |
| `kest-state` | Transactional single source of truth for OS and user settings (CRC-32 + A/B atomic `fsync`, live subscriptions) | 2,000 |
| `kest-store` | Immutable A/B EROFS base image management, automatic rollback on failed boot, content-addressed blob store, `/data` durability | 2,000 |
| `kest-cap` | Least-privilege capability broker (Landlock + seccomp + namespaces) and 9 live kernel escape probes | 2,500 |
| `kest-init` | PID 1 supervisor, early mounts, `kest_scx` policy sync, `/run/kest-init.sock` control IPC, structured log ring, clean shutdown, and Core interactive session | 3,200 |
| `kest-net` | Pure-Rust RTNETLINK codec, RFC 2131 DHCPv4 client, atomic DNS config, Wi-Fi profile state machine, and live `kest-state` telemetry | 3,000 |
| `kest-apps` | Content-addressed application/tool bundle store (`/data/store` & user store), pure-Rust OpenPGP v4 verifier & signed Arch repo index/package installer, SHA-256 verification, and sandboxed dev-workspace launcher | 4,250 |
| `kest-cli` | Single unified `/usr/bin/kest` command: `kest-state` settings, data-driven transactional tool profiles (`install`/`update`/`rollback`/`gc`/`plan`/`apply`/`verify`), signed Arch repo sync & search (`repo sync`/`search`), PID 1 control (`sched`/`net`/`diag`/`logs`/`poweroff`), `edit`, and `login` | 2,850 |
| `kest-installer` | Pure-Rust UEFI GPT + protective MBR + A/B EROFS + `/data` disk planner, validator, and `kest-install` installer | 1,500 |

---

## Core Architectural Decisions

### 1. External Pinned Kernel Engine (`kernel/`)
Linux source trees and compiled binaries are never committed to git. `kernel/` contains only
`kernel.lock` (pinned version + SHA-256), `Kconfig.kest` (minimal `allnoconfig`-based fragment),
`latitude5420.toml` (reference laptop driver/firmware manifest), and `build.py` (content-addressed
cache in `~/.cache/kest/kernel/<sha256>/`).

### 2. Strict Platform Abstraction Layer (`kest-pal`)
- `./kest check` enforces that zero crates outside `crates/kest-pal` reference `libc`, `rustix`,
  `nix`, `/proc`, `/sys`, or `unsafe`.
- `SimPal` enables deterministic simulation testing (`SEED=42 ./kest sim`: 21,000 power cuts and
  10,000 crash loops in ~2.5 s) with zero VM overhead.
- `kest_scx` (pure-Rust BPF `sched_ext` scheduler) is embedded in `kest-pal` and attached at boot
  by `kest-init` with safe automatic fallback to Linux EEVDF.

### 3. Immutable Base OS, Persistent `/data`, & Transactional Tool Generations
- **`/system` (Read-Only EROFS, A/B Slots):** Contains Kest binaries, pinned POSIX/dev userland,
  Mozilla CA trust anchors, and the verified offline catalog (`/system/usr/share/kest/catalog`).
- **`/data` (Persistent ext4):** Stores `/data/state` (transactional `kest-state` DB), `/data/home/dev`
  (user files + user `kest-state` + content-addressed tool generations under `~/.local/share/kest`),
  and `/data/store`.
- **Zero-dependency host launcher (`tools/kest/core_launcher.py`):** Validates SHA-256 checksums,
  KVM availability, exclusive `flock`, and ext4 superblock integrity; runs on a working copy of
  `home.ext4` and commits atomically via `fsync` + `rename` on clean shutdown (`kest poweroff`
  or `Ctrl+]`), preserving the previous disk byte-for-byte on host crash or `--trial`.

### 4. Declarative, Reproducible Userland (`packages/core.json`)
- All upstream binary inputs live in one lockfile (`packages/core.json`) verified against SHA-256
  and Arch Linux maintainer GPG signatures.
- `./kest core build` compiles Kest Rust binaries hermetically inside `bwrap` with
  `--remap-path-prefix`, audits 100% of ELF `DT_NEEDED` dependencies across base and catalog
  binaries, extracts Mozilla CA anchors hermetically, and produces byte-for-byte identical
  `.tar.gz` archives across repeated builds.

---

## Reference Hardware Target (Tier 1)

All subsystems are verified first in `SimPal` and `x86_64` QEMU/KVM (both direct `-kernel` and
full OVMF UEFI). The reference bare-metal laptop target is the **Dell Latitude
5420** (Intel Tiger Lake, Iris Xe `i915`, Intel AX201/AX210 Wi-Fi 6, Intel SOF audio, I2C HID
Precision Touchpad, NVMe, S0ix `s2idle`; kernel modules and firmware are pinned in
`kernel/latitude5420.toml`).

---

## Explicit Non-Goals

- **No AI bloat baked into the OS runtime.** Kest is calm, deterministic, inspectable system
  software, engineered so humans and AI agents can build *on* it cleanly through readable code,
  short contracts, and fast verification.
- **No legacy init or desktop daemon sprawl.** No systemd, D-Bus, X11, PAM/PolicyKit mazes, or
  fragile shell-script config mutators in Kest core.
- **No ambient root for users or apps.** Unprivileged user sessions talk to PID 1 strictly through
  explicit narrow IPC (`/run/kest-init.sock`); apps run under `kest-cap`.
- **No unmeasured performance claims.** Every number cites its exact command and git revision.

---

## Settled Decisions

| Decision | Choice | Rationale |
|---|---|---|
| Core/Desktop split (`#76`) | Standalone Core decoupled from optional flagship Kest Desktop (Niri) | Keep Core small, graphics-free, and open (headless or Niri/Sway/Hyprland/labwc) |
| Desktop strategy (`#76`) | Flagship Niri (Rust Wayland) + Mesa/Vulkan + Kest `kest-state` design system & layer-shell chrome | Scrollable tiling, built-in Overview, mainline `ext-background-effect` blur, `$NIRI_SOCKET` IPC, real GPU acceleration & unmodified Wayland apps, driven transactionally with zero dotfile scripts |
| Core language & deps | 10 strict zero-dependency Rust crates; `unsafe` confined strictly to `kest-pal` | Sub-second checks, auditable safety boundary, ~20k LOC total |
| Kernel strategy | External pinned minimal Linux 6.18.71 + pure-Rust BPF `kest_scx` behind `kest-pal` | Immediate hardware & Linux ELF compatibility without sacrificing long-term kernel ownership |
| Userland packaging | Single declarative GPG+SHA-256 manifest (`packages/core.json`) + ELF closure audit | Zero external patch-stacks, byte-for-byte reproducible builds, clean GPL provenance |
| Verification | 4-tier `./kest` ladder (`check` -> `sim` -> `test`/`core test`/`image` -> `bench`) | Sub-second feedback loops and zero silent skips |

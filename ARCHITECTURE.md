# Kest Architecture

Kest is designed around one core bet: **a tiny, cohesive, rigorously tested codebase built
by frontier AI agents can out-iterate legacy operating systems by 100x while staying
cleaner, faster, and safer than all of them.**

To get real-world adoption fast without sacrificing our long-term ceiling, Kest follows a
two-stage **"Falcon 9 → Starship"** architecture:

- **Stage 1 (Now): Clean-slate OS above a replaceable Linux kernel engine.**
  We treat a minimal, stripped Linux kernel strictly as a hardware-driver and syscall
  engine — giving us modern laptop hardware (GPUs, Wi-Fi 6, Bluetooth, S0ix sleep, audio,
  USB-C) and full Linux application compatibility immediately. Above the syscall boundary,
  **100% of Kest is written from scratch in strict, low-dependency Rust** (~20k–60k LOC
  total). Zero systemd, zero GNU/distro sprawl, zero D-Bus, zero Sway/Waybar/GTK glue.
- **Stage 2 (Long-term, after real adoption): Replace the kernel.**
  Because every Kest subsystem talks to the kernel through **one narrow Platform
  Abstraction Layer (`kest-pal`)** and third-party apps are cleanly isolated behind the
  Linux binary ABI, we can later swap in Kest's own clean-slate memory-safe kernel (with
  bare-metal drivers and/or a minimal driver microVM) without rewriting Kest's userspace,
  compositor, UI, or tests.

---

## System Layers

```
┌──────────────────────────────────────────────────────────────────────────┐
│  Third-Party Apps & Developer Workspaces  (Firefox, VS Code, compilers)  │
│  Unmodified Linux x86_64 ELF + Wayland + Vulkan/GBM + PipeWire           │
│  Runs in zero-overhead native capability sandboxes (/data/store)         │
├──────────────────────────────────────────────────────────────────────────┤
│  KEST DESKTOP  (kest-wayland · kest-gfx · kest-compositor · kest-shell   │
│                 · kest-term)                                             │
│  • 100% custom GPU-accelerated Wayland compositor (DRM/KMS + Vulkan/GL)  │
│  • Bar, launcher, notifications, wallpaper, clipboard, screenshots,      │
│    settings overlay, lock screen, and permission prompts LIVE IN-PROCESS │
│  • Live state updates paint on the very next frame (0 restarts)          │
├──────────────────────────────────────────────────────────────────────────┤
│  KEST CORE  (kest-init · kest-state · kest-proto · kest-cap · kest-store │
│              · kest-net · kest-audio · kest-apps · kest-cli)             │
│  • PID 1 supervisor, declarative service graph, <500ms boot              │
│  • One typed transactional system state store                            │
│  • One fast structured IPC bus (shared memory + Unix sockets)            │
│  • Capability broker (Landlock + seccomp + namespaces)                   │
│  • Immutable A/B base OS image (EROFS + dm-verity) + persistent /data    │
├══════════════════════════════════════════════════════════════════════════┤
│  KEST PAL  (kest-pal — THE STARSHIP SEAM)                                │
│  The ONLY crate allowed to call Linux syscalls, ioctls, /proc, or /sys   │
│  Traits: Process · Sandbox · AsyncIO · Ipc · Display · Input · Storage · │
│          Power · Net                                                     │
├──────────────────────────────────────────────────────────────────────────┤
│  EXTERNAL KERNEL ENGINE  (kernel/ — NOT 30M lines in this repo!)         │
│  Pinned minimal Linux binary + Kconfig + Kest custom sched_ext scheduler │
│  Cached by SHA-256 across worktrees and CI                               │
└──────────────────────────────────────────────────────────────────────────┘
```

---

## Core Architectural Decisions

### 1. External Kernel Engine (No 30M-Line Swamp in Git)
The Linux source tree does **not** live inside this repository. `kernel/` contains only:
- `kernel.lock` — pinned upstream Linux release URL and SHA-256.
- `Kconfig.kest` — minimal kernel config tailored for KVM (`virtio-*`) and our reference
  laptops (starting with the Dell Latitude 5420).
- `sched/` — Kest's own custom `sched_ext` scheduler (written in Rust/C, optimized via
  `./kest bench` for desktop latency, frame pacing, and battery life).
- `patches/` — tiny, audited patches only when strictly necessary.

The kernel binary (`vmlinuz`) and minimal modules are compiled natively on Linux **only
when `kernel/` changes**, and cached by content hash. Everyday OS edits compile Kest's
own Rust workspace in **1–2 seconds**.

### 2. The Starship Seam (`kest-pal`)
Every OS interaction goes through narrow, clean Rust traits in `kest-pal`:
- **No raw Linuxisms above PAL:** `./kest check` rejects any import of `libc`, `rustix`,
  or `/proc`/`/sys` access outside `kest-pal`.
- **Deterministic Simulation Testing (DST):** `kest-pal` has two implementations —
  `LinuxPal` (real hardware/KVM) and `SimPal` (in-process deterministic simulator with
  fake clock, fault injection, power-cut simulation, fake display hotplug, and fake input).
  Agents can test 10,000 failure scenarios in seconds without booting a VM.
- **Future Kernel Portability:** Swapping the Linux kernel for a clean-slate Kest kernel
  later means implementing `KestKernelPal` + a Linux app-compatibility lane while leaving
  all crates above `kest-pal` untouched.

### 3. One of Everything in Core System
Traditional Linux distributions scatter system behavior across systemd, D-Bus, PolicyKit,
udev, PAM, cron, syslog, NetworkManager, and hundreds of `/etc` text files. Kest replaces
all of them with small, typed Rust crates:

| Crate | Role | Initial LOC Ceiling |
|---|---|---|
| `kest-proto` | Shared wire types, IPC framing, state schema, error types (`no_std` core) | ~1,500 |
| `kest-pal` | Platform Abstraction Layer (`LinuxPal` + `SimPal`) | ~4,000 |
| `kest-state` | Transactional single source of truth for all OS & user settings (disk-durable via atomic write + `fsync`, live change subscriptions) | ~2,000 |
| `kest-init` | PID 1: early mount, device bring-up, service supervisor, structured log ring, clean shutdown & power-button handling | ~2,500 |
| `kest-cap` | Capability broker: mints & enforces explicit per-app grants (paths, network, audio, camera, mic, clipboard, GPU) via Landlock, seccomp, and namespaces | ~2,500 |
| `kest-store` | Immutable A/B base image management (EROFS + dm-verity), atomic OS updates with automatic rollback on failed boot, `/data` durability | ~2,000 |
| `kest-net` | Direct netlink + Wi-Fi (`nl80211` / minimal `wpa_supplicant` or `iwd` backend) + DHCP + DNS management, reporting live state into `kest-state` | ~3,000 |
| `kest-audio` | Clean audio control & routing over an isolated minimal PipeWire backend (zero WirePlumber/systemd/D-Bus glue) | ~1,500 |
| `kest-apps` | Content-addressed Linux app & dev-workspace manager (installs, deduplicates, sandboxes, and launches apps from `/data/store`) | ~3,000 |
| `kest-cli` | Single user command (`kest`) for settings, apps, updates, workspaces, and diagnostics | ~1,500 |

*(LOC ceilings are ratchets enforced by `./kest check`, not targets to fill. Smaller is always better.)*

### 4. 100% Custom GPU Wayland Compositor & In-Process Shell
Rather than gluing Sway, Waybar, Mako, Fuzzel, `swaybg`, GTK, D-Bus, and a config
templating engine together with shell scripts and POSIX signals, **Kest builds its own
minimal Wayland compositor and renders the entire desktop shell in the same process**:

| Crate | Role | Initial LOC Ceiling |
|---|---|---|
| `kest-wayland` | Minimal, spec-generated Wayland server implementing the real desktop core (`wl_compositor`, `wl_shm`, `linux-dmabuf`, `xdg-shell`, `wl_seat`, `wl_data_device`, `fractional-scale`, `xdg-decoration`, `pointer-constraints`, `text-input`) | ~5,000 |
| `kest-gfx` | Minimal GPU renderer on DRM/KMS + GBM + Vulkan/GLES (rounded rects, shadows, text via `skrifa`/atlas, zero-copy DMA-BUF client textures, damage tracking, atomic modesetting) | ~4,500 |
| `kest-compositor` | Window layout (clean tiling + floating), workspaces, smooth 60–240Hz animations, multi-monitor & HiDPI scaling, input routing, native clipboard history, screenshots | ~4,000 |
| `kest-shell` | Built-in UI rendered directly in the compositor: top/bottom bar, app launcher, notifications, keybinding guide, quick settings, wallpaper, lock screen, and capability permission prompts — styled by Kest's warm Tally light/dark design system | ~4,500 |
| `kest-term` | Fast, GPU-native terminal emulator (VT parser + PTY + Kest GPU text renderer, instant live theme updates) | ~3,500 |

**Why this matters:**
- Zero process restarts or signals when changing themes, fonts, layouts, or keybindings —
  everything updates on the very next GPU frame.
- Hardware GPU acceleration works in **both** QEMU (`virtio-gpu` Venus/virgl) and bare
  metal (Intel Iris Xe). No software `pixman` bottleneck.
- Real apps (Firefox, Chrome, VS Code, Steam, Blender) connect as standard Wayland
  clients with zero-copy GPU textures.

### 5. Immutable Base OS + Decoupled Sandboxed Apps
Kest cleanly separates the operating system from installed software:

- **`/system` (Read-Only, Atomic A/B Partition):**
  Contains only the Kest binaries, minimal Mesa/Vulkan userland driver slice, essential
  hardware firmware, and a tiny static POSIX base for recovery/shell basics (~50–100 MB).
  An OS update writes the inactive slot, verifies its hash, flips the boot entry, and
  automatically rolls back if the new slot fails to reach ready state.
- **`/data` (Persistent Partition — survives every update):**
  - `/data/home` — user files, safely persisted to disk within 1 second of writes.
  - `/data/state` — transactional Kest configuration and settings.
  - `/data/store` — content-addressed, deduplicated read-only layers for third-party apps
    and developer toolchains.
- **How Apps Run (`kest-apps`):**
  - Desktop apps (Firefox, VS Code, Chrome, Steam) are fetched as signed upstream Linux
    binary bundles (OCI images / verified Linux package trees unpacked into content-addressed
    layers) and launched in native Linux namespaces + Landlock + seccomp with **zero VM
    overhead**.
  - **Safe by default, effortless for developers:** Untrusted/network apps like the
    browser only see their own profile, explicit user-chosen files, the Wayland socket,
    GPU render node, and audio — never `~/.ssh` or system internals. Developer workspaces
    (`kest dev`) provide instant, native access to `git`, `cargo`, `clang`, `python`,
    `ssh`, and project directories with zero friction.
  - **Zero ABI lock-in:** Because apps carry their own deduplicated runtime libraries in
    `/data/store`, Kest never has to freeze 100 base `.so` libraries or maintain a
    60,000-package Linux distribution.

---

## Reference Hardware Target

All code runs first in deterministic simulation (`SimPal`) and QEMU/KVM (`x86_64`), and
our first bare-metal target is the **Dell Latitude 5420**:

| Component | Hardware | Kernel / Driver Engine |
|---|---|---|
| CPU / Platform | 11th Gen Intel Tiger Lake (`x86_64`) | Mainline Linux `x86_64`, `intel_pstate` |
| Graphics | Intel Iris Xe (integrated, eDP 1080p) | `i915` / `xe` DRM/KMS + Mesa Vulkan/GLES |
| Wi-Fi & Bluetooth | Intel Wi-Fi 6 AX201 / AX210 + BT 5.1/5.2 | `iwlwifi` + `firmware-iwlwifi` + Bluetooth |
| Audio | Realtek codec + Intel Smart Sound (SST) | Intel SOF (`firmware-sof-signed`) + PipeWire |
| Input | I2C HID Precision Touchpad + internal keyboard | `evdev` / `libinput` (multi-touch gestures) |
| Storage | Internal NVMe SSD + USB-C / external USB | `nvme`, `xhci`, `usb-storage` |
| Power / Sleep | ACPI S0ix (`s2idle`) Modern Standby + battery | Mainline Linux `s2idle` + ACPI battery/backlight |

Every driver and firmware required for this laptop is pinned cleanly in `kernel/`. No
untested legacy hardware drivers are compiled in.

---

## Explicit Non-Goals (Banned Complexity)

- **No AI features inside Kest.** Agents build the OS; the OS itself is calm, fast,
  predictable software.
- **No legacy init/desktop stack.** No systemd, sysvinit, `rc.d`, D-Bus for Kest core,
  X11 server, GTK/Qt in Kest UI, Sway, Waybar, Mako, Fuzzel, or text-template config
  generators.
- **No VM-hosted compilation or `bmake`/`autotools` inside Kest's build.** Kest builds
  natively on Linux in seconds.
- **No ambient root for apps.** Every app runs unprivileged with explicit capabilities.
- **No unmeasured performance claims.** Every speed or memory goal is enforced by
  `./kest bench` running side-by-side against a pinned Linux distribution.

---

## Settled Decisions

One line per irreversible decision (with its GitHub `needs-owner` issue once settled so
future agents never re-litigate closed forks):

| Decision | Choice | Why |
|---|---|---|
| Kernel strategy | External minimal Linux engine behind `kest-pal` now; Kest's own kernel in Phase 6 | Real laptop hardware & Linux apps on Day 1 without giving up clean-slate ownership |
| Core language | Strict, low-dependency Rust (hard workspace crate cap) | Memory safety + fast static verification across 20–50 parallel agents |
| Compositor & shell | 100% custom Wayland + GPU compositor with in-process Tally shell | Zero Sway/Waybar/GTK/D-Bus glue; live next-frame updates; fits in context |
| Base OS & apps | Immutable A/B EROFS `/system` + content-addressed sandboxed Linux apps in `/data/store` | Base OS stays Tinygrad-small forever with zero distro ABI lock-in |
| First hardware target | Dell Latitude 5420 (Tiger Lake, Iris Xe, AX201/AX210, SOF, S0ix) | Real daily-driving laptop before widening hardware matrix |
| Planning & tracking | Rolling-wave GitHub Issues (4 labels, <=20 open) + executable `./kest status` gates | Zero markdown checkbox rot, zero git merge conflicts, zero PM bloat |

# Kest Architecture

Kest is a single-codebase operating system designed for clarity, speed, and security.
Every subsystem is small enough to audit in full, verified at multiple tiers, and isolated
behind explicit interfaces.

To deliver usable hardware and application support early without giving up full-stack
ownership, Kest follows a two-stage kernel architecture:

- **Stage 1: Clean-slate OS above a minimal Linux kernel engine.**
  An externally pinned, stripped Linux kernel serves strictly as a hardware-driver and
  syscall engine (providing modern laptop hardware support and unmodified Linux `x86_64`
  application compatibility). Above the syscall boundary, Kest is written from scratch in
  strict, low-dependency Rust (~20k–60k LOC total) with zero systemd, D-Bus, X11, GTK/Qt,
  or GNU userland sprawl.
- **Stage 2: Replaceable kernel.**
  Because every Kest subsystem interacts with the kernel exclusively through one narrow
  Platform Abstraction Layer (`kest-pal`), Kest can later adopt a clean-slate memory-safe
  kernel (alongside a Linux syscall ABI lane for third-party apps) without rewriting Kest
  userspace, the compositor, or its test suite.

---

## System Layers

```
┌──────────────────────────────────────────────────────────────────────────┐
│  Third-Party Apps & Developer Workspaces  (browsers, editors, compilers) │
│  Unmodified Linux x86_64 ELF + Wayland + Vulkan/GBM + PipeWire           │
│  Runs in native capability sandboxes (/data/store)                       │
├──────────────────────────────────────────────────────────────────────────┤
│  KEST DESKTOP  (kest-wayland · kest-gfx · kest-compositor · kest-shell   │
│                 · kest-term · kest-desktop)                              │
│  • Custom GPU-accelerated Wayland compositor (DRM/KMS + Vulkan/GLES)     │
│  • Bar, launcher, notifications, wallpaper, clipboard, screenshots,      │
│    settings overlay, lock screen, and permission prompts in-process      │
│  • Live state updates paint on the next frame with zero restarts         │
├──────────────────────────────────────────────────────────────────────────┤
│  KEST CORE  (kest-init · kest-state · kest-proto · kest-cap · kest-store │
│              · kest-net · kest-audio · kest-apps · kest-cli              │
│              · kest-installer)                                           │
│  • PID 1 supervisor, declarative service graph, <500ms KVM cold boot     │
│  • Single typed transactional system state store                         │
│  • Structured IPC bus (shared memory + Unix sockets)                     │
│  • Capability broker (Landlock + seccomp + namespaces)                   │
│  • Immutable A/B base OS image (EROFS + dm-verity) + persistent /data    │
├══════════════════════════════════════════════════════════════════════════┤
│  KEST PAL  (kest-pal — Platform Abstraction Layer)                       │
│  The ONLY crate allowed to call Linux syscalls, ioctls, /proc, or /sys   │
│  Traits: Clock · Process · Sandbox · AsyncIO · Ipc · Display · Input ·   │
│          Storage · Power · Net                                           │
├──────────────────────────────────────────────────────────────────────────┤
│  EXTERNAL KERNEL ENGINE  (kernel/ — not vendored in git)                 │
│  Pinned minimal Linux binary + Kconfig + custom sched_ext scheduler      │
│  Content-addressed cache shared across worktrees and CI                  │
└──────────────────────────────────────────────────────────────────────────┘
```

---

## Core Architectural Decisions

### 1. External Pinned Kernel Engine
The Linux source tree is **not** checked into this repository. `kernel/` contains only:
- `kernel.lock` — pinned upstream Linux release URL and SHA-256 checksum.
- `Kconfig.kest` — minimal `x86_64` config tailored for KVM (`virtio-*`) and reference
  laptop hardware.
- `sched/` — custom `sched_ext` scheduler tuned via `./kest bench` for desktop latency,
  frame pacing, and power efficiency.
- `patches/` — minimal, audited patches only when strictly necessary.

The kernel (`vmlinuz`) and loadable hardware modules compile natively on Linux only when
`kernel/` inputs change and are cached by content hash in `~/.cache/kest/kernel/<hash>/`.
Incremental builds of the Kest Rust workspace stay under two seconds.

### 2. Platform Abstraction Layer (`kest-pal`)
Every OS interaction crosses narrow Rust traits in `kest-pal`:
- **Enforced boundary:** `./kest check` rejects imports of `libc`, `rustix`, `nix`, or
  `/proc` and `/sys` access anywhere outside `kest-pal`.
- **Deterministic Simulation Testing (DST):** `kest-pal` provides `LinuxPal` (real
  hardware and KVM) and `SimPal` (in-process deterministic simulator with virtual clock,
  fault injection, power-cut simulation, fake display hotplug, and synthetic input),
  allowing thousands of failure scenarios to run in seconds on the host.
- **Kernel portability:** Replacing the Linux kernel later requires implementing a new
  PAL backend and Linux app-compatibility lane while leaving crates above `kest-pal`
  unchanged.

### 3. Unified Core System
Instead of splitting core OS responsibilities across systemd, D-Bus, PolicyKit, udev, PAM,
cron, syslog, NetworkManager, and unstructured `/etc` text files, Kest uses small,
single-purpose Rust crates:

| Crate | Role | Initial LOC Ceiling |
|---|---|---|
| `kest-proto` | Shared wire types, IPC framing, state schema, error types (`no_std` core) | ~1,500 |
| `kest-pal` | Platform Abstraction Layer (`LinuxPal` + `SimPal` + `kest_scx` BPF loader) | ~4,850 |
| `kest-state` | Transactional single source of truth for OS and user settings (atomic write + `fsync`, live subscriptions) | ~2,000 |
| `kest-init` | PID 1: early mount, device bring-up, service supervisor, structured log ring, clean shutdown and power-button handling | ~2,500 |
| `kest-cap` | Capability broker: mints and enforces per-app grants (paths, network, audio, camera, mic, clipboard, GPU) via Landlock, seccomp, and namespaces | ~2,500 |
| `kest-store` | Immutable A/B base image management (EROFS + `dm-verity`), atomic OS updates with automatic rollback on failed boot, `/data` durability | ~2,000 |
| `kest-net` | Direct netlink + Wi-Fi (`nl80211` / minimal `wpa_supplicant` or `iwd` backend) + DHCP + DNS management, publishing live state to `kest-state` | ~3,000 |
| `kest-audio` | Audio control and routing over an isolated minimal PipeWire backend (no WirePlumber/systemd/D-Bus glue) | ~1,500 |
| `kest-apps` | Content-addressed Linux app and dev-workspace manager (installs, deduplicates, sandboxes, and launches apps from `/data/store`) | ~3,000 |
| `kest-cli` | Single user command (`kest`) for settings, apps, updates, workspaces, and diagnostics | ~1,500 |
| `kest-installer` | UEFI GPT + A/B EROFS + `/data` NVMe installer planner, protective MBR + mirrored CRC-32 GPT encoder/validator, and `kest-install` CLI | ~1,500 |

*(LOC ceilings are hard ratchets enforced by `./kest check`, not targets to fill.)*

### 4. Custom GPU Wayland Compositor & In-Process Shell
Rather than assembling Sway, Waybar, Mako, Fuzzel, GTK, D-Bus, and config templating
scripts, Kest implements its own minimal Wayland compositor and renders the desktop shell
in the same process:

| Crate | Role | Initial LOC Ceiling |
|---|---|---|
| `kest-wayland` | Minimal, spec-generated Wayland server implementing core desktop protocols (`wl_compositor`, `wl_shm`, `linux-dmabuf`, `xdg-shell`, `wl_seat`, `wl_data_device`, `fractional-scale`, `xdg-decoration`, `pointer-constraints`, `text-input`) | ~5,000 |
| `kest-gfx` | Minimal GPU renderer on DRM/KMS + GBM + Vulkan/GLES (rounded rects, shadows, text via `skrifa`/atlas, zero-copy DMA-BUF client textures, damage tracking, atomic modesetting) | ~4,700 |
| `kest-compositor` | Window layout (tiling + floating), workspaces, 60–240Hz animations, multi-monitor and HiDPI scaling, input routing, native clipboard history, screenshots | ~4,000 |
| `kest-shell` | In-process UI rendered directly by the compositor: bar, app launcher, notifications, keybinding guide, quick settings, wallpaper, lock screen, and capability permission prompts — with built-in light/dark themes and WCAG contrast checks | ~4,500 |
| `kest-term` | GPU-native terminal emulator (VT parser + PTY + Kest GPU text renderer, live theme updates) | ~3,500 |
| `kest-desktop` | Integrated KVM/bare-metal desktop session (`DesktopSession`), PID 1/desktop binary, Wayland socket test client (`kest-wl-client`), and deterministic visual scenes | ~2,700 |

**Design benefits:**
- Theme, font, layout, and keybinding updates take effect on the next GPU frame with zero
  process restarts.
- Hardware GPU acceleration works in both QEMU (`virtio-gpu` Venus/virgl) and bare metal
  (Intel Iris Xe), avoiding software `pixman` fallbacks.
- Standard Wayland applications (Firefox, Chrome, VS Code, Blender, Steam) connect with
  zero-copy DMA-BUF textures.

### 5. Immutable Base OS & Decoupled Sandboxed Apps
Kest separates the operating system image from installed applications:

- **`/system` (Read-Only, Atomic A/B Partition):**
  Contains only Kest binaries, a minimal Mesa/Vulkan userland driver slice, required
  hardware firmware, and a tiny static POSIX base for recovery (~50–100 MB). Updates write
  the inactive slot, verify its integrity, switch the boot entry, and automatically roll
  back if the new slot fails to reach ready state.
- **`/data` (Persistent Partition — survives every update):**
  - `/data/home` — user files, persisted to disk within 1 second of writes.
  - `/data/state` — transactional Kest configuration and system state.
  - `/data/store` — content-addressed, deduplicated read-only layers for third-party apps
    and developer toolchains.
- **Application execution (`kest-apps`):**
  - Desktop applications are fetched as verified upstream Linux binary bundles unpacked
    into content-addressed layers and launched in native Linux namespaces + Landlock +
    seccomp with zero VM overhead.
  - Networked apps only see their own profile, user-selected files, the Wayland socket,
    GPU render node, and audio — never `~/.ssh` or host internals. Developer workspaces
    (`kest dev`) grant direct native access to compilers, `git`, `ssh`, and project trees.
  - Because apps carry deduplicated runtime layers in `/data/store`, the base OS never
    needs to freeze hundreds of shared libraries or maintain a monolithic package distro.

---

## Reference Hardware Target (Tier 1)

All subsystems are verified first in deterministic simulation (`SimPal`) and `x86_64`
QEMU/KVM. The Tier-1 bare-metal reference target is the **Dell Latitude 5420**:

| Component | Hardware | Kernel / Driver Engine |
|---|---|---|
| CPU / Platform | 11th Gen Intel Tiger Lake (`x86_64`) | Mainline Linux `x86_64`, `intel_pstate`, `intel_idle` |
| Graphics | Intel Iris Xe (integrated, eDP 1080p) | `i915` DRM/KMS + Mesa Vulkan/GLES |
| Wi-Fi & Bluetooth | Intel Wi-Fi 6 AX201 / AX210 + BT 5.1/5.2 | `iwlwifi` + `firmware-iwlwifi` + `btusb`/`btintel` |
| Audio | Realtek codec + Intel Smart Sound (SST) | Intel SOF (`firmware-sof-signed`) + PipeWire |
| Input | I2C HID Precision Touchpad + internal keyboard | `intel-lpss-pci` + `i2c-hid-acpi` + `evdev`/`libinput` |
| Storage & USB | Internal NVMe SSD + USB-C / external USB | `nvme`, `xhci`, `typec`/`ucsi_acpi`, `usb-storage` |
| Power / Sleep | ACPI S0ix (`s2idle`) Modern Standby + battery | Mainline Linux `s2idle` + ACPI EC/battery/backlight |

Drivers and firmware for the reference platform are pinned in `kernel/`. Hardware support
widens only after the Tier-1 target is fully verified.

---

## Explicit Non-Goals

- **No AI features in the operating system.** Kest is calm, deterministic, predictable
  system software.
- **No legacy init or desktop glue.** No systemd, sysvinit, `rc.d`, D-Bus in Kest core,
  X11 server, GTK/Qt in Kest UI, Sway, Waybar, Mako, Fuzzel, or template-based config
  generators.
- **No VM-hosted builds or autotools/bmake inside Kest's build.** Kest builds natively on
  Linux in seconds.
- **No ambient root for applications.** Every app runs unprivileged with explicit
  capabilities.
- **No unmeasured performance claims.** Speed, memory, and footprint targets are verified
  by `./kest bench` against a pinned Ubuntu 24.04 LTS VM.

---

## Settled Decisions

| Decision | Choice | Rationale |
|---|---|---|
| Kernel strategy | External minimal Linux engine behind `kest-pal`; clean-slate kernel in Phase 6 | Real hardware and Linux app compatibility immediately without sacrificing long-term kernel ownership |
| Implementation language | Strict, low-dependency Rust with enforced workspace dependency caps | Memory safety, static verification, and fast incremental native builds |
| Compositor & shell | Custom Wayland + GPU compositor with in-process desktop shell | Eliminates multi-process desktop glue and enables single-frame live state updates |
| Base OS & apps | Immutable A/B EROFS `/system` + content-addressed sandboxed apps in `/data/store` | Keeps the base OS small and eliminates distro-wide ABI lock-in |
| Tier-1 hardware target | Dell Latitude 5420 (Tiger Lake, Iris Xe, AX201/AX210, SOF, S0ix) | Complete, verifiable bare-metal laptop baseline before broadening hardware matrix |
| Tracking & gates | Rolling-wave GitHub Issues (4 labels, <=20 open) + executable `./kest status` gates | Prevents stale task lists and merge-conflict hotspots |

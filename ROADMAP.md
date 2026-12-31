# Roadmap

Work always targets the lowest unfinished release milestone (or any broken/flaky invariant).
Every milestone ends with objective, machine-verified proof: deterministic simulation, live KVM
and UEFI integration tests, reproducible release builds, or head-to-head benchmarks.

**Core stays standalone and open:** Kest Core is strictly decoupled from any desktop
environment. Users can run Core headless or install other zero-systemd Wayland compositors
(Niri, Sway, Hyprland, labwc), while **Kest Desktop (Niri)** is our opinionated flagship
edition built on top of Core.

---

## 0.1.0 — Kest Core (Shipped)

Deliver a clean, fast, reproducible, independently usable `x86_64` developer OS with zero
graphics in Core:

- **10 zero-dependency Rust Core crates (~20k LOC):** `kest-proto`, `kest-pal` (sole crate
  with `unsafe`, raw syscalls, or libc FFI + pure-Rust BPF `kest_scx`), `kest-state`,
  `kest-store`, `kest-cap`, `kest-init`, `kest-net`, `kest-apps`, `kest-cli`, `kest-installer`.
- **Real Core runtime:** Kest PID 1 boots in ~115 ms in KVM (~27 MB guest RAM), attaches
  `kest_scx` (safe EEVDF fallback), configures networking via pure-Rust RFC 2131 DHCPv4,
  exposes `/run/kest-init.sock`, and supervises an unprivileged `dev` (UID 1000) Bash session
  on read-only EROFS `/system` + persistent `/data` ext4.
- **Unified `/usr/bin/kest` CLI:** Transactional `kest-state` settings (`get`/`set`/`delete`/`config`),
  data-driven content-addressed tool profiles (`available`/`install`/`update`/`remove`/`rollback`/`plan`/`apply`/`verify`
  with `nano@9.2`, `nano@9.3`, `jq@1.8.2`), and unprivileged PID 1 controls (`diag`, `sched`,
  `net`, `services`, `logs`, `poweroff`, `reboot`).
- **Reproducible release, UEFI installer & benchmarks:** Single declarative GPG+SHA-256 package
  manifest (`packages/core.json`), byte-for-byte reproducible 29 MiB KVM release tarball
  (`./kest core release`), hosted GPL/LGPL/MPL corresponding sources, OVMF-verified UEFI GPT
  A/B disk installer (`./kest image --verify-uefi --verify-install`), and head-to-head
  `./kest bench` comparisons (**Kest Core vs. Ubuntu 24.04 LTS minimal VM**).

---

## 0.1.1 — Online Transactional Packages

Extend `/usr/bin/kest` from the offline bundled catalog to live signed upstream repositories
while preserving full generation isolation and instant rollback:

- Online `kest install` consuming GPG-signed Arch `core` / `extra` repositories directly in
  Rust (**no `pacman`, no Nix, no AUR**) into content-addressed `/data/store` generations.
- `kest search` for querying pinned/signed packages and `kest gc` for safe garbage collection
  of unreferenced store blobs outside live/rollback generations.

---

## 0.1.2 — Live Signed Atomic A/B OS Self-Updates

Close the loop on end-to-end immutable OS updates:

- Live signed atomic A/B OS self-updates (`kest update --system`) fetching verified EROFS
  `/system` + UKI updates into the inactive slot.
- Automatic boot health-check and crash-safe rollback to the previous known-good slot on boot
  failure, preserving `/data` and `kest-state`.

---

## 0.2.0 — Kest Desktop (Niri) & Bare-Metal Laptop

Build our opinionated flagship desktop edition on top of standalone Kest Core (while keeping
Core open for headless use or Sway/Hyprland/labwc):

- **Niri flagship compositor + Mesa/Vulkan:** Upstream **Niri** (Rust Wayland compositor with
  scrollable tiling, built-in Overview, mainline `ext-background-effect` blur, and
  `$NIRI_SOCKET` IPC) + Mesa/Vulkan for real hardware GPU acceleration (`virtio-gpu` in KVM,
  Intel Iris Xe on Dell Latitude 5420) and unmodified Linux Wayland apps on Day 1.
- **Unified `kest-state` design system & layer-shell chrome:** One typed, transactional state
  store owns palette, typography, spacing, blur, bar, launcher, notifications, outputs, and
  keybindings — compiling and live-reloading Niri (`$NIRI_SOCKET`) and Kest's unified
  layer-shell chrome atomically with zero fragile dotfile scripts.
- **PipeWire audio & Wi-Fi 6:** Minimal PipeWire audio integration and `kest-net` Wi-Fi 6
  (`iwlwifi`) + volume/brightness/battery/S0ix sleep controls surfaced in `kest` and the bar.
- **`kest-cap` GUI app sandboxing:** Browsers and untrusted desktop apps run under Landlock +
  seccomp + namespaces while keeping native developer speed.
- **Dell Latitude 5420 bare-metal & benchmarks:** Full unplugged HIL enablement
  (`docs/HARDWARE_LATITUDE_5420.md`) plus head-to-head benchmarks vs. **Ubuntu Desktop** and
  **Omarchy** (boot time, idle RAM, frame/wakeup latency, footprint).

---

## 0.2.x — Daily-Driver Polish & Developer Workspaces

- Daily-driver polish across desktop workflows, sleep/resume, and peripheral ergonomics.
- Broader laptop hardware enablement (AMD laptops, ThinkPad, Framework).
- Single-file declarative machine export/rehydration (`kest export --machine` / `kest apply`).
- Isolated `kest dev` workspaces with per-project toolchains and clean teardown.

---

## 0.3.0 — Verified Boot, Tuned Scheduling & `aarch64`

- **Hardware-rooted verified boot:** UEFI Secure Boot + `dm-verity` on `/system` + LUKS2/TPM2
  encryption on `/data`.
- **Power-tuned `kest_scx`:** Battery-aware interactive/background scheduling tuned against
  real laptop power-draw benchmarks.
- **`aarch64` support:** First-class `aarch64` Core + Desktop builds alongside `x86_64`.

---

## Long-Term — Progressive Ownership & Clean-Slate Rust Kernel

Because `unsafe`, raw syscalls, and libc FFI are confined strictly to `kest-pal`, Kest
replaces upstream components only where a Kest Rust implementation measurably beats them on
real usability and `./kest bench` — culminating in a clean-slate, memory-safe Rust kernel
behind `kest-pal` (with a Linux syscall ABI lane for third-party applications).

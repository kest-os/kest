# Roadmap

Work always targets the lowest unfinished release milestone (or any broken/flaky invariant).
Every milestone ends with objective, machine-verified proof: deterministic simulation, live KVM
and UEFI integration tests, reproducible release builds, or head-to-head benchmarks against
stock Linux.

---

## Kest 0.1 — Core OS (Current Release)

Deliver a clean, fast, reproducible, independently usable `x86_64` developer OS with zero
graphics in Core:

- **10 zero-dependency Rust Core crates (~20k LOC):** `kest-proto`, `kest-pal` (sole crate
  with `unsafe` + pure-Rust BPF `kest_scx`), `kest-state`, `kest-store`, `kest-cap`,
  `kest-init`, `kest-net`, `kest-apps`, `kest-cli`, `kest-installer`.
- **Real Core runtime:** Kest PID 1 boots in ~115 ms in KVM, attaches `kest_scx` (safe EEVDF
  fallback), configures networking via pure-Rust RFC 2131 DHCPv4, exposes `/run/kest-init.sock`,
  and supervises an unprivileged `dev` (UID 1000) Bash session on read-only EROFS `/system` +
  persistent `/data` ext4.
- **Unified `/usr/bin/kest` CLI:** Transactional `kest-state` settings (`get`/`set`/`delete`/`config`),
  data-driven content-addressed tool profiles (`available`/`install`/`update`/`remove`/`rollback`/`plan`/`apply`/`verify`
  with `nano@9.2`, `nano@9.3`, `jq@1.8.2`), and unprivileged PID 1 controls (`diag`, `sched`,
  `net`, `services`, `logs`, `poweroff`, `reboot`).
- **Reproducible release & UEFI installer:** Single declarative GPG+SHA-256 package manifest
  (`packages/core.json`), byte-for-byte reproducible 29 MiB KVM release tarball (`./kest core release`),
  GPL source provenance archive, and OVMF-verified bootable UEFI GPT A/B disk image + live
  `kest-install` (`./kest image --verify-uefi --verify-install`).

**Release proof:** From a fresh download, boot in KVM, verify `kest_scx` + DHCPv4 + read-only
`/system`, clone a real C project over HTTPS, edit it, build it (`make CC=cc`), run its tests,
exercise `kest` settings/scheduler/catalog rollback, power off cleanly (`kest poweroff`), reboot
offline, and continue working with zero data loss.

---

## Kest 0.2 — Opinionated Sway Desktop & Bare-Metal Laptop

Build a super coherent, opinionated, keyboard-first desktop environment (Omarchy-level taste and
ergonomics built on top of a real transactional OS core) while keeping Core independently usable:

- **Sway + wlroots + Mesa/Vulkan desktop layer:** Real hardware GPU acceleration (`virtio-gpu`
  in KVM, Intel Iris Xe on Dell Latitude 5420) and unmodified Linux Wayland applications
  (Firefox, Neovim/editors, Ghostty/foot, full dev toolchains) on Day 1.
- **Transactional coherence engine (`kest-state` -> Desktop):** One typed, rollback-safe state
  store owns theme, palette, typography, gaps, bar, launcher, notifications, outputs, and
  keybindings — compiling configs atomically and live-reloading Sway + desktop components with
  zero fragile bash dotfile scripts.
- **Real audio & Wi-Fi controls:** Minimal PipeWire audio backend (`kest-audio`) and `kest-net`
  Wi-Fi 6 (`iwlwifi`) + volume/brightness/battery/S0ix sleep controls surfaced in `kest` CLI
  and the desktop bar.
- **Sandboxed real apps (`kest-cap`):** Browsers and untrusted desktop apps run under Landlock +
  seccomp + namespaces; developer workspaces run natively at full speed.
- **Bare-metal Dell Latitude 5420 enablement:** Flash UEFI image, install to NVMe via
  `kest-install`, and pass the full unplugged HIL checklist (`docs/HARDWARE_LATITUDE_5420.md`).

**Exit criteria:** Daily-drive Kest 0.2 unplugged on the Dell Latitude 5420 (and in KVM) with
hardware GPU acceleration, Wi-Fi 6, audio, multi-touch input, S0ix sleep/resume, instant atomic
theme switching, and zero data loss across A/B OS updates.

---

## Kest 0.3+ — Progressive Vertical Integration & Benchmarking

Once Kest is a rock-solid daily driver:

- Expand hardware support beyond the Dell Latitude 5420 baseline.
- Drive continuous head-to-head improvements via `./kest bench` vs stock Linux (boot time, idle
  RAM, image footprint, `kest_scx` latency, power efficiency).
- Replace upstream components (audio/net helpers, desktop shell components, or a custom Wayland
  compositor) **only** where our Rust implementation measurably beats upstream on real usability
  and benchmarks.
- **Long-term (Stage 3):** Implement a clean-slate, memory-safe Rust kernel behind the existing
  `kest-pal` interface (with a Linux syscall ABI lane for third-party applications), cutting over
  subsystem by subsystem against the same simulation, KVM, and benchmark suites.

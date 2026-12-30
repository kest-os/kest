# Kest

**Kest is a clean, fast, modern operating system.** The system core, desktop compositor,
security model, and configuration store are designed together as one cohesive Rust
codebase with strict architectural boundaries and reproducible verification.

## Architecture at a Glance

- **Userspace:** Written from scratch in strict, low-dependency Rust (~20k–60k LOC target)
  with no systemd, D-Bus, X11, GTK/Qt, or legacy shell glue.
- **Kernel strategy:** Runs above a thin, externally pinned minimal Linux kernel behind a
  narrow Platform Abstraction Layer (`kest-pal`) for immediate hardware support and Linux
  application compatibility, while keeping the entire OS portable to a clean-slate Kest
  kernel long term.
- **Desktop:** Custom GPU-accelerated Wayland compositor (`DRM/KMS` + `GBM` + Vulkan/GLES)
  with an in-process shell (bar, launcher, notifications, settings, lock screen,
  permission prompts) and GPU-native terminal.
- **Storage & apps:** Immutable A/B base OS (`/system` on EROFS + `dm-verity`) with
  persistent `/data` and content-addressed, capability-sandboxed Linux applications
  (Landlock + seccomp + namespaces) decoupled from the base image.
- **Target platforms:** `x86_64` KVM virtual machines for development and CI, and the
  **Dell Latitude 5420** (Intel Tiger Lake, Iris Xe, Intel Wi-Fi 6, Intel SOF audio,
  I2C HID touchpad, S0ix sleep) as the Tier-1 reference laptop.

## Status

Phases 0–4 software & tooling are complete (**17 zero-dependency Rust crates**,
`./kest image` bootable UEFI USB builder, `kest-install` NVMe A/B installer,
Dell Latitude 5420 hardware/firmware manifest & [HIL checklist](docs/HARDWARE_LATITUDE_5420.md)).
Ready for bare-metal flashing on the **Dell Latitude 5420** and **Phase 5 — Performance
& Benchmarking**!

## Documentation

- [ARCHITECTURE.md](ARCHITECTURE.md) — System layers, crate boundaries, storage/security
  model, and hardware targets.
- [ROADMAP.md](ROADMAP.md) — Ordered milestones and objective completion criteria.
- [docs/VERIFICATION.md](docs/VERIFICATION.md) — Build tooling (`./kest`), 4-tier
  verification ladder, crate contracts, and benchmarking.
- [CONTRIBUTING.md](CONTRIBUTING.md) — Engineering standards, coding rules, and review
  policy.

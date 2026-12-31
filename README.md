# Kest

**Kest is a clean, fast, modern operating system built from first principles.**
Its core OS spine — PID 1 supervisor, transactional state store, immutable A/B storage,
capability sandbox, pure-Rust networking, pure-Rust BPF `sched_ext` scheduler, unified
CLI, and UEFI disk installer — is written in strict, zero-dependency Rust behind one
narrow Platform Abstraction Layer (`kest-pal`).

## Kest Core 0.1 at a Glance

- **10 zero-dependency Rust crates (~20k LOC):** `kest-proto`, `kest-pal`, `kest-state`,
  `kest-store`, `kest-cap`, `kest-init`, `kest-net`, `kest-apps`, `kest-cli`, and
  `kest-installer`. Zero third-party Rust dependencies (`0/25` direct, `0/120` transitive),
  and **100% of `unsafe` isolated inside `kest-pal`**.
- **External pinned minimal Linux kernel (`6.18.71`) + `kest_scx`:** Linux runs strictly
  as a replaceable hardware-driver and syscall engine beneath `kest-pal`, paired with our
  pure-Rust BPF `sched_ext` scheduler (`kest_scx`, switchable live via `kest sched`).
- **Immutable `/system` + persistent `/data` + transactional tools:** Read-only EROFS
  `/system` with atomic A/B rollback, persistent `/data` ext4, transactional `kest-state`
  configuration, and a content-addressed offline tool catalog (`kest install/update/rollback/verify`).
- **Declarative, verified userland (`packages/core.json`):** 51 pinned upstream POSIX and
  developer packages verified by SHA-256 + Arch Linux maintainer GPG signatures and audited
  for complete ELF `DT_NEEDED` closure at build time — assembled into a **29 MiB** byte-for-byte reproducible KVM release (alongside an OVMF-verified UEFI GPT + `kest-install` disk-installer proof via `./kest image`).
- **No systemd, no D-Bus, no `sudo`:** Unprivileged `dev` communicates cleanly with PID 1
  over `/run/kest-init.sock` (`kest diag`, `kest sched`, `kest net`, `kest logs`, `kest poweroff`).

## Try Kest Core 0.1

### From a Release Archive (`x86_64` Linux with `/dev/kvm`, QEMU, Python 3.9+)

```sh
curl -fsSLO https://github.com/kest-os/kest/releases/download/v0.1.0/kest-core-0.1.0-x86_64.tar.gz
curl -fsSLO https://github.com/kest-os/kest/releases/download/v0.1.0/kest-core-0.1.0-x86_64.tar.gz.sha256
sha256sum -c kest-core-0.1.0-x86_64.tar.gz.sha256
tar xzf kest-core-0.1.0-x86_64.tar.gz && cd kest-core-0.1.0-x86_64
./kest
```

### From Source

```sh
git clone https://github.com/kest-os/kest && cd kest
./kest check && SEED=42 ./kest sim
./kest run
```

## Measured Performance (`./kest bench --runs 3`, rev `d8af6f426aff`)

Head-to-head on identical KVM hardware (`2 vCPU, 512M RAM, virtio-blk + virtio-rng`) comparing
**Kest Core 0.1 vs. Ubuntu 24.04 LTS minimal VM** (`release-20261211`):

| Metric | Kest Core 0.1 | Ubuntu 24.04 LTS minimal VM | Delta |
| --- | --- | --- | --- |
| Cold boot to ready (direct `-kernel` KVM) | **115.6 ms** | 1,993.7 ms | **17.2× faster** (-94.2%) |
| Cold boot via full OVMF UEFI (`./kest image`) | **540.4 ms** | — | Full UKI + GPT + `kest_scx` |
| Guest RAM used at ready (`MemTotal - Avail`) | **27.1 MB** | 147.6 MB | **5.5× smaller** (-81.7%) |
| Core IPC RTT (live KVM, `n=200`) | **1.10 µs** p50 (`6.37 µs` p99) | — | Framed `kest-pal` IPC |
| `StateStore` durable commit (`n=100`) | **5 µs** p50 (`10 µs` p99) | — | CRC-32 + A/B atomic `fsync` |
| Contended wakeup p99 (`kest_scx` vs EEVDF) | **52 µs** (`kest_scx`) | 12,147 µs (EEVDF) | **233.6× lower p99** |
| Workspace incremental / clean build | **0.028 s** / **1.65 s** | — | 10 crates, 0 third-party deps |
| Reproducible Core 0.1 release tarball | **29 MiB** | — | Byte-for-byte identical SHA-256 |

## What's Next — Standalone Core + Kest 0.2.0 Desktop (Niri)

**Kest Core stays standalone and open.** Core is strictly decoupled from any desktop
environment — you can run it headless or install any zero-systemd Wayland compositor
(Niri, Sway, Hyprland, labwc).

On top of Core, **Kest 0.1.1** adds online `kest install` consuming signed Arch `core`/`extra`
repos directly (no `pacman`, no Nix, no AUR) into isolated `/data/store` generations, and
**Kest 0.1.2** adds live signed atomic A/B OS self-updates (`kest update --system`).

**Kest 0.2.0 — Kest Desktop** is our opinionated flagship desktop edition built on top of
Core with **Niri** (Rust Wayland compositor with scrollable tiling, built-in Overview,
mainline `ext-background-effect` blur, and `$NIRI_SOCKET` IPC) + Kest's unified `kest-state`
design system & layer-shell chrome, PipeWire audio, Wi-Fi 6, `kest-cap` GUI app sandboxing,
bare-metal **Dell Latitude 5420** enablement, and head-to-head benchmarks vs. Ubuntu Desktop
and Omarchy.

## Documentation

- [ARCHITECTURE.md](ARCHITECTURE.md) — System layers, crate contracts, vertical integration strategy, and 0.2.0 Niri desktop design.
- [ROADMAP.md](ROADMAP.md) — Versioned milestones (`0.1.0 Core` -> `0.1.1` -> `0.1.2` -> `0.2.0 Niri Desktop` -> `0.2.x` -> `0.3.0`).
- [docs/VERIFICATION.md](docs/VERIFICATION.md) — `./kest` CLI, 4-tier verification ladder, Core release pipeline, and benchmarks.
- [CONTRIBUTING.md](CONTRIBUTING.md) — First-principles engineering standards and review policy.

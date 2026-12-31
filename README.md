# Kest

Kest is an indestructible, ultra-fast `x86_64` developer laptop operating system written in
strict, zero-dependency Rust on top of a pinned Linux kernel. Its standalone Core spine
(PID 1 supervisor, transactional state store, immutable A/B storage, capability sandbox,
pure-Rust networking, pure-Rust BPF `sched_ext` scheduler, unified CLI, and UEFI disk
installer) sits behind one narrow Platform Abstraction Layer (`kest-pal`), with the flagship
Kest Desktop layered cleanly on top.

## Kest Core 0.1 at a Glance

- **10 zero-dependency Rust crates (~20k LOC):** `kest-proto`, `kest-pal`, `kest-state`,
  `kest-store`, `kest-cap`, `kest-init`, `kest-net`, `kest-apps`, `kest-cli`, and
  `kest-installer`. Zero third-party Rust dependencies (`0/25` direct, `0/120` transitive),
  with all `unsafe`, raw syscalls, and libc FFI isolated inside `kest-pal`.
- **External pinned Linux kernel (`6.18.71`) + `kest_scx`:** Linux runs strictly as a
  replaceable driver and syscall engine beneath `kest-pal`, paired with our pure-Rust BPF
  `sched_ext` scheduler (`kest_scx`, switchable live via `kest sched`).
- **Immutable `/system` + persistent `/data` + transactional tools:** Read-only EROFS
  `/system` with atomic A/B rollback, persistent `/data` ext4, transactional `kest-state`
  configuration, and a content-addressed offline tool catalog (`kest install/update/rollback/verify`).
- **Declarative, verified userland (`packages/core.json`):** 51 pinned upstream POSIX and
  developer packages verified by SHA-256 and Arch Linux maintainer GPG signatures, audited for
  complete ELF `DT_NEEDED` closure at build time, and assembled into a 29 MiB byte-for-byte
  reproducible KVM release (plus an OVMF-verified UEFI GPT + `kest-install` disk-installer
  proof via `./kest image`).
- **No systemd, no D-Bus, no `sudo`:** Unprivileged `dev` communicates with PID 1 over
  `/run/kest-init.sock` (`kest diag`, `kest sched`, `kest net`, `kest logs`, `kest poweroff`).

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
| Cold boot to ready (direct `-kernel` KVM) | **115.6 ms** | 1,993.7 ms | **17.2x faster** (-94.2%) |
| Cold boot via full OVMF UEFI (`./kest image`) | **540.4 ms** | - | Full UKI + GPT + `kest_scx` |
| Guest RAM used at ready (`MemTotal - Avail`) | **27.1 MB** | 147.6 MB | **5.5x smaller** (-81.7%) |
| Core IPC RTT (live KVM, `n=200`) | **1.10 us** p50 (`6.37 us` p99) | - | Framed `kest-pal` IPC |
| `StateStore` durable commit (`n=100`) | **5 us** p50 (`10 us` p99) | - | CRC-32 + A/B atomic `fsync` |
| Contended wakeup p99 (`kest_scx` vs EEVDF) | **52 us** (`kest_scx`) | 12,147 us (EEVDF) | **233.6x lower p99** |
| Workspace incremental / clean build | **0.028 s** / **1.65 s** | - | 10 crates, 0 third-party deps |
| Reproducible Core 0.1 release tarball | **29 MiB** | - | Byte-for-byte identical SHA-256 |

## Standalone Core & Desktop Direction

Kest Core stays standalone and decoupled from any desktop environment. You can run Core headless
or pair it with any zero-systemd Wayland compositor (Niri, Sway, Hyprland, labwc). Our
opinionated flagship desktop edition builds on top of Core with **Niri** (Rust scrollable-tiling
Wayland compositor with built-in Overview, mainline `ext-background-effect` blur, and
`$NIRI_SOCKET` IPC) plus Kest's unified `kest-state` design system and layer-shell chrome.

Upcoming releases and priorities live in
[GitHub Milestones](https://github.com/kest-os/kest/milestones) and
[Issues](https://github.com/kest-os/kest/issues).

## Documentation

- [ARCHITECTURE.md](ARCHITECTURE.md): System layers, crate contracts, and vertical integration strategy.
- [docs/VERIFICATION.md](docs/VERIFICATION.md): `./kest` CLI, 4-tier verification ladder, Core release pipeline, and benchmarks.
- [CONTRIBUTING.md](CONTRIBUTING.md): Engineering standards and review policy.
- [GitHub Milestones](https://github.com/kest-os/kest/milestones): Live release tracking.

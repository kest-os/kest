# Build & Verification (`./kest`)

`tools/kest/` implements Kest's zero-dependency Python 3.11+ build, verification, release, and
benchmarking CLI (`./kest`).

---

## Design Principles

1. **Native host compilation.** Core crates compile natively on `x86_64` Linux in milliseconds
   (`0.03s` incremental, `1.65s` clean). KVM is used to boot and test the real OS.
2. **Direct kernel boot + VM snapshots + full OVMF UEFI.** Unit KVM tests boot directly with
   `-kernel vmlinuz -initrd ...` and fork from a memory snapshot in ~60 ms. Full UEFI boot and
   live disk installation are verified separately via `./kest image --verify-uefi --verify-install`.
3. **Hermetic, reproducible builds.** Kernel builds (`~/.cache/kest/kernel/`), verified Arch
   packages (`~/.cache/kest/packages/`), and the pinned Ubuntu benchmark rival are content-addressed
   and cached. `./kest core release` compiles static musl binaries inside `bwrap` with
   `--remap-path-prefix`, audits 100% of ELF `DT_NEEDED` dependencies, and proves byte-for-byte
   identical `.tar.gz` SHA-256 outputs.
4. **Zero silent skips.** No check may pass on a stale build, zero executed tests, a swallowed
   exit status, a kernel oops/`BUG:`/`WARNING:`/panic, or an unclean shutdown.

---

## The Verification Ladder

### Tier 0 — Static & Architectural Checks (`./kest check`, <1 s)
- `cargo check --workspace --all-targets` and `cargo clippy --workspace --all-targets -- -D warnings`.
- **Dependency budget:** enforces `tools/kest/budgets.toml` caps (`0/25` direct, `0/120` transitive)
  and banned framework crates.
- **PAL & `unsafe` guards:** enforces that zero crates outside `crates/kest-pal` reference
  `libc`/`rustix`/`nix`/`/proc`/`/sys` or `unsafe`.
- **Contract & LOC guard:** verifies every crate's `CONTRACT.md` (<=80 lines) and LOC ceiling.
- **No-shell-glue guard:** rejects runtime shell scripts inside `crates/`.
- **`./kest check --self-test`:** runs the host unit test suite across `tools/kest/test_*.py`.

### Tier 1 — Deterministic Simulation (`SEED=42 ./kest sim`, <4 s)
Runs on the host using `SimPal` (100% deterministic from `SEED`):
- 21,000 simulated power cuts across `kest-state` and `kest-store`.
- 10,000 simulated crash loops and dependency/shutdown tests for `kest-init`.
- Capability policy attenuation, revocation, and launch gating tests for `kest-cap`.
- RTNETLINK, DHCPv4, DNS, Wi-Fi FSM tests for `kest-net`.
- Transactional profile catalog, rollback, and `kest-state` settings tests for `kest-cli`.
- GPT layout, CRC-32, and crash-safe installation simulation for `kest-installer`.

### Tier 2 — Live KVM, Core Release & UEFI Verification
- **`./kest test --all`:** Direct-boot KVM tests for boot latency (<500 ms), serial framing,
  hardware RNG freshness across snapshots, ACPI clean poweroff, 2-phase `SIGKILL` hard
  power-cut durability, 3-boot EROFS A/B trial rollback, and 9/9 live kernel capability escape
  negative tests (`kest-cap`).
- **`./kest look`:** Live KVM framebuffer + 440 Hz audio scene verification.
- **`./kest core test`:** End-to-end Core 0.1 release verification:
  - Double hermetic build proving identical `.tar.gz` SHA-256 + full ELF `DT_NEEDED` audit.
  - Fresh tarball extract, boot to unprivileged UID 1000 shell, read-only `/system`, `kest_scx`
    attached, real DHCPv4 lease acquired, default `kest-state` editor.
  - Live `kest sched eevdf` <-> `scx`, transactional `kest set/get editor`, multi-package
    offline catalog (`jq@1.8.2`, `nano@9.2` <-> `nano@9.3`) install/update/plan/rollback/verify.
  - Live HTTPS `curl` + `git clone` -> `make CC=cc` -> 76/76 tests -> `diff` + `tar.gz`.
  - Guest `kest poweroff` clean save -> `--offline` reboot persistence -> `--trial` isolation ->
    tampered `system.erofs` preflight rejection.
- **`./kest image --profile kvm --verify-uefi --verify-install`:** Cold OVMF UEFI boot of UKI +
  GPT image, live `kest-install` onto a blank disk, and cold OVMF UEFI boot off the installed disk.

### Tier 3 — Head-to-Head Benchmarks & Boot Profiling (`./kest bench`, `./kest profile`)
- Measures Kest side-by-side against pinned Ubuntu 24.04 LTS on identical KVM hardware: cold
  boot, host RSS, guest `MemUsed`, image size, IPC RTT, `StateStore` atomic commit latency,
  contended `kest_scx` vs EEVDF wakeup latency, and build/LOC metrics.
- `./kest profile boot` emits exact per-stage boot timing from QEMU launch to `KEST_INIT_READY`.

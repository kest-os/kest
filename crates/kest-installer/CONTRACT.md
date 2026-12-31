# `kest-installer` Contract

## 1. Responsibility
Provides Kest's safe, deterministic UEFI GPT + A/B EROFS + persistent `/data` NVMe disk partition planner, CRC-32 GPT encoder/validator, and `kest-install` installer for the Dell Latitude 5420 and generic `x86_64` UEFI systems.

## 2. Public Interface & Invariants
- Public API:
  - GPT planner & codec (`gpt`): `SECTOR_SIZE`, `ALIGN_SECTORS`, `MIN_DISK_BYTES`, `ESP_BYTES`, `SYSTEM_SLOT_BYTES`, `GPT_SIGNATURE`, `PartitionKind`, `PartitionSpec`, `DiskPlan`, `GptImage`, `plan_ab_layout`, `plan_target_from_source`, `parse_gpt_table`, `build_protective_mbr`, `encode_gpt_image`, `validate_gpt_header`
  - Installer (`install`): `InstallRequest`, `InstallReport`, `execute_install`, `DiskInstallRequest`, `DiskInstallReport`, `install_disk`
  - Binary (`main.rs`): `kest-install` CLI (`--plan`, `--install <target> --source <source> [--dry-run] [--yes]`, `--help`)
- Invariant 1 (Pure safe Rust & PAL purity): `#![forbid(unsafe_code)]`; zero third-party crates; zero `libc`/`rustix`/`nix`, raw syscalls, `/proc`, `/sys`, `std::fs`, or `std::time::Instant` — all storage crosses `kest-pal::Storage` and `kest-store`.
- Invariant 2 (UEFI GPT correctness & alignment): Every planned partition (`KEST_ESP`, `KEST_SYS_A`, `KEST_SYS_B`, `KEST_DATA`) is 1 MiB (`2048`-sector) aligned, strictly non-overlapping, inside `[first_usable_lba..=last_usable_lba]`, and protected by verified UEFI CRC-32 primary and backup GPT headers plus a valid `0xEE`/`0x55AA` protective MBR.
- Invariant 3 (Fail-closed install safety): Rejects disks `< 2 GiB`, rejects `source == target`, rejects SHA-256 mismatch on the staged `/system` EROFS image with `Error::CorruptFrame`, and performs zero storage mutations in `dry_run = true` mode.

## 3. Allowed Dependencies & PAL Traits Used
- Internal crates: `kest-proto`, `kest-pal`, `kest-store`
- Third-party crates: none (`0` direct, `0` transitive)
- PAL traits: `Storage`

## 4. Explicit Non-Goals
- Direct block-device `ioctl`s or formatting tools (`mkfs.vfat`/`mkfs.ext4` invoked by host `./kest image` or recovery tooling).
- Interactive TUI wizard or dual-boot OS probing.

## 5. LOC Budget
LOC budget: 1500

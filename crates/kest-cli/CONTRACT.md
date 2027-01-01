# `kest-cli` Contract

## 1. Responsibility
Implements Kest's single unified user command (`kest`) covering transactional `kest-state` settings, data-driven content-addressed tool profiles with atomic generations/rollback, PID 1 control IPC (`/run/kest-init.sock`), and Core 0.1 login/editor dispatch.

## 2. Public Interface & Invariants
- Public API:
  - Command parser (`args`): `Command`, `SchedMode`, `USAGE_TEXT`, `parse_args`
  - Library executor (`exec`): `CliContext`, `execute_command` (deterministic execution over `Pal`, `StateStore`, `AppManager`, `CapBroker`, `AbStore`)
  - PID 1 control client (`control`): `DEFAULT_INIT_SOCK`, `socket_path`, `request`
  - Tool profile engine (`profile`): `Catalog`, `CatalogPackage`, `CatalogEntry`, `ProfileStore`, `ProfileGcReport`, `EMPTY_PROFILE`, `compare_versions`, `parse_profile_text`, `format_profile`, `lock_root`, `current_generation`, `generation_profile`, `generation_parent`, `list_history`
  - Online repository CLI (`repo_cmd`): `repo_cache_root`, `run_repo_sync`, `run_search`, `import_from_online_repo`, `decompress_archive_bounded` (`kest repo sync`, `kest search`, and online transactional `kest install [--online]`)
  - User session & settings (`session`): `open_user_state`, `get_setting`, `set_setting`, `delete_setting`, `list_settings`, `run_login`, `run_edit`
  - Binary (`kest`): static musl executable installed as `/usr/bin/kest` with `argv[0]` dispatch (`edit`, catalog tool symlinks) and full Core 0.1 subcommands.
- Invariant 1 (Pure safe Rust & PAL purity): `#![forbid(unsafe_code)]`; zero third-party crates; zero `libc`/`rustix`/`nix`, raw syscalls, `/proc`, or `/sys`.
- Invariant 2 (Data-driven transactional profiles): Catalog packages are loaded dynamically from `manifest.tsv` with SHA-256 verification before installation; generations stage verified hard-links from `kest-apps`/`kest-store` and switch `current` atomically after `fsync`, preserving prior generations for rollback and surviving damaged selections cleanly.
- Invariant 3 (Transactional settings via `kest-state`): User settings (`editor`, etc.) commit atomically through `kest-state::StateStore` rather than ad-hoc flat files.
- Invariant 4 (Unprivileged PID 1 control): Scheduler switching (`kest sched`), network/system diagnostics, logs, and clean `poweroff`/`reboot` communicate over `/run/kest-init.sock` without `sudo`, setuid root, or D-Bus.

## 3. Allowed Dependencies & PAL Traits Used
- Internal crates: `kest-proto`, `kest-pal`, `kest-state`, `kest-store`, `kest-cap`, `kest-apps`
- Third-party crates: none (`0` direct, `0` transitive)
- PAL traits: `Clock`, `Process`, `Sandbox`, `Storage`, `Power`

## 4. Explicit Non-Goals
- Direct Linux syscalls, `unsafe` code, setuid privilege escalation, or D-Bus/systemd dependencies.
- `pacman`, Nix, AUR helpers, or untrusted unsigned package installation.

## 5. LOC Budget
LOC budget: 2850

# `kest-cli` Contract

## 1. Responsibility
Provides Kest's unified user-facing `kest` command-line interface for live `kest-state` settings, sandboxed `kest-apps` management, `kest dev` workspaces, A/B `kest-store` update inspection, network/audio controls, and system diagnostics.

## 2. Public Interface & Invariants
- Public API:
  - Parser (`args`): `Command`, `SchedMode`, `parse_args`, `USAGE_TEXT`
  - Executor (`exec`): `CliOutput`, `CliContext`, `execute_command`, `run_argv`, `parse_state_value`, `format_state_value`
  - Binary (`main.rs`): `kest` user command wired over `LinuxPal`
- Invariant 1 (Pure safe Rust & PAL purity): `#![forbid(unsafe_code)]`; zero third-party crates; zero `libc`/`rustix`/`nix`, raw syscalls, `/proc`, `/sys`, `std::fs`, or `std::time::Instant` — all state, storage, process, and clock calls cross `kest-pal` and Kest core crates.
- Invariant 2 (Deterministic exit codes & output): Usage/parse failures return exit code `2` with `USAGE_TEXT` on `stderr`; runtime/store/permission errors return exit code `1` with structured error diagnostics on `stderr`; successful commands return exit code `0` with deterministic, sorted `stdout`.
- Invariant 3 (Transactional state mutations): Every `kest set`, `kest delete`, `kest audio volume`, `kest audio mute`, and `kest sched <scx|eevdf>` commits through `StateStore` atomically so desktop shell, audio, scheduler, and network subscribers observe updates on the next tick/frame without restarts.

## 3. Allowed Dependencies & PAL Traits Used
- Internal crates: `kest-proto`, `kest-pal`, `kest-state`, `kest-store`, `kest-cap`, `kest-apps`
- Third-party crates: none (`0` direct, `0` transitive)
- PAL traits: `Clock`, `Storage`, `Process`, `Power`

## 4. Explicit Non-Goals
- Direct Linux syscalls, network sockets, or filesystem I/O outside `kest-pal`.
- Host build/test orchestration (owned by `./kest` in `tools/kest/`).
- Interactive TUI frameworks or third-party CLI parsers (`clap`).

## 5. LOC Budget
LOC budget: 1500

# `kest-init` Contract

## 1. Responsibility
PID 1 supervisor, early filesystem mount orchestrator, Core 0.1 interactive session supervisor, `kest_scx` policy controller, `/run/kest-init.sock` control IPC, structured log ring, and clean power-off/reboot controller for Kest OS.

## 2. Public Interface & Invariants
- Public API (`kest_init`):
  - Structured logging (`log`): `LogLevel`, `LogEntry`, `LogRing`, `DEFAULT_LOG_CAPACITY`, `MAX_LOG_CAPACITY`, `MAX_LOG_MSG_BYTES`
  - Service supervisor (`supervisor`): `RestartPolicy`, `ServiceSpec`, `ServiceRuntimeStatus`, `ServiceSnapshot`, `SupervisorEvent`, `Supervisor` (Kahn DAG validation, dependency-gated launch, `kest-cap` sandboxed spawning, `wait_any` orphan reaping, sliding-window `CrashLoop`, exponential backoff, reverse-order `Term` -> grace -> `Kill` reaping)
  - Boot & shutdown (`boot`): `BootMode` (`Persistent`/`Ephemeral`/`Degraded`), `BootConfig`, `BootSummary`, `InitRuntime`, `DEFAULT_FLUSH_INTERVAL_NS` (500ms), `early_boot`, `prepare_shutdown`, `clean_shutdown`, `poll_power_button`
  - Core 0.1 runtime (`core_mode`): `INIT_CONTROL_SOCKET`, `sync_scheduler_policy`, `handle_control_request`, `run_core_console`, `run_core_pid1` (requires read-only `/system` EROFS + persistent `/data`, attaches `kest_scx` with EEVDF fallback, runs pure-Rust DHCPv4 via `kest-net`, exposes `/run/kest-init.sock`, and supervises unprivileged UID/GID 1000 `/usr/bin/kest login`)
  - Diagnostics & benchmarks (`shell`, `bench`, `scene`): `READY_BANNER`, `MAX_LINE_BYTES`, `SystemEnv`, `LinuxBootEnv`, `ShellAction`, `handle_command`, `handle_pid1_command`, `run_session`, `run_pid1_session`, `run_pid1_main_loop`, `run_sandbox_probe_child`, `bench::run_bench_core`, `bench::run_bench_scx`
- Binary (`kest-init`): static `x86_64-unknown-linux-musl` PID 1 executable supporting `--sandbox-probe-child`, `KEST_CORE=1` supervised Core 0.1 console, and diagnostic/UEFI serial mode.
- Invariant 1 (Cold boot & harness compatibility): Executes `early_boot` and emits `KEST_INIT_READY` under 500 ms in KVM; preserves bounded line framing (`<= 1024` bytes) and Tier 2 harness commands (`PING`, `ECHO`, `ENTROPY`, `SEED`, `CHECK_FS`, `SCENE_RENDER`, `ARM_INPUT`, `WAIT_KEY`, `PLAY_TONE`, `PANIC`, `BENCH_CORE`, `BENCH_SCX`, `SCX_*`, `EXEC`/`PTY_EXEC`).
- Invariant 2 (Fail-closed storage & A/B promotion): Never degrades a required persistent `/data` mount to volatile writes (`BootMode::Degraded` refuses mutating commands; `KEST_CORE=1` refuses boot with `CORE_REFUSED` if `/system` or `/data` is missing). Promotes an A/B `Trial` slot only after mount, storage, state, and supervisor checks succeed.
- Invariant 3 (Decoupled `<1s` durability & clean shutdown): Flushes `DataStore` (`500ms` interval), ticks `Supervisor`, polls ACPI power button (`KEY_POWER`) and `/run/kest-init.sock`; `clean_shutdown` hangs up interactive Bash jobs, stops services, flushes/syncs/unmounts `/data`, and invokes `Power::request_power`.
- Invariant 4 (PAL boundary & zero `unsafe`): `#![forbid(unsafe_code)]`, zero third-party crates, zero `libc`/`rustix`/`nix`, zero `/proc` or `/sys` access.

## 3. Allowed Dependencies & PAL Traits Used
- Internal crates: `kest-proto`, `kest-pal`, `kest-state`, `kest-store`, `kest-cap`, `kest-net`
- Third-party crates: none (`0` direct, `0` transitive)
- PAL traits: `Pal` (`Clock`, `Process`, `Sandbox`, `AsyncIO`, `Ipc`, `Input`, `Storage`, `Power`, `Net`)

## 4. Explicit Non-Goals
- Direct Linux syscalls, `unsafe` code, `/proc` or `/sys` access, or `libc`/`rustix`/`nix` (owned by `kest-pal`).
- Runtime shell scripts, systemd units, D-Bus glue, or desktop UI.

## 5. LOC Budget
LOC budget: 3200

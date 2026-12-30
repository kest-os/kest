# `kest-init` Contract

## 1. Responsibility
PID 1 supervisor, early filesystem mount orchestrator, structured log ring, interactive diagnostic shell, and clean power-off/reboot controller for Kest OS.

## 2. Public Interface & Invariants
- Public API (`kest_init`):
  - Structured logging (`log`): `LogLevel`, `LogEntry`, `LogRing`, `DEFAULT_LOG_CAPACITY`, `MAX_LOG_CAPACITY`, `MAX_LOG_MSG_BYTES`
  - Service supervisor (`supervisor`): `RestartPolicy`, `ServiceSpec`, `ServiceRuntimeStatus`, `ServiceSnapshot`, `SupervisorEvent`, `Supervisor` (Kahn DAG validation, cycle/missing-dep rejection, dependency-gated launch, `Never`/`OnFailure` completion without relaunch, `kest-cap` sandboxed spawning, `wait_any` child/orphan reaping, sliding-window `CrashLoop`, exponential backoff, confirmed reverse-order `Term` -> grace -> `Kill` reaping)
  - Boot & shutdown (`boot`): `BootMode` (`Persistent`/`Ephemeral`/`Degraded`), `BootConfig`, `BootSummary`, `InitRuntime`, `DEFAULT_FLUSH_INTERVAL_NS` (500ms), `early_boot`, `prepare_shutdown`, `clean_shutdown`, `poll_power_button`
  - Shell & Phase 0 compatibility (`shell`, `scene`): `READY_BANNER`, `MAX_LINE_BYTES`, `SystemEnv`, `LinuxBootEnv`, `ShellAction`, `handle_command`, `handle_pid1_command`, `run_session`, `run_pid1_session`, `run_pid1_main_loop`, `run_sandbox_probe_child`, `encode_hex`, `decode_hex`, `scene`
- Binary (`kest-init`): static `x86_64-unknown-linux-musl` PID 1 executable supporting `--sandbox-probe-child` self-reexec for live KVM negative escape verification.
- Invariant 1 (Cold boot & Phase 0 compatibility): Executes `early_boot` (including `lo` bring-up) and emits `KEST_INIT_READY` well under 500 ms under KVM; preserves bounded line framing (`<= 1024` bytes) and all Phase 0 commands (`PING`, `ECHO`, `ENTROPY`, `SEED`, `CHECK_FS`, `SCENE_RENDER`, `ARM_INPUT`, `WAIT_KEY`, `PLAY_TONE`, `PANIC`).
- Invariant 2 (Fail-closed storage & A/B promotion): Never degrades a required/failed persistent `/data` mount to volatile writes (`BootMode::Degraded` refuses mutating `state`/`store` commands). Binds A/B slot mount (`KEST_SYSTEM_DEV_A`/`KEST_SYSTEM_DEV_B`) and promotes a `Trial` slot only after slot mount, storage, stores, supervisor, and health checks all succeed.
- Invariant 3 (Decoupled `<1s` durability & clean shutdown): Dedicated 150ms maintenance thread (and `sandbox-check` poll loop) flushes `DataStore` (`500ms` interval, logging any errors), ticks `Supervisor`, and polls ACPI power button (`KEY_POWER`) even while `WAIT_KEY` or `sandbox-check` blocks; `prepare_shutdown`/`clean_shutdown` set terminal `shutting_down`, propagate all stop/flush/sync/umount errors, emit `POWEROFF_BEGIN`/`REBOOT_BEGIN` before `Power::request_power`, and emit `POWEROFF_OK`/`REBOOT_OK` only if `request_power` returns `Ok(())`.
- Invariant 4 (PAL boundary & zero `unsafe`): `#![forbid(unsafe_code)]`, zero third-party crates, zero `libc`/`rustix`/`nix`, zero `/proc` or `/sys` access; all OS mounts, ownership, networking, input, process, sandbox, IPC, and power operations cross `kest-pal`.

## 3. Allowed Dependencies & PAL Traits Used
- Internal crates: `kest-proto`, `kest-pal`, `kest-state`, `kest-store`, `kest-cap`
- Third-party crates: none (`0` direct, `0` transitive)
- PAL traits: `Pal` (`Clock`, `Process`, `Sandbox`, `AsyncIO`, `Ipc`, `Input`, `Storage`, `Power`, `Net`)

## 4. Explicit Non-Goals
- Direct Linux syscalls, `unsafe` code, `/proc` or `/sys` access, or `libc`/`rustix`/`nix` (owned by `kest-pal`).
- Runtime shell scripts, systemd units, D-Bus glue, full network stack (`kest-net`), or desktop UI (`kest-compositor`/`kest-shell`).

## 5. LOC Budget
LOC budget: 2500

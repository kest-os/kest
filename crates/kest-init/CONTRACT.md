# `kest-init` Contract

## 1. Responsibility
PID 1 supervisor and boot control loop for Kest OS, starting in Phase 0 as a minimal static init stub over the serial console (including deterministic visual/audio verification scenes) and evolving into the declarative service supervisor.

## 2. Public Interface & Invariants
- Public API (`kest_init`): `READY_BANNER`, `MAX_LINE_BYTES`, `SystemEnv`, `LinuxBootEnv`, `handle_command`, `run_session`, `encode_hex`, `decode_hex`, `scene`.
- Binary (`kest-init`): compiles as a static `x86_64-unknown-linux-musl` PID 1 executable.
- Invariant 1: On PID 1 startup, immediately emits `KEST_INIT_READY` and flushes stdout before reading commands.
- Invariant 2: Reads bounded byte lines (`<= MAX_LINE_BYTES = 1024`, safely below Linux canonical `n_tty`'s 4096-byte buffer; raw serial mode moves to `kest-pal` in Phase 1), recovering cleanly with `ERR invalid utf-8` or `ERR line too long` without exiting, and ignoring unterminated EOF.
- Invariant 3: `ENTROPY` returns 16 unmodified bytes read from `/dev/hwrng` after flushing any pre-snapshot `virtio-rng` prefetch buffer, failing loudly if `/dev/hwrng` is unreadable.
- Invariant 4: `SEED <hex>` writes decoded bytes to `/dev/urandom` and fails loudly on write errors; `PANIC` triggers a real Rust panic in PID 1 for kernel crash-diagnostic verification.
- Invariant 5: `SCENE_RENDER <mode>`, `ARM_INPUT`, `WAIT_KEY`, and `PLAY_TONE <hz> <ms>` deterministically drive `/dev/fb0` (640x480 XRGB8888), `/dev/input/event*` (24-byte evdev records), and `/dev/dsp` (8 kHz U8 mono PCM) using safe Rust I/O only.

## 3. Allowed Dependencies & PAL Traits Used
- Internal crates: none in Phase 0 (will adopt `kest-proto` and `kest-pal` in Phase 1).
- Third-party crates: none (`std` only).
- PAL traits: none in Phase 0 (`Process`, `Storage`, `Clock`, `Power` in Phase 1).

## 4. Explicit Non-Goals
- No `unsafe` code (`#![forbid(unsafe_code)]`), no raw syscalls, no `libc`/`rustix`/`nix`, and no `/proc` or `/sys` access.
- No runtime shell scripts or custom userspace PRNG/entropy mixers.
- No systemd unit files, D-Bus glue, or network/UI management.

## 5. LOC Budget
LOC budget: 2500

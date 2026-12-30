# `kest-wayland` Contract

## 1. Responsibility
Implements Kest's minimal, spec-generated Wayland server, strict wire codec, audited `pread`-backed SHM and `SCM_RIGHTS` transport, and double-buffered desktop protocol state machine.

## 2. Public Interface & Invariants
- Public API:
  - Spec-generated protocol registry (`protocol`): `PROTOCOLS`, `INTERFACES`, `GLOBAL_INTERFACES`, `InterfaceSpec`, `MessageSpec` (with `since` and `fd_count`), `ArgType`, per-interface opcodes/enums, and lookup helpers covering all 10 desktop protocols (`wl_compositor`, `wl_shm`, `linux-dmabuf` v3, `xdg-shell`, `wl_seat`, `wl_data_device`, `fractional-scale`, `xdg-decoration`, `pointer-constraints`, `text-input`).
  - Wire codec (`wire`): `WlFixed`, `WireHeader`, `WireFd`, `EncodedMsg`, `WireEncoder` (per-message 8-FD batching + aggregate `MAX_ENCODER_BYTES` / `MAX_ENCODER_FDS` bounds), `WireDecoder::new` (prefix frame) vs `WireDecoder::exact` (exact frame, rejecting trailing bytes), `MAX_WIRE_MSG_BYTES = 65_532` (8-byte header + up to 65,524-byte payload).
  - Audited SHM & Unix fd transport (`shm`, `ffi`): `ShmPool` (`fstat`-verified `pread64` pixel snapshots with zero `mmap`/aliased slices and no `SIGBUS` on client truncation), `SimShmPool`, `SharedShmPool` (`Arc<Mutex<ShmBacking>>`), `send_msg_with_fds`, `recv_msg_with_fds`, `create_memfd`, `lstat_dev_ino`, `fstat_backing_size`.
  - Protocol server & socket listener (`server`, `surface`, `seat`, `socket`): `WaylandServer`, `WaylandSocketServer` (bounded queues, per-poll frame budget, `poll_io()` non-draining I/O pump, `flush_all` error propagation, inode-verified unlink on drop), `ClientId`, `ObjectKind`, `ServerEvent`, `SurfaceState`, `Region` (exact non-expanding 2D subtraction), `XdgToplevelState`, `SeatFocus`, `ClipboardSelection`.
- Invariant 1 (PAL & unsafe boundary): `#![deny(unsafe_code)]` crate-wide; audited `unsafe` with adjacent `// SAFETY:` comments is strictly isolated to `src/shm/**` and `src/ffi/**` (explicitly allowlisted in `tools/kest/budgets.toml`), using direct `x86_64` Linux syscalls (`fstat`, `lstat`, `pread64`, `pwrite64`, `ftruncate`, `memfd_create`, `sendmsg`, `recvmsg`, `close`) with zero `libc`/`rustix`/`nix` or `/proc`/`/sys` access.
- Invariant 2 (Wire safety): Decoding rejects sizes `< 8`, non-4-byte-aligned or `> 65_532` frames, truncated payloads, invalid/unterminated UTF-8 strings, missing fds, and trailing bytes (`exact`/`finish`) with `Error::CorruptFrame`; incoming frames with delayed ancillary fds stay buffered until required fds arrive; `WireEncoder` enforces aggregate byte/FD limits before queuing.
- Invariant 3 (SHM & buffer soundness): `ShmPool` verifies `S_IFREG` + `st_size >= declared_size` via `fstat` on create/resize, enforces overflow-checked `offset + stride * height <= declared_size` (`stride >= width * 4`), snapshots SHM pixels via `pread64` on `wl_surface.commit` (immune to post-release client mutation/truncation), and emits `wl_buffer.release` only when active surface refcount reaches zero.
- Invariant 4 (Protocol isolation & lifecycles): Enforces negotiated versions (`since`), strict client (`1..=0xFEFF_FFFF`) vs server (`0xFF00_0000..`) IDs (`delete_id` for client IDs only), permanent surface roles, role-before-surface teardown, xdg unmap serial reset & per-toplevel LIFO popup stacking, exact DMA-BUF plane count/extent checks, focus-isolated clipboard/text-input lifecycles, ONESHOT constraint exhaustion, and fatal-error client disconnection.

## 3. Allowed Dependencies & PAL Traits Used
- Internal crates: `kest-proto`, `kest-pal`
- Third-party crates: none (`0` direct, `0` transitive)
- PAL traits: `Clock` (optional monotonic timestamps; Tier 1 DST runs deterministically via `SimPal` and `SimShmPool`)

## 4. Explicit Non-Goals
- GPU rendering, DRM/KMS modesetting, or Vulkan/GLES texture import (owned by `kest-gfx`).
- Window tiling/floating layout, workspace policy, or desktop shell UI (owned by `kest-compositor` and `kest-shell`).
- External Wayland libraries (`libwayland-server`, `smithay`, `wayland-rs`) or async runtimes.

## 5. LOC Budget
LOC budget: 5000

# `kest-proto` Contract

## 1. Responsibility
Defines Kest's `#![no_std]` shared wire error codes, framed IPC codec, and deterministic binary state/capability schema types.

## 2. Public Interface & Invariants
- Public API:
  - `Error` / `ErrorCode` (`NotFound`, `PermissionDenied`, `AlreadyExists`, `InvalidInput`, `Io`, `TimedOut`, `BrokenPipe`, `WouldBlock`, `PowerCut`, `Unavailable`, `CorruptFrame`, `Internal`) and `Result<T>`
  - Framed IPC codec: `FRAME_MAGIC`, `PROTO_VERSION`, `FRAME_HEADER_LEN`, `MAX_PAYLOAD_LEN`, `FrameKind`, `FrameHeader`, `crc32`, `frame_checksum`, `encode_frame`, `decode_frame`, `decode_frame_exact`
  - State & system schema: `MAX_KEY_LEN`, `MAX_STR_VALUE_LEN`, `MAX_BYTES_VALUE_LEN`, `MAX_SCOPE_LEN`, `Revision`, `StateKey`, `StateValue`, `StateEntry`, `ServiceId`, `ServiceState`, `CapabilityKind` (including `ProcessSpawn`), `CapabilityGrant`
- Invariant 1: Pure `#![no_std]` and `#![forbid(unsafe_code)]`; all codecs operate zero-alloc over caller-provided byte slices and write 0 bytes to `out` on encoding errors.
- Invariant 2: Every wire code and binary encoding is little-endian, versioned, and deterministic; `decode_frame` rejects bad magic, unsupported versions, unknown kinds, length overflows, truncated buffers, and checksum mismatches with `Error::CorruptFrame`, and `decode_*_exact` rejects trailing bytes.
- Invariant 3: All numeric casts and length calculations are overflow-checked and strictly bounded.

## 3. Allowed Dependencies & PAL Traits Used
- Internal crates: none
- Third-party crates: none
- PAL traits: none (pure wire/schema definitions)

## 4. Explicit Non-Goals
- Transport I/O, sockets, shared memory, or OS syscalls (owned by `kest-pal`).
- Dynamic allocation, async runtimes, or third-party serialization frameworks.
- Persistence or state-machine orchestration (owned by `kest-state` / `kest-init`).

## 5. LOC Budget
LOC budget: 1500

# `kest-pal` Contract

## 1. Responsibility
Defines Kest's narrow Platform Abstraction Layer traits, `LinuxPal` host/OS implementation, and deterministic fault-injecting `SimPal` simulator.

## 2. Public Interface & Invariants
- Public API:
  - 10 narrow PAL traits (`Clock`, `Process`, `Sandbox`, `AsyncIO`, `Ipc`, `Display`, `Input`, `Storage`, `Power`, `Net`) plus composite `Pal` supertrait and domain types (`Signal`, `IoSource`, `ProcessSpec`, `SandboxPolicy`)
  - `LinuxPal`: safe Linux `std` implementation (`Clock`, atomic `Storage` with mode preservation and durable parent creation, `Process`, non-blocking length-framed `UnixStream` `Ipc`) returning `Err(Error::Unavailable)` for unimplemented hardware traits
  - `SimPal`, `SimRng`, `FaultConfig`, `SimFault`, `TraceEntry`: seeded deterministic simulator with virtual clock, level-triggered `AsyncIO`, crash/error-modeled storage + `power_cut()`, monotonic sandbox tightening, and seed-free `trace_digest()`
- Invariant 1: Only `crates/kest-pal` may call OS syscalls, `ioctl`s, or access `/proc` and `/sys`.
- Invariant 2: `SimPal` uses zero real sleeping and zero non-deterministic hashing; `trace_digest()` depends solely on recorded operations (including reads, `None` polls, payloads, and errors) and durable state (never the raw seed).
- Invariant 3: `LinuxPal::write_atomic` creates bounded-length `0o600` (or preserved-mode) temp files, syncs data and parent dir (assuming pre-existing ancestor dirs are durable; newly created dirs sync each parent), and rejects symlinks via `symlink_metadata` (Phase 1 hardens TOCTOU with `openat2(RESOLVE_BENEATH)`).
- Invariant 4: `SimPal::AsyncIO` is level-triggered (0-ns return when ready; timer-aware sleep capped at next deadline). `write_atomic`/`remove_file` errors model uncertain pre/post-commit all-or-nothing outcomes; `write_file` errors/crashes model torn/empty/old outcomes; `power_cut()` resets all volatile state.

## 3. Allowed Dependencies & PAL Traits Used
- Internal crates: `kest-proto`
- Third-party crates: none
- PAL traits: defines all 10 PAL traits

## 4. Explicit Non-Goals
- Service supervision policy (`kest-init`), transactional state schema (`kest-state`), or compositor rendering (`kest-gfx`).
- Async runtime dependencies (`tokio`, `async-std`, `smol`).

## 5. LOC Budget
LOC budget: 4000

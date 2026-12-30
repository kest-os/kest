# `kest-pal` Contract

## 1. Responsibility
Defines Kest's narrow Platform Abstraction Layer traits, the `LinuxPal` host/OS implementation (backed by audited direct `x86_64` syscalls), and the deterministic fault-injecting `SimPal` simulator.

## 2. Public Interface & Invariants
- Public API:
  - 10 narrow PAL traits (`Clock`, `Process`, `Sandbox`, `AsyncIO`, `Ipc`, `Display`, `Input`, `Storage`, `Power`, `Net`) plus composite `Pal` supertrait and domain types (`Signal`, `IoSource`, `ProcessSpec`, `SandboxPolicy`, `MountFlags`, `MountEntry`)
  - `LinuxPal`: Linux implementation of `Clock`, TOCTOU/FIFO-hardened `Storage` (`openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`, dirfd `mkdirat`/`renameat`/`unlinkat`, `sync_fs`, two-step `mount`, `umount2(UMOUNT_NOFOLLOW)`), `Process` (`signal`, PID-1 orphan `wait4`, sandboxed `pre_exec` spawn, parent-closing IPC fd `3` handoff + `adopt_ipc_fd`/`adopt_inherited_ipc_channel`), `Sandbox` (namespaces with `CLONE_NEWUSER` uid/gid maps, `NO_NEW_PRIVS`, Landlock ABI >= 3 with ABI >= 6 scoping, seccomp-BPF with `TSYNC` + x32/`io_uring`/`clone(CLONE_NEW*)`/mount-API blocking), `AsyncIO` (`epoll`/`timerfd`/`pidfd_open`; `IoSource::Input` deferred to Phase 2), `Ipc`, and `Power` (`sync`+`reboot`, `/sys/class/power_supply` battery probe); `Display`/`Input`/`Net` return `Err(Error::Unavailable)`
  - `SimPal`, `SimRng`, `FaultConfig`, `SimFault`, `TraceEntry`: seeded deterministic simulator with virtual clock, level-triggered `AsyncIO`, crash/error-modeled storage + mount table (`tmpfs` volatility) + `sync_fs` + `power_cut()`, monotonic sandbox tightening, and seed-free `trace_digest()`
- Invariant 1: Only `crates/kest-pal` may call OS syscalls, `ioctl`s, or access `/proc` and `/sys`. Within `kest-pal`, `#![deny(unsafe_code)]` is enforced crate-wide and audited `unsafe` is strictly isolated to `src/syscall.rs` with adjacent `// SAFETY:` comments.
- Invariant 2: `SimPal` uses zero real sleeping and zero non-deterministic hashing; `trace_digest()` depends solely on recorded operations (including reads, mounts, `None` polls, payloads, and errors) and durable state (never the raw seed).
- Invariant 3: `LinuxPal::Storage` pins dirfds via `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` (with `O_NOFOLLOW` fallback on `ENOSYS`), uses `O_PATH`/`fstat`/`O_NONBLOCK` to avoid FIFO hangs, creates bounded-length `0o600` (or preserved-mode) temp files, and fsyncs data and parent dirs.
- Invariant 4: `LinuxPal::Sandbox` enforces strict monotonic tightening, rejects multi-threaded `apply_sandbox`, never silently bypasses namespace/Landlock/seccomp errors (poisoning state on partial failure), rejects symlink widening via `RESOLVE_NO_SYMLINKS` + `fstat`, and applies child sandboxes in `pre_exec` with zero post-`fork` heap allocation. Pathname Unix-socket isolation relies on mount namespaces; unprivileged app uid/gid & capability drop under PID 1 is owned by `kest-cap`/supervisor policy.
- Invariant 5: Passing `spec.ipc_channel` to `Process::spawn` transfers ownership to the child and closes the passed endpoint in the parent on success (both `LinuxPal` and `SimPal`).

## 3. Allowed Dependencies & PAL Traits Used
- Internal crates: `kest-proto`
- Third-party crates: none (`0` direct, `0` transitive)
- PAL traits: defines all 10 PAL traits

## 4. Explicit Non-Goals
- Service supervision policy (`kest-init`), transactional state schema (`kest-state`), uid/capability policy (`kest-cap`), or compositor rendering (`kest-gfx`).
- Async runtime dependencies (`tokio`, `async-std`, `smol`) or external libc/syscall crates (`libc`, `rustix`, `nix`).

## 5. LOC Budget
LOC budget: 4000

# `kest-pal` Contract

## 1. Responsibility
Defines Kest's narrow Platform Abstraction Layer traits, the `LinuxPal` host/OS implementation (backed by audited direct `x86_64` syscalls), and the deterministic fault-injecting `SimPal` simulator.

## 2. Public Interface & Invariants
- Public API:
  - 10 narrow PAL traits (`Clock`, `Process`, `Sandbox`, `AsyncIO`, `Ipc`, `Display`, `Input`, `Storage`, `Power`, `Net`) plus composite `Pal` supertrait, domain types (`Signal`, `IoSource`, `ProcessSpec` with `uid`/`gid` + `with_ids()`, `SandboxPolicy`, `NamespaceIds`, `MountFlags`, `MountEntry`), and `scx::{BtfIndex, assemble_kest_scx}` (pure-Rust CO-RE BTF parser and `kest_scx` eBPF assembler)
  - `LinuxPal`: Linux implementation of `Clock`, TOCTOU/FIFO-hardened `Storage` (`openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`, dirfd `mkdirat`/`create_dir`/`set_owner`/`renameat`/`unlinkat`, `sync_fs`, two-step `mount`, pinned `mount_kernel_fs` with `/proc/self/mountinfo` check, `umount2(UMOUNT_NOFOLLOW)`), `Process` (`signal`, PID-1 orphan `wait4`, sandboxed `pre_exec` spawn with root `uid`/`gid`+`capset` drop, parent-closing IPC fd `3` handoff + `adopt_ipc_fd`/`adopt_inherited_ipc_channel`), `Sandbox` (`current_namespaces()` via `/proc/self/ns/{net,uts,ipc}`, namespaces with `CLONE_NEWUSER` uid/gid maps, `NO_NEW_PRIVS`, Landlock ABI >= 3 with ABI >= 6 scoping, seccomp-BPF with `TSYNC` + x32/`io_uring`/`clone(CLONE_NEW*)`/mount-API blocking + file-metadata mutation blocking when no writable `WritePath` grant exists), `AsyncIO` (`epoll`/`timerfd`/`pidfd_open`; `IoSource::Input` deferred until desktop input loop), `Ipc`, `Input` (non-blocking `/dev/input/event*` evdev `PowerButton`/`Key` polling), `Net::set_interface_up` (`SIOCSIFFLAGS`), and `Power` (`sync`+`reboot`, `/sys/class/power_supply` battery probe, `/proc/meminfo` `memory_stats()`, `/sys/kernel/sched_ext` `sched_ext_state()` + pure-Rust BTF/eBPF `kest_scx` `attach_sched_ext()`/`detach_sched_ext()`); `Display` and `Net::list_interfaces` return `Err(Error::Unavailable)`
  - `SimPal`, `SimRng`, `FaultConfig`, `SimFault`, `TraceEntry`: seeded deterministic simulator with virtual clock, level-triggered `AsyncIO`, crash/error-modeled storage + mount table (`tmpfs` volatility) + `sync_fs` + `power_cut()`, monotonic sandbox tightening with deterministic `NamespaceIds` and `uid`/`gid` validation, and seed-free `trace_digest()`
- `LinuxPal` also implements `Net::rtnetlink_exchange` (`AF_NETLINK`/`NETLINK_ROUTE`) for real kernel link/addr/route configuration.
- Invariant 1: Only `crates/kest-pal` may call OS syscalls, `ioctl`s, or access `/proc` and `/sys`. Within `kest-pal`, `#![deny(unsafe_code)]` is enforced crate-wide and audited `unsafe` is strictly isolated to `src/syscall.rs` with adjacent `// SAFETY:` comments.
- Invariant 2: `SimPal` uses zero real sleeping and zero non-deterministic hashing; `trace_digest()` depends solely on recorded operations (including reads, mounts, `None` polls, payloads, `uid`/`gid`, and errors) and durable state (never the raw seed).
- Invariant 3: `LinuxPal::Storage` pins dirfds via `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` (with `O_NOFOLLOW` fallback on `ENOSYS`), uses `O_PATH`/`fstat`/`O_NONBLOCK` to avoid FIFO hangs, creates bounded-length `0o600` (or preserved-mode) temp files, and fsyncs data and parent dirs.
- Invariant 4: `LinuxPal::Sandbox` enforces strict monotonic tightening, rejects multi-threaded `apply_sandbox`, never silently bypasses namespace/Landlock/seccomp errors (poisoning state on partial failure), rejects symlink widening via `RESOLVE_NO_SYMLINKS` + `fstat`, blocks file-metadata syscalls (`chmod`/`chown`/`xattr`/`utime`) in seccomp-BPF whenever a policy has no writable `WritePath` grant, refuses spawning sandboxed processes as `euid == 0` without non-zero `uid`/`gid` (dropping supplemental groups, `resgid`, `resuid`, and capabilities via `capset` in `pre_exec` after `unshare` and before `NO_NEW_PRIVS`/Landlock/seccomp), and applies child sandboxes with zero post-`fork` heap allocation. Pathname Unix-socket isolation relies on mount-namespace root confinement (PID 1 app mounts), while abstract Unix sockets and signals are scoped by Landlock ABI >= 6 and network namespaces.
- Invariant 5: Passing `spec.ipc_channel` to `Process::spawn` transfers ownership to the child and closes the passed endpoint in the parent on success (both `LinuxPal` and `SimPal`).

## 3. Allowed Dependencies & PAL Traits Used
- Internal crates: `kest-proto`
- Third-party crates: none (`0` direct, `0` transitive)
- PAL traits: defines all 10 PAL traits

## 4. Explicit Non-Goals
- Service supervision policy (`kest-init`), transactional state schema (`kest-state`), uid/capability policy (`kest-cap`), or desktop compositor rendering.
- Async runtime dependencies (`tokio`, `async-std`, `smol`) or external libc/syscall crates (`libc`, `rustix`, `nix`).

## 5. LOC Budget
LOC budget: 4920

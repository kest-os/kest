# `kest-cap` Contract

## 1. Responsibility
Provides Kest's least-privilege capability broker, monotonic attenuation, bounded audit ring, capability-gated sandboxed launcher, and guest-side negative escape probe library above `kest-pal`.

## 2. Public Interface & Invariants
- Public API:
  - Policy (`policy`): `AppId`, `LeaseId`, `ProfileSpec`, `MAX_APP_ID_LEN`, `normalize_policy`, `policy_is_subset`, `sandbox_empty_profile`, `readonly_service_profile`, `app_data_profile`
  - Audit (`audit`): `AuditAction`, `AuditEntry`, `AuditRing`, `DEFAULT_AUDIT_CAPACITY`, `MIN_AUDIT_CAPACITY`, `MAX_AUDIT_CAPACITY`
  - Broker (`broker`): `CapBroker` (non-`Clone`: `new`, `with_audit_capacity`, `register_profile`, `unregister_profile`, `profile`, `mint_lease`, `attenuate_lease`, `revoke_lease`, `revoke_app`, `check_capability`, `lease_policy`, `lease_app_id`, `lease_parent`, `is_lease_active`, `lease_revoked_at_ns`, `active_lease_count`, `total_lease_count`, `revoked_tombstone_count`, `audit`), `MAX_DELEGATION_DEPTH`, `MAX_ACTIVE_LEASES`, `MAX_REVOKED_TOMBSTONES`
  - Launcher (`launcher`): `LaunchOptions` (`preserve_env`, `uid`, `gid`, `with_ids`), `spawn_sandboxed`, `spawn_sandboxed_with_options`
  - Escape probes (`probe`): `ProbeConfig`, `ProbeStatus`, `ProbeOutcome`, `ProbeReport`, `PROBE_WIRE_MAGIC`, `REQUIRED_PROBES` (9 canonical probes), `run_escape_probes`
- Invariant 1 (PAL purity & probe exception): `#![forbid(unsafe_code)]`; zero third-party crates; zero `libc`/`rustix`/`nix`, raw syscalls, `/proc`, or `/sys`. Broker, launcher, and namespace checks interact with the OS solely via `kest-pal` traits (`Clock`, `Process`, `Sandbox`). Explicit exception: `probe.rs` runs guest-side inside a sandboxed child and intentionally performs direct `std::fs`/`std::net`/`std::os::unix::net` calls to test real kernel escape blocking while reading namespace IDs through `Sandbox::current_namespaces`.
- Invariant 2 (Strict attenuation & bounded state): Every profile satisfies `default_grants.is_subset_of(&ceiling)`, every lease is a validated subset of its parent/ceiling, delegation depth is capped at `MAX_DELEGATION_DEPTH` (16), active leases at `MAX_ACTIVE_LEASES` (4096), revoked tombstones at `MAX_REVOKED_TOMBSTONES` (4096), and audit scopes at `MAX_SCOPE_LEN` bytes. `CapBroker` is non-`Clone` so revoked leases cannot survive in copies.
- Invariant 3 (Revocation & handle semantics): `revoke_lease` transitively revokes all descendants and unlinks them immediately; `unregister_profile` revokes all active leases and prevents re-minting. Revocation gates future broker operations and spawns but does not kill already-running PIDs (owned by `kest-init`). `LeaseId` is a non-secret handle; any IPC front end must authenticate caller identity.
- Invariant 4 (Launch gating, unprivileged IDs, & kernel boundaries): `spawn_sandboxed` requires an absolute non-root `spec.program` authorized by a non-root/non-wildcard `ProcessSpawn` grant (note: Landlock `EXECUTE` requires `READ_FILE`, so `ProcessSpawn` confers read+exec on that path), rejects `spec.sandbox` widening, requires `spec.cwd` to be authorized by `ReadPath`, rejects forged `KEST_IPC_FD` when `spec.ipc_channel` is `None`, defaults `clear_env = true` (auditing `preserve_env`), rejects `uid`/`gid` of `0` (`PermissionDenied`), `u32::MAX` (`InvalidInput`), partial `(Some, None)`/`(None, Some)` pairs, or `LaunchOptions` vs `ProcessSpec` ID mismatches (`InvalidInput`) before calling `Process::spawn` (and when running as `euid == 0` without explicit non-zero `(uid, gid)`, `kest-pal` refuses the launch), and enforces all-or-nothing network grants (`NetClient "*"` + `NetBind "*"` only; partial or narrow network grants are denied until per-destination filtering exists in `kest-pal`). Read-only and zero-grant sandboxes block file-metadata mutations (`chmod`/`chown`/`xattr`/`utime`/inode-flag `ioctl`s) via `kest-pal` seccomp-BPF; policies with any writable `WritePath` disable that global metadata filter and rely on per-app UIDs or mount namespaces (Phase 2 / PID 1, which also confine pathname Unix sockets) to isolate cross-path metadata.

## 3. Allowed Dependencies & PAL Traits Used
- Internal crates: `kest-proto`, `kest-pal`
- Third-party crates: none (`0` direct, `0` transitive)
- PAL traits used in `src/`: `Clock`, `Process`, `Sandbox` (tests also exercise `LinuxPal`/`SimPal` `Ipc`, `AsyncIO`)

## 4. Explicit Non-Goals
- Direct Linux syscalls, Landlock/seccomp/namespace implementation, or `/proc` and `/sys` access (owned by `kest-pal`).
- Killing running processes on lease revocation or service supervision (`kest-init`), permission UI (`kest-shell`), or app packaging (`kest-apps`).

## 5. LOC Budget
LOC budget: 2500

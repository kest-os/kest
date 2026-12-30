//! Capability-gated sandboxed process launcher built strictly on `kest-pal`.

use kest_pal::{Clock, OwnedCapabilityGrant, Pid, Process, ProcessSpec, SandboxPolicy};
use kest_proto::{CapabilityKind, Error, Result};

use crate::broker::CapBroker;
use crate::policy::{LeaseId, normalize_policy, validate_program_grant};

/// Options controlling sandboxed process launch hygiene and credential dropping.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LaunchOptions {
    /// When `false` (default), clears inherited environment variables (`clear_env = true`)
    /// so ambient secrets cannot leak into sandboxed child processes.
    pub preserve_env: bool,
    /// Optional non-zero target UID for the sandboxed child (must be paired with [`Self::gid`]).
    pub uid: Option<u32>,
    /// Optional non-zero target GID for the sandboxed child (must be paired with [`Self::uid`]).
    pub gid: Option<u32>,
}

impl LaunchOptions {
    /// Configure explicit non-zero `(uid, gid)` credentials for the sandboxed child process.
    #[inline]
    pub const fn with_ids(mut self, uid: u32, gid: u32) -> Self {
        self.uid = Some(uid);
        self.gid = Some(gid);
        self
    }
}

/// Spawn a sandboxed child process authorized by `lease_id` with default hygiene (`clear_env = true`).
pub fn spawn_sandboxed<P: Process + Clock>(
    pal: &mut P,
    broker: &mut CapBroker,
    lease_id: LeaseId,
    spec: ProcessSpec,
) -> Result<Pid> {
    spawn_sandboxed_with_options(pal, broker, lease_id, spec, LaunchOptions::default())
}

/// Spawn a sandboxed child process authorized by `lease_id` with explicit [`LaunchOptions`].
///
/// Enforces:
/// 1. `lease_id` must exist and be active (not revoked).
/// 2. `spec.program` must be a valid absolute non-root path authorized by `ProcessSpawn`.
/// 3. If `spec.sandbox` is `Some`, it must be a valid subset of the lease policy; if `None`, the
///    lease policy is attached verbatim.
/// 4. No `ProcessSpawn` grant in the effective sandbox may be `"/"` or `"*"` (Landlock `EXECUTE`
///    implies `READ_FILE` on the granted path).
/// 5. Network grants are all-or-nothing (`NetClient "*"` AND `NetBind "*"`): partial or
///    narrow-scoped network grants are denied because `kest-pal` network isolation is per-netns.
/// 6. If `spec.cwd` is `Some`, it must be an absolute path authorized by `ReadPath`.
/// 7. `spec.env` may not set `KEST_IPC_FD` when `spec.ipc_channel` is `None`.
/// 8. `clear_env` is forced `true` unless `options.preserve_env` is explicitly enabled.
/// 9. Any `uid`/`gid` in `options` or `spec` must be a paired, non-zero, non-`u32::MAX` tuple and
///    must agree when both specify IDs; resolved IDs are forwarded onto `ProcessSpec`.
pub fn spawn_sandboxed_with_options<P: Process + Clock>(
    pal: &mut P,
    broker: &mut CapBroker,
    lease_id: LeaseId,
    spec: ProcessSpec,
    options: LaunchOptions,
) -> Result<Pid> {
    let ts = pal.now_monotonic_ns();

    let (app_id, lease_policy) = match broker.resolve_for_spawn(lease_id) {
        Ok(pair) => pair,
        Err((app_id, err)) => {
            broker.record_spawn(
                ts,
                app_id,
                lease_id,
                Some(CapabilityKind::ProcessSpawn),
                if spec.program.is_empty() {
                    "<empty>"
                } else {
                    spec.program.as_str()
                },
                false,
            );
            return Err(err);
        }
    };

    let norm_program = match validate_program_grant(&spec.program) {
        Ok(g) => g.scope,
        Err(err) => {
            broker.record_spawn(
                ts,
                app_id,
                lease_id,
                Some(CapabilityKind::ProcessSpawn),
                if spec.program.is_empty() {
                    "invalid_program"
                } else {
                    spec.program.as_str()
                },
                false,
            );
            return Err(err);
        }
    };

    if !lease_policy.allows(CapabilityKind::ProcessSpawn, &norm_program) {
        broker.record_spawn(
            ts,
            app_id,
            lease_id,
            Some(CapabilityKind::ProcessSpawn),
            norm_program,
            false,
        );
        return Err(Error::PermissionDenied);
    }

    let effective_sandbox = match spec.sandbox {
        None => lease_policy,
        Some(requested) => {
            let norm = match normalize_policy(&requested) {
                Ok(p) => p,
                Err(err) => {
                    broker.record_spawn(
                        ts,
                        app_id,
                        lease_id,
                        None,
                        format!("{norm_program} invalid_sandbox"),
                        false,
                    );
                    return Err(err);
                }
            };
            if !norm.is_subset_of(&lease_policy) {
                broker.record_spawn(
                    ts,
                    app_id,
                    lease_id,
                    None,
                    format!("{norm_program} sandbox_widens_lease"),
                    false,
                );
                return Err(Error::PermissionDenied);
            }
            norm
        }
    };

    if let Err(reason) = validate_spawn_grants(&effective_sandbox, &norm_program) {
        broker.record_spawn(
            ts,
            app_id,
            lease_id,
            Some(CapabilityKind::ProcessSpawn),
            format!("{norm_program} {reason}"),
            false,
        );
        return Err(Error::PermissionDenied);
    }

    if let Err((kind, reason)) = validate_network_grants(&effective_sandbox) {
        broker.record_spawn(
            ts,
            app_id,
            lease_id,
            Some(kind),
            format!("{norm_program} {reason}"),
            false,
        );
        return Err(Error::PermissionDenied);
    }

    if let Some(ref cwd) = spec.cwd {
        if !cwd.starts_with('/') {
            broker.record_spawn(
                ts,
                app_id,
                lease_id,
                Some(CapabilityKind::ReadPath),
                format!("cwd_invalid={cwd}"),
                false,
            );
            return Err(Error::InvalidInput);
        }
        let norm_cwd = match OwnedCapabilityGrant::new(CapabilityKind::ReadPath, cwd, true) {
            Ok(g) if g.scope != "*" => g.scope,
            _ => {
                broker.record_spawn(
                    ts,
                    app_id,
                    lease_id,
                    Some(CapabilityKind::ReadPath),
                    format!("cwd_invalid={cwd}"),
                    false,
                );
                return Err(Error::InvalidInput);
            }
        };
        if !effective_sandbox.allows(CapabilityKind::ReadPath, &norm_cwd) {
            broker.record_spawn(
                ts,
                app_id,
                lease_id,
                Some(CapabilityKind::ReadPath),
                format!("cwd_denied={norm_cwd}"),
                false,
            );
            return Err(Error::PermissionDenied);
        }
    }

    if spec.ipc_channel.is_none() && spec.env.iter().any(|(k, _)| k == "KEST_IPC_FD") {
        broker.record_spawn(
            ts,
            app_id,
            lease_id,
            Some(CapabilityKind::IpcConnect),
            format!("{norm_program} forged_ipc_fd"),
            false,
        );
        return Err(Error::PermissionDenied);
    }

    let resolved_ids = match resolve_launch_ids(options, spec.uid, spec.gid) {
        Ok(ids) => ids,
        Err((err, reason)) => {
            broker.record_spawn(
                ts,
                app_id,
                lease_id,
                Some(CapabilityKind::ProcessSpawn),
                format!("{norm_program} {reason}"),
                false,
            );
            return Err(err);
        }
    };

    let clear_env = if options.preserve_env {
        spec.clear_env
    } else {
        true
    };

    let mut effective_spec = ProcessSpec {
        program: norm_program,
        args: spec.args,
        env: spec.env,
        clear_env,
        cwd: spec.cwd,
        sandbox: Some(effective_sandbox),
        ipc_channel: spec.ipc_channel,
        uid: None,
        gid: None,
    };
    if let Some((uid, gid)) = resolved_ids {
        effective_spec = effective_spec.with_ids(uid, gid);
    }

    match pal.spawn(&effective_spec) {
        Ok(pid) => {
            let detail = match resolved_ids {
                Some((uid, gid)) => format!(
                    "{} pid={} uid={uid} gid={gid} preserve_env={}",
                    effective_spec.program, pid.0, options.preserve_env
                ),
                None => format!(
                    "{} pid={} preserve_env={}",
                    effective_spec.program, pid.0, options.preserve_env
                ),
            };
            broker.record_spawn(
                pal.now_monotonic_ns(),
                app_id,
                lease_id,
                Some(CapabilityKind::ProcessSpawn),
                detail,
                true,
            );
            Ok(pid)
        }
        Err(err) => {
            broker.record_spawn(
                pal.now_monotonic_ns(),
                app_id,
                lease_id,
                Some(CapabilityKind::ProcessSpawn),
                format!("{} err={err}", effective_spec.program),
                false,
            );
            Err(err)
        }
    }
}

fn resolve_launch_ids(
    options: LaunchOptions,
    spec_uid: Option<u32>,
    spec_gid: Option<u32>,
) -> core::result::Result<Option<(u32, u32)>, (Error, &'static str)> {
    let all = [options.uid, options.gid, spec_uid, spec_gid];
    if all.contains(&Some(u32::MAX)) {
        return Err((Error::InvalidInput, "invalid_uid_gid"));
    }
    if all.contains(&Some(0)) {
        return Err((Error::PermissionDenied, "root_uid_gid_denied"));
    }
    if options.uid.is_some() != options.gid.is_some() || spec_uid.is_some() != spec_gid.is_some() {
        return Err((Error::InvalidInput, "partial_uid_gid"));
    }
    let opt_pair = options.uid.zip(options.gid);
    let spec_pair = spec_uid.zip(spec_gid);
    match (opt_pair, spec_pair) {
        (Some(o), Some(s)) if o != s => Err((Error::InvalidInput, "mismatched_uid_gid")),
        (Some(o), _) => Ok(Some(o)),
        (None, Some(s)) => Ok(Some(s)),
        (None, None) => Ok(None),
    }
}

fn validate_spawn_grants(
    policy: &SandboxPolicy,
    program: &str,
) -> core::result::Result<(), &'static str> {
    for g in &policy.grants {
        if g.kind == CapabilityKind::ProcessSpawn && (g.scope == "/" || g.scope == "*") {
            return Err("overbroad_process_spawn_grant");
        }
    }
    if !policy.allows(CapabilityKind::ProcessSpawn, program) {
        return Err("sandbox_lacks_program_exec");
    }
    Ok(())
}

/// Enforce all-or-nothing network policy at launch until per-destination filtering lands in `kest-pal`.
///
/// Any `NetClient` or `NetBind` grant disables `CLONE_NEWNET` and the socket seccomp filter in
/// `kest-pal`; therefore partial or narrow-scoped grants (such as `NetBind "127.0.0.1:1"` or
/// `NetClient "host:443"`) must be rejected rather than silently widening to full network access.
fn validate_network_grants(
    policy: &SandboxPolicy,
) -> core::result::Result<(), (CapabilityKind, &'static str)> {
    let mut saw_any = false;
    let mut has_full_client = false;
    let mut has_full_bind = false;

    for g in &policy.grants {
        if !matches!(g.kind, CapabilityKind::NetClient | CapabilityKind::NetBind) {
            continue;
        }
        saw_any = true;
        if g.scope != "*" || g.read_only {
            return Err((g.kind, "narrow_network_grant_denied"));
        }
        if g.kind == CapabilityKind::NetClient {
            has_full_client = true;
        } else {
            has_full_bind = true;
        }
    }

    if saw_any && !(has_full_client && has_full_bind) {
        let missing = if !has_full_client {
            CapabilityKind::NetClient
        } else {
            CapabilityKind::NetBind
        };
        return Err((missing, "partial_network_grant_denied"));
    }
    Ok(())
}

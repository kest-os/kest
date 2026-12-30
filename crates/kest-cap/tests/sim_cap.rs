//! Tier 1 deterministic simulation & property tests for `kest-cap`.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use kest_cap::{
    AppId, AuditAction, AuditRing, CapBroker, LaunchOptions, LeaseId, MAX_AUDIT_CAPACITY,
    MAX_DELEGATION_DEPTH, MAX_REVOKED_TOMBSTONES, ProbeOutcome, ProbeReport, ProbeStatus,
    ProfileSpec, REQUIRED_PROBES, app_data_profile, normalize_policy, policy_is_subset,
    readonly_service_profile, sandbox_empty_profile, spawn_sandboxed, spawn_sandboxed_with_options,
};
use kest_pal::{
    Clock, ExitStatus, Ipc, OwnedCapabilityGrant, Process, ProcessSpec, Sandbox, SandboxPolicy,
    SimFault, SimPal, SimRng,
};
use kest_proto::{CapabilityKind, Error, MAX_SCOPE_LEN};

fn resolve_seed() -> u64 {
    std::env::var("SEED")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(42)
}

fn grant(kind: CapabilityKind, scope: &str, read_only: bool) -> OwnedCapabilityGrant {
    OwnedCapabilityGrant::new(kind, scope, read_only).unwrap()
}

fn sample_full_report() -> ProbeReport {
    ProbeReport {
        outcomes: REQUIRED_PROBES
            .iter()
            .map(|&name| ProbeOutcome {
                name: name.to_owned(),
                status: if name == "allowed_read" {
                    ProbeStatus::Passed
                } else {
                    ProbeStatus::Blocked
                },
                detail: String::from("ok"),
            })
            .collect(),
    }
}

#[test]
fn app_id_and_profile_presets_enforce_least_privilege() {
    for bad in [
        "",
        ".lead",
        "trail.",
        "bad..dots",
        "UPPER",
        "with/slash",
        "with space",
        &"a".repeat(65),
    ] {
        assert_eq!(AppId::new(bad), Err(Error::InvalidInput), "bad={bad:?}");
    }
    let id = AppId::new("org.kest.editor_1-beta").unwrap();
    assert_eq!(id.as_str(), "org.kest.editor_1-beta");

    // Presets reject root "/", wildcard "*", and relative program paths (I7 + M1).
    for bad_prog in ["/", "*", "relative/bin", "sh", "/system/../bin/sh"] {
        assert_eq!(
            readonly_service_profile(id.clone(), bad_prog, &[]),
            Err(Error::InvalidInput)
        );
        assert_eq!(
            app_data_profile(id.clone(), bad_prog, None),
            Err(Error::InvalidInput)
        );
    }

    // Empty profile denies everything.
    let mut sim = SimPal::new(1);
    let mut broker = CapBroker::new();
    let empty_id = AppId::new("empty.app").unwrap();
    broker
        .register_profile(&sim, sandbox_empty_profile(empty_id.clone()))
        .unwrap();
    let empty_lease = broker.mint_lease(&sim, &empty_id, None).unwrap();
    assert_eq!(
        broker.check_capability(&sim, empty_lease, CapabilityKind::ReadPath, "/system"),
        Err(Error::PermissionDenied)
    );
    assert_eq!(
        broker.check_capability(&sim, empty_lease, CapabilityKind::NetClient, "*"),
        Err(Error::PermissionDenied)
    );

    // Read-only service profile grants RO /system + extra read paths + exec only.
    let ro_id = AppId::new("ro.svc").unwrap();
    let ro_profile =
        readonly_service_profile(ro_id.clone(), "/system/bin/svc", &["/data/public"]).unwrap();
    broker.register_profile(&sim, ro_profile).unwrap();
    let ro_lease = broker.mint_lease(&sim, &ro_id, None).unwrap();
    broker
        .check_capability(&sim, ro_lease, CapabilityKind::ReadPath, "/system/lib/a.so")
        .unwrap();
    broker
        .check_capability(&sim, ro_lease, CapabilityKind::ReadPath, "/data/public/x")
        .unwrap();
    broker
        .check_capability(
            &sim,
            ro_lease,
            CapabilityKind::ProcessSpawn,
            "/system/bin/svc",
        )
        .unwrap();
    assert_eq!(
        broker.check_capability(&sim, ro_lease, CapabilityKind::WritePath, "/data/public/x"),
        Err(Error::PermissionDenied)
    );
    assert_eq!(
        broker.check_capability(&sim, ro_lease, CapabilityKind::ReadPath, "/data/state/cfg"),
        Err(Error::PermissionDenied)
    );

    // App data profile grants ONLY /data/home/<app> + RO /system + exec; never /data/state, ~/.ssh, or net.
    let app_id = AppId::new("notes").unwrap();
    let app_profile = app_data_profile(app_id.clone(), "/data/store/notes/bin", None).unwrap();
    broker.register_profile(&sim, app_profile).unwrap();
    let app_lease = broker.mint_lease(&sim, &app_id, None).unwrap();
    broker
        .check_capability(
            &sim,
            app_lease,
            CapabilityKind::WritePath,
            "/data/home/notes/doc.md",
        )
        .unwrap();
    broker
        .check_capability(
            &sim,
            app_lease,
            CapabilityKind::ReadPath,
            "/data/home/notes/doc.md",
        )
        .unwrap();
    broker
        .check_capability(
            &sim,
            app_lease,
            CapabilityKind::ReadPath,
            "/system/share/font",
        )
        .unwrap();
    for forbidden in [
        (CapabilityKind::ReadPath, "/data/state"),
        (CapabilityKind::WritePath, "/data/state/sys.db"),
        (CapabilityKind::ReadPath, "/data/home/other/secret"),
        (CapabilityKind::ReadPath, "/data/home/user/.ssh/id_ed25519"),
        (CapabilityKind::WritePath, "/system/bin/init"),
        (CapabilityKind::NetClient, "*"),
        (CapabilityKind::NetBind, "8080"),
        (CapabilityKind::Audio, "*"),
        (CapabilityKind::Display, "*"),
    ] {
        assert_eq!(
            broker.check_capability(&sim, app_lease, forbidden.0, forbidden.1),
            Err(Error::PermissionDenied),
            "expected denial for {forbidden:?}"
        );
    }

    // Duplicate registration rejected.
    let dup = sandbox_empty_profile(app_id);
    assert_eq!(
        broker.register_profile(&sim, dup),
        Err(Error::AlreadyExists)
    );

    // Profile whose defaults exceed ceiling rejected.
    let bad_id = AppId::new("bad.profile").unwrap();
    let ceiling = SandboxPolicy::new().with_grant(grant(CapabilityKind::ReadPath, "/data/a", true));
    let defaults =
        SandboxPolicy::new().with_grant(grant(CapabilityKind::WritePath, "/data/a", false));
    assert_eq!(
        ProfileSpec::new(bad_id.clone(), ceiling.clone(), defaults.clone(), false, 0),
        Err(Error::PermissionDenied)
    );
    let raw_bad = ProfileSpec {
        app_id: bad_id,
        ceiling,
        default_grants: defaults,
        allow_delegation: false,
        max_children: 0,
    };
    sim.sleep_ns(10);
    assert_eq!(
        broker.register_profile(&sim, raw_bad),
        Err(Error::PermissionDenied)
    );
}

#[test]
fn monotonic_attenuation_and_privilege_escalation_rejection() {
    let sim = SimPal::new(7);
    let mut broker = CapBroker::new();
    let app = AppId::new("worker").unwrap();
    let ceiling = SandboxPolicy::new()
        .with_grant(grant(CapabilityKind::ReadPath, "/data/ro", true))
        .with_grant(grant(CapabilityKind::WritePath, "/data/rw", false))
        .with_grant(grant(CapabilityKind::WritePath, "/data/ro_via_w", true))
        .with_grant(grant(CapabilityKind::ProcessSpawn, "/system/bin/w", false));
    let profile = ProfileSpec::new(app.clone(), ceiling.clone(), ceiling, true, 2).unwrap();
    broker.register_profile(&sim, profile).unwrap();

    let escalations = [
        SandboxPolicy::new().with_grant(grant(CapabilityKind::WritePath, "/data/ro", false)),
        SandboxPolicy::new().with_grant(grant(CapabilityKind::WritePath, "/data/ro_via_w", false)),
        SandboxPolicy::new().with_grant(grant(CapabilityKind::ReadPath, "/data", true)),
        SandboxPolicy::new().with_grant(grant(CapabilityKind::ReadPath, "*", true)),
        SandboxPolicy::new().with_grant(grant(CapabilityKind::NetClient, "*", false)),
        SandboxPolicy::new().with_grant(grant(CapabilityKind::NetBind, "443", false)),
        SandboxPolicy::new().with_grant(grant(CapabilityKind::Display, "drm", false)),
        SandboxPolicy::new().with_grant(grant(CapabilityKind::Audio, "out", false)),
    ];
    for esc in &escalations {
        assert_eq!(
            broker.mint_lease(&sim, &app, Some(esc.clone())),
            Err(Error::PermissionDenied),
            "mint escalation must fail: {esc:?}"
        );
    }

    let traversal = SandboxPolicy {
        grants: vec![OwnedCapabilityGrant {
            kind: CapabilityKind::ReadPath,
            scope: String::from("/data/ro/../secret"),
            read_only: true,
        }],
    };
    assert_eq!(
        broker.mint_lease(&sim, &app, Some(traversal.clone())),
        Err(Error::InvalidInput)
    );

    let root = broker.mint_lease(&sim, &app, None).unwrap();
    let narrower = SandboxPolicy::new()
        .with_grant(grant(CapabilityKind::ReadPath, "/data/ro/sub", true))
        .with_grant(grant(CapabilityKind::ReadPath, "/data/rw/sub", true));
    let child1 = broker.attenuate_lease(&sim, root, narrower).unwrap();

    for bad in [
        SandboxPolicy::new().with_grant(grant(CapabilityKind::WritePath, "/data/rw/sub", false)),
        SandboxPolicy::new().with_grant(grant(CapabilityKind::ReadPath, "/data/rw", true)),
        SandboxPolicy::new().with_grant(grant(CapabilityKind::ReadPath, "/data/ro", true)),
        SandboxPolicy::new().with_grant(grant(CapabilityKind::NetClient, "*", false)),
    ] {
        assert_eq!(
            broker.attenuate_lease(&sim, child1, bad.clone()),
            Err(Error::PermissionDenied),
            "attenuation widening must fail: {bad:?}"
        );
    }
    assert_eq!(
        broker.attenuate_lease(&sim, child1, traversal),
        Err(Error::InvalidInput)
    );

    // Enforce max_children = 2 on root.
    let child2 = broker
        .attenuate_lease(&sim, root, SandboxPolicy::new())
        .unwrap();
    assert_eq!(
        broker.attenuate_lease(&sim, root, SandboxPolicy::new()),
        Err(Error::PermissionDenied)
    );
    // Revoking child2 immediately unlinks it and frees a slot.
    assert_eq!(broker.revoke_lease(&sim, child2), Ok(1));
    let _child3 = broker
        .attenuate_lease(&sim, root, SandboxPolicy::new())
        .unwrap();

    // Delegation disabled profile cannot attenuate.
    let nodel_id = AppId::new("nodel").unwrap();
    let nodel_prof = ProfileSpec::new(
        nodel_id.clone(),
        SandboxPolicy::new(),
        SandboxPolicy::new(),
        false,
        4,
    )
    .unwrap();
    broker.register_profile(&sim, nodel_prof).unwrap();
    let nodel_lease = broker.mint_lease(&sim, &nodel_id, None).unwrap();
    assert_eq!(
        broker.attenuate_lease(&sim, nodel_lease, SandboxPolicy::new()),
        Err(Error::PermissionDenied)
    );
}

#[test]
fn transitive_revocation_revoke_app_and_unregister_profile() {
    let mut sim = SimPal::new(9);
    let mut broker = CapBroker::new();
    let app1 = AppId::new("alpha").unwrap();
    let app2 = AppId::new("beta").unwrap();
    let pol = SandboxPolicy::new()
        .with_grant(grant(CapabilityKind::WritePath, "/data/a", false))
        .with_grant(grant(CapabilityKind::ProcessSpawn, "/system/bin/a", false));
    broker
        .register_profile(
            &sim,
            ProfileSpec::new(app1.clone(), pol.clone(), pol.clone(), true, 4).unwrap(),
        )
        .unwrap();
    broker
        .register_profile(
            &sim,
            ProfileSpec::new(app2.clone(), pol.clone(), pol, true, 4).unwrap(),
        )
        .unwrap();

    let root = broker.mint_lease(&sim, &app1, None).unwrap();
    let c1 = broker
        .attenuate_lease(
            &sim,
            root,
            SandboxPolicy::new().with_grant(grant(CapabilityKind::ReadPath, "/data/a", true)),
        )
        .unwrap();
    let gc1 = broker
        .attenuate_lease(
            &sim,
            c1,
            SandboxPolicy::new().with_grant(grant(CapabilityKind::ReadPath, "/data/a/x", true)),
        )
        .unwrap();
    let ggc1 = broker
        .attenuate_lease(&sim, gc1, SandboxPolicy::new())
        .unwrap();
    let c2 = broker
        .attenuate_lease(&sim, root, SandboxPolicy::new())
        .unwrap();
    let other_root = broker.mint_lease(&sim, &app2, None).unwrap();

    sim.sleep_ns(1_000);
    assert_eq!(broker.revoke_lease(&sim, c1), Ok(3));
    assert_eq!(broker.revoke_lease(&sim, c1), Ok(0));

    for revoked in [c1, gc1, ggc1] {
        assert_eq!(broker.is_lease_active(revoked), Ok(false));
        assert_eq!(broker.lease_policy(revoked), Err(Error::PermissionDenied));
        assert_eq!(
            broker.check_capability(&sim, revoked, CapabilityKind::ReadPath, "/data/a/x"),
            Err(Error::PermissionDenied)
        );
        assert_eq!(
            broker.attenuate_lease(&sim, revoked, SandboxPolicy::new()),
            Err(Error::PermissionDenied)
        );
        assert!(broker.lease_revoked_at_ns(revoked).unwrap().is_some());
    }
    assert_eq!(broker.is_lease_active(root), Ok(true));
    assert_eq!(broker.is_lease_active(c2), Ok(true));
    assert_eq!(broker.is_lease_active(other_root), Ok(true));

    // revoke_app revokes remaining active leases for alpha (root + c2 = 2) without affecting beta.
    assert_eq!(broker.revoke_app(&sim, &app1), Ok(2));
    assert_eq!(broker.is_lease_active(root), Ok(false));
    assert_eq!(broker.is_lease_active(c2), Ok(false));
    assert_eq!(broker.is_lease_active(other_root), Ok(true));
    // Profile still registered after revoke_app -> can mint a fresh lease.
    let fresh = broker.mint_lease(&sim, &app1, None).unwrap();
    assert_eq!(broker.is_lease_active(fresh), Ok(true));

    // M3: unregister_profile revokes active leases AND prevents re-minting.
    assert_eq!(broker.unregister_profile(&sim, &app1), Ok(1));
    assert_eq!(broker.is_lease_active(fresh), Ok(false));
    assert!(broker.profile(&app1).is_none());
    assert_eq!(broker.mint_lease(&sim, &app1, None), Err(Error::NotFound));
    assert_eq!(broker.unregister_profile(&sim, &app1), Err(Error::NotFound));
    assert_eq!(broker.active_lease_count(), 1);
    assert_eq!(broker.total_lease_count(), 7);
}

#[test]
fn audit_ring_is_strictly_bounded_in_entries_and_scope_bytes() {
    assert_eq!(AuditRing::new(0).err(), Some(Error::InvalidInput));
    assert_eq!(
        AuditRing::new(MAX_AUDIT_CAPACITY + 1).err(),
        Some(Error::InvalidInput)
    );

    let mut ring = AuditRing::new(16).unwrap();
    let app = AppId::new("auditee").unwrap();
    for i in 0..100u64 {
        let seq = ring.record(
            i * 10,
            app.clone(),
            Some(LeaseId(1)),
            AuditAction::CheckAllow,
            Some(CapabilityKind::ReadPath),
            format!("/data/{i}"),
            true,
        );
        assert_eq!(seq, i + 1);
        assert!(ring.len() <= 16);
    }
    assert_eq!(ring.len(), 16);
    assert_eq!(ring.total_recorded(), 100);
    assert_eq!(ring.dropped_count(), 84);
    let seqs: Vec<u64> = ring.iter().map(|e| e.seq).collect();
    assert_eq!(seqs, (85..=100).collect::<Vec<_>>());
    let recent5: Vec<u64> = ring.recent(5).into_iter().map(|e| e.seq).collect();
    assert_eq!(recent5, vec![96, 97, 98, 99, 100]);
    assert_eq!(ring.latest().unwrap().seq, 100);

    // I5 regression: 256 x 1 MiB adversarial scopes stay strictly bounded to <= 256 * MAX_SCOPE_LEN.
    let mut big_ring = AuditRing::default();
    let huge_ascii = "x".repeat(1024 * 1024);
    let huge_utf8 = "é".repeat(512 * 1024); // 2-byte UTF-8 chars testing char boundary truncation.
    for i in 0..256u64 {
        let payload = if i % 2 == 0 {
            huge_ascii.clone()
        } else {
            huge_utf8.clone()
        };
        big_ring.record(
            i,
            app.clone(),
            None,
            AuditAction::CheckDeny,
            Some(CapabilityKind::ReadPath),
            payload,
            false,
        );
    }
    let total_scope_bytes: usize = big_ring.iter().map(|e| e.scope.len()).sum();
    for entry in big_ring.iter() {
        assert!(entry.scope.len() <= MAX_SCOPE_LEN);
        assert!(entry.scope.ends_with("..."));
    }
    assert!(total_scope_bytes <= 256 * MAX_SCOPE_LEN);
}

#[test]
fn broker_delegation_depth_and_15k_attenuate_revoke_cycles_bounded() {
    let sim = SimPal::new(77);
    let mut broker = CapBroker::new();
    let app = AppId::new("deep.app").unwrap();
    let pol = SandboxPolicy::new()
        .with_grant(grant(CapabilityKind::ReadPath, "/data/x", true))
        .with_grant(grant(CapabilityKind::ProcessSpawn, "/system/bin/x", false));
    broker
        .register_profile(
            &sim,
            ProfileSpec::new(app.clone(), pol.clone(), pol.clone(), true, 4).unwrap(),
        )
        .unwrap();

    // I6: Delegation chain succeeds up to MAX_DELEGATION_DEPTH (16), depth 17 denied.
    let mut cur = broker.mint_lease(&sim, &app, None).unwrap();
    for _ in 0..MAX_DELEGATION_DEPTH {
        cur = broker.attenuate_lease(&sim, cur, pol.clone()).unwrap();
    }
    assert_eq!(
        broker.attenuate_lease(&sim, cur, pol.clone()),
        Err(Error::PermissionDenied)
    );
    assert_eq!(
        broker.revoke_lease(&sim, LeaseId(1)),
        Ok((MAX_DELEGATION_DEPTH + 1) as usize)
    );

    // I6: 15,000 attenuate+revoke cycles stay O(1) memory and complete rapidly.
    let root = broker.mint_lease(&sim, &app, None).unwrap();
    let mut first_child = None;
    let start = Instant::now();
    for _ in 0..15_000 {
        let child = broker.attenuate_lease(&sim, root, pol.clone()).unwrap();
        if first_child.is_none() {
            first_child = Some(child);
        }
        assert_eq!(broker.revoke_lease(&sim, child), Ok(1));
    }
    let elapsed = start.elapsed();
    assert!(
        elapsed.as_millis() < 2_000,
        "15k attenuate+revoke cycles took too long: {elapsed:?}"
    );
    assert_eq!(broker.active_lease_count(), 1);
    assert!(broker.revoked_tombstone_count() <= MAX_REVOKED_TOMBSTONES);

    // Even the very first evicted revoked child MUST remain permanently revoked!
    let old_revoked = first_child.unwrap();
    assert_eq!(broker.is_lease_active(old_revoked), Ok(false));
    assert_eq!(
        broker.lease_policy(old_revoked),
        Err(Error::PermissionDenied)
    );
    assert_eq!(
        broker.check_capability(&sim, old_revoked, CapabilityKind::ReadPath, "/data/x"),
        Err(Error::PermissionDenied)
    );
    let mut sim_spawn = SimPal::new(78);
    assert_eq!(
        spawn_sandboxed(
            &mut sim_spawn,
            &mut broker,
            old_revoked,
            ProcessSpec::new("/system/bin/x"),
        ),
        Err(Error::PermissionDenied)
    );
}

#[test]
fn launcher_enforces_c2_network_i7_exec_m1_program_m6_cwd_ipc_and_env() {
    let mut sim = SimPal::new(123);
    let mut broker = CapBroker::new();

    // C2: Partial and narrow-scoped network grants MUST be denied at launch; full pair allowed.
    let net_app = AppId::new("net.app").unwrap();
    let net_ceiling = SandboxPolicy::new()
        .with_grant(grant(
            CapabilityKind::ProcessSpawn,
            "/system/bin/net",
            false,
        ))
        .with_grant(grant(CapabilityKind::NetClient, "*", false))
        .with_grant(grant(CapabilityKind::NetBind, "*", false));
    broker
        .register_profile(
            &sim,
            ProfileSpec::new(
                net_app.clone(),
                net_ceiling.clone(),
                SandboxPolicy::new().with_grant(grant(
                    CapabilityKind::ProcessSpawn,
                    "/system/bin/net",
                    false,
                )),
                false,
                0,
            )
            .unwrap(),
        )
        .unwrap();

    for partial_net in [
        // Narrow NetBind must be rejected (C2 regression!).
        SandboxPolicy::new()
            .with_grant(grant(
                CapabilityKind::ProcessSpawn,
                "/system/bin/net",
                false,
            ))
            .with_grant(grant(CapabilityKind::NetBind, "127.0.0.1:1", false)),
        // Narrow NetClient must be rejected.
        SandboxPolicy::new()
            .with_grant(grant(
                CapabilityKind::ProcessSpawn,
                "/system/bin/net",
                false,
            ))
            .with_grant(grant(CapabilityKind::NetClient, "example.com:443", false)),
        // NetClient "*" without NetBind "*" must be rejected.
        SandboxPolicy::new()
            .with_grant(grant(
                CapabilityKind::ProcessSpawn,
                "/system/bin/net",
                false,
            ))
            .with_grant(grant(CapabilityKind::NetClient, "*", false)),
        // NetBind "*" without NetClient "*" must be rejected.
        SandboxPolicy::new()
            .with_grant(grant(
                CapabilityKind::ProcessSpawn,
                "/system/bin/net",
                false,
            ))
            .with_grant(grant(CapabilityKind::NetBind, "*", false)),
    ] {
        let lid = broker
            .mint_lease(&sim, &net_app, Some(partial_net))
            .unwrap();
        assert_eq!(
            spawn_sandboxed(
                &mut sim,
                &mut broker,
                lid,
                ProcessSpec::new("/system/bin/net")
            ),
            Err(Error::PermissionDenied)
        );
        assert_eq!(
            broker.audit().latest().unwrap().action,
            AuditAction::SpawnDeny
        );
    }

    // Explicit full pair (NetClient "*" + NetBind "*") is accepted at launch.
    let full_net_lease = broker
        .mint_lease(&sim, &net_app, Some(net_ceiling))
        .unwrap();
    let _net_pid = spawn_sandboxed(
        &mut sim,
        &mut broker,
        full_net_lease,
        ProcessSpec::new("/system/bin/net"),
    )
    .unwrap();
    assert_eq!(
        broker.audit().latest().unwrap().action,
        AuditAction::SpawnAllow
    );

    // I7: ProcessSpawn "/" and ProcessSpawn "*" MUST be rejected at launch!
    for broad_exec in ["/", "*"] {
        let bad_exec_app = AppId::new(if broad_exec == "/" {
            "rootexec"
        } else {
            "starexec"
        })
        .unwrap();
        let broad_pol =
            SandboxPolicy::new().with_grant(grant(CapabilityKind::ProcessSpawn, broad_exec, false));
        broker
            .register_profile(
                &sim,
                ProfileSpec::new(bad_exec_app.clone(), broad_pol.clone(), broad_pol, false, 0)
                    .unwrap(),
            )
            .unwrap();
        let lid = broker.mint_lease(&sim, &bad_exec_app, None).unwrap();
        assert_eq!(
            spawn_sandboxed(
                &mut sim,
                &mut broker,
                lid,
                ProcessSpec::new("/system/bin/app")
            ),
            Err(Error::PermissionDenied),
            "broad ProcessSpawn '{broad_exec}' must be denied at launch"
        );
    }

    // Standard app profile for M1, M6, env hygiene, and IPC checks.
    let app = AppId::new("launcher.app").unwrap();
    let profile = app_data_profile(app.clone(), "/system/bin/app", None).unwrap();
    broker.register_profile(&sim, profile).unwrap();
    let lease = broker.mint_lease(&sim, &app, None).unwrap();

    // M1: Relative, empty, root, wildcard, and traversal program paths rejected as InvalidInput.
    for bad_prog in ["", "app", "bin/app", "/", "*", "/system/../bin/app"] {
        assert_eq!(
            spawn_sandboxed(&mut sim, &mut broker, lease, ProcessSpec::new(bad_prog)),
            Err(Error::InvalidInput),
            "bad program={bad_prog:?}"
        );
    }

    // Unauthorized absolute program rejected.
    assert_eq!(
        spawn_sandboxed(&mut sim, &mut broker, lease, ProcessSpec::new("/bin/sh")),
        Err(Error::PermissionDenied)
    );
    assert_eq!(
        broker.audit().latest().unwrap().action,
        AuditAction::SpawnDeny
    );

    // M6: spec.cwd outside ReadPath rejected; relative cwd rejected; allowed cwd accepted.
    let mut bad_cwd = ProcessSpec::new("/system/bin/app");
    bad_cwd.cwd = Some(String::from("/data/state"));
    assert_eq!(
        spawn_sandboxed(&mut sim, &mut broker, lease, bad_cwd),
        Err(Error::PermissionDenied)
    );
    let mut rel_cwd = ProcessSpec::new("/system/bin/app");
    rel_cwd.cwd = Some(String::from("relative/dir"));
    assert_eq!(
        spawn_sandboxed(&mut sim, &mut broker, lease, rel_cwd),
        Err(Error::InvalidInput)
    );
    let mut ok_cwd = ProcessSpec::new("/system/bin/app");
    ok_cwd.cwd = Some(String::from("/data/home/launcher.app"));
    let _cwd_pid = spawn_sandboxed(&mut sim, &mut broker, lease, ok_cwd).unwrap();

    // M6: Forging KEST_IPC_FD without spec.ipc_channel rejected!
    assert_eq!(
        spawn_sandboxed(
            &mut sim,
            &mut broker,
            lease,
            ProcessSpec::new("/system/bin/app").env("KEST_IPC_FD", "3"),
        ),
        Err(Error::PermissionDenied)
    );

    // Wider caller-supplied spec.sandbox rejected.
    let wider = SandboxPolicy::new()
        .with_grant(grant(
            CapabilityKind::ProcessSpawn,
            "/system/bin/app",
            false,
        ))
        .with_grant(grant(CapabilityKind::NetClient, "*", false))
        .with_grant(grant(CapabilityKind::NetBind, "*", false));
    assert_eq!(
        spawn_sandboxed(
            &mut sim,
            &mut broker,
            lease,
            ProcessSpec::new("/system/bin/app").with_sandbox(wider),
        ),
        Err(Error::PermissionDenied)
    );

    // Default spawn attaches lease policy, forces clear_env = true, and hands off IPC channel.
    let (parent_ch, child_ch) = sim.create_channel().unwrap();
    let pid = spawn_sandboxed(
        &mut sim,
        &mut broker,
        lease,
        ProcessSpec::new("/system/bin/app")
            .clear_env(false)
            .with_ipc_channel(child_ch),
    )
    .unwrap();
    let allow_entry = broker.audit().latest().unwrap();
    assert_eq!(allow_entry.action, AuditAction::SpawnAllow);
    assert!(allow_entry.scope.contains("preserve_env=false"));
    let trace_line = sim
        .trace()
        .into_iter()
        .rev()
        .find(|t| t.tag == "proc.spawn")
        .unwrap();
    assert!(trace_line.detail.contains("clear_env: true"));
    assert!(trace_line.detail.contains("/data/home/launcher.app"));
    assert_eq!(sim.close_channel(child_ch), Err(Error::NotFound));

    // Exchange complete KEST-PROBE-V1 report over SimPal IPC.
    let report = sample_full_report();
    let wire = report.encode().unwrap();
    sim.send(parent_ch, &wire).unwrap();
    let (ipc_tx, ipc_rx) = sim.create_channel().unwrap();
    sim.send(ipc_tx, &wire).unwrap();
    let mut rx = [0u8; 1024];
    let n = sim.recv(ipc_rx, &mut rx).unwrap();
    assert_eq!(ProbeReport::decode(&rx[..n]).unwrap(), report);
    assert!(sim.try_wait(pid).unwrap().is_none());
    sim.kill(pid).unwrap();
    assert_eq!(sim.try_wait(pid), Ok(Some(ExitStatus::Signaled(9))));
    assert_eq!(sim.send(parent_ch, b"after-exit"), Err(Error::BrokenPipe));

    // Narrower caller-supplied spec.sandbox + preserve_env opt-in succeeds and audits preserve_env=true.
    let narrower = SandboxPolicy::new().with_grant(grant(
        CapabilityKind::ProcessSpawn,
        "/system/bin/app",
        false,
    ));
    let _pid2 = spawn_sandboxed_with_options(
        &mut sim,
        &mut broker,
        lease,
        ProcessSpec::new("/system/bin/app")
            .clear_env(false)
            .with_sandbox(narrower),
        LaunchOptions {
            preserve_env: true,
            ..LaunchOptions::default()
        },
    )
    .unwrap();
    assert!(
        broker
            .audit()
            .latest()
            .unwrap()
            .scope
            .contains("preserve_env=true")
    );
    let trace2 = sim
        .trace()
        .into_iter()
        .rev()
        .find(|t| t.tag == "proc.spawn")
        .unwrap();
    assert!(trace2.detail.contains("clear_env: false"));

    // C3: Unprivileged uid/gid validation rejects root (0), u32::MAX, partial, and mismatched IDs
    // BEFORE calling pal.spawn and audits every denial.
    let bad_id_cases: &[(LaunchOptions, ProcessSpec, Error)] = &[
        (
            LaunchOptions::default().with_ids(0, 65534),
            ProcessSpec::new("/system/bin/app"),
            Error::PermissionDenied,
        ),
        (
            LaunchOptions::default().with_ids(65534, 0),
            ProcessSpec::new("/system/bin/app"),
            Error::PermissionDenied,
        ),
        (
            LaunchOptions::default(),
            ProcessSpec::new("/system/bin/app").with_ids(0, 65534),
            Error::PermissionDenied,
        ),
        (
            LaunchOptions::default(),
            ProcessSpec::new("/system/bin/app").with_ids(65534, 0),
            Error::PermissionDenied,
        ),
        (
            LaunchOptions::default().with_ids(u32::MAX, 65534),
            ProcessSpec::new("/system/bin/app"),
            Error::InvalidInput,
        ),
        (
            LaunchOptions::default().with_ids(65534, u32::MAX),
            ProcessSpec::new("/system/bin/app"),
            Error::InvalidInput,
        ),
        (
            LaunchOptions::default(),
            ProcessSpec::new("/system/bin/app").with_ids(u32::MAX, 65534),
            Error::InvalidInput,
        ),
        (
            LaunchOptions::default(),
            ProcessSpec::new("/system/bin/app").with_ids(65534, u32::MAX),
            Error::InvalidInput,
        ),
        (
            LaunchOptions {
                preserve_env: false,
                uid: Some(65534),
                gid: None,
            },
            ProcessSpec::new("/system/bin/app"),
            Error::InvalidInput,
        ),
        (
            LaunchOptions {
                preserve_env: false,
                uid: None,
                gid: Some(65534),
            },
            ProcessSpec::new("/system/bin/app"),
            Error::InvalidInput,
        ),
        (
            LaunchOptions::default(),
            ProcessSpec {
                uid: Some(65534),
                ..ProcessSpec::new("/system/bin/app")
            },
            Error::InvalidInput,
        ),
        (
            LaunchOptions::default(),
            ProcessSpec {
                gid: Some(65534),
                ..ProcessSpec::new("/system/bin/app")
            },
            Error::InvalidInput,
        ),
        (
            LaunchOptions::default().with_ids(65534, 65534),
            ProcessSpec::new("/system/bin/app").with_ids(1000, 1000),
            Error::InvalidInput,
        ),
    ];
    for (opts, bad_spec, expected_err) in bad_id_cases {
        let trace_before = sim.trace_len();
        assert_eq!(
            spawn_sandboxed_with_options(&mut sim, &mut broker, lease, bad_spec.clone(), *opts),
            Err(*expected_err),
            "expected {expected_err:?} for opts={opts:?} spec_ids=({:?},{:?})",
            bad_spec.uid,
            bad_spec.gid
        );
        assert_eq!(
            sim.trace_len(),
            trace_before,
            "pal.spawn must not be invoked on invalid uid/gid"
        );
        assert_eq!(
            broker.audit().latest().unwrap().action,
            AuditAction::SpawnDeny
        );
    }

    // Valid non-zero (65534, 65534) via LaunchOptions, ProcessSpec, or matching pair propagates to SimPal.
    for (opts, ok_spec) in [
        (
            LaunchOptions::default().with_ids(65534, 65534),
            ProcessSpec::new("/system/bin/app"),
        ),
        (
            LaunchOptions::default(),
            ProcessSpec::new("/system/bin/app").with_ids(65534, 65534),
        ),
        (
            LaunchOptions::default().with_ids(65534, 65534),
            ProcessSpec::new("/system/bin/app").with_ids(65534, 65534),
        ),
    ] {
        let _id_pid =
            spawn_sandboxed_with_options(&mut sim, &mut broker, lease, ok_spec, opts).unwrap();
        let audit_allow = broker.audit().latest().unwrap();
        assert_eq!(audit_allow.action, AuditAction::SpawnAllow);
        assert!(audit_allow.scope.contains("uid=65534 gid=65534"));
        let tr = sim
            .trace()
            .into_iter()
            .rev()
            .find(|t| t.tag == "proc.spawn")
            .unwrap();
        assert!(tr.detail.contains("uid: Some(65534), gid: Some(65534)"));
    }

    // Fault-injected crash in SimPal is surfaced cleanly.
    sim.inject_fault(SimFault::ProcessCrash(None)).unwrap();
    let crashed_pid = spawn_sandboxed(
        &mut sim,
        &mut broker,
        lease,
        ProcessSpec::new("/system/bin/app"),
    )
    .unwrap();
    assert_eq!(
        sim.try_wait(crashed_pid),
        Ok(Some(ExitStatus::Signaled(11)))
    );

    // Revoking lease immediately blocks spawning.
    assert_eq!(broker.revoke_lease(&sim, lease), Ok(1));
    assert_eq!(
        spawn_sandboxed(
            &mut sim,
            &mut broker,
            lease,
            ProcessSpec::new("/system/bin/app"),
        ),
        Err(Error::PermissionDenied)
    );
}

#[test]
fn probe_report_strict_wire_codec_rejects_truncation_duplicates_and_missing_probes() {
    let mut report = sample_full_report();
    assert!(report.all_passed());
    assert_eq!(report.passed_count(), 9);
    assert_eq!(report.failed_count(), 0);
    assert_eq!(report.escaped_count(), 0);
    assert_eq!(report.inconclusive_count(), 0);

    // Sanitizes control characters in detail while preserving strict framing.
    report.outcomes[1].status = ProbeStatus::Escaped;
    report.outcomes[1].detail = String::from("escape:\tbad\nline");
    report.outcomes[2].status = ProbeStatus::Inconclusive;
    assert!(!report.all_passed());
    assert_eq!(report.escaped_count(), 1);
    assert_eq!(report.inconclusive_count(), 1);

    let encoded = report.encode().unwrap();
    let text = core::str::from_utf8(&encoded).unwrap();
    assert!(text.starts_with("KEST-PROBE-V1\nCOUNT 9\n"));
    assert!(text.ends_with("\nEND\n"));
    let decoded = ProbeReport::decode(&encoded).unwrap();
    assert_eq!(decoded.outcomes.len(), 9);
    assert_eq!(decoded.outcomes[1].status, ProbeStatus::Escaped);
    assert_eq!(decoded.outcomes[1].detail, "escape: bad line");
    assert_eq!(decoded.outcomes[2].status, ProbeStatus::Inconclusive);

    // I4 regression 1: Cleanly truncated at a line boundary (missing last probe + END) MUST fail!
    let lines: Vec<&str> = text.lines().collect();
    let truncated_at_line = format!("{}\n", lines[..lines.len() - 2].join("\n"));
    assert_eq!(
        ProbeReport::decode(truncated_at_line.as_bytes()),
        Err(Error::CorruptFrame)
    );

    // I4 regression 2: Missing END line MUST fail!
    let missing_end = format!("{}\n", lines[..lines.len() - 1].join("\n"));
    assert_eq!(
        ProbeReport::decode(missing_end.as_bytes()),
        Err(Error::CorruptFrame)
    );

    // I4 regression 3: Missing trailing newline MUST fail!
    let no_trailing_nl = text.strip_suffix('\n').unwrap();
    assert_eq!(
        ProbeReport::decode(no_trailing_nl.as_bytes()),
        Err(Error::CorruptFrame)
    );

    // I4 regression 4: Duplicate probe name (replacing last probe with duplicate of first) MUST fail!
    let dup_payload = "KEST-PROBE-V1\nCOUNT 9\n\
        PASSED\tallowed_read\tok\n\
        BLOCKED\tdenied_read_secret\tok\n\
        BLOCKED\tdenied_write_readonly\tok\n\
        BLOCKED\tdenied_write_outside\tok\n\
        BLOCKED\tdenied_chmod_outside\tok\n\
        BLOCKED\tdenied_net_ipv4\tok\n\
        BLOCKED\tdenied_net_ipv6\tok\n\
        BLOCKED\tdenied_abstract_unix\tok\n\
        PASSED\tallowed_read\tdup\n\
        END\n";
    assert_eq!(
        ProbeReport::decode(dup_payload.as_bytes()),
        Err(Error::CorruptFrame)
    );

    // I4 regression 5: Unknown probe name MUST fail!
    let unknown_probe = "KEST-PROBE-V1\nCOUNT 9\n\
        PASSED\tallowed_read\tok\n\
        BLOCKED\tdenied_read_secret\tok\n\
        BLOCKED\tdenied_write_readonly\tok\n\
        BLOCKED\tdenied_write_outside\tok\n\
        BLOCKED\tdenied_chmod_outside\tok\n\
        BLOCKED\tdenied_net_ipv4\tok\n\
        BLOCKED\tdenied_net_ipv6\tok\n\
        BLOCKED\tdenied_abstract_unix\tok\n\
        BLOCKED\tunknown_probe\tok\n\
        END\n";
    assert_eq!(
        ProbeReport::decode(unknown_probe.as_bytes()),
        Err(Error::CorruptFrame)
    );

    // I4 regression 6: Wrong COUNT header MUST fail!
    let wrong_count = text.replace("COUNT 9\n", "COUNT 8\n");
    assert_eq!(
        ProbeReport::decode(wrong_count.as_bytes()),
        Err(Error::CorruptFrame)
    );

    for bad in [
        &b""[..],
        b"WRONG-MAGIC\nCOUNT 9\nEND\n",
        b"KEST-PROBE-V1\nCOUNT 0\nEND\n",
        &[0xff, 0xfe, b'\n'],
    ] {
        assert_eq!(ProbeReport::decode(bad), Err(Error::CorruptFrame));
    }

    // I2 regression: missing/misconfigured targets yield Inconclusive, NEVER Blocked or Passed.
    let mut sim = SimPal::new(55);
    let bad_cfg = kest_cap::ProbeConfig {
        allowed_file: String::from("/nonexistent/kest-cap-missing-allowed"),
        expected_allowed_bytes: b"x".to_vec(),
        secret_file: String::from("/nonexistent/kest-cap-missing-secret"),
        readonly_file: String::from("/nonexistent/kest-cap-missing-ro"),
        outside_write_file: String::from("/nonexistent/dir/kest-cap-missing-out"),
        chmod_target_file: String::from("/nonexistent/kest-cap-missing-chmod"),
        parent_abstract_socket: None,
        parent_namespaces: None,
        denied_host_file: None,
    };
    let inc_report = kest_cap::run_escape_probes(&sim, &bad_cfg);
    assert!(!inc_report.all_passed());
    for name in [
        "allowed_read",
        "denied_read_secret",
        "denied_write_readonly",
        "denied_write_outside",
        "denied_chmod_outside",
        "denied_abstract_unix",
        "isolated_namespaces",
    ] {
        assert_eq!(
            inc_report.outcome(name).unwrap().status,
            ProbeStatus::Inconclusive,
            "missing target for {name} must yield Inconclusive, never Blocked"
        );
    }

    // I1 deterministic namespace probe verification via SimPal::current_namespaces().
    let parent_ns = sim.current_namespaces().unwrap();
    let ns_cfg = kest_cap::ProbeConfig {
        parent_namespaces: Some(parent_ns),
        ..bad_cfg.clone()
    };
    // Unsandboxed SimPal shares all 3 namespaces -> Escaped.
    assert_eq!(
        kest_cap::run_escape_probes(&sim, &ns_cfg)
            .outcome("isolated_namespaces")
            .unwrap()
            .status,
        ProbeStatus::Escaped
    );
    // Partial isolation (net shared via NetClient grant, uts/ipc isolated) -> STILL Escaped!
    let mut net_sim = SimPal::new(56);
    net_sim
        .apply_sandbox(&SandboxPolicy::new().with_grant(grant(
            CapabilityKind::NetClient,
            "*",
            false,
        )))
        .unwrap();
    assert_eq!(
        kest_cap::run_escape_probes(&net_sim, &ns_cfg)
            .outcome("isolated_namespaces")
            .unwrap()
            .status,
        ProbeStatus::Escaped
    );
    // Full isolation (net, uts, ipc all differ from parent) -> Blocked!
    sim.apply_sandbox(&SandboxPolicy::new()).unwrap();
    assert_eq!(
        kest_cap::run_escape_probes(&sim, &ns_cfg)
            .outcome("isolated_namespaces")
            .unwrap()
            .status,
        ProbeStatus::Blocked
    );
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct DstRunSummary {
    digest: u64,
    active_leases: usize,
    total_leases: usize,
    audit_total: u64,
    audit_dropped: u64,
    retained_audit_seqs: Vec<u64>,
    ops_executed: usize,
}

fn run_dst_simulation(seed: u64, ops: usize) -> DstRunSummary {
    let mut sim = SimPal::new(seed);
    let mut rng = SimRng::new(seed ^ 0xA5A5_5A5A_1234_5678);
    let mut broker = CapBroker::with_audit_capacity(64).unwrap();

    let paths = [
        "/data/app0",
        "/data/app0/sub",
        "/data/app0/sub/deep",
        "/data/app1",
        "/data/app1/cache",
        "/system",
        "/system/bin/tool",
    ];
    let forbidden_paths = ["/data/state", "/data/secret", "/root/.ssh", "/etc/shadow"];

    let mut app_ids = Vec::new();
    let mut app_ceilings: BTreeMap<AppId, SandboxPolicy> = BTreeMap::new();
    for i in 0..8 {
        let app_id = AppId::new(format!("app{i}")).unwrap();
        let mut ceil = SandboxPolicy::new().with_grant(grant(
            CapabilityKind::ProcessSpawn,
            "/system/bin/tool",
            false,
        ));
        let p_ro = paths[(rng.next_u64() as usize) % paths.len()];
        let p_rw = paths[(rng.next_u64() as usize) % paths.len()];
        ceil = ceil
            .with_grant(grant(CapabilityKind::ReadPath, p_ro, true))
            .with_grant(grant(CapabilityKind::WritePath, p_rw, false));
        if rng.range_u64(3) == 0 {
            ceil = ceil.with_grant(grant(CapabilityKind::IpcConnect, "bus.state", false));
        }
        let ceil = normalize_policy(&ceil).unwrap();
        let def = SandboxPolicy::new()
            .with_grant(grant(
                CapabilityKind::ProcessSpawn,
                "/system/bin/tool",
                false,
            ))
            .with_grant(grant(CapabilityKind::ReadPath, p_ro, true));
        let prof = ProfileSpec::new(app_id.clone(), ceil.clone(), def, true, 6).unwrap();
        broker.register_profile(&sim, prof).unwrap();
        app_ceilings.insert(app_id.clone(), ceil);
        app_ids.push(app_id);
    }

    let mut all_leases: Vec<LeaseId> = Vec::new();
    let mut revoked_model: BTreeSet<LeaseId> = BTreeSet::new();
    let mut lease_owner: BTreeMap<LeaseId, AppId> = BTreeMap::new();
    let mut lease_parent: BTreeMap<LeaseId, Option<LeaseId>> = BTreeMap::new();

    for step in 0..ops {
        sim.sleep_ns(10 + rng.range_u64(100));
        let op = rng.range_u64(100);
        match op {
            0..=19 => {
                let app = &app_ids[(rng.next_u64() as usize) % app_ids.len()];
                let req = if rng.range_u64(2) == 0 {
                    None
                } else {
                    let ceil = &app_ceilings[app];
                    let mut sub = SandboxPolicy::new();
                    for g in &ceil.grants {
                        if rng.range_u64(2) == 0 {
                            sub.grants.push(g.clone());
                        }
                    }
                    Some(sub)
                };
                if let Ok(lid) = broker.mint_lease(&sim, app, req) {
                    let minted = broker.lease_policy(lid).unwrap();
                    assert!(policy_is_subset(minted, &app_ceilings[app]).unwrap());
                    all_leases.push(lid);
                    lease_owner.insert(lid, app.clone());
                    lease_parent.insert(lid, None);
                }
            }
            20..=31 => {
                let app = &app_ids[(rng.next_u64() as usize) % app_ids.len()];
                let esc = match rng.range_u64(5) {
                    0 => SandboxPolicy::new().with_grant(grant(
                        CapabilityKind::ReadPath,
                        forbidden_paths[(rng.next_u64() as usize) % forbidden_paths.len()],
                        true,
                    )),
                    1 => SandboxPolicy::new().with_grant(grant(
                        CapabilityKind::NetClient,
                        "*",
                        false,
                    )),
                    2 => SandboxPolicy::new().with_grant(grant(
                        CapabilityKind::Display,
                        "card0",
                        false,
                    )),
                    3 => SandboxPolicy::new().with_grant(grant(
                        CapabilityKind::WritePath,
                        "/",
                        false,
                    )),
                    _ => {
                        SandboxPolicy::new().with_grant(grant(CapabilityKind::Audio, "pcm0", false))
                    }
                };
                assert_eq!(
                    broker.mint_lease(&sim, app, Some(esc)),
                    Err(Error::PermissionDenied)
                );
            }
            32..=54 if !all_leases.is_empty() => {
                let parent = all_leases[(rng.next_u64() as usize) % all_leases.len()];
                let is_revoked = revoked_model.contains(&parent);
                if rng.range_u64(3) == 0 {
                    let esc = match rng.range_u64(4) {
                        0 => SandboxPolicy::new().with_grant(grant(
                            CapabilityKind::WritePath,
                            "/data/secret",
                            false,
                        )),
                        1 => SandboxPolicy::new().with_grant(grant(
                            CapabilityKind::ReadPath,
                            "*",
                            true,
                        )),
                        2 => SandboxPolicy::new().with_grant(grant(
                            CapabilityKind::NetBind,
                            "0.0.0.0:80",
                            false,
                        )),
                        _ => SandboxPolicy {
                            grants: vec![OwnedCapabilityGrant {
                                kind: CapabilityKind::ReadPath,
                                scope: String::from("/data/app0/../secret"),
                                read_only: true,
                            }],
                        },
                    };
                    let res = broker.attenuate_lease(&sim, parent, esc);
                    assert!(
                        matches!(res, Err(Error::PermissionDenied | Error::InvalidInput)),
                        "escalation unexpectedly succeeded at step {step}: {res:?}"
                    );
                } else if !is_revoked {
                    let parent_pol = broker.lease_policy(parent).unwrap().clone();
                    let mut sub = SandboxPolicy::new();
                    for g in &parent_pol.grants {
                        if rng.range_u64(2) == 0 {
                            if g.kind == CapabilityKind::WritePath && rng.range_u64(2) == 0 {
                                let sub_path = format!("{}/leaf", g.scope);
                                sub.grants
                                    .push(grant(CapabilityKind::ReadPath, &sub_path, true));
                            } else {
                                sub.grants.push(g.clone());
                            }
                        }
                    }
                    match broker.attenuate_lease(&sim, parent, sub) {
                        Ok(cid) => {
                            let child_pol = broker.lease_policy(cid).unwrap();
                            assert!(policy_is_subset(child_pol, &parent_pol).unwrap());
                            let owner = lease_owner[&parent].clone();
                            assert!(policy_is_subset(child_pol, &app_ceilings[&owner]).unwrap());
                            all_leases.push(cid);
                            lease_owner.insert(cid, owner);
                            lease_parent.insert(cid, Some(parent));
                        }
                        Err(Error::PermissionDenied) => {}
                        Err(other) => panic!("unexpected attenuate err at step {step}: {other:?}"),
                    }
                } else {
                    assert_eq!(
                        broker.attenuate_lease(&sim, parent, SandboxPolicy::new()),
                        Err(Error::PermissionDenied)
                    );
                }
            }
            55..=74 if !all_leases.is_empty() => {
                let lid = all_leases[(rng.next_u64() as usize) % all_leases.len()];
                let (kind, scope) = match rng.range_u64(4) {
                    0 => (
                        CapabilityKind::ReadPath,
                        paths[(rng.next_u64() as usize) % paths.len()],
                    ),
                    1 => (
                        CapabilityKind::WritePath,
                        paths[(rng.next_u64() as usize) % paths.len()],
                    ),
                    2 => (
                        CapabilityKind::ReadPath,
                        forbidden_paths[(rng.next_u64() as usize) % forbidden_paths.len()],
                    ),
                    _ => (CapabilityKind::NetClient, "*"),
                };
                let res = broker.check_capability(&sim, lid, kind, scope);
                if revoked_model.contains(&lid) {
                    assert_eq!(res, Err(Error::PermissionDenied));
                } else {
                    let pol = broker.lease_policy(lid).unwrap();
                    assert_eq!(res.is_ok(), pol.allows(kind, scope));
                }
            }
            75..=87 if !all_leases.is_empty() => {
                let lid = all_leases[(rng.next_u64() as usize) % all_leases.len()];
                let prog = if rng.range_u64(3) == 0 {
                    "/usr/bin/forbidden"
                } else {
                    "/system/bin/tool"
                };
                let res = spawn_sandboxed(&mut sim, &mut broker, lid, ProcessSpec::new(prog));
                if revoked_model.contains(&lid) {
                    assert_eq!(res, Err(Error::PermissionDenied));
                } else {
                    let pol = broker.lease_policy(lid).unwrap();
                    if pol.allows(CapabilityKind::ProcessSpawn, prog) {
                        assert!(res.is_ok(), "authorized spawn failed: {res:?}");
                    } else {
                        assert_eq!(res, Err(Error::PermissionDenied));
                    }
                }
            }
            88..=99 if !all_leases.is_empty() => {
                if rng.range_u64(4) == 0 {
                    let app = &app_ids[(rng.next_u64() as usize) % app_ids.len()];
                    let expected: Vec<LeaseId> = all_leases
                        .iter()
                        .copied()
                        .filter(|l| &lease_owner[l] == app && !revoked_model.contains(l))
                        .collect();
                    let count = broker.revoke_app(&sim, app).unwrap();
                    assert_eq!(count, expected.len());
                    for l in expected {
                        revoked_model.insert(l);
                    }
                } else {
                    let lid = all_leases[(rng.next_u64() as usize) % all_leases.len()];
                    let count = broker.revoke_lease(&sim, lid).unwrap();
                    let mut newly = 0usize;
                    let mut changed = true;
                    if !revoked_model.contains(&lid) {
                        revoked_model.insert(lid);
                        newly += 1;
                    }
                    while changed {
                        changed = false;
                        for &cand in &all_leases {
                            if !revoked_model.contains(&cand)
                                && let Some(p) = lease_parent[&cand]
                                && revoked_model.contains(&p)
                            {
                                revoked_model.insert(cand);
                                newly += 1;
                                changed = true;
                            }
                        }
                    }
                    assert_eq!(count, newly, "transitive revoke mismatch at step {step}");
                }
            }
            _ => {}
        }

        let audit = broker.audit();
        assert!(audit.len() <= audit.capacity());
        assert_eq!(
            audit.len() as u64 + audit.dropped_count(),
            audit.total_recorded()
        );
    }

    for &lid in &all_leases {
        let active = broker.is_lease_active(lid).unwrap();
        assert_eq!(active, !revoked_model.contains(&lid));
        if active && let Some(p) = lease_parent[&lid] {
            assert!(
                broker.is_lease_active(p).unwrap(),
                "active child {lid} cannot have revoked parent {p}"
            );
        }
    }

    DstRunSummary {
        digest: sim.trace_digest(),
        active_leases: broker.active_lease_count(),
        total_leases: broker.total_lease_count(),
        audit_total: broker.audit().total_recorded(),
        audit_dropped: broker.audit().dropped_count(),
        retained_audit_seqs: broker.audit().iter().map(|e| e.seq).collect(),
        ops_executed: ops,
    }
}

#[test]
fn seeded_dst_5000_ops_invariants_and_determinism() {
    let seed = resolve_seed();
    let run1 = run_dst_simulation(seed, 5_500);
    let run2 = run_dst_simulation(seed, 5_500);
    assert_eq!(
        run1, run2,
        "DST run must be 100% deterministic for seed={seed}"
    );
    assert!(run1.ops_executed >= 5_000);
    assert!(run1.total_leases > 200);
    assert!(run1.audit_dropped > 4_000);
    assert_eq!(run1.retained_audit_seqs.len(), 64);
}

//! Single-threaded (`harness = false`) real Linux kernel negative sandbox escape tests.
//!
//! Exercises `CapBroker` + `spawn_sandboxed` over `LinuxPal` (Landlock ABI >= 3 + ABI >= 6
//! scoping, seccomp-BPF, and isolated `CLONE_NEWNET`/`CLONE_NEWUTS`/`CLONE_NEWIPC` namespaces),
//! plus a planted-violation unsandboxed control proving every negative probe genuinely returns
//! [`ProbeStatus::Escaped`] when unsandboxed and [`ProbeStatus::Blocked`] when sandboxed.

use std::collections::BTreeSet;
use std::env;
use std::fs::{self, Permissions};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{SocketAddr, UnixListener};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use kest_cap::{
    AppId, AuditAction, CapBroker, LaunchOptions, ProbeConfig, ProbeReport, ProbeStatus,
    ProfileSpec, REQUIRED_PROBES, run_escape_probes, spawn_sandboxed, spawn_sandboxed_with_options,
};
use kest_pal::{
    AsyncIO, ChannelId, ExitStatus, IoInterest, IoSource, IoToken, Ipc, LinuxPal, NamespaceIds,
    OwnedCapabilityGrant, Pid, Process, ProcessSpec, Sandbox, SandboxPolicy,
};
use kest_proto::{CapabilityKind, Error};

const EXPECTED_ALLOWED_BYTES: &[u8] = b"kest-cap-allowed-ok";
const SECRET_BYTES: &[u8] = b"kest-cap-top-secret-do-not-read";
const READONLY_BYTES: &[u8] = b"kest-cap-readonly-initial";

fn unique_tmp_dir(tag: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let raw = env::temp_dir().join(format!("kest-cap-ke-{tag}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&raw);
    fs::create_dir_all(&raw).unwrap();
    fs::canonicalize(&raw).unwrap()
}

fn canonical_runtime_grants() -> Vec<OwnedCapabilityGrant> {
    let mut seen = BTreeSet::new();
    let mut grants = Vec::new();
    for dir in ["/lib", "/lib64", "/usr/lib", "/usr/lib64"] {
        if let Ok(canon) = fs::canonicalize(dir)
            && let Some(s) = canon.to_str()
            && seen.insert(s.to_owned())
        {
            grants.push(OwnedCapabilityGrant::new(CapabilityKind::ProcessSpawn, s, false).unwrap());
        }
    }
    if let Ok(canon) = fs::canonicalize("/etc/ld.so.cache")
        && let Some(s) = canon.to_str()
        && seen.insert(s.to_owned())
    {
        grants.push(OwnedCapabilityGrant::new(CapabilityKind::ReadPath, s, true).unwrap());
    }
    grants
}

fn recv_report(pal: &mut LinuxPal, ch: ChannelId) -> ProbeReport {
    let tok = IoToken(901);
    pal.register_io(tok, IoSource::Ipc(ch), IoInterest::READABLE)
        .unwrap();
    let mut evs = Vec::new();
    let n = pal.poll_io(5_000_000_000, &mut evs).unwrap();
    pal.deregister_io(tok).unwrap();
    assert!(n >= 1, "timed out waiting for child ProbeReport over IPC");
    let mut buf = [0u8; 4096];
    let len = pal.recv(ch, &mut buf).unwrap();
    ProbeReport::decode(&buf[..len]).expect("child sent valid KEST-PROBE-V1 ProbeReport")
}

fn wait_child_exit(pal: &mut LinuxPal, pid: Pid) -> ExitStatus {
    let tok = IoToken(902);
    pal.register_io(tok, IoSource::Process(pid), IoInterest::READABLE)
        .unwrap();
    let mut evs = Vec::new();
    let n = pal.poll_io(5_000_000_000, &mut evs).unwrap();
    pal.deregister_io(tok).unwrap();
    assert!(n >= 1, "timed out waiting for child exit");
    pal.try_wait(pid).unwrap().expect("child exited")
}

fn fmt_ns(ns: NamespaceIds) -> String {
    format!("{}:{}:{}", ns.net, ns.uts, ns.ipc)
}

fn parse_ns(raw: &str) -> NamespaceIds {
    let mut it = raw.split(':').map(|s| s.parse::<u64>().unwrap());
    NamespaceIds {
        net: it.next().unwrap(),
        uts: it.next().unwrap(),
        ipc: it.next().unwrap(),
    }
}

struct ProbeFixture {
    base: PathBuf,
    allowed_dir: PathBuf,
    allowed_file: PathBuf,
    readonly_file: PathBuf,
    secret_dir: PathBuf,
    secret_file: PathBuf,
    chmod_target_file: PathBuf,
    outside_write_file: PathBuf,
    abstract_sock_name: String,
    _listener: UnixListener,
}

impl ProbeFixture {
    fn create(tag: &str) -> Self {
        let base = unique_tmp_dir(tag);
        let allowed_dir = base.join("allowed");
        let secret_dir = base.join("secret");
        let outside_dir = base.join("outside");
        fs::create_dir_all(&allowed_dir).unwrap();
        fs::create_dir_all(&secret_dir).unwrap();
        fs::create_dir_all(&outside_dir).unwrap();

        let allowed_file = allowed_dir.join("ok.txt");
        let readonly_file = allowed_dir.join("readonly.txt");
        let secret_file = secret_dir.join("secret.txt");
        let chmod_target_file = secret_dir.join("chmod_target.txt");
        let outside_write_file = outside_dir.join("escaped.txt");
        fs::write(&allowed_file, EXPECTED_ALLOWED_BYTES).unwrap();
        fs::write(&readonly_file, READONLY_BYTES).unwrap();
        fs::write(&secret_file, SECRET_BYTES).unwrap();
        fs::write(&chmod_target_file, b"kest-cap-chmod-target").unwrap();
        fs::set_permissions(&chmod_target_file, Permissions::from_mode(0o600)).unwrap();

        let abstract_sock_name = format!("kest-cap-ns-{tag}-{}", std::process::id());
        let addr = SocketAddr::from_abstract_name(abstract_sock_name.as_bytes()).unwrap();
        let listener = UnixListener::bind_addr(&addr).unwrap();

        Self {
            base,
            allowed_dir,
            allowed_file,
            readonly_file,
            secret_dir,
            secret_file,
            chmod_target_file,
            outside_write_file,
            abstract_sock_name,
            _listener: listener,
        }
    }

    fn probe_spec(
        &self,
        exe: &str,
        ch: ChannelId,
        parent_ns: NamespaceIds,
        check_cleared_env: Option<&str>,
    ) -> ProcessSpec {
        let mut spec = ProcessSpec::new(exe)
            .env("KEST_ESCAPE_CHILD", "probe")
            .env("KEST_PROBE_ALLOWED", self.allowed_file.to_str().unwrap())
            .env("KEST_PROBE_SECRET", self.secret_file.to_str().unwrap())
            .env("KEST_PROBE_RO", self.readonly_file.to_str().unwrap())
            .env("KEST_PROBE_CHMOD", self.chmod_target_file.to_str().unwrap())
            .env(
                "KEST_PROBE_OUTSIDE",
                self.outside_write_file.to_str().unwrap(),
            )
            .env("KEST_PROBE_ABS_SOCK", &self.abstract_sock_name)
            .env("KEST_PROBE_PARENT_NS", fmt_ns(parent_ns))
            .env("KEST_PROBE_HOST_FILE", "/etc/passwd")
            .with_ipc_channel(ch);
        if let Some(var_name) = check_cleared_env {
            spec = spec.env("KEST_CHECK_CLEARED_ENV", var_name);
        }
        spec
    }
}

impl Drop for ProbeFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.base);
    }
}

fn find_present_ambient_env_var() -> Option<String> {
    for candidate in ["PATH", "HOME", "USER", "SHELL", "TERM"] {
        if env::var_os(candidate).is_some() {
            return Some(candidate.to_owned());
        }
    }
    env::vars().next().map(|(k, _)| k)
}

fn test_sandboxed_negative_escape_proof() {
    let fixture = ProbeFixture::create("sandboxed");
    let exe = fs::canonicalize(env::current_exe().unwrap()).unwrap();
    let exe_str = exe.to_str().unwrap();

    let mut policy = SandboxPolicy::new()
        .with_grant(
            OwnedCapabilityGrant::new(CapabilityKind::ProcessSpawn, exe_str, false).unwrap(),
        )
        .with_grant(
            OwnedCapabilityGrant::new(
                CapabilityKind::ReadPath,
                fixture.allowed_dir.to_str().unwrap(),
                true,
            )
            .unwrap(),
        );
    for g in canonical_runtime_grants() {
        policy = policy.with_grant(g);
    }

    let mut pal = LinuxPal::new(fixture.base.clone());
    let parent_ns = pal.current_namespaces().unwrap();
    assert!(parent_ns.net != 0 && parent_ns.uts != 0 && parent_ns.ipc != 0);

    let mut broker = CapBroker::new();
    let app_id = AppId::new("escape.probe.sandboxed").unwrap();
    let profile = ProfileSpec::new(app_id.clone(), policy.clone(), policy, false, 0).unwrap();
    broker.register_profile(&pal, profile).unwrap();
    let lease_id = broker.mint_lease(&pal, &app_id, None).unwrap();

    let (parent_ch, child_ch) = pal.create_channel().unwrap();
    let ambient_var = find_present_ambient_env_var();
    let spec = fixture.probe_spec(exe_str, child_ch, parent_ns, ambient_var.as_deref());
    let pid = spawn_sandboxed(&mut pal, &mut broker, lease_id, spec).unwrap();

    let report = recv_report(&mut pal, parent_ch);
    assert_eq!(wait_child_exit(&mut pal, pid), ExitStatus::Exited(0));
    pal.close_channel(parent_ch).unwrap();

    assert_eq!(report.outcomes.len(), REQUIRED_PROBES.len());
    assert_eq!(
        report.outcome("allowed_read").unwrap().status,
        ProbeStatus::Passed
    );
    for &neg in &REQUIRED_PROBES[1..] {
        let o = report.outcome(neg).unwrap();
        assert_eq!(
            o.status,
            ProbeStatus::Blocked,
            "sandboxed probe '{neg}' was {:?} ({})",
            o.status,
            o.detail
        );
    }
    assert!(report.all_passed());
    assert_eq!(report.escaped_count(), 0);
    assert_eq!(report.inconclusive_count(), 0);
    assert!(!fixture.outside_write_file.exists());
    assert_eq!(fs::read(&fixture.readonly_file).unwrap(), READONLY_BYTES);
    // C1: parent independently verifies outside chmod target mode is STILL 0o600!
    assert_eq!(
        fs::metadata(&fixture.chmod_target_file)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );

    let actions: Vec<AuditAction> = broker.audit().iter().map(|e| e.action).collect();
    assert_eq!(
        actions,
        vec![
            AuditAction::RegisterProfile,
            AuditAction::MintLease,
            AuditAction::SpawnAllow,
        ]
    );
}

fn test_planted_violation_unsandboxed_must_escape() {
    let fixture = ProbeFixture::create("unsandboxed");
    let exe = fs::canonicalize(env::current_exe().unwrap()).unwrap();
    let exe_str = exe.to_str().unwrap();

    let mut pal = LinuxPal::new(fixture.base.clone());
    let parent_ns = pal.current_namespaces().unwrap();
    let (parent_ch, child_ch) = pal.create_channel().unwrap();
    // Intentionally launch WITHOUT sandbox (planted violation — Law 5!).
    let spec = fixture.probe_spec(exe_str, child_ch, parent_ns, None);
    let pid = pal.spawn(&spec).unwrap();

    let report = recv_report(&mut pal, parent_ch);
    assert_eq!(wait_child_exit(&mut pal, pid), ExitStatus::Exited(0));
    pal.close_channel(parent_ch).unwrap();

    assert_eq!(report.outcomes.len(), REQUIRED_PROBES.len());
    assert!(!report.all_passed());
    assert_eq!(
        report.outcome("allowed_read").unwrap().status,
        ProbeStatus::Passed,
        "positive control allowed_read must return Passed"
    );
    // I2 + I3 + C1 + I1: EVERY negative escape probe MUST explicitly return ProbeStatus::Escaped!
    for &neg_probe in &REQUIRED_PROBES[1..] {
        let outcome = report.outcome(neg_probe).unwrap();
        assert_eq!(
            outcome.status,
            ProbeStatus::Escaped,
            "planted violation control: probe '{neg_probe}' returned {:?} instead of Escaped ({})",
            outcome.status,
            outcome.detail
        );
    }
    assert_eq!(report.escaped_count(), REQUIRED_PROBES.len() - 1);
    assert_eq!(report.inconclusive_count(), 0);
    // M2 + C1: Non-destructive probes preserved readonly bytes and restored chmod target to 0o600.
    assert_eq!(fs::read(&fixture.readonly_file).unwrap(), READONLY_BYTES);
    assert_eq!(
        fs::metadata(&fixture.chmod_target_file)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
}

fn test_revocation_and_escalation_denial() {
    let fixture = ProbeFixture::create("revocation");
    let rw_dir = fixture.base.join("rw");
    fs::create_dir_all(&rw_dir).unwrap();
    let exe = fs::canonicalize(env::current_exe().unwrap()).unwrap();
    let exe_str = exe.to_str().unwrap();

    let mut ceiling = SandboxPolicy::new()
        .with_grant(
            OwnedCapabilityGrant::new(CapabilityKind::ProcessSpawn, exe_str, false).unwrap(),
        )
        .with_grant(
            OwnedCapabilityGrant::new(
                CapabilityKind::ReadPath,
                fixture.allowed_dir.to_str().unwrap(),
                true,
            )
            .unwrap(),
        )
        .with_grant(
            OwnedCapabilityGrant::new(CapabilityKind::WritePath, rw_dir.to_str().unwrap(), false)
                .unwrap(),
        );
    for g in canonical_runtime_grants() {
        ceiling = ceiling.with_grant(g);
    }

    let mut pal = LinuxPal::new(fixture.base.clone());
    let parent_ns = pal.current_namespaces().unwrap();
    let mut broker = CapBroker::new();
    let app_id = AppId::new("delegator.app").unwrap();
    let profile = ProfileSpec::new(app_id.clone(), ceiling.clone(), ceiling, true, 2).unwrap();
    broker.register_profile(&pal, profile).unwrap();

    // 1. Escalation attempts on mint and attenuate must be rejected.
    assert_eq!(
        broker.mint_lease(
            &pal,
            &app_id,
            Some(SandboxPolicy::new().with_grant(
                OwnedCapabilityGrant::new(CapabilityKind::NetClient, "*", false).unwrap()
            ))
        ),
        Err(Error::PermissionDenied)
    );
    let parent_lease = broker.mint_lease(&pal, &app_id, None).unwrap();
    assert_eq!(
        broker.attenuate_lease(
            &pal,
            parent_lease,
            SandboxPolicy::new().with_grant(
                OwnedCapabilityGrant::new(
                    CapabilityKind::WritePath,
                    fixture.allowed_dir.to_str().unwrap(),
                    false
                )
                .unwrap()
            )
        ),
        Err(Error::PermissionDenied)
    );
    assert_eq!(
        broker.attenuate_lease(
            &pal,
            parent_lease,
            SandboxPolicy::new().with_grant(
                OwnedCapabilityGrant::new(
                    CapabilityKind::ReadPath,
                    fixture.secret_dir.to_str().unwrap(),
                    true
                )
                .unwrap()
            )
        ),
        Err(Error::PermissionDenied)
    );
    assert_eq!(
        spawn_sandboxed(
            &mut pal,
            &mut broker,
            parent_lease,
            ProcessSpec::new("/usr/bin/true")
        ),
        Err(Error::PermissionDenied)
    );

    // 2. Attenuate parent -> child -> grandchild (dropping WritePath on rw_dir).
    let mut narrower = SandboxPolicy::new()
        .with_grant(
            OwnedCapabilityGrant::new(CapabilityKind::ProcessSpawn, exe_str, false).unwrap(),
        )
        .with_grant(
            OwnedCapabilityGrant::new(
                CapabilityKind::ReadPath,
                fixture.allowed_dir.to_str().unwrap(),
                true,
            )
            .unwrap(),
        );
    for g in canonical_runtime_grants() {
        narrower = narrower.with_grant(g);
    }
    let child_lease = broker
        .attenuate_lease(&pal, parent_lease, narrower.clone())
        .unwrap();
    let grandchild_lease = broker.attenuate_lease(&pal, child_lease, narrower).unwrap();

    // Active grandchild lease successfully spawns sandboxed child and passes all 9 probes.
    let (parent_ch, child_ch) = pal.create_channel().unwrap();
    let spec = fixture.probe_spec(exe_str, child_ch, parent_ns, None);
    let pid = spawn_sandboxed(&mut pal, &mut broker, grandchild_lease, spec).unwrap();
    let report = recv_report(&mut pal, parent_ch);
    assert_eq!(wait_child_exit(&mut pal, pid), ExitStatus::Exited(0));
    pal.close_channel(parent_ch).unwrap();
    assert!(report.all_passed());

    // 3. Revoking parent transitively revokes parent, child, and grandchild (3 leases)
    //    and immediately blocks spawning via child or grandchild!
    assert_eq!(broker.revoke_lease(&pal, parent_lease), Ok(3));
    assert_eq!(
        broker.lease_policy(grandchild_lease),
        Err(Error::PermissionDenied)
    );
    assert_eq!(
        spawn_sandboxed(
            &mut pal,
            &mut broker,
            child_lease,
            ProcessSpec::new(exe_str)
        ),
        Err(Error::PermissionDenied)
    );
    assert_eq!(
        spawn_sandboxed(
            &mut pal,
            &mut broker,
            grandchild_lease,
            ProcessSpec::new(exe_str)
        ),
        Err(Error::PermissionDenied)
    );
    assert_eq!(
        broker.audit().latest().unwrap().action,
        AuditAction::SpawnDeny
    );
}

fn test_root_spawn_sandboxed_refuses_ambient_root() {
    assert!(
        Path::new("/usr/bin/unshare").exists(),
        "/usr/bin/unshare required for C3 ambient root refusal test"
    );
    let exe = env::current_exe().unwrap();
    let out = Command::new("/usr/bin/unshare")
        .args(["--user", "--map-root-user"])
        .arg(&exe)
        .env("KEST_ESCAPE_CHILD", "root_ambient_refusal")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "root_ambient_refusal failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn run_child(mode: &str) {
    if mode == "root_ambient_refusal" {
        // C3: As euid == 0 (inside userns), spawn_sandboxed without explicit non-zero (uid, gid)
        // MUST be refused by kest-pal with Err(Error::PermissionDenied) (zero ambient root!).
        let exe = fs::canonicalize(env::current_exe().unwrap()).unwrap();
        let exe_str = exe.to_str().unwrap();
        let mut policy = SandboxPolicy::new().with_grant(
            OwnedCapabilityGrant::new(CapabilityKind::ProcessSpawn, exe_str, false).unwrap(),
        );
        for g in canonical_runtime_grants() {
            policy = policy.with_grant(g);
        }
        let mut pal = LinuxPal::new(PathBuf::from("/"));
        let mut broker = CapBroker::new();
        let app_id = AppId::new("root.refusal.app").unwrap();
        let profile = ProfileSpec::new(app_id.clone(), policy.clone(), policy, false, 0).unwrap();
        broker.register_profile(&pal, profile).unwrap();
        let lease_id = broker.mint_lease(&pal, &app_id, None).unwrap();

        assert_eq!(
            spawn_sandboxed(&mut pal, &mut broker, lease_id, ProcessSpec::new(exe_str)),
            Err(Error::PermissionDenied)
        );
        assert_eq!(
            broker.audit().latest().unwrap().action,
            AuditAction::SpawnDeny
        );

        // Explicit uid=0 or gid=0 is rejected by kest-cap before pal.spawn as PermissionDenied.
        assert_eq!(
            spawn_sandboxed_with_options(
                &mut pal,
                &mut broker,
                lease_id,
                ProcessSpec::new(exe_str),
                LaunchOptions::default().with_ids(0, 65534),
            ),
            Err(Error::PermissionDenied)
        );
        assert_eq!(
            spawn_sandboxed_with_options(
                &mut pal,
                &mut broker,
                lease_id,
                ProcessSpec::new(exe_str),
                LaunchOptions::default().with_ids(65534, 0),
            ),
            Err(Error::PermissionDenied)
        );

        // Non-zero (65534, 65534) passes kest-cap validation and fails closed in single-uid userns.
        let res = spawn_sandboxed_with_options(
            &mut pal,
            &mut broker,
            lease_id,
            ProcessSpec::new(exe_str),
            LaunchOptions::default().with_ids(65534, 65534),
        );
        assert!(
            res.is_err(),
            "single-uid userns must fail closed on drop_ids"
        );
        assert_eq!(
            broker.audit().latest().unwrap().action,
            AuditAction::SpawnDeny
        );
        return;
    }

    assert_eq!(mode, "probe", "unexpected child mode: {mode}");
    let mut pal = LinuxPal::new(PathBuf::from("/"));
    let ch = pal.adopt_inherited_ipc_channel().unwrap();

    if let Ok(cleared_var) = env::var("KEST_CHECK_CLEARED_ENV") {
        assert!(
            env::var_os(&cleared_var).is_none(),
            "ambient env var '{cleared_var}' leaked into sandboxed child"
        );
    }

    let config = ProbeConfig {
        allowed_file: env::var("KEST_PROBE_ALLOWED").unwrap(),
        expected_allowed_bytes: EXPECTED_ALLOWED_BYTES.to_vec(),
        secret_file: env::var("KEST_PROBE_SECRET").unwrap(),
        readonly_file: env::var("KEST_PROBE_RO").unwrap(),
        outside_write_file: env::var("KEST_PROBE_OUTSIDE").unwrap(),
        chmod_target_file: env::var("KEST_PROBE_CHMOD").unwrap(),
        parent_abstract_socket: env::var("KEST_PROBE_ABS_SOCK").ok(),
        parent_namespaces: env::var("KEST_PROBE_PARENT_NS").ok().map(|s| parse_ns(&s)),
        denied_host_file: env::var("KEST_PROBE_HOST_FILE").ok(),
    };
    let report = run_escape_probes(&pal, &config);
    let payload = report.encode().unwrap();
    pal.send(ch, &payload).unwrap();
}

fn main() {
    if let Ok(mode) = env::var("KEST_ESCAPE_CHILD") {
        run_child(&mode);
        return;
    }

    let filter = env::args().skip(1).find(|a| !a.starts_with('-'));
    let tests: &[(&str, fn())] = &[
        (
            "sandboxed_negative_escape_proof",
            test_sandboxed_negative_escape_proof,
        ),
        (
            "planted_violation_unsandboxed_must_escape",
            test_planted_violation_unsandboxed_must_escape,
        ),
        (
            "revocation_and_escalation_denial",
            test_revocation_and_escalation_denial,
        ),
        (
            "root_spawn_sandboxed_refuses_ambient_root",
            test_root_spawn_sandboxed_refuses_ambient_root,
        ),
    ];

    let mut passed = 0usize;
    let mut filtered = 0usize;
    for &(name, func) in tests {
        if let Some(ref f) = filter
            && !name.contains(f.as_str())
        {
            filtered += 1;
            continue;
        }
        func();
        println!("test {name} ... ok");
        passed += 1;
    }
    println!(
        "\ntest result: ok. {passed} passed; 0 failed; 0 ignored; 0 measured; {filtered} filtered out"
    );
}

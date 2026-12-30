//! Single-threaded (`harness = false`) real Linux kernel sandbox & mount integration suite.
//!
//! Because Rust's default `libtest` spawns a worker thread even with `--test-threads=1`,
//! this binary runs `fn main()` directly so spawned child processes start truly single-threaded
//! (`THREAD_COUNT == 1`), exercising real `CLONE_NEWUSER` uid/gid maps, `unshare`, Landlock
//! ABI >= 3 (+ ABI >= 6 scoping), and seccomp-BPF (`TSYNC`, x32, `io_uring`, `clone`, `fsopen`).

use std::env;
use std::fs::{self, File, Permissions};
use std::io::ErrorKind;
use std::net::{TcpListener, UdpSocket};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Barrier};
use std::thread;

use kest_pal::{
    AsyncIO, ExitStatus, IoInterest, IoSource, IoToken, Ipc, LinuxPal, MountFlags, NamespaceIds,
    OwnedCapabilityGrant, Pid, Power, PowerAction, Process, ProcessSpec, Sandbox, SandboxPolicy,
    Signal, Storage,
};
use kest_proto::{CapabilityKind, Error};

fn unique_tmp_dir(tag: &str) -> PathBuf {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = env::temp_dir().join(format!("kest-pal-sk-{tag}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn spawn_child(
    pal: &mut LinuxPal,
    mode: &str,
    envs: &[(&str, String)],
    sandbox: Option<SandboxPolicy>,
    ipc_ch: kest_pal::ChannelId,
) -> Pid {
    let exe = env::current_exe().unwrap();
    let mut spec = ProcessSpec::new(exe.to_str().unwrap())
        .env("KEST_SANDBOX_CHILD", mode)
        .with_ipc_channel(ipc_ch);
    for (k, v) in envs {
        spec = spec.env(*k, v.clone());
    }
    if let Some(sb) = sandbox {
        spec = spec.with_sandbox(sb);
    }
    pal.spawn(&spec).unwrap()
}

fn recv_with_timeout(pal: &mut LinuxPal, ch: kest_pal::ChannelId, timeout_ns: u64) -> Vec<u8> {
    let tok = IoToken(777);
    pal.register_io(tok, IoSource::Ipc(ch), IoInterest::READABLE)
        .unwrap();
    let mut evs = Vec::new();
    let n = pal.poll_io(timeout_ns, &mut evs).unwrap();
    pal.deregister_io(tok).unwrap();
    assert!(n >= 1, "timed out waiting for IPC message");
    let mut buf = [0u8; 1024];
    let len = pal.recv(ch, &mut buf).unwrap();
    buf[..len].to_vec()
}

fn wait_child_exit(pal: &mut LinuxPal, pid: Pid) -> ExitStatus {
    let tok = IoToken(778);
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

fn test_apply_landlock_seccomp_namespaces_and_ipc() {
    let base = unique_tmp_dir("apply-full");
    let allowed = base.join("allowed");
    let secret = base.join("secret");
    fs::create_dir_all(&allowed).unwrap();
    fs::create_dir_all(&secret).unwrap();
    fs::write(allowed.join("ok.txt"), b"hello-landlock").unwrap();
    let secret_file = secret.join("secret.txt");
    fs::write(&secret_file, b"top-secret").unwrap();
    fs::set_permissions(&secret_file, Permissions::from_mode(0o600)).unwrap();

    let mut pal = LinuxPal::new(base.clone());
    let parent_ns = pal.current_namespaces().unwrap();
    assert!(parent_ns.net != 0 && parent_ns.uts != 0 && parent_ns.ipc != 0);

    let (parent_ch, child_ch) = pal.create_channel().unwrap();
    let pid = spawn_child(
        &mut pal,
        "apply_ro_nonet",
        &[
            ("KEST_ALLOWED_DIR", allowed.to_str().unwrap().to_owned()),
            ("KEST_SECRET_DIR", secret.to_str().unwrap().to_owned()),
            ("KEST_PARENT_NS", fmt_ns(parent_ns)),
        ],
        None,
        child_ch,
    );
    // I10: passed child_ch was automatically closed in parent on successful spawn.
    assert_eq!(pal.close_channel(child_ch), Err(Error::NotFound));

    let msg = recv_with_timeout(&mut pal, parent_ch, 5_000_000_000);
    assert_eq!(msg, b"SANDBOX_RO_OK");
    pal.send(parent_ch, b"ACK").unwrap();

    assert_eq!(wait_child_exit(&mut pal, pid), ExitStatus::Exited(0));
    // C1: parent confirms ungranted 0600 file mode was NOT altered by read-only sandboxed child!
    assert_eq!(
        fs::metadata(&secret_file).unwrap().permissions().mode() & 0o777,
        0o600
    );
    // I10: because parent closed child_ch on spawn, parent_ch immediately sees hangup after child exits!
    pal.register_io(IoToken(88), IoSource::Ipc(parent_ch), IoInterest::READABLE)
        .unwrap();
    let mut evs = Vec::new();
    assert_eq!(pal.poll_io(500_000_000, &mut evs).unwrap(), 1);
    assert!(evs[0].hangup);
    pal.deregister_io(IoToken(88)).unwrap();
    pal.close_channel(parent_ch).unwrap();
    let _ = fs::remove_dir_all(&base);
}

fn test_empty_policy_denies_all_fs_and_keeps_ipc() {
    let base = unique_tmp_dir("empty");
    let secret = base.join("secret.txt");
    fs::write(&secret, b"must-not-read").unwrap();
    fs::set_permissions(&secret, Permissions::from_mode(0o600)).unwrap();

    let mut pal = LinuxPal::new(base.clone());
    let (parent_ch, child_ch) = pal.create_channel().unwrap();
    let pid = spawn_child(
        &mut pal,
        "apply_empty",
        &[("KEST_SECRET_FILE", secret.to_str().unwrap().to_owned())],
        None,
        child_ch,
    );
    let msg = recv_with_timeout(&mut pal, parent_ch, 5_000_000_000);
    assert_eq!(msg, b"EMPTY_OK");
    assert_eq!(wait_child_exit(&mut pal, pid), ExitStatus::Exited(0));
    // C1: zero-grant sandboxed child could not chmod 0600 -> 0777!
    assert_eq!(
        fs::metadata(&secret).unwrap().permissions().mode() & 0o777,
        0o600
    );
    pal.close_channel(parent_ch).unwrap();
    let _ = fs::remove_dir_all(&base);
}

fn test_rw_and_network_grants() {
    let base = unique_tmp_dir("rw-net");
    let rw_dir = base.join("rw");
    let ro_dir = base.join("ro");
    let secret = base.join("secret");
    fs::create_dir_all(&rw_dir).unwrap();
    fs::create_dir_all(&ro_dir).unwrap();
    fs::create_dir_all(&secret).unwrap();
    fs::write(ro_dir.join("r.txt"), b"readonly-data").unwrap();
    fs::write(secret.join("s.txt"), b"secret-data").unwrap();

    let mut pal = LinuxPal::new(base.clone());
    let parent_ns = pal.current_namespaces().unwrap();
    let (parent_ch, child_ch) = pal.create_channel().unwrap();
    let pid = spawn_child(
        &mut pal,
        "apply_rw_net",
        &[
            ("KEST_RW_DIR", rw_dir.to_str().unwrap().to_owned()),
            ("KEST_RO_DIR", ro_dir.to_str().unwrap().to_owned()),
            ("KEST_SECRET_DIR", secret.to_str().unwrap().to_owned()),
            ("KEST_PARENT_NS", fmt_ns(parent_ns)),
        ],
        None,
        child_ch,
    );
    let msg = recv_with_timeout(&mut pal, parent_ch, 5_000_000_000);
    assert_eq!(msg, b"RW_NET_OK");
    assert_eq!(wait_child_exit(&mut pal, pid), ExitStatus::Exited(0));
    assert_eq!(fs::read(rw_dir.join("written.txt")).unwrap(), b"written-ok");
    assert_eq!(
        fs::metadata(rw_dir.join("written.txt"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o640
    );
    pal.close_channel(parent_ch).unwrap();
    let _ = fs::remove_dir_all(&base);
}

fn test_pre_exec_sandbox_x32_iouring_clone_fsopen_and_ipc() {
    let base = unique_tmp_dir("pre-exec");
    let allowed = base.join("allowed");
    let secret = base.join("secret");
    fs::create_dir_all(&allowed).unwrap();
    fs::create_dir_all(&secret).unwrap();
    fs::write(allowed.join("ok.txt"), b"pre-exec-allowed").unwrap();
    fs::write(secret.join("secret.txt"), b"pre-exec-secret").unwrap();

    let mut pal = LinuxPal::new(base.clone());
    let parent_ns = pal.current_namespaces().unwrap();

    // Canonical non-symlink system paths only (C9 rejects symlink grants via RESOLVE_NO_SYMLINKS).
    let exe = fs::canonicalize(env::current_exe().unwrap()).unwrap();
    let mut policy = SandboxPolicy::new()
        .with_grant(
            OwnedCapabilityGrant::new(CapabilityKind::ProcessSpawn, exe.to_str().unwrap(), false)
                .unwrap(),
        )
        .with_grant(
            OwnedCapabilityGrant::new(CapabilityKind::ReadPath, allowed.to_str().unwrap(), true)
                .unwrap(),
        );
    for sys_dir in ["/usr", "/etc", "/proc"] {
        if Path::new(sys_dir).exists() {
            policy = policy.with_grant(
                OwnedCapabilityGrant::new(CapabilityKind::ProcessSpawn, sys_dir, false).unwrap(),
            );
        }
    }

    let (parent_ch, child_ch) = pal.create_channel().unwrap();
    pal.send(parent_ch, b"from-parent").unwrap();
    let pid = spawn_child(
        &mut pal,
        "verify_pre_exec",
        &[
            ("KEST_ALLOWED_DIR", allowed.to_str().unwrap().to_owned()),
            ("KEST_SECRET_DIR", secret.to_str().unwrap().to_owned()),
            ("KEST_PARENT_NS", fmt_ns(parent_ns)),
        ],
        Some(policy),
        child_ch,
    );

    let msg = recv_with_timeout(&mut pal, parent_ch, 5_000_000_000);
    assert_eq!(msg, b"PRE_EXEC_VERIFIED");
    assert_eq!(wait_child_exit(&mut pal, pid), ExitStatus::Exited(0));
    pal.close_channel(parent_ch).unwrap();
    let _ = fs::remove_dir_all(&base);
}

fn test_multithreaded_apply_sandbox_refused_without_mutating() {
    let base = unique_tmp_dir("mt-refuse");
    let mut pal = LinuxPal::new(base.clone());
    let (parent_ch, child_ch) = pal.create_channel().unwrap();
    let pid = spawn_child(&mut pal, "mt_refuse", &[], None, child_ch);
    let msg = recv_with_timeout(&mut pal, parent_ch, 5_000_000_000);
    assert_eq!(msg, b"MT_REFUSED_OK");
    assert_eq!(wait_child_exit(&mut pal, pid), ExitStatus::Exited(0));
    pal.close_channel(parent_ch).unwrap();
    let _ = fs::remove_dir_all(&base);
}

fn test_multithreaded_second_apply_refused_after_landlock() {
    let base = unique_tmp_dir("mt-second-apply");
    let allowed = base.join("allowed");
    fs::create_dir_all(&allowed).unwrap();
    let mut pal = LinuxPal::new(base.clone());
    let (parent_ch, child_ch) = pal.create_channel().unwrap();
    let pid = spawn_child(
        &mut pal,
        "mt_second_apply",
        &[("KEST_ALLOWED_DIR", allowed.to_str().unwrap().to_owned())],
        None,
        child_ch,
    );
    let msg = recv_with_timeout(&mut pal, parent_ch, 5_000_000_000);
    assert_eq!(msg, b"MT_SECOND_REFUSED_OK");
    assert_eq!(wait_child_exit(&mut pal, pid), ExitStatus::Exited(0));
    pal.close_channel(parent_ch).unwrap();
    let _ = fs::remove_dir_all(&base);
}

fn test_landlock_symlink_widening_rejected() {
    let base = unique_tmp_dir("ll-symlink");
    let secret = base.join("secret");
    fs::create_dir_all(&secret).unwrap();
    let trap = base.join("cache_link");
    symlink(&secret, &trap).unwrap();

    let mut pal = LinuxPal::new(base.clone());
    let policy = SandboxPolicy::new().with_grant(
        OwnedCapabilityGrant::new(CapabilityKind::WritePath, trap.to_str().unwrap(), false)
            .unwrap(),
    );
    // C9: symlink grant path must fail with PermissionDenied (ELOOP via RESOLVE_NO_SYMLINKS).
    assert_eq!(
        pal.spawn(&ProcessSpec::new("/usr/bin/true").with_sandbox(policy.clone())),
        Err(Error::PermissionDenied)
    );
    let ro_policy = SandboxPolicy::new().with_grant(
        OwnedCapabilityGrant::new(CapabilityKind::ReadPath, trap.to_str().unwrap(), true).unwrap(),
    );
    assert_eq!(
        pal.spawn(&ProcessSpec::new("/usr/bin/true").with_sandbox(ro_policy)),
        Err(Error::PermissionDenied)
    );
    let _ = fs::remove_dir_all(&base);
}

fn test_two_step_readonly_bind_mount_in_user_mount_ns() {
    assert!(
        Path::new("/usr/bin/unshare").exists(),
        "/usr/bin/unshare required for mount namespace regression test"
    );
    let exe = env::current_exe().unwrap();
    let out = Command::new("/usr/bin/unshare")
        .args(["--user", "--map-root-user", "--mount"])
        .arg(&exe)
        .env("KEST_SANDBOX_CHILD", "bind_mount_ro")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "bind_mount_ro failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn test_orphan_reaping_opt_in_and_echild_recovery() {
    let tmp = unique_tmp_dir("orphan-echild");
    let mut reaper = LinuxPal::new(tmp.clone()).with_orphan_reaping(true);
    let mut tracker = LinuxPal::new(tmp.clone());

    let p_stolen = tracker
        .spawn(&ProcessSpec::new("/bin/sleep").arg("30"))
        .unwrap();
    let p_kept = tracker
        .spawn(&ProcessSpec::new("/bin/sleep").arg("30"))
        .unwrap();

    tracker.signal(p_stolen, Signal::Kill).unwrap();
    let mut stolen_reaped = None;
    for _ in 0..500 {
        if let Some(pair) = reaper.wait_any().unwrap()
            && pair.0 == p_stolen
        {
            stolen_reaped = Some(pair);
            break;
        }
        thread::sleep(std::time::Duration::from_millis(2));
    }
    assert_eq!(stolen_reaped, Some((p_stolen, ExitStatus::Signaled(9))));

    tracker.signal(p_kept, Signal::Term).unwrap();
    let mut kept_reaped = None;
    for _ in 0..500 {
        if let Some(pair) = tracker.wait_any().unwrap() {
            kept_reaped = Some(pair);
            break;
        }
        thread::sleep(std::time::Duration::from_millis(2));
    }
    assert_eq!(kept_reaped, Some((p_kept, ExitStatus::Signaled(15))));
    assert_eq!(tracker.try_wait(p_stolen), Err(Error::NotFound));
    let _ = fs::remove_dir_all(&tmp);
}

fn test_root_sandbox_spawn_requires_nonzero_ids() {
    assert!(
        Path::new("/usr/bin/unshare").exists(),
        "/usr/bin/unshare required for root sandbox uid/gid refusal test"
    );
    let exe = env::current_exe().unwrap();
    let out = Command::new("/usr/bin/unshare")
        .args(["--user", "--map-root-user"])
        .arg(&exe)
        .env("KEST_SANDBOX_CHILD", "root_drop_ids_refusal")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "root_drop_ids_refusal failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    // Non-root caller: mismatched uid/gid fails PermissionDenied; matching (euid, egid) succeeds.
    let status = fs::read_to_string("/proc/self/status").unwrap();
    let parse_eff = |prefix: &str| -> u32 {
        status
            .lines()
            .find(|l| l.starts_with(prefix))
            .unwrap()
            .split_whitespace()
            .nth(2)
            .unwrap()
            .parse()
            .unwrap()
    };
    let (euid, egid) = (parse_eff("Uid:"), parse_eff("Gid:"));
    if euid != 0 {
        let tmp = unique_tmp_dir("nonroot-ids");
        let mut pal = LinuxPal::new(tmp.clone());
        assert_eq!(
            pal.spawn(&ProcessSpec::new("/usr/bin/true").with_ids(euid + 1, egid)),
            Err(Error::PermissionDenied)
        );
        assert_eq!(
            pal.spawn(&ProcessSpec::new("/usr/bin/true").with_ids(euid, egid + 1)),
            Err(Error::PermissionDenied)
        );
        let pid = pal
            .spawn(&ProcessSpec::new("/usr/bin/true").with_ids(euid, egid))
            .unwrap();
        assert_eq!(wait_child_exit(&mut pal, pid), ExitStatus::Exited(0));
        let _ = fs::remove_dir_all(&tmp);
    }
}

fn run_child(mode: &str) {
    if mode == "root_drop_ids_refusal" {
        // C3: As euid==0 (inside userns), spawning sandboxed without non-zero uid/gid MUST fail before fork()!
        let mut pal = LinuxPal::new(PathBuf::from("/"));
        let sb = SandboxPolicy::new();
        assert_eq!(
            pal.spawn(&ProcessSpec::new("/usr/bin/true").with_sandbox(sb.clone())),
            Err(Error::PermissionDenied)
        );
        assert_eq!(
            pal.spawn(
                &ProcessSpec::new("/usr/bin/true")
                    .with_sandbox(sb.clone())
                    .with_ids(0, 65534)
            ),
            Err(Error::PermissionDenied)
        );
        assert_eq!(
            pal.spawn(
                &ProcessSpec::new("/usr/bin/true")
                    .with_sandbox(sb.clone())
                    .with_ids(65534, 0)
            ),
            Err(Error::PermissionDenied)
        );
        // With non-zero (65534, 65534), pre-fork validation passes and kernel rejects unmapped uid in single-uid userns (fail-closed, never spawns as root).
        let res = pal.spawn(
            &ProcessSpec::new("/usr/bin/true")
                .with_sandbox(sb)
                .with_ids(65534, 65534),
        );
        assert!(
            res.is_err(),
            "single-uid userns must fail closed on drop_ids"
        );
        return;
    }

    if mode == "bind_mount_ro" {
        // C5 + C6: Real two-step RO/nosuid/nodev/noexec bind mount & symlink mount rejection!
        let base = unique_tmp_dir("c5-bind");
        let src = base.join("src");
        let dst = base.join("dst");
        let outside = unique_tmp_dir("c5-outside");
        fs::create_dir_all(&src).unwrap();
        fs::create_dir_all(&dst).unwrap();
        fs::write(src.join("hello.txt"), b"bound").unwrap();
        symlink(&outside, base.join("link_dst")).unwrap();

        let mut pal = LinuxPal::new(base.clone());
        // C6 + B3: mount & umount on symlink target AND through symlink parent dir must fail with PermissionDenied!
        assert_eq!(
            pal.mount(src.to_str().unwrap(), "/link_dst", "", MountFlags::BIND, ""),
            Err(Error::PermissionDenied)
        );
        assert_eq!(pal.umount("/link_dst"), Err(Error::PermissionDenied));
        fs::create_dir_all(outside.join("nested")).unwrap();
        assert_eq!(pal.umount("/link_dst/nested"), Err(Error::PermissionDenied));

        // C5: BIND + READ_ONLY | NO_SUID | NO_DEV | NO_EXEC must enforce EROFS via two-step remount!
        let flags = MountFlags::BIND
            | MountFlags::READ_ONLY
            | MountFlags::NO_SUID
            | MountFlags::NO_DEV
            | MountFlags::NO_EXEC;
        pal.mount(src.to_str().unwrap(), "/dst", "", flags, "")
            .unwrap();
        assert_eq!(pal.read_file("/dst/hello.txt").unwrap(), b"bound");
        // Writing to the read-only bind mount must fail with PermissionDenied (EROFS)!
        assert_eq!(
            pal.write_file("/dst/blocked.txt", b"nope"),
            Err(Error::PermissionDenied)
        );
        pal.umount("/dst").unwrap();

        let _ = fs::remove_dir_all(&base);
        let _ = fs::remove_dir_all(&outside);
        return;
    }

    let mut pal = LinuxPal::new(PathBuf::from("/"));
    let ch = pal.adopt_inherited_ipc_channel().unwrap();
    // C8: adopting a second time must fail cleanly with AlreadyExists without breaking `ch`!
    assert_eq!(pal.adopt_inherited_ipc_channel(), Err(Error::AlreadyExists));

    match mode {
        "apply_ro_nonet" => {
            let allowed = PathBuf::from(env::var("KEST_ALLOWED_DIR").unwrap());
            let secret = PathBuf::from(env::var("KEST_SECRET_DIR").unwrap());
            let parent_ns = parse_ns(&env::var("KEST_PARENT_NS").unwrap());

            // C8: adopting a regular file OwnedFd must fail cleanly with InvalidInput.
            let reg = File::open(allowed.join("ok.txt")).unwrap();
            assert_eq!(
                pal.adopt_ipc_fd(OwnedFd::from(reg)),
                Err(Error::InvalidInput)
            );

            let proc_ns = format!("/proc/{}/ns", std::process::id());
            let policy = SandboxPolicy::new()
                .with_grant(
                    OwnedCapabilityGrant::new(
                        CapabilityKind::ReadPath,
                        allowed.to_str().unwrap(),
                        true,
                    )
                    .unwrap(),
                )
                .with_grant(
                    OwnedCapabilityGrant::new(CapabilityKind::ReadPath, &proc_ns, true).unwrap(),
                );
            pal.apply_sandbox(&policy).unwrap();
            assert_eq!(pal.active_policy(), Some(&policy));

            // C2 + I1: Verify real namespace isolation via PAL `current_namespaces()`!
            let child_ns = pal.current_namespaces().unwrap();
            assert!(child_ns.net != 0 && child_ns.uts != 0 && child_ns.ipc != 0);
            assert_ne!(child_ns.net, parent_ns.net, "child must have new net ns");
            assert_ne!(child_ns.uts, parent_ns.uts, "child must have new uts ns");
            assert_ne!(child_ns.ipc, parent_ns.ipc, "child must have new ipc ns");

            // C2 monotonic tightening: re-applying narrower policy succeeds cleanly (no unshare EPERM)!
            let narrower = SandboxPolicy::new().with_grant(
                OwnedCapabilityGrant::new(
                    CapabilityKind::ReadPath,
                    allowed.to_str().unwrap(),
                    true,
                )
                .unwrap(),
            );
            pal.apply_sandbox(&narrower).unwrap();
            // I1: `current_namespaces()` stays consistent (same non-zero inodes) after monotonic narrowing.
            assert_eq!(pal.current_namespaces().unwrap(), child_ns);

            // Widening attempt must be rejected!
            let wider = SandboxPolicy::new().with_grant(
                OwnedCapabilityGrant::new(CapabilityKind::ReadPath, secret.to_str().unwrap(), true)
                    .unwrap(),
            );
            assert_eq!(pal.apply_sandbox(&wider), Err(Error::PermissionDenied));

            // Landlock checks: granted RO succeeds, secret fails EACCES, write to RO fails EACCES.
            assert_eq!(fs::read(allowed.join("ok.txt")).unwrap(), b"hello-landlock");
            let err = fs::read(secret.join("secret.txt")).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::PermissionDenied);
            assert_eq!(err.raw_os_error(), Some(13));
            let werr = fs::write(allowed.join("blocked.txt"), b"nope").unwrap_err();
            assert_eq!(werr.raw_os_error(), Some(13));

            // C1: read-only sandbox (no writable WritePath) blocks chmod/fchmodat with EPERM (1)!
            let cherr =
                fs::set_permissions(secret.join("secret.txt"), Permissions::from_mode(0o777))
                    .unwrap_err();
            assert_eq!(cherr.kind(), ErrorKind::PermissionDenied);
            assert_eq!(cherr.raw_os_error(), Some(1));

            // Seccomp: AF_INET fails EPERM, AF_UNIX works, mount & reboot fail PermissionDenied.
            assert_eq!(
                UdpSocket::bind("127.0.0.1:0").unwrap_err().raw_os_error(),
                Some(1)
            );
            assert_eq!(
                TcpListener::bind("127.0.0.1:0").unwrap_err().raw_os_error(),
                Some(1)
            );
            let _pair = UnixStream::pair().unwrap();
            assert_eq!(
                pal.mount(
                    "tmpfs",
                    allowed.to_str().unwrap(),
                    "tmpfs",
                    MountFlags::NONE,
                    ""
                ),
                Err(Error::PermissionDenied)
            );
            assert_eq!(
                pal.request_power(PowerAction::PowerOff),
                Err(Error::PermissionDenied)
            );

            pal.send(ch, b"SANDBOX_RO_OK").unwrap();
            let ack = recv_with_timeout(&mut pal, ch, 5_000_000_000);
            assert_eq!(ack, b"ACK");
        }
        "apply_empty" => {
            let secret = PathBuf::from(env::var("KEST_SECRET_FILE").unwrap());
            pal.apply_sandbox(&SandboxPolicy::new()).unwrap();
            assert_eq!(fs::read(&secret).unwrap_err().raw_os_error(), Some(13));
            // C1: zero-grant sandbox blocks chmod with EPERM (1)!
            let cherr = fs::set_permissions(&secret, Permissions::from_mode(0o777)).unwrap_err();
            assert_eq!(cherr.kind(), ErrorKind::PermissionDenied);
            assert_eq!(cherr.raw_os_error(), Some(1));
            assert_eq!(
                UdpSocket::bind("127.0.0.1:0").unwrap_err().raw_os_error(),
                Some(1)
            );
            pal.send(ch, b"EMPTY_OK").unwrap();
        }
        "apply_rw_net" => {
            let rw = PathBuf::from(env::var("KEST_RW_DIR").unwrap());
            let ro = PathBuf::from(env::var("KEST_RO_DIR").unwrap());
            let secret = PathBuf::from(env::var("KEST_SECRET_DIR").unwrap());
            let parent_ns = parse_ns(&env::var("KEST_PARENT_NS").unwrap());
            let proc_ns = format!("/proc/{}/ns", std::process::id());
            let policy = SandboxPolicy::new()
                .with_grant(
                    OwnedCapabilityGrant::new(
                        CapabilityKind::WritePath,
                        rw.to_str().unwrap(),
                        false,
                    )
                    .unwrap(),
                )
                .with_grant(
                    OwnedCapabilityGrant::new(CapabilityKind::ReadPath, ro.to_str().unwrap(), true)
                        .unwrap(),
                )
                .with_grant(
                    OwnedCapabilityGrant::new(CapabilityKind::ReadPath, &proc_ns, true).unwrap(),
                )
                .with_grant(
                    OwnedCapabilityGrant::new(CapabilityKind::NetClient, "*", false).unwrap(),
                );
            pal.apply_sandbox(&policy).unwrap();

            // I1: With NetClient grant, uts/ipc change while net stays equal to parent!
            let child_ns = pal.current_namespaces().unwrap();
            assert_eq!(child_ns.net, parent_ns.net);
            assert_ne!(child_ns.uts, parent_ns.uts);
            assert_ne!(child_ns.ipc, parent_ns.ipc);

            fs::write(rw.join("written.txt"), b"written-ok").unwrap();
            // C1: writable sandbox still permits chmod on its writable path!
            fs::set_permissions(rw.join("written.txt"), Permissions::from_mode(0o640)).unwrap();
            assert_eq!(fs::read(rw.join("written.txt")).unwrap(), b"written-ok");
            assert_eq!(fs::read(ro.join("r.txt")).unwrap(), b"readonly-data");
            assert_eq!(
                fs::write(ro.join("nope.txt"), b"x")
                    .unwrap_err()
                    .raw_os_error(),
                Some(13)
            );
            assert_eq!(
                fs::read(secret.join("s.txt")).unwrap_err().raw_os_error(),
                Some(13)
            );
            let _sock = UdpSocket::bind("127.0.0.1:0").unwrap();
            assert_eq!(
                pal.mount("tmpfs", rw.to_str().unwrap(), "tmpfs", MountFlags::NONE, ""),
                Err(Error::PermissionDenied)
            );
            pal.send(ch, b"RW_NET_OK").unwrap();
        }
        "verify_pre_exec" => {
            let allowed = PathBuf::from(env::var("KEST_ALLOWED_DIR").unwrap());
            let secret = PathBuf::from(env::var("KEST_SECRET_DIR").unwrap());
            let parent_ns = parse_ns(&env::var("KEST_PARENT_NS").unwrap());

            let incoming = recv_with_timeout(&mut pal, ch, 5_000_000_000);
            assert_eq!(incoming, b"from-parent");

            // C2 + I1: pre_exec isolated net/uts/ipc namespaces verified via PAL `current_namespaces()`!
            let child_ns = pal.current_namespaces().unwrap();
            assert_ne!(child_ns.net, parent_ns.net);
            assert_ne!(child_ns.uts, parent_ns.uts);
            assert_ne!(child_ns.ipc, parent_ns.ipc);

            // Landlock + AF_INET + mount checks.
            assert_eq!(
                fs::read(allowed.join("ok.txt")).unwrap(),
                b"pre-exec-allowed"
            );
            assert_eq!(
                fs::read(secret.join("secret.txt"))
                    .unwrap_err()
                    .raw_os_error(),
                Some(13)
            );
            assert_eq!(
                fs::write(allowed.join("nope.txt"), b"x")
                    .unwrap_err()
                    .raw_os_error(),
                Some(13)
            );
            assert_eq!(
                UdpSocket::bind("127.0.0.1:0").unwrap_err().raw_os_error(),
                Some(1)
            );
            assert_eq!(
                pal.mount(
                    "tmpfs",
                    allowed.to_str().unwrap(),
                    "tmpfs",
                    MountFlags::NONE,
                    ""
                ),
                Err(Error::PermissionDenied)
            );

            // C1 + C3: Probe x32 (0x40000029), io_uring_setup (425), fsopen (430), clone(CLONE_NEWUSER|CLONE_NEWNET), clone3 (435)!
            // Also verify KEST_IPC_FD is stripped from grandchildren spawned without spec.ipc_channel.
            assert!(
                Path::new("/usr/bin/python3").exists(),
                "/usr/bin/python3 required for C1/C3 raw syscall probe"
            );
            let probe = r#"
import ctypes, os, sys
if "KEST_IPC_FD" in os.environ:
    sys.stderr.write("FAIL: stale KEST_IPC_FD leaked to grandchild\n")
    sys.exit(1)
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
def chk(name, expected, *args):
    ctypes.set_errno(0)
    r = libc.syscall(*args)
    e = ctypes.get_errno()
    if r != -1 or e != expected:
        sys.stderr.write(f"FAIL {name}: r={r} errno={e} expected={expected}\n")
        sys.exit(1)
chk("x32_socket", 1, ctypes.c_long(0x40000029), ctypes.c_int(1), ctypes.c_int(1), ctypes.c_int(0))
chk("io_uring_setup", 1, ctypes.c_long(425), ctypes.c_uint(1), ctypes.c_void_p(0))
chk("fsopen", 1, ctypes.c_long(430), ctypes.c_char_p(b"tmpfs"), ctypes.c_uint(0))
chk("clone_newns", 1, ctypes.c_long(56), ctypes.c_ulong(0x50000011), ctypes.c_void_p(0))
chk("clone3", 38, ctypes.c_long(435), ctypes.c_void_p(0), ctypes.c_size_t(0))
for nr in (90, 91, 92, 93, 94, 132, 188, 189, 190, 197, 198, 199, 235, 260, 261, 268, 280, 452, 463, 466, 469):
    chk(f"meta_{nr}", 1, ctypes.c_long(nr), ctypes.c_void_p(0), ctypes.c_void_p(0))
for cmd in (0x40086602, 0x401c5820, 0x40046602):
    chk(f"ioctl_{cmd:#x}", 1, ctypes.c_long(16), ctypes.c_int(0), ctypes.c_ulong(cmd), ctypes.c_void_p(0))
"#;
            let probe_pid = pal
                .spawn(&ProcessSpec::new("/usr/bin/python3").arg("-c").arg(probe))
                .unwrap();
            assert_eq!(wait_child_exit(&mut pal, probe_pid), ExitStatus::Exited(0));

            pal.send(ch, b"PRE_EXEC_VERIFIED").unwrap();
        }
        "self_sandbox_then_spawn" => {
            // Regression: non-root process that called apply_sandbox (mapped to uid 0 in own userns)
            // can STILL spawn a sandboxed child with a subset policy without false root refusal!
            let true_bin = fs::canonicalize("/usr/bin/true").unwrap();
            let policy = SandboxPolicy::new()
                .with_grant(
                    OwnedCapabilityGrant::new(CapabilityKind::ProcessSpawn, "/usr", false).unwrap(),
                )
                .with_grant(
                    OwnedCapabilityGrant::new(CapabilityKind::ReadPath, "/etc", true).unwrap(),
                );
            pal.apply_sandbox(&policy).unwrap();
            let sub_pid = pal
                .spawn(&ProcessSpec::new(true_bin.to_str().unwrap()).with_sandbox(policy))
                .unwrap();
            assert_eq!(wait_child_exit(&mut pal, sub_pid), ExitStatus::Exited(0));
            pal.send(ch, b"SELF_SANDBOX_SPAWN_OK").unwrap();
        }
        "mt_refuse" => {
            // C4: Spawn a second thread and prove apply_sandbox refuses BEFORE mutating kernel state!
            let b1 = Arc::new(Barrier::new(2));
            let b2 = Arc::new(Barrier::new(2));
            let (t_b1, t_b2) = (Arc::clone(&b1), Arc::clone(&b2));
            let handle = thread::spawn(move || {
                t_b1.wait();
                t_b2.wait();
            });
            b1.wait();
            assert_eq!(
                pal.apply_sandbox(&SandboxPolicy::new()),
                Err(Error::PermissionDenied)
            );
            assert!(pal.active_policy().is_none());
            let _sock = UdpSocket::bind("127.0.0.1:0").unwrap();
            b2.wait();
            handle.join().unwrap();
            pal.send(ch, b"MT_REFUSED_OK").unwrap();
        }
        "mt_second_apply" => {
            // B1: Apply policy 1 (blocking /proc!), THEN spawn a thread, THEN attempt narrower policy 2.
            let allowed = PathBuf::from(env::var("KEST_ALLOWED_DIR").unwrap());
            let p1 = SandboxPolicy::new().with_grant(
                OwnedCapabilityGrant::new(
                    CapabilityKind::ReadPath,
                    allowed.to_str().unwrap(),
                    true,
                )
                .unwrap(),
            );
            pal.apply_sandbox(&p1).unwrap();
            // Confirm /proc/self/task is now blocked by Landlock path lookup!
            assert!(fs::read_dir("/proc/self/task").is_err());

            let b1 = Arc::new(Barrier::new(2));
            let b2 = Arc::new(Barrier::new(2));
            let (t_b1, t_b2) = (Arc::clone(&b1), Arc::clone(&b2));
            let handle = thread::spawn(move || {
                t_b1.wait();
                t_b2.wait();
            });
            b1.wait();
            // Held `/proc/self/task` fd + getdents64 must detect the second thread and refuse!
            assert_eq!(
                pal.apply_sandbox(&SandboxPolicy::new()),
                Err(Error::PermissionDenied)
            );
            assert_eq!(pal.active_policy(), Some(&p1));
            b2.wait();
            handle.join().unwrap();
            pal.send(ch, b"MT_SECOND_REFUSED_OK").unwrap();
        }
        other => panic!("unknown KEST_SANDBOX_CHILD={other}"),
    }
}

fn test_nonroot_self_sandbox_then_spawn_sandboxed() {
    let base = unique_tmp_dir("self-sb-spawn");
    let mut pal = LinuxPal::new(base.clone());
    let (parent_ch, child_ch) = pal.create_channel().unwrap();
    let pid = spawn_child(&mut pal, "self_sandbox_then_spawn", &[], None, child_ch);
    assert_eq!(
        recv_with_timeout(&mut pal, parent_ch, 5_000_000_000),
        b"SELF_SANDBOX_SPAWN_OK"
    );
    assert_eq!(wait_child_exit(&mut pal, pid), ExitStatus::Exited(0));
    pal.close_channel(parent_ch).unwrap();
    let _ = fs::remove_dir_all(&base);
}

fn main() {
    if let Ok(mode) = env::var("KEST_SANDBOX_CHILD") {
        run_child(&mode);
        return;
    }

    let filter = env::args().skip(1).find(|a| !a.starts_with('-'));

    let tests: &[(&str, fn())] = &[
        (
            "sandbox_apply_landlock_seccomp_namespaces_and_ipc",
            test_apply_landlock_seccomp_namespaces_and_ipc,
        ),
        (
            "sandbox_empty_policy_denies_all_fs_and_keeps_ipc",
            test_empty_policy_denies_all_fs_and_keeps_ipc,
        ),
        ("sandbox_rw_and_network_grants", test_rw_and_network_grants),
        (
            "sandbox_pre_exec_x32_iouring_clone_fsopen_and_ipc",
            test_pre_exec_sandbox_x32_iouring_clone_fsopen_and_ipc,
        ),
        (
            "sandbox_multithreaded_apply_refused_without_mutating",
            test_multithreaded_apply_sandbox_refused_without_mutating,
        ),
        (
            "sandbox_multithreaded_second_apply_refused_after_landlock",
            test_multithreaded_second_apply_refused_after_landlock,
        ),
        (
            "sandbox_landlock_symlink_widening_rejected",
            test_landlock_symlink_widening_rejected,
        ),
        (
            "storage_two_step_readonly_bind_mount_in_user_mount_ns",
            test_two_step_readonly_bind_mount_in_user_mount_ns,
        ),
        (
            "process_orphan_reaping_opt_in_and_echild_recovery",
            test_orphan_reaping_opt_in_and_echild_recovery,
        ),
        (
            "sandbox_root_spawn_requires_nonzero_ids",
            test_root_sandbox_spawn_requires_nonzero_ids,
        ),
        (
            "sandbox_nonroot_self_sandbox_then_spawn_sandboxed",
            test_nonroot_self_sandbox_then_spawn_sandboxed,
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

//! Phase 1 conformance tests for `LinuxPal` and `SimPal` (`AsyncIO`, `Process`, `Storage`,
//! `Power`, FIFO non-blocking safety, `adopt_ipc_fd` type safety, and `SimPal` parity).

use std::env;
use std::fs::{self, File};
use std::os::fd::OwnedFd;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use kest_pal::{
    AsyncIO, ExitStatus, IoInterest, IoSource, IoToken, Ipc, LinuxPal, MountFlags, NamespaceIds,
    OwnedCapabilityGrant, Pal, Pid, Power, PowerAction, Process, ProcessSpec, Sandbox,
    SandboxPolicy, Signal, SimPal, Storage,
};
use kest_proto::{CapabilityKind, Error};

fn unique_tmp_dir(tag: &str) -> PathBuf {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = env::temp_dir().join(format!("kest-pal-p1-{tag}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn current_euid_is_nonzero() -> bool {
    fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("Uid:"))
                .and_then(|l| l.split_whitespace().nth(2))
                .and_then(|euid| euid.parse::<u32>().ok())
        })
        .is_some_and(|euid| euid != 0)
}

fn is_signal_ignored_by_runner(sig: Signal) -> bool {
    let bit = 1u64 << (sig.as_num() as u32 - 1);
    fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("SigIgn:"))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|hex| u64::from_str_radix(hex, 16).ok())
        })
        .is_some_and(|mask| (mask & bit) != 0)
}

fn run_async_io_conformance<P: Pal>(pal: &mut P, child_program: &str, child_args: &[&str]) {
    // 1. IPC readable + writable + duplicate channel rejection + level-triggered + hangup + deregister.
    let (a, b) = pal.create_channel().unwrap();
    pal.register_io(IoToken(1), IoSource::Ipc(b), IoInterest::READABLE)
        .unwrap();
    assert_eq!(
        pal.register_io(IoToken(1), IoSource::Ipc(b), IoInterest::READABLE),
        Err(Error::AlreadyExists)
    );
    // I8: registering the same IPC channel under a second token must fail with AlreadyExists on both PALs.
    assert_eq!(
        pal.register_io(IoToken(99), IoSource::Ipc(b), IoInterest::READABLE),
        Err(Error::AlreadyExists)
    );

    let mut out = Vec::new();
    assert_eq!(pal.poll_io(0, &mut out).unwrap(), 0);

    pal.send(a, b"hello-async").unwrap();
    out.clear();
    assert_eq!(pal.poll_io(100_000_000, &mut out).unwrap(), 1);
    assert_eq!(out[0].token, IoToken(1));
    assert!(out[0].readable && !out[0].hangup);

    // Level-triggered: still ready before draining.
    out.clear();
    assert_eq!(pal.poll_io(0, &mut out).unwrap(), 1);
    assert_eq!(out[0].token, IoToken(1));

    let mut rbuf = [0u8; 64];
    let n = pal.recv(b, &mut rbuf).unwrap();
    assert_eq!(&rbuf[..n], b"hello-async");
    out.clear();
    assert_eq!(pal.poll_io(0, &mut out).unwrap(), 0);

    // Writable interest reports immediately on open channel.
    pal.register_io(IoToken(2), IoSource::Ipc(a), IoInterest::WRITABLE)
        .unwrap();
    out.clear();
    assert_eq!(pal.poll_io(100_000_000, &mut out).unwrap(), 1);
    assert_eq!(out[0].token, IoToken(2));
    assert!(out[0].writable);
    pal.deregister_io(IoToken(2)).unwrap();

    // Closing peer triggers hangup on token 1.
    pal.close_channel(a).unwrap();
    out.clear();
    assert_eq!(pal.poll_io(100_000_000, &mut out).unwrap(), 1);
    assert_eq!(out[0].token, IoToken(1));
    assert!(out[0].hangup);
    pal.deregister_io(IoToken(1)).unwrap();
    assert_eq!(pal.deregister_io(IoToken(1)), Err(Error::NotFound));
    pal.close_channel(b).unwrap();

    // 2. Timer future deadline + level-triggered + already-expired timer.
    let now = pal.now_monotonic_ns();
    pal.register_io(
        IoToken(10),
        IoSource::Timer(now + 10_000_000),
        IoInterest::READABLE,
    )
    .unwrap();
    out.clear();
    assert_eq!(pal.poll_io(500_000_000, &mut out).unwrap(), 1);
    assert_eq!(out[0].token, IoToken(10));
    assert!(out[0].readable && !out[0].hangup);
    out.clear();
    assert_eq!(pal.poll_io(0, &mut out).unwrap(), 1);
    assert_eq!(out[0].token, IoToken(10));
    pal.deregister_io(IoToken(10)).unwrap();

    let past = pal.now_monotonic_ns();
    pal.register_io(IoToken(11), IoSource::Timer(past), IoInterest::READABLE)
        .unwrap();
    out.clear();
    assert_eq!(pal.poll_io(0, &mut out).unwrap(), 1);
    assert_eq!(out[0].token, IoToken(11));
    assert!(out[0].readable);
    pal.deregister_io(IoToken(11)).unwrap();

    // 3. Process exit via IoSource::Process (even under WRITABLE interest -> hangup delivered!) + Signal::Term.
    let mut spec = ProcessSpec::new(child_program);
    for a in child_args {
        spec = spec.arg(*a);
    }
    let pid = pal.spawn(&spec).unwrap();
    pal.register_io(IoToken(20), IoSource::Process(pid), IoInterest::WRITABLE)
        .unwrap();
    out.clear();
    assert_eq!(pal.poll_io(0, &mut out).unwrap(), 0);
    pal.signal(pid, Signal::Term).unwrap();
    out.clear();
    assert_eq!(pal.poll_io(1_000_000_000, &mut out).unwrap(), 1);
    assert_eq!(out[0].token, IoToken(20));
    assert!(!out[0].readable && out[0].hangup);
    pal.deregister_io(IoToken(20)).unwrap();
    assert_eq!(
        pal.wait_any().unwrap(),
        Some((pid, ExitStatus::Signaled(Signal::Term.as_num())))
    );
}

#[test]
fn shared_async_io_conformance_linux_and_sim() {
    let mut sim = SimPal::new(42);
    run_async_io_conformance(&mut sim, "/system/bin/svc", &[]);

    let tmp = unique_tmp_dir("asyncio-conf");
    let mut linux = LinuxPal::new(tmp.clone());
    run_async_io_conformance(&mut linux, "/bin/sleep", &["30"]);
    // Minor: registering an untracked pid returns NotFound on LinuxPal.
    assert_eq!(
        linux.register_io(
            IoToken(999),
            IoSource::Process(Pid(999_999)),
            IoInterest::READABLE
        ),
        Err(Error::NotFound)
    );
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn linux_process_signals_all_variants_and_wait_any() {
    let tmp = unique_tmp_dir("signals");
    let mut pal = LinuxPal::new(tmp.clone());

    assert_eq!(pal.signal(Pid(999_999), Signal::Term), Err(Error::NotFound));

    for sig in [
        Signal::Term,
        Signal::Int,
        Signal::Hup,
        Signal::Usr1,
        Signal::Kill,
    ] {
        let pid = pal
            .spawn(&ProcessSpec::new("/bin/sleep").arg("30"))
            .unwrap();
        assert_eq!(pal.try_wait(pid).unwrap(), None);
        pal.register_io(IoToken(1), IoSource::Process(pid), IoInterest::READABLE)
            .unwrap();
        pal.signal(pid, sig).unwrap();
        let expected_sig = if is_signal_ignored_by_runner(sig) {
            pal.signal(pid, Signal::Term).unwrap();
            Signal::Term
        } else {
            sig
        };
        let mut evs = Vec::new();
        assert_eq!(pal.poll_io(1_000_000_000, &mut evs).unwrap(), 1);
        pal.deregister_io(IoToken(1)).unwrap();
        assert_eq!(
            pal.wait_any().unwrap(),
            Some((pid, ExitStatus::Signaled(expected_sig.as_num())))
        );
    }

    assert_eq!(pal.wait_any().unwrap(), None);
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn sim_storage_mount_umount_sync_fs_tmpfs_and_power_flush() {
    let mut sim = SimPal::new(101);
    let d0 = sim.trace_digest();

    let ro_flags =
        MountFlags::READ_ONLY | MountFlags::NO_SUID | MountFlags::NO_DEV | MountFlags::NO_EXEC;
    sim.mount("/dev/vda1", "/system", "erofs", ro_flags, "ro")
        .unwrap();
    assert_eq!(sim.mounts().len(), 1);
    assert_ne!(d0, sim.trace_digest());
    assert_eq!(
        sim.mount("/dev/vda1", "/system", "erofs", ro_flags, ""),
        Err(Error::AlreadyExists)
    );
    assert_eq!(
        sim.write_atomic("/system/bin/kest", b"elf"),
        Err(Error::PermissionDenied)
    );

    sim.mount("/dev/vda1", "/system", "erofs", MountFlags::REMOUNT, "rw")
        .unwrap();
    sim.write_atomic("/system/bin/kest", b"elf").unwrap();
    assert_eq!(sim.read_file("/system/bin/kest").unwrap(), b"elf");

    // I9: tmpfs files do NOT survive umount OR power_cut()!
    sim.mount(
        "tmpfs",
        "/run",
        "tmpfs",
        MountFlags::NO_SUID | MountFlags::NO_DEV,
        "",
    )
    .unwrap();
    sim.write_atomic("/run/pidfile", b"42").unwrap();
    assert_eq!(sim.read_file("/run/pidfile").unwrap(), b"42");

    sim.mount("tmpfs", "/tmp_umount", "tmpfs", MountFlags::NO_SUID, "")
        .unwrap();
    sim.write_atomic("/tmp_umount/ephemeral", b"gone-on-umount")
        .unwrap();
    sim.umount("/tmp_umount").unwrap();
    assert_eq!(sim.read_file("/tmp_umount/ephemeral"), Err(Error::NotFound));

    // sync_fs flushes dirty files ONLY under target prefix.
    sim.write_file("/data/a.bin", b"durable-via-syncfs")
        .unwrap();
    sim.write_file("/data/sub/b.bin", b"durable-sub").unwrap();
    sim.write_file("/var/volatile.bin", b"unsynced-var")
        .unwrap();
    let d_sync = sim.trace_digest();
    sim.sync_fs("/data").unwrap();
    assert_ne!(d_sync, sim.trace_digest());

    let d_umount = sim.trace_digest();
    sim.umount("/system").unwrap();
    assert_ne!(d_umount, sim.trace_digest());
    assert_eq!(sim.umount("/system"), Err(Error::NotFound));

    sim.power_cut();
    assert!(sim.mounts().is_empty());
    assert_eq!(sim.read_file("/run/pidfile"), Err(Error::NotFound));
    assert_eq!(sim.read_file("/data/a.bin").unwrap(), b"durable-via-syncfs");
    assert_eq!(sim.read_file("/data/sub/b.bin").unwrap(), b"durable-sub");
    assert_eq!(sim.read_file("/var/volatile.bin"), Err(Error::NotFound));

    // I9: clean request_power(Reboot) flushes dirty writes (matching LinuxPal sync()+reboot()).
    sim.write_file("/data/clean_shutdown.bin", b"flushed-on-reboot")
        .unwrap();
    sim.request_power(PowerAction::Reboot).unwrap();
    assert_eq!(
        sim.read_file("/data/clean_shutdown.bin").unwrap(),
        b"flushed-on-reboot"
    );
}

#[test]
fn linux_storage_openat2_fifo_nonblocking_adopt_fd_and_mt_sandbox() {
    let tmp = unique_tmp_dir("linux-fs-p1");
    let mut pal = LinuxPal::new(tmp.clone());

    // Dangling symlink rejected on write/exists/mount/umount!
    symlink("/nonexistent/outside/pwn", tmp.join("dangling")).unwrap();
    assert_eq!(
        pal.write_file("/dangling", b"nope"),
        Err(Error::PermissionDenied)
    );
    assert_eq!(
        pal.write_atomic("/dangling", b"nope"),
        Err(Error::PermissionDenied)
    );
    assert_eq!(pal.exists("/dangling"), Err(Error::PermissionDenied));
    assert_eq!(
        pal.mount("tmpfs", "/dangling", "tmpfs", MountFlags::NONE, ""),
        Err(Error::PermissionDenied)
    );
    assert_eq!(pal.umount("/dangling"), Err(Error::PermissionDenied));

    // I5 + B5: FIFO read_file, write_file, exists, and remove_file must NEVER hang!
    assert!(
        Path::new("/usr/bin/mkfifo").exists(),
        "/usr/bin/mkfifo required for FIFO non-blocking regression test"
    );
    let fifo = tmp.join("test.fifo");
    let st = Command::new("/usr/bin/mkfifo").arg(&fifo).status().unwrap();
    assert!(st.success());
    assert!(pal.exists("/test.fifo").unwrap());
    assert_eq!(pal.read_file("/test.fifo"), Err(Error::InvalidInput));
    assert_eq!(
        pal.write_file("/test.fifo", b"nope"),
        Err(Error::InvalidInput)
    );
    pal.remove_file("/test.fifo").unwrap();
    assert!(!pal.exists("/test.fifo").unwrap());

    // C8: adopt_ipc_fd rejects regular file OwnedFd cleanly.
    pal.write_atomic("/sub/data.bin", b"syncfs-ok").unwrap();
    pal.sync_fs("/sub").unwrap();
    pal.sync_fs("/").unwrap();
    let reg = File::open(tmp.join("sub/data.bin")).unwrap();
    assert_eq!(
        pal.adopt_ipc_fd(OwnedFd::from(reg)),
        Err(Error::InvalidInput)
    );

    // Storage::canonical_location: LinuxPal cross-root equivalence & SimPal distinct-instance isolation.
    let sub_pal = LinuxPal::new(tmp.join("sub"));
    assert_eq!(
        pal.canonical_location("/sub/data.bin").unwrap(),
        sub_pal.canonical_location("/data.bin").unwrap()
    );
    let sim1 = SimPal::new(42);
    let sim2 = SimPal::new(42);
    assert_eq!(
        sim1.canonical_location("/state").unwrap(),
        sim1.canonical_location("/./state").unwrap()
    );
    assert_ne!(
        sim1.canonical_location("/state").unwrap(),
        sim2.canonical_location("/state").unwrap()
    );

    // C4: In libtest (2 threads), apply_sandbox must refuse cleanly without mutating state!
    assert_eq!(
        pal.apply_sandbox(&SandboxPolicy::new()),
        Err(Error::PermissionDenied)
    );
    assert!(pal.active_policy().is_none());

    if current_euid_is_nonzero() {
        fs::create_dir_all(tmp.join("mnt")).unwrap();
        assert_eq!(
            pal.mount("tmpfs", "/mnt", "tmpfs", MountFlags::NO_SUID, ""),
            Err(Error::PermissionDenied)
        );
        assert_eq!(pal.umount("/mnt"), Err(Error::PermissionDenied));
        assert_eq!(
            pal.request_power(PowerAction::PowerOff),
            Err(Error::PermissionDenied)
        );
        assert_eq!(
            pal.request_power(PowerAction::Reboot),
            Err(Error::PermissionDenied)
        );
    }

    let _ = fs::remove_dir_all(&tmp);
}

fn proc_thread_cpu_ticks() -> u64 {
    let stat = fs::read_to_string("/proc/thread-self/stat").unwrap();
    let after_comm = stat.rsplit_once(')').unwrap().1;
    let fields: Vec<&str> = after_comm.split_whitespace().collect();
    let utime: u64 = fields[11].parse().unwrap();
    let stime: u64 = fields[12].parse().unwrap();
    utime + stime
}

#[test]
fn linux_async_io_no_cpu_spin_after_external_partial_write_flush() {
    // B4: Trigger partial write (arming EPOLLOUT), flush it via recv(), then poll_io(50ms)
    // must sleep cleanly rather than spinning 100% CPU on stale EPOLLOUT!
    let tmp = unique_tmp_dir("b4-nospin");
    let mut pal = LinuxPal::new(tmp.clone());
    let (a, b) = pal.create_channel().unwrap();
    pal.register_io(IoToken(1), IoSource::Ipc(a), IoInterest::READABLE)
        .unwrap();

    const BIG: usize = 65_000;
    let payload = vec![0xABu8; BIG];
    let mut sent = 0usize;
    loop {
        match pal.send(a, &payload) {
            Ok(()) => {
                sent += 1;
                assert!(sent <= 256);
            }
            Err(Error::WouldBlock) => break,
            Err(other) => panic!("unexpected send error: {other:?}"),
        }
    }
    assert!(sent > 0);

    let mut rbuf = vec![0u8; BIG + 16];
    for _ in 0..sent {
        assert_eq!(pal.recv(b, &mut rbuf).unwrap(), BIG);
    }

    let mut evs = Vec::new();
    let cpu_before = proc_thread_cpu_ticks();
    let t0 = Instant::now();
    let n = pal.poll_io(50_000_000, &mut evs).unwrap();
    let wall = t0.elapsed();
    let cpu_ticks = proc_thread_cpu_ticks().saturating_sub(cpu_before);
    assert_eq!(n, 0, "expected timeout with zero events, got {evs:?}");
    assert!(
        wall.as_millis() >= 35,
        "poll_io returned too early: {wall:?}"
    );
    assert!(
        cpu_ticks <= 2,
        "poll_io spun CPU instead of sleeping: cpu_ticks={cpu_ticks} over wall={wall:?}"
    );

    pal.deregister_io(IoToken(1)).unwrap();
    pal.close_channel(a).unwrap();
    pal.close_channel(b).unwrap();
    let _ = fs::remove_dir_all(&tmp);
}

fn run_spawn_ipc_lifecycle<P: Pal>(pal: &mut P, prog: &str, args: &[&str]) {
    // B6: Passed child_ch is consumed from parent, peer remains open while child runs,
    // and peer sees hangup/BrokenPipe immediately once child exits!
    let (parent_ch, child_ch) = pal.create_channel().unwrap();
    let mut spec = ProcessSpec::new(prog).with_ipc_channel(child_ch);
    for a in args {
        spec = spec.arg(*a);
    }
    let pid = pal.spawn(&spec).unwrap();
    assert_eq!(pal.close_channel(child_ch), Err(Error::NotFound));

    pal.register_io(IoToken(1), IoSource::Ipc(parent_ch), IoInterest::READABLE)
        .unwrap();
    let mut evs = Vec::new();
    assert_eq!(pal.poll_io(0, &mut evs).unwrap(), 0);
    pal.send(parent_ch, b"while-alive").unwrap();

    pal.signal(pid, Signal::Term).unwrap();
    pal.register_io(IoToken(2), IoSource::Process(pid), IoInterest::READABLE)
        .unwrap();
    evs.clear();
    assert!(pal.poll_io(1_000_000_000, &mut evs).unwrap() >= 1);
    let _ = pal.wait_any().unwrap();
    pal.deregister_io(IoToken(2)).unwrap();

    evs.clear();
    assert_eq!(pal.poll_io(1_000_000_000, &mut evs).unwrap(), 1);
    assert_eq!(evs[0].token, IoToken(1));
    assert!(evs[0].hangup);
    let mut buf = [0u8; 32];
    assert_eq!(pal.recv(parent_ch, &mut buf), Err(Error::BrokenPipe));
    assert_eq!(pal.send(parent_ch, b"after-exit"), Err(Error::BrokenPipe));
    pal.deregister_io(IoToken(1)).unwrap();
    pal.close_channel(parent_ch).unwrap();
}

#[test]
fn shared_spawn_ipc_channel_stays_open_until_child_exits() {
    let mut sim = SimPal::new(77);
    run_spawn_ipc_lifecycle(&mut sim, "/system/bin/svc", &[]);

    let tmp = unique_tmp_dir("b6-ipc-life");
    let mut linux = LinuxPal::new(tmp.clone());
    run_spawn_ipc_lifecycle(&mut linux, "/bin/sleep", &["30"]);
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn shared_current_namespaces_and_sim_spawn_uid_gid_hardening() {
    // I1: LinuxPal::current_namespaces() returns stable, non-zero kernel namespace inodes.
    let tmp = unique_tmp_dir("ns-conf");
    let linux = LinuxPal::new(tmp.clone());
    let lns1 = linux.current_namespaces().unwrap();
    let lns2 = linux.current_namespaces().unwrap();
    assert!(lns1.net != 0 && lns1.uts != 0 && lns1.ipc != 0);
    assert_eq!(lns1, lns2);
    let _ = fs::remove_dir_all(&tmp);

    // I1: SimPal::current_namespaces() deterministically tracks (1,1,1) -> sandbox -> power_cut.
    let mut sim = SimPal::new(42);
    assert_eq!(
        sim.current_namespaces().unwrap(),
        NamespaceIds {
            net: 1,
            uts: 1,
            ipc: 1
        }
    );
    sim.apply_sandbox(&SandboxPolicy::new()).unwrap();
    assert_eq!(
        sim.current_namespaces().unwrap(),
        NamespaceIds {
            net: 2,
            uts: 2,
            ipc: 2
        }
    );
    // Monotonic re-apply keeps namespaces unchanged (matching LinuxPal seccomp behavior).
    sim.apply_sandbox(&SandboxPolicy::new()).unwrap();
    assert_eq!(
        sim.current_namespaces().unwrap(),
        NamespaceIds {
            net: 2,
            uts: 2,
            ipc: 2
        }
    );
    sim.power_cut();
    assert_eq!(
        sim.current_namespaces().unwrap(),
        NamespaceIds {
            net: 1,
            uts: 1,
            ipc: 1
        }
    );
    let net_policy = SandboxPolicy::new()
        .with_grant(OwnedCapabilityGrant::new(CapabilityKind::NetClient, "*", false).unwrap());
    sim.apply_sandbox(&net_policy).unwrap();
    assert_eq!(
        sim.current_namespaces().unwrap(),
        NamespaceIds {
            net: 1,
            uts: 2,
            ipc: 2
        }
    );

    // C3: SimPal::spawn rejects uid==Some(0)/gid==Some(0) under sandbox & digests uid/gid.
    let mut s1 = SimPal::new(7);
    let sb = SandboxPolicy::new();
    assert_eq!(
        s1.spawn(
            &ProcessSpec::new("/bin/app")
                .with_sandbox(sb.clone())
                .with_ids(0, 1000)
        ),
        Err(Error::PermissionDenied)
    );
    assert_eq!(
        s1.spawn(
            &ProcessSpec::new("/bin/app")
                .with_sandbox(sb.clone())
                .with_ids(1000, 0)
        ),
        Err(Error::PermissionDenied)
    );
    assert_eq!(
        s1.spawn(
            &ProcessSpec::new("/bin/app")
                .with_sandbox(sb.clone())
                .with_ids(u32::MAX, 1000)
        ),
        Err(Error::InvalidInput)
    );
    assert_eq!(
        s1.spawn(&ProcessSpec::new("/bin/app").with_ids(1000, u32::MAX)),
        Err(Error::InvalidInput)
    );
    let mut s_a = SimPal::new(7);
    s_a.spawn(
        &ProcessSpec::new("/bin/app")
            .with_sandbox(sb.clone())
            .with_ids(1000, 1000),
    )
    .unwrap();
    let mut s_b = SimPal::new(7);
    s_b.spawn(
        &ProcessSpec::new("/bin/app")
            .with_sandbox(sb)
            .with_ids(1001, 1000),
    )
    .unwrap();
    assert_ne!(s_a.trace_digest(), s_b.trace_digest());
}

#[test]
fn linux_and_sim_power_memory_stats() {
    let linux = LinuxPal::new(std::env::temp_dir());
    let m = linux.memory_stats().unwrap();
    assert!(m.total_kb > 0);
    assert!(m.available_kb <= m.total_kb);
    assert_eq!(m.used_kb(), m.total_kb - m.available_kb);

    let sim = SimPal::new(42);
    let sm = sim.memory_stats().unwrap();
    assert_eq!(sm.total_kb, 524_288);
    assert_eq!(sm.used_kb(), 24_288);
    assert_eq!(sim.sched_ext_state().unwrap(), "disabled");
}

#[test]
fn scx_btf_parser_assembler_and_sim_lifecycle() {
    use kest_pal::scx::{BtfIndex, assemble_kest_scx};

    // Build a synthetic valid BTF blob with wrapper struct, sched_ext_ops, and 6 kfunc BTF_KIND_FUNC entries.
    let mut strings = vec![0u8];
    let mut intern = |s: &str| -> u32 {
        let off = strings.len() as u32;
        strings.extend_from_slice(s.as_bytes());
        strings.push(0);
        off
    };
    let mut types = Vec::<u8>::new();
    let push_u32 = |v: &mut Vec<u8>, x: u32| v.extend_from_slice(&x.to_le_bytes());

    // Type 1: struct bpf_struct_ops_sched_ext_ops (size=512, 2 members: common@0, data@64*8)
    let w_name = intern("bpf_struct_ops_sched_ext_ops");
    let m_common = intern("common");
    let m_data = intern("data");
    push_u32(&mut types, w_name);
    push_u32(&mut types, (4 << 24) | 2);
    push_u32(&mut types, 512);
    for (mn, bit_off) in [(m_common, 0u32), (m_data, 64 * 8)] {
        push_u32(&mut types, mn);
        push_u32(&mut types, 0);
        push_u32(&mut types, bit_off);
    }

    // Type 2: struct sched_ext_ops (6 members: select_cpu, enqueue, dispatch, init, timeout_ms, name)
    let ops_name = intern("sched_ext_ops");
    let members = [
        (intern("select_cpu"), 0u32),
        (intern("enqueue"), 8 * 8),
        (intern("dispatch"), 24 * 8),
        (intern("init"), 264 * 8),
        (intern("timeout_ms"), 288 * 8),
        (intern("name"), 304 * 8),
    ];
    push_u32(&mut types, ops_name);
    push_u32(&mut types, (4 << 24) | (members.len() as u32));
    push_u32(&mut types, 448);
    for (mn, bit_off) in members {
        push_u32(&mut types, mn);
        push_u32(&mut types, 0);
        push_u32(&mut types, bit_off);
    }

    // Types 3..=8: BTF_KIND_FUNC (kind=12) for the 6 scx_bpf_* kfuncs
    for kf in [
        "scx_bpf_create_dsq",
        "scx_bpf_select_cpu_dfl",
        "scx_bpf_dsq_insert",
        "scx_bpf_dsq_move_to_local",
        "scx_bpf_task_cpu",
        "scx_bpf_kick_cpu",
    ] {
        let kn = intern(kf);
        push_u32(&mut types, kn);
        push_u32(&mut types, 12 << 24);
        push_u32(&mut types, 0);
    }

    let mut blob = Vec::new();
    blob.extend_from_slice(&0xEB9Fu16.to_le_bytes());
    blob.push(1);
    blob.push(0);
    push_u32(&mut blob, 24);
    push_u32(&mut blob, 0);
    push_u32(&mut blob, types.len() as u32);
    push_u32(&mut blob, types.len() as u32);
    push_u32(&mut blob, strings.len() as u32);
    blob.extend_from_slice(&types);
    blob.extend_from_slice(&strings);

    let btf = BtfIndex::parse(&blob).expect("synthetic BTF should parse");
    assert_eq!(btf.wrapper_btf_id, 1);
    assert_eq!(btf.wrapper_size, 512);
    assert_eq!(btf.wrapper_data_off, 64);
    assert_eq!(btf.scx_ops_btf_id, 2);
    assert_eq!(
        (
            btf.idx_select_cpu,
            btf.idx_enqueue,
            btf.idx_dispatch,
            btf.idx_init
        ),
        (0, 1, 2, 3)
    );
    assert_eq!(
        (
            btf.off_select_cpu,
            btf.off_enqueue,
            btf.off_dispatch,
            btf.off_init
        ),
        (0, 8, 24, 264)
    );
    assert_eq!((btf.off_timeout_ms, btf.off_name), (288, 304));
    assert_eq!((btf.kf_create_dsq, btf.kf_kick_cpu), (3, 8));

    let progs = assemble_kest_scx(&btf);
    assert_eq!(progs[0].len(), 8); // kest_init
    assert_eq!(progs[0][3][0], 0xc6); // 32-bit signed compare on s32 return
    assert_eq!(progs[1].len(), 20); // kest_select_cpu
    assert_eq!(progs[2].len(), 23); // kest_enqueue
    assert_eq!(progs[3].len(), 8); // kest_dispatch (with bool mask)
    // Every program terminates with BPF_EXIT (0x95).
    for p in &progs {
        assert_eq!(p.last().unwrap()[0], 0x95);
    }

    // Reject bad magic, truncated BTF, and out-of-bounds wrapper_size cleanly.
    assert_eq!(BtfIndex::parse(b"not-btf"), Err(Error::CorruptFrame));
    assert_eq!(BtfIndex::parse(&blob[..30]), Err(Error::CorruptFrame));
    let mut bad_ver = blob.clone();
    bad_ver[2] = 2;
    assert_eq!(BtfIndex::parse(&bad_ver), Err(Error::CorruptFrame));

    // SimPal attach/detach lifecycle + power_cut reset + trace digest + sandbox denial.
    let mut sim = SimPal::new(77);
    let d0 = sim.trace_digest();
    assert_eq!(sim.attach_sched_ext().unwrap(), "enabled:kest_scx");
    assert_eq!(sim.sched_ext_state().unwrap(), "enabled:kest_scx");
    let d1 = sim.trace_digest();
    assert_ne!(d0, d1);
    sim.power_cut();
    assert_eq!(sim.sched_ext_state().unwrap(), "disabled");
    assert_eq!(sim.attach_sched_ext().unwrap(), "enabled:kest_scx");
    sim.detach_sched_ext().unwrap();
    assert_eq!(sim.sched_ext_state().unwrap(), "disabled");
    assert_ne!(d1, sim.trace_digest());

    sim.apply_sandbox(&SandboxPolicy::new()).unwrap();
    assert_eq!(sim.attach_sched_ext(), Err(Error::PermissionDenied));
    assert_eq!(sim.detach_sched_ext(), Err(Error::PermissionDenied));
}

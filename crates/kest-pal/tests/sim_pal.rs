//! Tier 1 deterministic simulation tests for `kest-pal` (`SimPal`) and conformance tests for `LinuxPal`.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs::{self, Permissions};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;

use kest_pal::{
    AsyncIO, Clock, Display, DisplayMode, DisplayOutput, ExitStatus, FaultConfig, Input,
    InputEvent, IoInterest, IoSource, IoToken, Ipc, LinuxPal, MAX_CHANNEL_QUEUE, Net,
    OwnedCapabilityGrant, Pal, Pid, Power, PowerAction, Process, ProcessSpec, Sandbox,
    SandboxPolicy, Signal, SimFault, SimPal, Storage,
};
use kest_proto::{
    CapabilityKind, Error, FrameKind, Revision, StateEntry, StateKey, StateValue,
    decode_frame_exact, encode_frame,
};

fn env_seed() -> u64 {
    match env::var("SEED") {
        Ok(raw) => raw
            .parse::<u64>()
            .unwrap_or_else(|e| panic!("malformed SEED={raw:?}: {e}")),
        Err(env::VarError::NotPresent) => 42,
        Err(e) => panic!("unreadable SEED env var: {e}"),
    }
}

fn env_iters() -> usize {
    match env::var("KEST_SIM_ITERS") {
        Ok(raw) => {
            let v = raw
                .parse::<usize>()
                .unwrap_or_else(|e| panic!("malformed KEST_SIM_ITERS={raw:?}: {e}"));
            assert!(v >= 1, "KEST_SIM_ITERS must be >= 1, got {v}");
            v
        }
        Err(env::VarError::NotPresent) => 64,
        Err(e) => panic!("unreadable KEST_SIM_ITERS env var: {e}"),
    }
}

fn unique_tmp_dir(tag: &str) -> PathBuf {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = env::temp_dir().join(format!(
        "kest-pal-{tag}-{}-{n}-{}",
        std::process::id(),
        env_seed()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn exercise_pal_trait_object<P: Pal>(pal: &mut P) {
    let t0 = pal.now_monotonic_ns();
    pal.sleep_ns(5_000_000);
    assert_eq!(pal.now_monotonic_ns(), t0 + 5_000_000);
    assert!(pal.now_wall_ns() > 0);

    pal.write_atomic("/data/state/boot.bin", b"ready").unwrap();
    assert_eq!(pal.read_file("/data/state/boot.bin").unwrap(), b"ready");
    assert!(pal.exists("/data/state/boot.bin").unwrap());
    assert_eq!(pal.list_dir("/data/state").unwrap(), vec!["boot.bin"]);

    let spec = ProcessSpec::new("/system/bin/kest-state")
        .arg("--boot")
        .env("KEST_MODE", "sim")
        .clear_env(true);
    let pid = pal.spawn(&spec).unwrap();
    assert_eq!(pal.try_wait(pid).unwrap(), None);
    assert_eq!(pal.wait_any().unwrap(), None);
    pal.signal(pid, Signal::Term).unwrap();
    assert_eq!(
        pal.wait_any().unwrap(),
        Some((pid, ExitStatus::Signaled(Signal::Term.as_num())))
    );

    let (a, b) = pal.create_channel().unwrap();
    pal.register_io(IoToken(7), IoSource::Ipc(b), IoInterest::READABLE)
        .unwrap();
    pal.send(a, b"ping").unwrap();
    let mut io_out = Vec::new();
    assert_eq!(pal.poll_io(0, &mut io_out).unwrap(), 1);
    assert_eq!(io_out[0].token, IoToken(7));
    assert!(io_out[0].readable);
    let mut recv_buf = [0u8; 32];
    let n = pal.recv(b, &mut recv_buf).unwrap();
    assert_eq!(&recv_buf[..n], b"ping");
    pal.deregister_io(IoToken(7)).unwrap();
    pal.close_channel(a).unwrap();
    pal.close_channel(b).unwrap();

    let outputs = pal.list_outputs().unwrap();
    assert!(!outputs.is_empty());
    pal.set_mode(
        outputs[0].id,
        DisplayMode {
            width: 2560,
            height: 1440,
            refresh_mhz: 120_000,
        },
    )
    .unwrap();

    let mut input_events = Vec::new();
    assert_eq!(pal.poll_input(&mut input_events).unwrap(), 0);

    let bat = pal.battery_status().unwrap();
    assert!(bat.percent <= 100);

    let ifaces = pal.list_interfaces().unwrap();
    assert!(ifaces.iter().any(|i| i.name == "eth0"));
    pal.set_interface_up("wlan0", true).unwrap();

    assert!(pal.active_policy().is_none());
}

#[test]
fn sim_all_ten_pal_traits() {
    let mut sim = SimPal::new(env_seed());
    exercise_pal_trait_object(&mut sim);
    assert!(sim.trace_len() > 0);
}

#[test]
fn sim_storage_crash_and_error_outcomes_are_realistic() {
    let old = b"old-complete-record-v1";
    let new = b"new-complete-record-v2-longer";

    // 1. Unsynced in-place write_file + power_cut yields all 4 outcomes (old, empty, torn, new).
    let mut seen_in_place = BTreeSet::new();
    for s in 0u64..64 {
        let mut sim = SimPal::new(s);
        sim.write_atomic("/data/state/rec.bin", old).unwrap();
        sim.write_file("/data/state/rec.bin", new).unwrap();
        sim.write_file("/data/home/unsynced_new.txt", b"lost-on-crash")
            .unwrap();
        sim.power_cut();

        assert_eq!(
            sim.read_file("/data/home/unsynced_new.txt"),
            Err(Error::NotFound)
        );

        let after = sim.read_file("/data/state/rec.bin").unwrap();
        if after == old {
            seen_in_place.insert("old");
        } else if after.is_empty() {
            seen_in_place.insert("empty");
        } else if after == new {
            seen_in_place.insert("new");
        } else {
            assert!(new.starts_with(&after));
            seen_in_place.insert("torn");
        }
    }
    assert_eq!(seen_in_place.len(), 4);

    // 2. write_file IoErrorOnWrite yields old, empty, and torn prefix outcomes.
    let mut seen_io_err = BTreeSet::new();
    for s in 0u64..64 {
        let mut sim = SimPal::new(s);
        sim.write_atomic("/data/state/w.bin", old).unwrap();
        sim.inject_fault(SimFault::IoErrorOnWrite).unwrap();
        assert_eq!(sim.write_file("/data/state/w.bin", new), Err(Error::Io));
        let after = sim.read_file("/data/state/w.bin").unwrap();
        if after == old {
            seen_io_err.insert("old");
        } else if after.is_empty() {
            seen_io_err.insert("empty");
        } else {
            assert!(new.starts_with(&after));
            seen_io_err.insert("torn");
        }
    }
    assert_eq!(seen_io_err.len(), 3);

    // 3. FsyncError on dirty write_file drops dirty buffers: bare sync_file retry does NOT recover lost data.
    let mut saw_unrecovered_after_retry = false;
    for s in 0u64..32 {
        let mut sim = SimPal::new(s);
        sim.write_atomic("/data/state/f.bin", old).unwrap();
        sim.write_file("/data/state/f.bin", new).unwrap();
        sim.inject_fault(SimFault::FsyncError).unwrap();
        assert_eq!(sim.sync_file("/data/state/f.bin"), Err(Error::Io));
        // Bare retry without rewriting cannot magically flush the dropped dirty write!
        sim.sync_file("/data/state/f.bin").unwrap();
        if sim.read_file("/data/state/f.bin").unwrap() != new {
            saw_unrecovered_after_retry = true;
        }
    }
    assert!(saw_unrecovered_after_retry);

    // 4. write_atomic FsyncError & PowerCutBeforeSync yield BOTH pre-rename and post-rename, NEVER torn.
    for fault in [SimFault::FsyncError, SimFault::PowerCutBeforeSync] {
        let expected_err = if fault == SimFault::PowerCutBeforeSync {
            Error::PowerCut
        } else {
            Error::Io
        };
        let mut seen = BTreeSet::new();
        for s in 0u64..32 {
            let mut sim = SimPal::new(s);
            sim.write_atomic("/data/state/a.bin", old).unwrap();
            sim.inject_fault(fault.clone()).unwrap();
            assert_eq!(
                sim.write_atomic("/data/state/a.bin", new),
                Err(expected_err)
            );
            let after = sim.read_file("/data/state/a.bin").unwrap();
            assert!(after == old || after == new, "torn atomic write: {after:?}");
            seen.insert(if after == old { "pre" } else { "post" });
        }
        assert_eq!(seen.len(), 2, "expected both pre/post cuts for {fault:?}");
    }

    // 5. remove_file FsyncError & PowerCutBeforeSync yield BOTH pre-unlink and post-unlink.
    for fault in [SimFault::FsyncError, SimFault::PowerCutBeforeSync] {
        let expected_err = if fault == SimFault::PowerCutBeforeSync {
            Error::PowerCut
        } else {
            Error::Io
        };
        let mut seen = BTreeSet::new();
        for s in 0u64..32 {
            let mut sim = SimPal::new(s);
            sim.write_atomic("/data/state/r.bin", old).unwrap();
            sim.inject_fault(fault.clone()).unwrap();
            assert_eq!(sim.remove_file("/data/state/r.bin"), Err(expected_err));
            seen.insert(sim.exists("/data/state/r.bin").unwrap());
        }
        assert_eq!(seen.len(), 2, "expected both pre/post unlink for {fault:?}");
    }
}

#[test]
fn sim_power_cut_resets_all_volatile_state() {
    let mut sim = SimPal::new(env_seed());
    sim.write_atomic("/data/state/persist.bin", b"durable")
        .unwrap();
    sim.sleep_ns(9_000_000);
    assert!(sim.now_monotonic_ns() > 9_000_000);

    let (ch_a, ch_b) = sim.create_channel().unwrap();
    sim.send(ch_a, b"volatile").unwrap();
    let pid = sim.spawn(&ProcessSpec::new("/system/bin/svc")).unwrap();
    sim.register_io(IoToken(1), IoSource::Ipc(ch_b), IoInterest::READABLE)
        .unwrap();
    sim.inject_fault(SimFault::InputInject(InputEvent::PowerButton {
        timestamp_ns: 10,
        pressed: true,
    }))
    .unwrap();
    sim.set_mode(
        1,
        DisplayMode {
            width: 3840,
            height: 2160,
            refresh_mhz: 120_000,
        },
    )
    .unwrap();
    sim.set_interface_up("wlan0", true).unwrap();
    sim.inject_fault(SimFault::IoErrorOnWrite).unwrap();
    sim.apply_sandbox(
        &SandboxPolicy::new().with_grant(
            OwnedCapabilityGrant::new(CapabilityKind::ReadPath, "/data", true).unwrap(),
        ),
    )
    .unwrap();

    sim.power_cut();

    assert_eq!(sim.now_monotonic_ns(), 0);
    assert!(sim.active_policy().is_none());
    assert_eq!(sim.try_wait(pid), Err(Error::NotFound));
    let mut buf = [0u8; 16];
    assert_eq!(sim.recv(ch_b, &mut buf), Err(Error::NotFound));
    let mut io_out = Vec::new();
    assert_eq!(sim.poll_io(0, &mut io_out).unwrap(), 0);
    let mut in_out = Vec::new();
    assert_eq!(sim.poll_input(&mut in_out).unwrap(), 0);
    assert_eq!(sim.list_outputs().unwrap()[0].current_mode.width, 1920);
    assert!(
        !sim.list_interfaces()
            .unwrap()
            .iter()
            .find(|i| i.name == "wlan0")
            .unwrap()
            .up
    );
    sim.write_atomic("/data/state/after.bin", b"ok").unwrap();
    assert_eq!(
        sim.read_file("/data/state/persist.bin").unwrap(),
        b"durable"
    );
}

#[test]
fn sim_sandbox_traversal_reflexivity_monotonic_and_spawn_validation() {
    // Direct path-traversal rejection & is_subset_of reflexivity (including WritePath read_only=true).
    let ro_write_policy = SandboxPolicy::new().with_grant(
        OwnedCapabilityGrant::new(CapabilityKind::WritePath, "/data/home", true).unwrap(),
    );
    assert!(
        ro_write_policy.is_subset_of(&ro_write_policy),
        "is_subset_of must be reflexive even for WritePath(read_only=true)"
    );
    let rw_write_policy = SandboxPolicy::new().with_grant(
        OwnedCapabilityGrant::new(CapabilityKind::WritePath, "/data/home", false).unwrap(),
    );
    assert!(!rw_write_policy.is_subset_of(&ro_write_policy));
    assert!(ro_write_policy.is_subset_of(&rw_write_policy));

    assert!(rw_write_policy.allows(CapabilityKind::ReadPath, "/data/home/file.txt"));
    assert!(!rw_write_policy.allows(CapabilityKind::ReadPath, "/data/home/../../etc/shadow"));
    assert!(!rw_write_policy.allows(CapabilityKind::WritePath, "/data/home/../home2/leak"));
    assert!(!rw_write_policy.allows(CapabilityKind::ReadPath, "relative/path"));
    assert_eq!(
        OwnedCapabilityGrant::new(CapabilityKind::ReadPath, "/data/../etc", true),
        Err(Error::InvalidInput)
    );

    let mut sim = SimPal::new(env_seed());
    sim.write_atomic("/data/home/sub/ok.txt", b"ok").unwrap();
    sim.write_atomic("/etc/shadow", b"secret").unwrap();
    let (ch_a, ch_b) = sim.create_named_channel("state-bus").unwrap();
    sim.send(ch_a, b"pre-sandbox").unwrap();

    let initial = SandboxPolicy::new()
        .with_grant(
            OwnedCapabilityGrant::new(CapabilityKind::WritePath, "/data/home", false).unwrap(),
        )
        .with_grant(OwnedCapabilityGrant::new(CapabilityKind::Display, "eDP-1", true).unwrap())
        .with_grant(OwnedCapabilityGrant::new(CapabilityKind::Power, "*", true).unwrap())
        .with_grant(OwnedCapabilityGrant::new(CapabilityKind::NetClient, "eth0", true).unwrap())
        .with_grant(
            OwnedCapabilityGrant::new(CapabilityKind::IpcConnect, "state-bus", true).unwrap(),
        )
        .with_grant(
            OwnedCapabilityGrant::new(CapabilityKind::ProcessSpawn, "/system/bin/allowed", false)
                .unwrap(),
        );
    sim.apply_sandbox(&initial).unwrap();

    // Re-applying identical policy succeeds (reflexivity).
    sim.apply_sandbox(&initial).unwrap();

    // Path traversal via check_capability fails closed.
    assert_eq!(
        sim.check_capability(CapabilityKind::ReadPath, "/data/home/../../etc/shadow"),
        Err(Error::PermissionDenied)
    );

    // Monotonic tightening: widening attempts fail with PermissionDenied.
    let widened_star = SandboxPolicy::new()
        .with_grant(OwnedCapabilityGrant::new(CapabilityKind::WritePath, "*", false).unwrap());
    assert_eq!(
        sim.apply_sandbox(&widened_star),
        Err(Error::PermissionDenied)
    );
    let widened_etc = SandboxPolicy::new()
        .with_grant(OwnedCapabilityGrant::new(CapabilityKind::ReadPath, "/etc", true).unwrap());
    assert_eq!(
        sim.apply_sandbox(&widened_etc),
        Err(Error::PermissionDenied)
    );
    let widened_power = SandboxPolicy::new()
        .with_grant(OwnedCapabilityGrant::new(CapabilityKind::Power, "*", false).unwrap());
    assert_eq!(
        sim.apply_sandbox(&widened_power),
        Err(Error::PermissionDenied)
    );

    // Spawn validates child sandbox subset & ipc_channel existence!
    assert_eq!(
        sim.spawn(&ProcessSpec::new("/system/bin/allowed").with_sandbox(widened_etc)),
        Err(Error::PermissionDenied)
    );
    assert_eq!(
        sim.spawn(
            &ProcessSpec::new("/system/bin/allowed").with_ipc_channel(kest_pal::ChannelId(99_999))
        ),
        Err(Error::NotFound)
    );
    let mut rbuf = [0u8; 32];
    assert_eq!(sim.recv(ch_b, &mut rbuf).unwrap(), b"pre-sandbox".len());
    assert_eq!(sim.send(ch_a, b"blocked"), Err(Error::PermissionDenied));

    let child_narrow = SandboxPolicy::new().with_grant(
        OwnedCapabilityGrant::new(CapabilityKind::ReadPath, "/data/home/sub", true).unwrap(),
    );
    assert!(
        sim.spawn(
            &ProcessSpec::new("/system/bin/allowed")
                .with_sandbox(child_narrow)
                .with_ipc_channel(ch_b)
        )
        .is_ok()
    );
    // Passed endpoint is consumed/closed in parent on successful spawn.
    assert_eq!(sim.recv(ch_b, &mut rbuf), Err(Error::NotFound));

    // Read-only enforcement on mutating ops.
    assert!(sim.battery_status().is_ok());
    assert_eq!(
        sim.request_power(PowerAction::PowerOff),
        Err(Error::PermissionDenied)
    );
    assert_eq!(sim.list_outputs().unwrap().len(), 1);
    assert_eq!(
        sim.set_mode(
            1,
            DisplayMode {
                width: 800,
                height: 600,
                refresh_mhz: 60_000,
            }
        ),
        Err(Error::PermissionDenied)
    );
    assert_eq!(sim.list_interfaces().unwrap().len(), 1);
    assert_eq!(
        sim.set_interface_up("eth0", false),
        Err(Error::PermissionDenied)
    );
    assert_eq!(
        sim.spawn(&ProcessSpec::new("/bin/sh")),
        Err(Error::PermissionDenied)
    );
}

#[test]
fn sim_async_io_level_triggered_accurate_timers_and_token_reuse() {
    let mut sim = SimPal::new(env_seed());

    // 1. Already-queued IPC message fires immediately with 0 clock advance (and stays level-triggered!).
    let (a, b) = sim.create_channel().unwrap();
    sim.send(a, b"queued-before-register").unwrap();
    sim.register_io(IoToken(1), IoSource::Ipc(b), IoInterest::READABLE)
        .unwrap();
    let t0 = sim.now_monotonic_ns();
    let mut out = Vec::new();
    assert_eq!(sim.poll_io(1_000_000_000, &mut out).unwrap(), 1);
    assert_eq!(
        sim.now_monotonic_ns(),
        t0,
        "ready source must not advance clock"
    );
    assert!(out[0].readable && !out[0].writable && !out[0].hangup);

    // Level-triggered: polling again BEFORE draining still reports readable!
    out.clear();
    assert_eq!(sim.poll_io(0, &mut out).unwrap(), 1);
    assert_eq!(out[0].token, IoToken(1));

    // After draining, readable clears.
    let mut rbuf = [0u8; 64];
    sim.recv(b, &mut rbuf).unwrap();
    out.clear();
    assert_eq!(sim.poll_io(0, &mut out).unwrap(), 0);

    // 2. Writable readiness fires on open channel when queue < MAX_CHANNEL_QUEUE, clears when full.
    sim.register_io(IoToken(2), IoSource::Ipc(a), IoInterest::WRITABLE)
        .unwrap();
    out.clear();
    assert_eq!(sim.poll_io(1_000_000, &mut out).unwrap(), 1);
    assert_eq!(sim.now_monotonic_ns(), t0);
    assert!(out[0].writable && !out[0].readable);
    for _ in 0..MAX_CHANNEL_QUEUE {
        sim.send(a, b"x").unwrap();
    }
    sim.deregister_io(IoToken(1)).unwrap();
    out.clear();
    assert_eq!(sim.poll_io(0, &mut out).unwrap(), 0);
    sim.deregister_io(IoToken(2)).unwrap();

    // 3. Spawn-crashed process is immediately readable/hangup with 0 clock advance.
    sim.inject_fault(SimFault::ProcessCrash(None)).unwrap();
    let crashed = sim.spawn(&ProcessSpec::new("/system/bin/crash")).unwrap();
    sim.register_io(IoToken(3), IoSource::Process(crashed), IoInterest::READABLE)
        .unwrap();
    out.clear();
    assert_eq!(sim.poll_io(1_000_000_000, &mut out).unwrap(), 1);
    assert_eq!(sim.now_monotonic_ns(), t0);
    assert!(out[0].readable && out[0].hangup);
    sim.deregister_io(IoToken(3)).unwrap();
    assert_eq!(
        sim.try_wait(crashed).unwrap(),
        Some(ExitStatus::Signaled(11))
    );

    // 4. Token reuse after deregister NEVER observes previous source's readiness!
    let running = sim.spawn(&ProcessSpec::new("/system/bin/live")).unwrap();
    sim.register_io(IoToken(3), IoSource::Process(running), IoInterest::READABLE)
        .unwrap();
    out.clear();
    assert_eq!(sim.poll_io(0, &mut out).unwrap(), 0);
    sim.deregister_io(IoToken(3)).unwrap();

    // 5. Timer due in 5ns with 1s timeout advances clock by ONLY 5ns!
    let before_timer = sim.now_monotonic_ns();
    sim.register_io(
        IoToken(4),
        IoSource::Timer(before_timer + 5),
        IoInterest::READABLE,
    )
    .unwrap();
    out.clear();
    assert_eq!(sim.poll_io(1_000_000_000, &mut out).unwrap(), 1);
    assert_eq!(sim.now_monotonic_ns(), before_timer + 5);
    assert_eq!(out[0].token, IoToken(4));

    // 6. Already-expired timer advances clock by 0ns!
    let at_expired = sim.now_monotonic_ns();
    out.clear();
    assert_eq!(sim.poll_io(1_000_000_000, &mut out).unwrap(), 1);
    assert_eq!(sim.now_monotonic_ns(), at_expired);
    sim.deregister_io(IoToken(4)).unwrap();

    // 7. InputInject triggers IoSource::Input (respecting interest) + NetLinkFlap independent of set_interface_up.
    sim.register_io(IoToken(5), IoSource::Input, IoInterest::WRITABLE)
        .unwrap();
    sim.register_io(IoToken(6), IoSource::Input, IoInterest::READABLE)
        .unwrap();
    sim.inject_fault(SimFault::InputInject(InputEvent::Key {
        timestamp_ns: sim.now_monotonic_ns(),
        keycode: 28,
        pressed: true,
    }))
    .unwrap();
    out.clear();
    assert_eq!(sim.poll_io(0, &mut out).unwrap(), 1);
    assert_eq!(out[0].token, IoToken(6));

    // Unknown pid targeted crash returns NotFound.
    assert_eq!(
        sim.inject_fault(SimFault::ProcessCrash(Some(Pid(999_999)))),
        Err(Error::NotFound)
    );

    // set_interface_up does not invent link_detected.
    sim.set_interface_up("wlan0", true).unwrap();
    let wlan0 = sim
        .list_interfaces()
        .unwrap()
        .into_iter()
        .find(|i| i.name == "wlan0")
        .unwrap();
    assert!(wlan0.up && !wlan0.link_detected);
    sim.inject_fault(SimFault::NetLinkFlap {
        interface: String::from("wlan0"),
        up: true,
    })
    .unwrap();
    assert!(
        sim.list_interfaces()
            .unwrap()
            .into_iter()
            .find(|i| i.name == "wlan0")
            .unwrap()
            .link_detected
    );

    // DisplayHotplug updates outputs.
    sim.inject_fault(SimFault::DisplayHotplug {
        output: DisplayOutput {
            id: 2,
            name: String::from("DP-1"),
            connected: true,
            current_mode: DisplayMode {
                width: 3840,
                height: 2160,
                refresh_mhz: 60_000,
            },
            scale_percent: 200,
        },
        connected: true,
    })
    .unwrap();
    assert_eq!(sim.list_outputs().unwrap().len(), 2);
}

#[test]
fn sim_trace_digest_excludes_seed_and_captures_all_ops_specs_and_errors() {
    // 1. Identical non-RNG operations on two different seeds produce the EXACT SAME digest.
    let mut s1 = SimPal::new(1);
    let mut s2 = SimPal::new(999_999);
    for sim in [&mut s1, &mut s2] {
        sim.write_atomic("/data/k.bin", b"alpha").unwrap();
        assert_eq!(sim.read_file("/data/k.bin").unwrap(), b"alpha");
    }
    assert_eq!(s1.trace_digest(), s2.trace_digest());

    // 2. Different payload bytes change digest.
    let mut s3 = SimPal::new(1);
    s3.write_atomic("/data/k.bin", b"alphb").unwrap();
    assert_eq!(s3.read_file("/data/k.bin").unwrap(), b"alphb");
    assert_ne!(s1.trace_digest(), s3.trace_digest());

    // 3. Differing ProcessSpec fields (env, cwd, sandbox) produce distinct digests!
    let mut p_base = SimPal::new(1);
    p_base
        .spawn(&ProcessSpec::new("/system/bin/a").env("K", "1"))
        .unwrap();
    let mut p_env = SimPal::new(1);
    p_env
        .spawn(&ProcessSpec::new("/system/bin/a").env("K", "2"))
        .unwrap();
    let mut p_cwd = SimPal::new(1);
    let mut spec_cwd = ProcessSpec::new("/system/bin/a").env("K", "1");
    spec_cwd.cwd = Some(String::from("/data"));
    p_cwd.spawn(&spec_cwd).unwrap();
    let mut p_sb = SimPal::new(1);
    p_sb.spawn(
        &ProcessSpec::new("/system/bin/a")
            .env("K", "1")
            .with_sandbox(SandboxPolicy::new()),
    )
    .unwrap();
    let spawn_digests: BTreeSet<u64> = [
        p_base.trace_digest(),
        p_env.trace_digest(),
        p_cwd.trace_digest(),
        p_sb.trace_digest(),
    ]
    .into_iter()
    .collect();
    assert_eq!(spawn_digests.len(), 4);

    // 4. Every error path and Ok(None) poll changes trace_digest!
    let mut sim = SimPal::new(1);
    sim.write_atomic("/data/dir/f.bin", b"ok").unwrap();
    let (a, b) = sim.create_channel().unwrap();
    let pid = sim.spawn(&ProcessSpec::new("/system/bin/live")).unwrap();

    let mut last = sim.trace_digest();
    let mut buf = [0u8; 16];

    assert_eq!(sim.recv(b, &mut buf), Err(Error::WouldBlock));
    assert_ne!(last, sim.trace_digest());
    last = sim.trace_digest();

    assert_eq!(sim.write_file("/data/dir", b"x"), Err(Error::InvalidInput));
    assert_ne!(last, sim.trace_digest());
    last = sim.trace_digest();

    assert_eq!(sim.signal(Pid(888), Signal::Term), Err(Error::NotFound));
    assert_ne!(last, sim.trace_digest());
    last = sim.trace_digest();

    assert_eq!(
        sim.set_mode(
            999,
            DisplayMode {
                width: 1,
                height: 1,
                refresh_mhz: 1
            }
        ),
        Err(Error::NotFound)
    );
    assert_ne!(last, sim.trace_digest());
    last = sim.trace_digest();

    assert_eq!(sim.read_file("../bad"), Err(Error::InvalidInput));
    assert_ne!(last, sim.trace_digest());
    last = sim.trace_digest();

    assert_eq!(sim.try_wait(pid).unwrap(), None);
    assert_ne!(last, sim.trace_digest());
    last = sim.trace_digest();

    assert_eq!(sim.wait_any().unwrap(), None);
    assert_ne!(last, sim.trace_digest());

    let _ = sim.close_channel(a);
}

#[derive(Default)]
struct FaultStats {
    io_write: u64,
    fsync_err: u64,
    power_cut: u64,
    proc_crash: u64,
    ipc_drop: u64,
}

#[derive(Debug, PartialEq, Eq)]
struct WorkloadSnapshot {
    digest: u64,
    faults: u64,
    trace_len: usize,
    durable: Vec<(String, Vec<u8>)>,
}

/// Model of an atomic slot: either exact known state or uncertain set of valid all-or-nothing states.
#[derive(Clone, Debug)]
struct SlotModel {
    candidates: Vec<Option<Vec<u8>>>,
}

impl SlotModel {
    fn exact(val: Option<Vec<u8>>) -> Self {
        Self {
            candidates: vec![val],
        }
    }

    fn add_candidate(&mut self, val: Option<Vec<u8>>) {
        if !self.candidates.contains(&val) {
            self.candidates.push(val);
        }
    }

    fn contains(&self, actual: &Option<Vec<u8>>) -> bool {
        self.candidates.contains(actual)
    }

    fn collapse_to(&mut self, actual: Option<Vec<u8>>) {
        assert!(
            self.contains(&actual),
            "slot state {actual:?} not in valid all-or-nothing candidates {:?}",
            self.candidates
        );
        self.candidates = vec![actual];
    }
}

fn verify_atomic_model(sim: &SimPal, model: &mut BTreeMap<String, SlotModel>) {
    for (k, slot) in model.iter_mut() {
        let actual = match sim.read_file(k) {
            Ok(v) => Some(v),
            Err(Error::NotFound) => None,
            Err(e) => panic!("unexpected read_file error for {k}: {e:?}"),
        };
        slot.collapse_to(actual);
    }
}

fn run_model_checked_workload(seed: u64, iters: usize) -> (WorkloadSnapshot, FaultStats) {
    let mut sim = SimPal::new(seed);
    sim.set_fault_config(FaultConfig {
        power_cut_before_sync_bps: 1_500,
        io_error_on_write_bps: 1_200,
        fsync_error_bps: 1_200,
        process_crash_bps: 2_000,
        ipc_drop_bps: 1_500,
    });

    let mut atomic_model: BTreeMap<String, SlotModel> = BTreeMap::new();
    let mut stats = FaultStats::default();
    let (mut ch_a, mut ch_b) = sim.create_channel().unwrap();
    let mut recv_buf = [0u8; 128];

    for step in 0..iters {
        let op = sim.rng_mut().range_u64(5);
        let path = format!("/data/state/slot-{}.bin", step % 4);
        let payload = format!("step={step}").into_bytes();

        match op {
            0 => {
                let slot = atomic_model
                    .entry(path.clone())
                    .or_insert_with(|| SlotModel::exact(None));
                match sim.write_atomic(&path, &payload) {
                    Ok(()) => {
                        *slot = SlotModel::exact(Some(payload));
                    }
                    Err(Error::Io) => {
                        stats.io_write += 1;
                        // FsyncError may have committed pre- or post-rename; never torn!
                        slot.add_candidate(Some(payload));
                        verify_atomic_model(&sim, &mut atomic_model);
                    }
                    Err(Error::PowerCut) => {
                        stats.power_cut += 1;
                        slot.add_candidate(Some(payload));
                        verify_atomic_model(&sim, &mut atomic_model);
                        let pair = sim.create_channel().unwrap();
                        ch_a = pair.0;
                        ch_b = pair.1;
                    }
                    Err(other) => panic!("unexpected write_atomic error: {other:?}"),
                }
            }
            1 => {
                let scratch = format!("/data/scratch/s-{}.bin", step % 2);
                match sim.write_file(&scratch, &payload) {
                    Ok(()) => match sim.sync_file(&scratch) {
                        Ok(()) => {
                            assert_eq!(sim.read_file(&scratch).unwrap(), payload);
                        }
                        Err(Error::Io) => {
                            stats.fsync_err += 1;
                        }
                        Err(Error::PowerCut) => {
                            stats.power_cut += 1;
                            verify_atomic_model(&sim, &mut atomic_model);
                            let pair = sim.create_channel().unwrap();
                            ch_a = pair.0;
                            ch_b = pair.1;
                        }
                        Err(other) => panic!("unexpected sync_file error: {other:?}"),
                    },
                    Err(Error::Io) => {
                        stats.io_write += 1;
                    }
                    Err(other) => panic!("unexpected write_file error: {other:?}"),
                }
            }
            2 => {
                let currently_present = sim.exists(&path).unwrap();
                if currently_present {
                    let slot = atomic_model
                        .entry(path.clone())
                        .or_insert_with(|| SlotModel::exact(None));
                    match sim.remove_file(&path) {
                        Ok(()) => {
                            *slot = SlotModel::exact(None);
                        }
                        Err(Error::Io) => {
                            stats.fsync_err += 1;
                            slot.add_candidate(None);
                            verify_atomic_model(&sim, &mut atomic_model);
                        }
                        Err(Error::PowerCut) => {
                            stats.power_cut += 1;
                            slot.add_candidate(None);
                            verify_atomic_model(&sim, &mut atomic_model);
                            let pair = sim.create_channel().unwrap();
                            ch_a = pair.0;
                            ch_b = pair.1;
                        }
                        Err(other) => panic!("unexpected remove_file error: {other:?}"),
                    }
                } else {
                    assert_eq!(sim.remove_file(&path), Err(Error::NotFound));
                }
            }
            3 => {
                let pid = sim.spawn(&ProcessSpec::new("/system/bin/svc")).unwrap();
                match sim.try_wait(pid).unwrap() {
                    Some(ExitStatus::Signaled(11)) => {
                        stats.proc_crash += 1;
                    }
                    None => {
                        sim.complete_process(pid, ExitStatus::Exited(0)).unwrap();
                        assert_eq!(sim.try_wait(pid).unwrap(), Some(ExitStatus::Exited(0)));
                    }
                    other => panic!("unexpected process status: {other:?}"),
                }
            }
            _ => {
                let mut frame = [0u8; 96];
                let n = encode_frame(FrameKind::Ping, 0, step as u32, b"hb", &mut frame).unwrap();
                match sim.send(ch_a, &frame[..n]) {
                    Ok(()) => {
                        let got = sim.recv(ch_b, &mut recv_buf).unwrap();
                        let (hdr, body) = decode_frame_exact(&recv_buf[..got]).unwrap();
                        assert_eq!(hdr.seq, step as u32);
                        assert_eq!(body, b"hb");
                    }
                    Err(Error::Io) => {
                        stats.ipc_drop += 1;
                    }
                    Err(other) => panic!("unexpected ipc send error: {other:?}"),
                }
            }
        }
    }

    verify_atomic_model(&sim, &mut atomic_model);

    let durable: Vec<(String, Vec<u8>)> = sim
        .durable_files()
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let snap = WorkloadSnapshot {
        digest: sim.trace_digest(),
        faults: sim.fault_count(),
        trace_len: sim.trace_len(),
        durable,
    };
    (snap, stats)
}

#[test]
fn sim_determinism_and_model_checked_durability() {
    let seed = env_seed();
    let iters = env_iters();

    let (s1, _) = run_model_checked_workload(seed, iters);
    let (s2, _) = run_model_checked_workload(seed, iters);
    assert_eq!(
        s1, s2,
        "identical SEED={seed} must yield bit-for-bit identical digest, faults, and durable state"
    );

    const FAULT_SWEEP_ITERS: usize = 64;
    let mut digests = BTreeSet::new();
    let mut total = FaultStats::default();
    for offset in 0..8u64 {
        let (snap, st) = run_model_checked_workload(seed.wrapping_add(offset), FAULT_SWEEP_ITERS);
        digests.insert(snap.digest);
        total.io_write += st.io_write;
        total.fsync_err += st.fsync_err;
        total.power_cut += st.power_cut;
        total.proc_crash += st.proc_crash;
        total.ipc_drop += st.ipc_drop;
    }
    assert!(digests.len() >= 4, "different seeds must diverge genuinely");
    assert!(total.io_write > 0, "IoErrorOnWrite fault never fired");
    assert!(total.fsync_err > 0, "FsyncError fault never fired");
    assert!(total.power_cut > 0, "PowerCutBeforeSync fault never fired");
    assert!(total.proc_crash > 0, "ProcessCrash fault never fired");
    assert!(total.ipc_drop > 0, "IpcDrop fault never fired");
}

fn run_storage_conformance<S: Storage>(store: &mut S) {
    assert_eq!(store.list_dir("/missing"), Err(Error::NotFound));
    assert!(!store.exists("/data/state/a.bin").unwrap());

    // Atomic write, read, exists on file & auto-created parent directory.
    store.write_atomic("/data/state/a.bin", b"v1").unwrap();
    assert!(store.exists("/data/state/a.bin").unwrap());
    assert!(store.exists("/data/state").unwrap());
    assert_eq!(store.read_file("/data/state/a.bin").unwrap(), b"v1");

    // Regular dotfiles are visible; entries are strictly sorted.
    store.write_atomic("/data/state/.config", b"dot").unwrap();
    store.write_file("/data/state/z.bin", b"zed").unwrap();
    store.sync_file("/data/state/z.bin").unwrap();
    store.sync_fs("/data/state").unwrap();
    assert_eq!(
        store.list_dir("/data/state").unwrap(),
        vec![".config", "a.bin", "z.bin"]
    );

    // Paths beneath an existing regular file (/data/state/a.bin/child) must fail with InvalidInput on ALL ops!
    assert_eq!(
        store.exists("/data/state/a.bin/child"),
        Err(Error::InvalidInput)
    );
    assert_eq!(
        store.read_file("/data/state/a.bin/child"),
        Err(Error::InvalidInput)
    );
    assert_eq!(
        store.write_file("/data/state/a.bin/child", b"no"),
        Err(Error::InvalidInput)
    );
    assert_eq!(
        store.write_atomic("/data/state/a.bin/child", b"no"),
        Err(Error::InvalidInput)
    );
    assert_eq!(
        store.sync_file("/data/state/a.bin/child"),
        Err(Error::InvalidInput)
    );
    assert_eq!(
        store.remove_file("/data/state/a.bin/child"),
        Err(Error::InvalidInput)
    );
    assert_eq!(
        store.list_dir("/data/state/a.bin/child"),
        Err(Error::InvalidInput)
    );

    // Directory/file collision checks.
    assert_eq!(
        store.write_atomic("/data/state", b"nope"),
        Err(Error::InvalidInput)
    );
    assert_eq!(
        store.list_dir("/data/state/a.bin"),
        Err(Error::InvalidInput)
    );
    assert_eq!(store.read_file("/data/state"), Err(Error::InvalidInput));
    assert_eq!(store.remove_file("/data/state"), Err(Error::InvalidInput));

    // Path traversal rejected.
    assert_eq!(store.read_file("../escape"), Err(Error::InvalidInput));

    // remove_file removes file and subsequent sync_file returns NotFound.
    store.remove_file("/data/state/z.bin").unwrap();
    assert!(!store.exists("/data/state/z.bin").unwrap());
    assert_eq!(store.sync_file("/data/state/z.bin"), Err(Error::NotFound));
    assert_eq!(store.remove_file("/data/state/z.bin"), Err(Error::NotFound));
}

#[test]
fn shared_storage_conformance_linux_and_sim() {
    let mut sim = SimPal::new(env_seed());
    run_storage_conformance(&mut sim);

    let tmp = unique_tmp_dir("storage-conf");
    let mut linux = LinuxPal::new(tmp.clone());
    run_storage_conformance(&mut linux);
    let _ = fs::remove_dir_all(&tmp);
}

fn run_ipc_conformance<I: Ipc>(ipc: &mut I) {
    let (client, server) = ipc.create_channel().unwrap();

    let entry = StateEntry {
        key: StateKey::new("net.wifi.enabled").unwrap(),
        revision: Revision(3),
        value: StateValue::Bool(true),
    };
    let mut payload = [0u8; 128];
    let plen = entry.encode(&mut payload).unwrap();
    let mut frame = [0u8; 256];
    let flen = encode_frame(FrameKind::Request, 0, 7, &payload[..plen], &mut frame).unwrap();

    // Empty channel returns WouldBlock.
    let mut rbuf = [0u8; 256];
    assert_eq!(ipc.recv(server, &mut rbuf), Err(Error::WouldBlock));

    // Short receive buffer returns InvalidInput WITHOUT dropping the message.
    ipc.send(client, &frame[..flen]).unwrap();
    let mut too_small = [0u8; 8];
    assert_eq!(ipc.recv(server, &mut too_small), Err(Error::InvalidInput));
    let n = ipc.recv(server, &mut rbuf).unwrap();
    let (hdr, body) = decode_frame_exact(&rbuf[..n]).unwrap();
    assert_eq!(hdr.seq, 7);
    assert_eq!(StateEntry::decode_exact(body).unwrap(), entry);

    // Zero-length message round-trip.
    ipc.send(client, b"").unwrap();
    assert_eq!(ipc.recv(server, &mut rbuf).unwrap(), 0);

    // Fill channel with large (~65 KiB) frames until WouldBlock (must never hang!), drain peer, resume!
    const BIG_LEN: usize = 65_000;
    let mut big_recv = vec![0u8; BIG_LEN + 64];
    let mut sent_count = 0usize;
    loop {
        let mut msg = vec![(sent_count & 0xFF) as u8; BIG_LEN];
        msg[0..4].copy_from_slice(&(sent_count as u32).to_le_bytes());
        match ipc.send(client, &msg) {
            Ok(()) => {
                sent_count += 1;
                assert!(
                    sent_count <= 256,
                    "channel should hit backpressure WouldBlock within 256 x 65KB frames"
                );
            }
            Err(Error::WouldBlock) => break,
            Err(other) => panic!("unexpected backpressure send error: {other:?}"),
        }
    }
    assert!(
        sent_count > 0,
        "must accept at least one 65KB frame before WouldBlock"
    );

    for idx in 0..sent_count {
        let got = ipc.recv(server, &mut big_recv).unwrap();
        assert_eq!(got, BIG_LEN);
        let tag = u32::from_le_bytes([big_recv[0], big_recv[1], big_recv[2], big_recv[3]]);
        assert_eq!(tag, idx as u32);
        assert_eq!(big_recv[BIG_LEN - 1], (idx & 0xFF) as u8);
    }
    assert_eq!(ipc.recv(server, &mut big_recv), Err(Error::WouldBlock));

    // Resume sending after peer drained!
    ipc.send(client, b"resumed-after-drain").unwrap();
    let rn = ipc.recv(server, &mut rbuf).unwrap();
    assert_eq!(&rbuf[..rn], b"resumed-after-drain");

    // Queued message before peer close is delivered, then BrokenPipe.
    ipc.send(client, b"final-msg").unwrap();
    ipc.close_channel(client).unwrap();
    let m = ipc.recv(server, &mut rbuf).unwrap();
    assert_eq!(&rbuf[..m], b"final-msg");
    assert_eq!(ipc.recv(server, &mut rbuf), Err(Error::BrokenPipe));

    // Sending to closed peer returns BrokenPipe.
    assert_eq!(ipc.send(server, b"after-close"), Err(Error::BrokenPipe));
    ipc.close_channel(server).unwrap();

    // Fill a fresh channel to WouldBlock, immediately close sender BEFORE draining,
    // and verify EVERY accepted message arrives intact before BrokenPipe!
    let (tx, rx) = ipc.create_channel().unwrap();
    let mut accepted = 0usize;
    loop {
        let mut frame = vec![(accepted & 0xFF) as u8; BIG_LEN];
        frame[..4].copy_from_slice(&(accepted as u32).to_le_bytes());
        match ipc.send(tx, &frame) {
            Ok(()) => {
                accepted += 1;
                assert!(accepted <= 256);
            }
            Err(Error::WouldBlock) => break,
            Err(other) => panic!("unexpected send error before close: {other:?}"),
        }
    }
    assert!(accepted > 0);
    ipc.close_channel(tx).unwrap();
    for idx in 0..accepted {
        let got = ipc.recv(rx, &mut big_recv).unwrap();
        assert_eq!(got, BIG_LEN);
        let tag = u32::from_le_bytes([big_recv[0], big_recv[1], big_recv[2], big_recv[3]]);
        assert_eq!(tag, idx as u32);
        assert_eq!(big_recv[BIG_LEN - 1], (idx & 0xFF) as u8);
    }
    assert_eq!(ipc.recv(rx, &mut big_recv), Err(Error::BrokenPipe));
    ipc.close_channel(rx).unwrap();
}

#[test]
fn shared_ipc_conformance_linux_and_sim() {
    let mut sim = SimPal::new(env_seed());
    run_ipc_conformance(&mut sim);

    // Distinct sandbox policy scopes must produce distinct trace digests.
    let mut sa = SimPal::new(7);
    let mut sb = SimPal::new(7);
    sa.apply_sandbox(
        &SandboxPolicy::new()
            .with_grant(OwnedCapabilityGrant::new(CapabilityKind::ReadPath, "/a", true).unwrap()),
    )
    .unwrap();
    sb.apply_sandbox(
        &SandboxPolicy::new()
            .with_grant(OwnedCapabilityGrant::new(CapabilityKind::ReadPath, "/b", true).unwrap()),
    )
    .unwrap();
    assert_ne!(sa.trace_digest(), sb.trace_digest());

    let tmp = unique_tmp_dir("ipc-conf");
    let mut linux = LinuxPal::new(tmp.clone());
    run_ipc_conformance(&mut linux);
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn linux_pal_concurrent_write_atomic_long_names_permissions_symlinks_and_try_exists() {
    let tmp = unique_tmp_dir("linux-hardening");

    // 1. Pre-seed leftover stale temp files and hammer write_atomic concurrently from 8 threads.
    let state_dir = tmp.join("data/state");
    fs::create_dir_all(&state_dir).unwrap();
    fs::write(state_dir.join(".kest-tmp.stale"), b"leftover").unwrap();

    let root = Arc::new(tmp.clone());
    let mut handles = Vec::new();
    for tid in 0..8usize {
        let r = Arc::clone(&root);
        handles.push(thread::spawn(move || {
            let mut pal = LinuxPal::new((*r).clone());
            for iter in 0..16usize {
                let body = format!("tid={tid:02}-iter={iter:02}");
                pal.write_atomic("/data/state/cfg.bin", body.as_bytes())
                    .unwrap();
                let got = pal.read_file("/data/state/cfg.bin").unwrap();
                assert_eq!(got.len(), body.len());
                assert!(got.starts_with(b"tid="));
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let mut pal = LinuxPal::new(tmp.clone());
    assert_eq!(pal.list_dir("/data/state").unwrap(), vec!["cfg.bin"]);

    // 2. Long 230-byte filename write_atomic succeeds without ENAMETOOLONG!
    let long_name = "a".repeat(230);
    let long_path = format!("/data/long/{long_name}");
    pal.write_atomic(&long_path, b"long-filename-ok").unwrap();
    assert_eq!(pal.read_file(&long_path).unwrap(), b"long-filename-ok");

    // 3. Permissions: new atomic file gets 0o600; existing custom mode (0o640) is preserved.
    let created_mode = fs::metadata(state_dir.join("cfg.bin"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(created_mode, 0o600);

    fs::set_permissions(state_dir.join("cfg.bin"), Permissions::from_mode(0o640)).unwrap();
    pal.write_atomic("/data/state/cfg.bin", b"preserved-mode")
        .unwrap();
    let after_mode = fs::metadata(state_dir.join("cfg.bin"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(after_mode, 0o640);

    // 4. Symlink escape guard rejects symlinks inside storage_root.
    let outside = unique_tmp_dir("linux-outside");
    let secret = outside.join("secret.txt");
    fs::write(&secret, b"top-secret").unwrap();
    symlink(&secret, tmp.join("escape_file")).unwrap();
    symlink(&outside, tmp.join("escape_dir")).unwrap();
    assert_eq!(pal.read_file("/escape_file"), Err(Error::PermissionDenied));
    assert_eq!(
        pal.write_atomic("/escape_file", b"x"),
        Err(Error::PermissionDenied)
    );
    assert_eq!(
        pal.read_file("/escape_dir/secret.txt"),
        Err(Error::PermissionDenied)
    );
    assert_eq!(pal.exists("/escape_file"), Err(Error::PermissionDenied));
    assert_eq!(pal.list_dir("/escape_dir"), Err(Error::PermissionDenied));

    // 5. Storage::exists propagates PermissionDenied via try_exists (when non-root).
    let locked_dir = tmp.join("locked");
    fs::create_dir_all(&locked_dir).unwrap();
    fs::write(locked_dir.join("hidden.txt"), b"x").unwrap();
    fs::set_permissions(&locked_dir, Permissions::from_mode(0o000)).unwrap();
    let probe = pal.exists("/locked/hidden.txt");
    fs::set_permissions(&locked_dir, Permissions::from_mode(0o700)).unwrap();
    if probe != Ok(true) {
        assert_eq!(probe, Err(Error::PermissionDenied));
    }

    // 6. LinuxPal Process, real Landlock deny-by-default spawn, and honest Unavailable checks.
    assert_eq!(
        pal.spawn(&ProcessSpec::new("/bin/true").with_sandbox(SandboxPolicy::new())),
        Err(Error::PermissionDenied)
    );
    let pid = pal
        .spawn(&ProcessSpec::new("/bin/true").clear_env(true))
        .unwrap();
    let mut reaped = None;
    for _ in 0..200 {
        if let Some(pair) = pal.wait_any().unwrap() {
            reaped = Some(pair);
            break;
        }
        pal.sleep_ns(1_000_000);
    }
    assert_eq!(reaped, Some((pid, ExitStatus::Exited(0))));
    assert_eq!(pal.list_outputs(), Err(Error::Unavailable));
    match pal.battery_status() {
        Ok(bat) => assert!(bat.percent <= 100),
        Err(Error::Unavailable) => {}
        Err(other) => panic!("unexpected battery_status error: {other:?}"),
    }
    assert_eq!(
        pal.request_power(PowerAction::Suspend),
        Err(Error::Unavailable)
    );
    assert_eq!(pal.list_interfaces(), Err(Error::Unavailable));

    let _ = fs::remove_dir_all(&tmp);
    let _ = fs::remove_dir_all(&outside);
}

#[test]
fn sim_mount_kernel_fs_rejects_wrong_fstype_and_wipes_tmpfs_dirs_on_power_cut() {
    use kest_pal::MountFlags;
    let mut pal = SimPal::new(88);
    pal.mount("tmpfs", "/proc", "tmpfs", MountFlags::NONE, "")
        .unwrap();
    assert_eq!(pal.mount_kernel_fs(), Err(Error::AlreadyExists));

    let mut pal2 = SimPal::new(89);
    pal2.mount_kernel_fs().unwrap();
    pal2.mount_kernel_fs().unwrap();
    pal2.mount("tmpfs", "/tmp", "tmpfs", MountFlags::NO_SUID, "")
        .unwrap();
    pal2.create_dir("/tmp/sub/nested").unwrap();
    assert!(pal2.exists("/tmp/sub/nested").unwrap());
    pal2.power_cut();
    assert!(!pal2.exists("/tmp/sub/nested").unwrap());
    assert!(!pal2.exists("/tmp/sub").unwrap());
}

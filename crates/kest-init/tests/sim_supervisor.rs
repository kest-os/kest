//! Tier 1 Deterministic Simulation Tests (DST) for `kest-init` supervisor, crash loops,
//! dependency DAG ordering, orphan reaping, confirmed kill reaping, power-button handling,
//! and >= 10,000 genuine crashes + >= 1,000 abrupt power cuts.

use std::env;

use kest_cap::{AppId, CapBroker, ProfileSpec};
use kest_init::{
    BootConfig, LogRing, RestartPolicy, ServiceRuntimeStatus, ServiceSpec, Supervisor,
    SupervisorEvent, clean_shutdown, early_boot, poll_power_button,
};
use kest_pal::{
    Clock, ExitStatus, InputEvent, MountFlags, OwnedCapabilityGrant, Pid, PowerAction, Process,
    ProcessSpec, SandboxPolicy, Signal, SimFault, SimPal, SimRng, Storage,
};
use kest_proto::{CapabilityKind, Error, Result, ServiceId};
use kest_state::OwnedStateValue;

fn read_seed() -> u64 {
    env::var("SEED")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(42)
}

#[test]
fn dag_validation_rejects_cycles_and_missing_deps() {
    let mut sup = Supervisor::new();
    sup.register(ServiceSpec::new(ServiceId(1), "/bin/a").with_deps(vec![ServiceId(99)]))
        .unwrap();
    assert_eq!(sup.validate_graph(), Err(Error::NotFound));

    let mut cyc = Supervisor::new();
    cyc.register(ServiceSpec::new(ServiceId(1), "/bin/a").with_deps(vec![ServiceId(2)]))
        .unwrap();
    cyc.register(ServiceSpec::new(ServiceId(2), "/bin/b").with_deps(vec![ServiceId(3)]))
        .unwrap();
    cyc.register(ServiceSpec::new(ServiceId(3), "/bin/c").with_deps(vec![ServiceId(1)]))
        .unwrap();
    assert_eq!(cyc.validate_graph(), Err(Error::InvalidInput));

    let mut self_dep = Supervisor::new();
    assert_eq!(
        self_dep.register(ServiceSpec::new(ServiceId(1), "/bin/a").with_deps(vec![ServiceId(1)])),
        Err(Error::InvalidInput)
    );
}

#[test]
fn non_restarting_services_never_relaunch_on_tick() {
    let mut pal = SimPal::new(55);
    let mut broker = CapBroker::new();
    let mut logs = LogRing::default();
    let mut sup = Supervisor::new();

    sup.register(ServiceSpec::new(ServiceId(1), "/bin/once-ok").with_restart(RestartPolicy::Never))
        .unwrap();
    sup.register(
        ServiceSpec::new(ServiceId(2), "/bin/once-fail").with_restart(RestartPolicy::Never),
    )
    .unwrap();
    sup.register(
        ServiceSpec::new(ServiceId(3), "/bin/on-fail-ok").with_restart(RestartPolicy::OnFailure),
    )
    .unwrap();

    sup.start_all(&mut pal, &mut broker, &mut logs).unwrap();
    let p1 = sup.status(ServiceId(1)).unwrap().pid().unwrap();
    let p2 = sup.status(ServiceId(2)).unwrap().pid().unwrap();
    let p3 = sup.status(ServiceId(3)).unwrap().pid().unwrap();

    pal.complete_process(p1, ExitStatus::Exited(0)).unwrap();
    pal.complete_process(p2, ExitStatus::Exited(2)).unwrap();
    pal.complete_process(p3, ExitStatus::Exited(0)).unwrap();

    for _ in 0..10 {
        pal.sleep_ns(1_000_000_000);
        let evs = sup.tick(&mut pal, &mut broker, &mut logs).unwrap();
        assert!(
            !evs.iter()
                .any(|e| matches!(e, SupervisorEvent::Started { .. })),
            "completed non-restarting service unexpectedly relaunched: {evs:?}"
        );
    }
    assert_eq!(sup.running_count(), 0);
    assert_eq!(
        sup.status(ServiceId(1)),
        Some(ServiceRuntimeStatus::Stopped)
    );
    assert_eq!(
        sup.status(ServiceId(2)),
        Some(ServiceRuntimeStatus::Failed {
            last_exit: ExitStatus::Exited(2)
        })
    );
    assert_eq!(
        sup.status(ServiceId(3)),
        Some(ServiceRuntimeStatus::Stopped)
    );
}

struct StubbornPal {
    inner: SimPal,
    ignore_term: bool,
    ignore_kill: bool,
}

impl Clock for StubbornPal {
    fn now_monotonic_ns(&self) -> u64 {
        self.inner.now_monotonic_ns()
    }
    fn now_wall_ns(&self) -> u64 {
        self.inner.now_wall_ns()
    }
    fn sleep_ns(&mut self, duration_ns: u64) {
        self.inner.sleep_ns(duration_ns);
    }
}

impl Process for StubbornPal {
    fn spawn(&mut self, spec: &ProcessSpec) -> Result<Pid> {
        self.inner.spawn(spec)
    }
    fn try_wait(&mut self, pid: Pid) -> Result<Option<ExitStatus>> {
        self.inner.try_wait(pid)
    }
    fn wait_any(&mut self) -> Result<Option<(Pid, ExitStatus)>> {
        self.inner.wait_any()
    }
    fn signal(&mut self, pid: Pid, sig: Signal) -> Result<()> {
        if (sig == Signal::Term && self.ignore_term) || (sig == Signal::Kill && self.ignore_kill) {
            return Ok(());
        }
        self.inner.signal(pid, sig)
    }
}

#[test]
fn shutdown_confirms_kill_reap_and_times_out_on_unreapable_child() {
    // 1. Child ignores SIGTERM, dies on SIGKILL -> confirmed Killed event after grace window.
    let mut pal = StubbornPal {
        inner: SimPal::new(61),
        ignore_term: true,
        ignore_kill: false,
    };
    let mut broker = CapBroker::new();
    let mut logs = LogRing::default();
    let mut sup = Supervisor::new();
    sup.register(ServiceSpec::new(ServiceId(1), "/system/stubborn"))
        .unwrap();
    sup.start_all(&mut pal, &mut broker, &mut logs).unwrap();
    let pid = sup.status(ServiceId(1)).unwrap().pid().unwrap();

    let t0 = pal.now_monotonic_ns();
    let evs = sup
        .shutdown_all(&mut pal, &mut broker, &mut logs, 50_000_000)
        .unwrap();
    assert!(pal.now_monotonic_ns() - t0 >= 50_000_000);
    assert!(evs.contains(&SupervisorEvent::Killed {
        id: ServiceId(1),
        pid
    }));
    assert_eq!(sup.running_count(), 0);

    // 2. Child ignores BOTH SIGTERM and SIGKILL -> shutdown_all MUST fail with TimedOut!
    let mut stuck = StubbornPal {
        inner: SimPal::new(62),
        ignore_term: true,
        ignore_kill: true,
    };
    let mut sup2 = Supervisor::new();
    sup2.register(ServiceSpec::new(ServiceId(1), "/system/unkillable"))
        .unwrap();
    sup2.start_all(&mut stuck, &mut broker, &mut logs).unwrap();
    let res = sup2.shutdown_all(&mut stuck, &mut broker, &mut logs, 50_000_000);
    assert_eq!(res, Err(Error::TimedOut));
    assert_eq!(sup2.running_count(), 1);
}

#[test]
fn sim_power_cut_wipes_tmpfs_dirs() {
    let mut pal = SimPal::new(89);
    pal.mount_kernel_fs().unwrap();
    pal.mount("tmpfs", "/tmp", "tmpfs", MountFlags::NO_SUID, "")
        .unwrap();
    pal.create_dir("/tmp/volatile-dir/sub").unwrap();
    assert!(pal.exists("/tmp/volatile-dir/sub").unwrap());
    pal.power_cut();
    assert!(!pal.exists("/tmp/volatile-dir/sub").unwrap());
    assert!(!pal.exists("/tmp/volatile-dir").unwrap());
}

#[test]
fn sandboxed_service_and_reverse_shutdown_order() {
    let mut pal = SimPal::new(101);
    let mut broker = CapBroker::new();
    let mut logs = LogRing::default();

    let app_id = AppId::new("worker.svc").unwrap();
    let policy = SandboxPolicy::new().with_grant(
        OwnedCapabilityGrant::new(CapabilityKind::ProcessSpawn, "/system/worker", false).unwrap(),
    );
    let profile = ProfileSpec::new(app_id.clone(), policy.clone(), policy, false, 0).unwrap();
    broker.register_profile(&pal, profile).unwrap();

    let mut sup = Supervisor::new();
    sup.register(ServiceSpec::new(ServiceId(1), "/system/core"))
        .unwrap();
    sup.register(ServiceSpec::new(ServiceId(2), "/system/mid").with_deps(vec![ServiceId(1)]))
        .unwrap();
    sup.register(
        ServiceSpec::new(ServiceId(3), "/system/worker")
            .with_deps(vec![ServiceId(2)])
            .with_sandbox(app_id, Some((65534, 65534))),
    )
    .unwrap();

    let start_events = sup.start_all(&mut pal, &mut broker, &mut logs).unwrap();
    let started_ids: Vec<ServiceId> = start_events
        .iter()
        .filter_map(|e| match *e {
            SupervisorEvent::Started { id, .. } => Some(id),
            _ => None,
        })
        .collect();
    assert_eq!(started_ids, vec![ServiceId(1), ServiceId(2), ServiceId(3)]);

    let orphan_pid = pal.spawn(&ProcessSpec::new("/bin/orphan")).unwrap();
    pal.complete_process(orphan_pid, ExitStatus::Exited(0))
        .unwrap();
    let tick_events = sup.tick(&mut pal, &mut broker, &mut logs).unwrap();
    assert!(tick_events.contains(&SupervisorEvent::OrphanReaped {
        pid: orphan_pid,
        status: ExitStatus::Exited(0),
    }));

    let stop_events = sup
        .shutdown_all(&mut pal, &mut broker, &mut logs, 500_000_000)
        .unwrap();
    let stopped_ids: Vec<ServiceId> = stop_events
        .iter()
        .filter_map(|e| match *e {
            SupervisorEvent::Stopped { id, .. } | SupervisorEvent::Killed { id, .. } => Some(id),
            _ => None,
        })
        .collect();
    assert_eq!(stopped_ids, vec![ServiceId(3), ServiceId(2), ServiceId(1)]);
    assert_eq!(sup.running_count(), 0);
}

#[test]
fn power_button_triggers_clean_shutdown_and_flushes_durable_data() {
    let mut pal = SimPal::new(77);
    let mut rt = early_boot(&mut pal, BootConfig::default()).unwrap();
    rt.supervisor
        .register(ServiceSpec::new(ServiceId(1), "/system/svc-a"))
        .unwrap();
    rt.supervisor
        .start_all(&mut pal, &mut rt.broker, &mut rt.logs)
        .unwrap();

    rt.data
        .write_home_buffered(&mut pal, "draft.txt", b"must-survive-pwrbtn")
        .unwrap();
    let mut tx = rt.state.begin();
    tx.set(
        "system.hostname",
        OwnedStateValue::text("kest-box").unwrap(),
    )
    .unwrap();
    rt.state.commit(&mut pal, tx).unwrap();

    assert!(!poll_power_button(&mut pal));
    pal.inject_fault(SimFault::InputInject(InputEvent::PowerButton {
        timestamp_ns: pal.now_monotonic_ns(),
        pressed: true,
    }))
    .unwrap();
    assert!(poll_power_button(&mut pal));

    clean_shutdown(&mut pal, &mut rt, PowerAction::PowerOff).unwrap();
    assert_eq!(pal.last_power_action(), Some(PowerAction::PowerOff));
    assert_eq!(rt.supervisor.running_count(), 0);
    assert_eq!(rt.data.dirty_count(), 0);

    drop(rt);
    let rt2 = early_boot(&mut pal, BootConfig::default()).unwrap();
    assert_eq!(
        rt2.data.read_home(&pal, "draft.txt").unwrap(),
        b"must-survive-pwrbtn"
    );
    assert_eq!(
        rt2.state.get("system.hostname"),
        Some(&OwnedStateValue::Text(String::from("kest-box")))
    );
}

fn run_10k_simulation(seed: u64) -> (u64, u64, u64) {
    let mut pal = SimPal::new(seed);
    let mut rng = SimRng::new(seed ^ 0xA5A5_5A5A_1234_5678);

    pal.mount_kernel_fs().unwrap();
    pal.mount_kernel_fs().unwrap();
    pal.create_dir("/tmp/sim-check").unwrap();

    let mut rt = early_boot(&mut pal, BootConfig::default()).unwrap();

    let mk = |id: u32, deps: Vec<ServiceId>| {
        let mut s = ServiceSpec::new(ServiceId(id), format!("/system/svc-{id}"));
        s.deps = deps;
        s.restart = RestartPolicy::OnFailure;
        s.backoff_initial_ns = 10_000_000;
        s.backoff_max_ns = 80_000_000;
        s.crash_window_ns = 500_000_000;
        s.max_crashes_in_window = 4;
        s
    };
    let deps_map = [
        (ServiceId(1), vec![]),
        (ServiceId(2), vec![ServiceId(1)]),
        (ServiceId(3), vec![ServiceId(1)]),
        (ServiceId(4), vec![ServiceId(2), ServiceId(3)]),
    ];
    for (id, deps) in &deps_map {
        rt.supervisor.register(mk(id.0, deps.clone())).unwrap();
    }
    rt.supervisor
        .start_all(&mut pal, &mut rt.broker, &mut rt.logs)
        .unwrap();

    let mut crashes_injected: u64 = 0;
    let mut abrupt_power_cuts: u64 = 0;
    let mut clean_shutdowns: u64 = 0;
    let mut crash_loops_seen: u64 = 0;
    let mut orphans_reaped: u64 = 0;

    let mut step: u64 = 0;
    while crashes_injected < 10_000 || abrupt_power_cuts < 1_000 {
        step += 1;
        let running: Vec<(ServiceId, Pid)> = deps_map
            .iter()
            .filter_map(|(id, _)| {
                rt.supervisor
                    .status(*id)
                    .and_then(|s| s.pid())
                    .map(|p| (*id, p))
            })
            .collect();

        if !running.is_empty() && (crashes_injected < 10_000) && rng.range_u64(100) < 72 {
            let idx = rng.range_u64(running.len() as u64) as usize;
            let (_, pid) = running[idx];
            pal.inject_fault(SimFault::ProcessCrash(Some(pid))).unwrap();
            crashes_injected += 1;
        } else if abrupt_power_cuts < 1_000 && rng.range_u64(100) < 28 {
            // Persist state & buffered /data/home file (500ms flush), then abruptly cut power or cleanly shut down.
            let val = format!("v-{step}");
            let mut tx = rt.state.begin();
            tx.set("sim.step", OwnedStateValue::text(&val).unwrap())
                .unwrap();
            rt.state.commit(&mut pal, tx).unwrap();

            rt.data
                .write_home_buffered(&mut pal, "sim.txt", val.as_bytes())
                .unwrap();
            pal.sleep_ns(500_000_000);
            let flushed = rt.data.tick_flush(&mut pal).unwrap();
            assert_eq!(flushed, 1, "buffered write aged 500ms must flush");

            if step.is_multiple_of(6) {
                clean_shutdown(&mut pal, &mut rt, PowerAction::PowerOff).unwrap();
                assert_eq!(rt.supervisor.running_count(), 0);
                assert_eq!(rt.data.dirty_count(), 0);
                clean_shutdowns += 1;
            } else {
                pal.power_cut();
                abrupt_power_cuts += 1;
            }

            drop(rt);
            rt = early_boot(&mut pal, BootConfig::default()).unwrap();
            assert_eq!(
                rt.state.get("sim.step"),
                Some(&OwnedStateValue::Text(val.clone()))
            );
            assert_eq!(rt.data.read_home(&pal, "sim.txt").unwrap(), val.as_bytes());
            for (id, deps) in &deps_map {
                rt.supervisor.register(mk(id.0, deps.clone())).unwrap();
            }
            rt.supervisor
                .start_all(&mut pal, &mut rt.broker, &mut rt.logs)
                .unwrap();
            continue;
        } else {
            // Advance virtual clock, recover CrashLoops, and periodically spawn an orphan.
            pal.sleep_ns(90_000_000);
            for (id, _) in &deps_map {
                if matches!(
                    rt.supervisor.status(*id),
                    Some(ServiceRuntimeStatus::CrashLoop { .. })
                ) {
                    crash_loops_seen += 1;
                    rt.supervisor
                        .restart_service(&mut pal, &mut rt.broker, &mut rt.logs, *id, 50_000_000)
                        .unwrap();
                }
            }
            if step.is_multiple_of(25) {
                let orphan = pal.spawn(&ProcessSpec::new("/bin/orphan-sim")).unwrap();
                pal.complete_process(orphan, ExitStatus::Exited(0)).unwrap();
            }
        }

        let events = rt
            .supervisor
            .tick(&mut pal, &mut rt.broker, &mut rt.logs)
            .unwrap();
        for ev in &events {
            match *ev {
                SupervisorEvent::Started { id, .. } => {
                    let deps = &deps_map
                        .iter()
                        .find(|(sid, _)| *sid == id)
                        .expect("known id")
                        .1;
                    for dep in deps {
                        assert!(
                            matches!(
                                rt.supervisor.status(*dep),
                                Some(ServiceRuntimeStatus::Running { .. })
                            ),
                            "DAG violation: service {} started while dep {} was {:?}",
                            id.0,
                            dep.0,
                            rt.supervisor.status(*dep)
                        );
                    }
                }
                SupervisorEvent::BackoffScheduled {
                    next_retry_ns,
                    consecutive_failures,
                    ..
                } => {
                    assert!(consecutive_failures >= 1);
                    let delay = next_retry_ns.saturating_sub(pal.now_monotonic_ns());
                    assert!(delay <= 80_000_000, "backoff exceeded max: {delay}");
                }
                SupervisorEvent::CrashLoopEntered { .. } => crash_loops_seen += 1,
                SupervisorEvent::OrphanReaped { .. } => orphans_reaped += 1,
                _ => {}
            }
        }
    }

    assert!(crashes_injected >= 10_000, "crashes={crashes_injected}");
    assert!(abrupt_power_cuts >= 1_000, "power_cuts={abrupt_power_cuts}");
    assert!(clean_shutdowns >= 100, "clean_shutdowns={clean_shutdowns}");
    assert!(crash_loops_seen > 0);
    assert!(orphans_reaped > 0);
    (crashes_injected, abrupt_power_cuts, pal.trace_digest())
}

#[test]
fn sim_supervisor_10k_crash_loops_and_power_cuts() {
    let seed = read_seed();
    let (crashes_injected, abrupt_power_cuts, d1) = run_10k_simulation(seed);
    let (c2, p2, d2) = run_10k_simulation(seed);
    assert_eq!((crashes_injected, abrupt_power_cuts), (c2, p2));
    assert_eq!(
        d1, d2,
        "identical seed {seed} must produce identical SimPal trace_digest"
    );
    println!(
        "KEST_SIM_METRIC crate=kest-init power_cuts={abrupt_power_cuts} crashes={crashes_injected}"
    );
}

#[test]
fn early_boot_resolves_gpt_partlabel_devices_for_bare_metal_usb_and_nvme() {
    let mut pal = SimPal::new(81);
    pal.create_dir("/dev").unwrap();
    pal.write_atomic("/dev/sda2", b"erofs").unwrap();
    pal.write_atomic("/dev/sda4", b"ext4").unwrap();
    pal.register_partlabel("KEST_SYS_A", "/dev/sda2");
    pal.register_partlabel("KEST_DATA", "/dev/sda4");

    let cfg = BootConfig {
        system_device_a: Some(String::from("PARTLABEL:KEST_SYS_A")),
        system_device_b: Some(String::from("PARTLABEL:KEST_SYS_B")),
        data_device: Some(String::from("PARTLABEL:KEST_DATA")),
        data_device_explicit: true,
        dev_wait_ms: 500,
        ..BootConfig::default()
    };
    let rt = early_boot(&mut pal, cfg).unwrap();
    assert!(rt.summary.mounted_data_blk);
    assert!(rt.summary.mounted_system_ro);
    assert_eq!(rt.summary.mode.as_str(), "persistent");
    assert_eq!(pal.resolve_partlabel(""), Err(Error::InvalidInput));
    assert_eq!(
        pal.resolve_partlabel("BAD\nLABEL"),
        Err(Error::InvalidInput)
    );
    assert_eq!(pal.resolve_partlabel("UNKNOWN_LABEL"), Ok(None));
}

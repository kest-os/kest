//! Unit and runtime tests for `LogRing`, `early_boot`, C2/C3 fail-closed storage & A/B promotion,
//! I4 shutdown error propagation, and Phase 1 shell commands.

use std::cell::Cell;
use std::io::{self, Cursor};

use kest_init::scene::SceneMode;
use kest_init::{
    BootConfig, BootMode, LogLevel, LogRing, MAX_LOG_MSG_BYTES, ServiceSpec, ShellAction,
    SystemEnv, early_boot, handle_pid1_command, run_pid1_session,
};
use kest_pal::{
    Clock, MountFlags, OwnedCapabilityGrant, PowerAction, Sandbox, SandboxPolicy, SimFault, SimPal,
    Storage,
};
use kest_proto::{CapabilityKind, Error, ServiceId};
use kest_store::{BootDecision, Slot};

struct StubEnv {
    mode: Cell<SceneMode>,
}

impl Default for StubEnv {
    fn default() -> Self {
        Self {
            mode: Cell::new(SceneMode::Default),
        }
    }
}

impl SystemEnv for StubEnv {
    fn read_hwrng_entropy(&self, out: &mut [u8; 16]) -> io::Result<()> {
        out.fill(0xab);
        Ok(())
    }
    fn write_urandom_seed(&self, _bytes: &[u8]) -> io::Result<()> {
        Ok(())
    }
    fn path_readable(&self, _path: &str) -> io::Result<()> {
        Ok(())
    }
    fn read_release(&self) -> io::Result<String> {
        Ok(String::from("kest-phase1-test"))
    }
    fn write_framebuffer(&self, _bytes: &[u8]) -> io::Result<()> {
        Ok(())
    }
    fn scene_mode(&self) -> SceneMode {
        self.mode.get()
    }
    fn set_scene_mode(&self, mode: SceneMode) {
        self.mode.set(mode);
    }
    fn arm_input(&self) -> io::Result<usize> {
        Ok(1)
    }
    fn wait_key_press(&self) -> io::Result<u16> {
        Ok(30)
    }
    fn write_dsp(&self, _pcm_u8: &[u8]) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn log_ring_truncates_utf8_and_tracks_drops() {
    assert_eq!(LogRing::new(0).unwrap_err(), Error::InvalidInput);
    let mut ring = LogRing::new(3).unwrap();
    let long_utf8 = "é".repeat(200);
    ring.push(12_000_000, LogLevel::Info, "init", &long_utf8);
    ring.warn(25_000_000, "boot", "line1\nline2");
    ring.error(1_050_000_000, "ab", "err");
    ring.debug(2_000_000_000, "svc", "evicts oldest");

    assert_eq!(ring.len(), 3);
    assert_eq!(ring.total_logged(), 4);
    assert_eq!(ring.dropped_count(), 1);

    let mut ring2 = LogRing::new(2).unwrap();
    ring2.info(12_000_000, "init", &long_utf8);
    let entry = ring2.tail(1)[0];
    assert!(entry.message.len() <= MAX_LOG_MSG_BYTES);
    assert_eq!(entry.message.len() % 2, 0);
    assert!(entry.format_line().starts_with("[  0.012s] INFO  init: "));
}

#[test]
fn shell_commands_cover_state_store_services_logs_and_phase0() {
    let mut pal = SimPal::new(7);
    let env = StubEnv::default();
    let mut rt = early_boot(&mut pal, BootConfig::default()).expect("early_boot ok");
    assert_eq!(rt.summary.mode, BootMode::Ephemeral);

    rt.supervisor
        .register(ServiceSpec::new(ServiceId(1), "/bin/demo"))
        .unwrap();
    rt.supervisor
        .start_all(&mut pal, &mut rt.broker, &mut rt.logs)
        .unwrap();

    let (help, act) = handle_pid1_command(&mut pal, &mut rt, &env, "help").unwrap();
    assert_eq!(act, ShellAction::Continue);
    assert!(help.starts_with("HELP commands:"));

    let (pong, _) = handle_pid1_command(&mut pal, &mut rt, &env, "PING").unwrap();
    assert_eq!(pong, "PONG");

    let (status, _) = handle_pid1_command(&mut pal, &mut rt, &env, "status").unwrap();
    assert!(
        status.starts_with("STATUS rev=0 mode=ephemeral services=1/1 dirty=0"),
        "{status}"
    );

    let (svcs, _) = handle_pid1_command(&mut pal, &mut rt, &env, "services").unwrap();
    assert!(svcs.contains("SERVICES_BEGIN 1"));
    assert!(svcs.contains("SVC 1 state=running"));
    assert!(svcs.ends_with("SERVICES_END"));

    let (logs, _) = handle_pid1_command(&mut pal, &mut rt, &env, "logs 5").unwrap();
    assert!(logs.starts_with("LOGS_BEGIN "));
    assert!(logs.ends_with("LOGS_END"));

    let (set_ok, _) =
        handle_pid1_command(&mut pal, &mut rt, &env, "state set ui.theme dark mode").unwrap();
    assert_eq!(set_ok, "STATE_OK rev=1");
    let (get_ok, _) = handle_pid1_command(&mut pal, &mut rt, &env, "state get ui.theme").unwrap();
    assert_eq!(get_ok, "STATE_VAL ui.theme dark mode");
    let (list_ok, _) = handle_pid1_command(&mut pal, &mut rt, &env, "state list ui.").unwrap();
    assert!(list_ok.contains("ui.theme=dark mode"));
    let (del_ok, _) = handle_pid1_command(&mut pal, &mut rt, &env, "state del ui.theme").unwrap();
    assert_eq!(del_ok, "STATE_OK rev=2");
    let (missing, _) = handle_pid1_command(&mut pal, &mut rt, &env, "state get ui.theme").unwrap();
    assert_eq!(missing, "ERR state: NotFound");

    // Empty write/write-buf payloads are rejected cleanly.
    let (bad_w, _) = handle_pid1_command(&mut pal, &mut rt, &env, "store write notes.txt").unwrap();
    assert!(bad_w.starts_with("ERR store: usage"), "{bad_w}");
    let (bad_wb, _) =
        handle_pid1_command(&mut pal, &mut rt, &env, "store write-buf buf.txt").unwrap();
    assert!(bad_wb.starts_with("ERR store: usage"), "{bad_wb}");

    let (w_ok, _) = handle_pid1_command(
        &mut pal,
        &mut rt,
        &env,
        "store write notes.txt hello atomic",
    )
    .unwrap();
    assert!(w_ok.starts_with("STORE_OK notes.txt "), "{w_ok}");
    let (r_ok, _) = handle_pid1_command(&mut pal, &mut rt, &env, "store read notes.txt").unwrap();
    assert_eq!(r_ok, "STORE_DATA hello atomic");

    let (wb_ok, _) =
        handle_pid1_command(&mut pal, &mut rt, &env, "store write-buf buf.txt buffered").unwrap();
    assert_eq!(wb_ok, "STORE_BUF_OK buf.txt dirty=1");
    let (tick0, _) = handle_pid1_command(&mut pal, &mut rt, &env, "store tick").unwrap();
    assert_eq!(tick0, "STORE_TICK_OK 0");
    // Default flush interval is 500ms.
    pal.sleep_ns(500_000_000);
    let (tick1, _) = handle_pid1_command(&mut pal, &mut rt, &env, "store tick").unwrap();
    assert_eq!(tick1, "STORE_TICK_OK 1");

    let (st_ok, _) = handle_pid1_command(&mut pal, &mut rt, &env, "store status").unwrap();
    assert!(st_ok.starts_with("STORE_STATUS dirty=0"), "{st_ok}");
}

#[test]
fn degraded_persistent_mount_refuses_writes() {
    let mut pal = SimPal::new(13);
    let env = StubEnv::default();
    let cfg = BootConfig {
        data_device: Some(String::from("/dev/vdb")),
        data_device_explicit: true, // explicitly required, but /dev/vdb is missing!
        ..BootConfig::default()
    };
    let mut rt = early_boot(&mut pal, cfg).unwrap();
    assert_eq!(rt.summary.mode, BootMode::Degraded);
    assert!(!rt.summary.mounted_data_blk);

    let (st, _) = handle_pid1_command(&mut pal, &mut rt, &env, "status").unwrap();
    assert!(st.contains("mode=degraded"), "{st}");

    for cmd in [
        "store write test.txt must-fail",
        "store write-buf test.txt must-fail",
        "state set sys.x 1",
        "state del sys.x",
        &format!("store ab-init {}", "a".repeat(64)),
    ] {
        let (reply, _) = handle_pid1_command(&mut pal, &mut rt, &env, cmd).unwrap();
        assert!(
            reply.starts_with("ERR "),
            "degraded mode must refuse `{cmd}`, got `{reply}`"
        );
    }
}

#[test]
fn shutdown_propagates_flush_error_and_locks_terminal_state() {
    let mut pal = SimPal::new(19);
    let env = StubEnv::default();
    let mut rt = early_boot(&mut pal, BootConfig::default()).unwrap();

    let (wb, _) =
        handle_pid1_command(&mut pal, &mut rt, &env, "store write-buf f.txt data").unwrap();
    assert_eq!(wb, "STORE_BUF_OK f.txt dirty=1");

    // Inject fsync failure during shutdown flush: MUST NOT report POWEROFF_OK!
    pal.inject_fault(SimFault::FsyncError).unwrap();
    let (reply, action) = handle_pid1_command(&mut pal, &mut rt, &env, "poweroff").unwrap();
    assert!(reply.starts_with("ERR shutdown:"), "got {reply}");
    assert_eq!(action, ShellAction::Continue);
    assert!(rt.shutting_down);

    // Terminal shutdown state refuses all subsequent commands.
    let (after, _) = handle_pid1_command(&mut pal, &mut rt, &env, "state set k v").unwrap();
    assert_eq!(after, "ERR init: shutting down");
}

#[test]
fn poweroff_and_reboot_flush_before_power_transition() {
    let mut pal = SimPal::new(11);
    let env = StubEnv::default();
    let mut rt = early_boot(&mut pal, BootConfig::default()).unwrap();

    let script = b"store write-buf important.txt survive-poweroff\npoweroff\n";
    let mut reader = Cursor::new(&script[..]);
    let mut out = Vec::new();
    run_pid1_session(&mut pal, &mut rt, &mut reader, &mut out, &env).unwrap();
    let lines: Vec<&str> = std::str::from_utf8(&out).unwrap().lines().collect();
    assert_eq!(
        lines,
        vec![
            "KEST_INIT_READY",
            "STORE_BUF_OK important.txt dirty=1",
            "POWEROFF_BEGIN",
            "POWEROFF_OK",
        ]
    );
    assert_eq!(pal.last_power_action(), Some(PowerAction::PowerOff));
    assert_eq!(
        pal.read_file("/data/home/important.txt").unwrap(),
        b"survive-poweroff"
    );

    drop(rt);
    let mut rt2 = early_boot(&mut pal, BootConfig::default()).unwrap();
    let script2 = b"reboot\n";
    let mut reader2 = Cursor::new(&script2[..]);
    let mut out2 = Vec::new();
    run_pid1_session(&mut pal, &mut rt2, &mut reader2, &mut out2, &env).unwrap();
    let lines2: Vec<&str> = std::str::from_utf8(&out2).unwrap().lines().collect();
    assert_eq!(lines2, vec!["KEST_INIT_READY", "REBOOT_BEGIN", "REBOOT_OK"]);
    assert_eq!(pal.last_power_action(), Some(PowerAction::Reboot));
}

#[test]
fn poweroff_request_power_error_emits_err_and_not_ok() {
    let mut pal = SimPal::new(23);
    let env = StubEnv::default();
    let mut rt = early_boot(&mut pal, BootConfig::default()).unwrap();

    // Grant storage/process/input access, but omit `Power` so `request_power` fails with PermissionDenied.
    let pol = SandboxPolicy::new()
        .with_grant(OwnedCapabilityGrant::new(CapabilityKind::WritePath, "*", false).unwrap())
        .with_grant(OwnedCapabilityGrant::new(CapabilityKind::Input, "*", false).unwrap());
    pal.apply_sandbox(&pol).unwrap();

    let script = b"poweroff\nPING\n";
    let mut reader = Cursor::new(&script[..]);
    let mut out = Vec::new();
    run_pid1_session(&mut pal, &mut rt, &mut reader, &mut out, &env).unwrap();
    let text = std::str::from_utf8(&out).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert!(lines.contains(&"POWEROFF_BEGIN"), "{text}");
    assert!(!lines.contains(&"POWEROFF_OK"), "{text}");
    assert!(
        lines.iter().any(|l| l.starts_with("ERR poweroff: ")),
        "{text}"
    );
    assert!(!lines.contains(&"PONG"), "loop must exit after poweroff");
    assert!(rt.shutting_down);
}

#[test]
fn degraded_mode_on_data_exists_error_and_unexpected_already_exists() {
    let env = StubEnv::default();

    // Case 1: `/dev/vdb` exists, but `/data` is already pre-mounted (`AlreadyExists`) -> Degraded!
    {
        let mut pal = SimPal::new(29);
        pal.write_atomic("/dev/vdb", b"ext4-dev").unwrap();
        pal.mount("tmpfs", "/data", "tmpfs", MountFlags::NONE, "")
            .unwrap();
        let mut rt = early_boot(&mut pal, BootConfig::default()).unwrap();
        assert_eq!(rt.summary.mode, BootMode::Degraded);
        assert!(!rt.summary.mounted_data_blk);
        let (r, _) =
            handle_pid1_command(&mut pal, &mut rt, &env, "store write x.txt nope").unwrap();
        assert!(r.starts_with("ERR store:"), "{r}");
    }

    // Case 2: `pal.exists("/dev/vdb")` returns `Err(PermissionDenied)` -> Degraded (never Ephemeral)!
    {
        let mut pal = SimPal::new(31);
        let mut pol = SandboxPolicy::new();
        for p in ["/tmp", "/run", "/data", "/system"] {
            pol = pol.with_grant(
                OwnedCapabilityGrant::new(CapabilityKind::WritePath, p, false).unwrap(),
            );
        }
        pal.apply_sandbox(&pol).unwrap();
        let mut rt = early_boot(&mut pal, BootConfig::default()).unwrap();
        assert_eq!(rt.summary.mode, BootMode::Degraded);
        let (r, _) = handle_pid1_command(&mut pal, &mut rt, &env, "state set a.b val").unwrap();
        assert!(r.starts_with("ERR state:"), "{r}");
    }
}

#[test]
fn ab_trial_gates_unmounted_opt_in_and_rejects_already_exists_system_mount() {
    let mut pal = SimPal::new(37);
    let env = StubEnv::default();
    let sha_hex = "b".repeat(64);
    {
        let mut rt = early_boot(&mut pal, BootConfig::default()).unwrap();
        handle_pid1_command(&mut pal, &mut rt, &env, &format!("store ab-init {sha_hex}")).unwrap();
        handle_pid1_command(&mut pal, &mut rt, &env, "store ab-stage slot-b-v2").unwrap();
        handle_pid1_command(&mut pal, &mut rt, &env, "store ab-activate 2").unwrap();
    }

    // Case 1: system_device_a is configured (Some), system_device_b is None, allow_unmounted_ab_promotion=true
    // -> Trial on slot B MUST NOT promote!
    pal.power_cut();
    {
        let cfg = BootConfig {
            system_device_a: Some(String::from("/dev/vda")),
            system_device_b: None,
            allow_unmounted_ab_promotion: true,
            ..BootConfig::default()
        };
        let rt = early_boot(&mut pal, cfg).unwrap();
        assert!(!rt.summary.mounted_system_ro);
        assert_eq!(rt.ab.active_healthy(), Some(Slot::A));
        assert_eq!(rt.ab.pending_trial(), Some(Slot::B));
    }

    // Case 2: `/system` is already pre-mounted (`AlreadyExists`) -> mount_system_ro fails,
    // Trial on slot B MUST NOT promote, and next boot rolls back to slot A!
    pal.power_cut();
    {
        pal.write_atomic("/dev/vdc", b"fake-erofs-b").unwrap();
        pal.mount("tmpfs", "/system", "tmpfs", MountFlags::NONE, "")
            .unwrap();
        let cfg = BootConfig {
            system_device_b: Some(String::from("/dev/vdc")),
            ..BootConfig::default()
        };
        let rt = early_boot(&mut pal, cfg).unwrap();
        assert!(!rt.summary.mounted_system_ro);
        assert_eq!(rt.ab.active_healthy(), Some(Slot::A));
        assert_eq!(rt.ab.pending_trial(), Some(Slot::B));
    }
    pal.power_cut();
    {
        let rt = early_boot(&mut pal, BootConfig::default()).unwrap();
        assert_eq!(
            rt.summary.ab_decision,
            Some(BootDecision::RolledBack {
                failed: Slot::B,
                fallback: Slot::A
            })
        );
        assert_eq!(rt.ab.active_healthy(), Some(Slot::A));
    }
}

#[test]
fn sandbox_check_fails_on_set_owner_and_flushes_data_during_stalled_poll() {
    let env = StubEnv::default();

    // I9: When `set_owner` fails (file absent in SimPal FS), fail loudly with exact error prefix.
    {
        let mut pal = SimPal::new(41);
        let mut rt = early_boot(&mut pal, BootConfig::default()).unwrap();
        let (reply, _) = handle_pid1_command(&mut pal, &mut rt, &env, "sandbox-check").unwrap();
        assert!(
            reply.starts_with("ERR sandbox: set_owner failed: "),
            "expected loud set_owner failure, got `{reply}`"
        );
    }

    // C1: Stalled `sandbox-check` poll loop MUST still run `tick_flush` and flush `/data/home`!
    {
        let mut pal = SimPal::new(43);
        let mut rt = early_boot(&mut pal, BootConfig::default()).unwrap();
        pal.write_atomic("/tmp/kest-sb/secret/chmod_target.txt", b"chmod")
            .unwrap();
        let (wb, _) = handle_pid1_command(
            &mut pal,
            &mut rt,
            &env,
            "store write-buf stalled.txt must-survive",
        )
        .unwrap();
        assert_eq!(wb, "STORE_BUF_OK stalled.txt dirty=1");

        // Under SimPal the spawned child never sends a ProbeReport, so poll slices advance clock
        // past the 500ms flush interval and run maintenance ticks.
        let (reply, _) = handle_pid1_command(&mut pal, &mut rt, &env, "sandbox-check").unwrap();
        assert!(reply.contains("timeout"), "{reply}");
        assert_eq!(
            rt.data.dirty_count(),
            0,
            "stalled sandbox-check starved flush"
        );

        pal.power_cut();
        assert_eq!(
            pal.read_file("/data/home/stalled.txt").unwrap(),
            b"must-survive"
        );
    }
}

#[test]
fn ab_trial_promotion_requires_mounted_slot_and_rolls_back_on_missing_mount() {
    let mut pal = SimPal::new(99);
    let env = StubEnv::default();

    // Boot 1: initialize A/B slot A, stage update into B, activate 1-try trial.
    {
        let mut rt = early_boot(&mut pal, BootConfig::default()).unwrap();
        let sha_hex = "a".repeat(64);
        assert_eq!(
            handle_pid1_command(&mut pal, &mut rt, &env, &format!("store ab-init {sha_hex}"))
                .unwrap()
                .0,
            "AB_INIT_OK slot=a gen=1"
        );
        assert!(
            handle_pid1_command(&mut pal, &mut rt, &env, "store ab-stage kest-v2-image")
                .unwrap()
                .0
                .starts_with("AB_STAGE_OK slot=b")
        );
        assert!(
            handle_pid1_command(&mut pal, &mut rt, &env, "store ab-activate 1")
                .unwrap()
                .0
                .starts_with("AB_ACTIVATE_OK slot=b tries=1")
        );
    }

    // Boot 2: system_device_b configured as `/dev/vdc`, but `/dev/vdc` does NOT exist ->
    // slot B mount fails, so trial MUST NOT promote!
    pal.power_cut();
    {
        let cfg = BootConfig {
            system_device_b: Some(String::from("/dev/vdc")),
            ..BootConfig::default()
        };
        let rt = early_boot(&mut pal, cfg).unwrap();
        assert!(!rt.summary.mounted_system_ro);
        assert_eq!(
            rt.summary.ab_decision,
            Some(BootDecision::Trial {
                slot: Slot::B,
                tries_remaining: 0
            })
        );
        assert_eq!(rt.ab.active_healthy(), Some(Slot::A));
        assert_eq!(rt.ab.pending_trial(), Some(Slot::B));
    }

    // Boot 3: exhausted trial automatically rolls back to slot A!
    pal.power_cut();
    {
        let rt = early_boot(&mut pal, BootConfig::default()).unwrap();
        assert_eq!(
            rt.summary.ab_decision,
            Some(BootDecision::RolledBack {
                failed: Slot::B,
                fallback: Slot::A
            })
        );
        assert_eq!(rt.ab.active_healthy(), Some(Slot::A));
        assert_eq!(rt.ab.pending_trial(), None);
    }

    // Boot 4: stage a good update; unmounted trial with default allow_unmounted_ab_promotion=false
    // must NOT promote, while a real mounted slot B device DOES promote!
    {
        let mut rt = early_boot(&mut pal, BootConfig::default()).unwrap();
        assert!(
            handle_pid1_command(&mut pal, &mut rt, &env, "store ab-stage kest-v3-good")
                .unwrap()
                .0
                .starts_with("AB_STAGE_OK slot=b")
        );
        assert!(
            handle_pid1_command(&mut pal, &mut rt, &env, "store ab-activate 2")
                .unwrap()
                .0
                .starts_with("AB_ACTIVATE_OK slot=b tries=2")
        );
    }
    pal.power_cut();
    {
        // Unmounted + allow_unmounted_ab_promotion=false -> remains Trial (tries 2 -> 1).
        let rt = early_boot(&mut pal, BootConfig::default()).unwrap();
        assert_eq!(rt.ab.active_healthy(), Some(Slot::A));
        assert_eq!(rt.ab.pending_trial(), Some(Slot::B));
    }
    pal.power_cut();
    {
        // Create simulated block device `/dev/vdc` so slot B mounts RO cleanly -> promotes to Healthy!
        pal.write_atomic("/dev/vdc", b"fake-erofs-slot-b").unwrap();
        let cfg = BootConfig {
            system_device_b: Some(String::from("/dev/vdc")),
            ..BootConfig::default()
        };
        let rt = early_boot(&mut pal, cfg).unwrap();
        assert!(rt.summary.mounted_system_ro);
        assert_eq!(
            rt.summary.ab_decision,
            Some(BootDecision::Trial {
                slot: Slot::B,
                tries_remaining: 0
            })
        );
        assert_eq!(rt.ab.active_healthy(), Some(Slot::B));
        assert_eq!(rt.ab.pending_trial(), None);
    }
}

#[test]
fn core_control_socket_protocol_and_scheduler_switch() {
    use kest_init::{BootConfig, early_boot, handle_control_request, sync_scheduler_policy};
    use kest_pal::{PowerAction, SimPal};

    let mut pal = SimPal::new(101);
    let mut rt = early_boot(&mut pal, BootConfig::default()).expect("early_boot");
    let scx = sync_scheduler_policy(&mut pal, &mut rt);
    assert!(scx.starts_with("enabled:") || scx == "unavailable");

    let (pong, act) = handle_control_request(&mut pal, &mut rt, "PING");
    assert_eq!(pong, "PONG");
    assert!(act.is_none());

    let (st, act) = handle_control_request(&mut pal, &mut rt, "STATUS");
    assert!(st.starts_with("STATUS_OK "), "got {st}");
    assert!(st.contains("sched_ext="), "got {st}");
    assert!(act.is_none());

    let (eevdf, act) = handle_control_request(&mut pal, &mut rt, "SCHED_SET eevdf");
    assert!(eevdf.starts_with("SCHED_OK policy=eevdf"), "got {eevdf}");
    assert!(act.is_none());

    let (scx_set, act) = handle_control_request(&mut pal, &mut rt, "SCHED_SET scx");
    assert!(scx_set.starts_with("SCHED_OK policy=scx"), "got {scx_set}");
    assert!(act.is_none());

    let (net, _) = handle_control_request(&mut pal, &mut rt, "NET_STATUS");
    assert!(net.starts_with("NET_OK status="), "got {net}");

    let (upd, _) = handle_control_request(&mut pal, &mut rt, "UPDATE_STATUS");
    assert!(upd.starts_with("UPDATE_OK generation="), "got {upd}");

    let (svcs, _) = handle_control_request(&mut pal, &mut rt, "SERVICES");
    assert!(svcs.starts_with("SERVICES_OK count="), "got {svcs}");

    let (logs, _) = handle_control_request(&mut pal, &mut rt, "LOGS 5");
    assert!(logs.starts_with("LOGS_OK count="), "got {logs}");

    let (po, act) = handle_control_request(&mut pal, &mut rt, "POWEROFF");
    assert_eq!(po, "POWEROFF_BEGIN");
    assert_eq!(act, Some(PowerAction::PowerOff));

    let (rb, act) = handle_control_request(&mut pal, &mut rt, "REBOOT");
    assert_eq!(rb, "REBOOT_BEGIN");
    assert_eq!(act, Some(PowerAction::Reboot));
}

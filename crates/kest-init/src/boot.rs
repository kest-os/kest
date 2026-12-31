//! PID 1 early mount sequence, A/B slot binding, clean shutdown, and power-button polling.

use kest_cap::{AppId, CapBroker, ProfileSpec};
use kest_pal::{
    Clock, Input, InputEvent, MountFlags, OwnedCapabilityGrant, Pal, PowerAction, SandboxPolicy,
};
use kest_proto::{CapabilityKind, Error, Result};
use kest_state::StateStore;
use kest_store::{AbStore, BootDecision, DEFAULT_DATA_ROOT, DataStore, Slot};

use crate::log::LogRing;
use crate::supervisor::Supervisor;

pub const DEFAULT_INIT_PROGRAM: &str = "/init";
pub const SANDBOX_PROBE_ALLOWED_DIR: &str = "/tmp/kest-sb/allowed";
pub const DEFAULT_FLUSH_INTERVAL_NS: u64 = 500_000_000;
pub const DEFAULT_SHUTDOWN_GRACE_NS: u64 = 2_000_000_000;

/// Storage durability mode resolved during [`early_boot`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BootMode {
    Persistent,
    #[default]
    Ephemeral,
    Degraded,
}

impl BootMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Persistent => "persistent",
            Self::Ephemeral => "ephemeral",
            Self::Degraded => "degraded",
        }
    }
}

/// Configuration driving [`early_boot`] and [`clean_shutdown`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BootConfig {
    pub data_device: Option<String>,
    pub data_device_explicit: bool,
    pub system_device_a: Option<String>,
    pub system_device_b: Option<String>,
    pub data_root: String,
    pub state_path: String,
    pub ab_meta_path: String,
    pub ab_image_prefix: String,
    pub system_mount: String,
    pub flush_interval_ns: u64,
    pub shutdown_grace_ns: u64,
    pub dev_wait_ms: u64,
    pub fail_trial_health: bool,
    pub allow_unmounted_ab_promotion: bool,
}

impl Default for BootConfig {
    fn default() -> Self {
        Self {
            data_device: Some(String::from("/dev/vdb")),
            data_device_explicit: false,
            system_device_a: Some(String::from("/dev/vda")),
            system_device_b: None,
            data_root: String::from(DEFAULT_DATA_ROOT),
            state_path: String::from("/data/state/kest"),
            ab_meta_path: String::from("/data/store/ab-meta"),
            ab_image_prefix: String::from("/data/store/slot-img"),
            system_mount: String::from("/system"),
            flush_interval_ns: DEFAULT_FLUSH_INTERVAL_NS,
            shutdown_grace_ns: DEFAULT_SHUTDOWN_GRACE_NS,
            dev_wait_ms: 0,
            fail_trial_health: false,
            allow_unmounted_ab_promotion: false,
        }
    }
}

impl BootConfig {
    pub fn from_env() -> Self {
        let flag = |k: &str| std::env::var(k).as_deref() == Ok("1");
        let mut cfg = Self {
            fail_trial_health: flag("KEST_FAIL_TRIAL_BOOT"),
            allow_unmounted_ab_promotion: flag("KEST_ALLOW_UNMOUNTED_AB"),
            ..Self::default()
        };
        if let Ok(d) = std::env::var("KEST_DATA_DEV") {
            cfg.data_device_explicit = !d.is_empty();
            cfg.data_device = (!d.is_empty()).then_some(d);
        }
        for k in ["KEST_SYSTEM_DEV", "KEST_SYSTEM_DEV_A"] {
            if let Ok(d) = std::env::var(k) {
                cfg.system_device_a = (!d.is_empty()).then_some(d);
            }
        }
        if let Ok(d) = std::env::var("KEST_SYSTEM_DEV_B") {
            cfg.system_device_b = (!d.is_empty()).then_some(d);
        }
        let uses_partlabel = [
            cfg.data_device.as_deref(),
            cfg.system_device_a.as_deref(),
            cfg.system_device_b.as_deref(),
        ]
        .into_iter()
        .flatten()
        .any(|s| s.starts_with("PARTLABEL:"));
        cfg.dev_wait_ms = std::env::var("KEST_DEV_WAIT_MS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(if uses_partlabel { 10_000 } else { 0 })
            .min(60_000);
        cfg
    }

    pub fn system_device_for(&self, slot: Option<Slot>) -> Option<&str> {
        match slot {
            Some(Slot::A) | None => self.system_device_a.as_deref(),
            Some(Slot::B) => self.system_device_b.as_deref(),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BootSummary {
    pub boot_ms: u64,
    pub mode: BootMode,
    pub mounted_kernel_fs: bool,
    pub mounted_tmpfs: bool,
    pub mounted_data_blk: bool,
    pub mounted_system_ro: bool,
    pub ab_decision: Option<BootDecision>,
}

pub struct InitRuntime {
    pub config: BootConfig,
    pub logs: LogRing,
    pub supervisor: Supervisor,
    pub state: StateStore,
    pub data: DataStore,
    pub ab: AbStore,
    pub broker: CapBroker,
    pub summary: BootSummary,
    pub shutting_down: bool,
}

impl InitRuntime {
    pub fn require_writable_storage(&self) -> Result<()> {
        if self.summary.mode == BootMode::Degraded {
            return Err(Error::Io);
        }
        Ok(())
    }
}

fn ok_or_exists(r: Result<()>) -> Result<()> {
    match r {
        Ok(()) | Err(Error::AlreadyExists) => Ok(()),
        Err(e) => Err(e),
    }
}

fn resolve_device_spec<P: Pal>(pal: &mut P, spec: &str, wait_ms: u64) -> Result<Option<String>> {
    let deadline = pal
        .now_monotonic_ns()
        .saturating_add(wait_ms.saturating_mul(1_000_000));
    loop {
        let resolved = if let Some(label) = spec.strip_prefix("PARTLABEL:") {
            pal.resolve_partlabel(label)?
        } else {
            Some(spec.to_owned())
        };
        if let Some(path) = resolved
            && pal.exists(&path)?
        {
            return Ok(Some(path));
        }
        if pal.now_monotonic_ns() >= deadline {
            return Ok(None);
        }
        pal.sleep_ns(25_000_000);
    }
}

/// Execute Kest's deterministic early-boot sequence strictly through `kest-pal`.
pub fn early_boot<P: Pal>(pal: &mut P, config: BootConfig) -> Result<InitRuntime> {
    let t0 = pal.now_monotonic_ns();
    let (mut logs, mut summary) = (LogRing::default(), BootSummary::default());
    logs.info(t0, "init", "early boot starting");

    match pal.mount_kernel_fs() {
        Ok(()) => {
            summary.mounted_kernel_fs = true;
            logs.info(pal.now_monotonic_ns(), "boot", "mounted kernel virtual fs");
        }
        Err(e) => {
            logs.warn(pal.now_monotonic_ns(), "boot", &format!("kernel fs: {e}"));
        }
    }

    for dir in ["/tmp", "/run", &config.data_root, &config.system_mount] {
        if let Err(e) = pal.create_dir(dir) {
            logs.warn(pal.now_monotonic_ns(), "boot", &format!("mkdir {dir}: {e}"));
        }
    }
    let tmp_fl = MountFlags::NO_SUID | MountFlags::NO_DEV;
    summary.mounted_tmpfs = true;
    for tgt in ["/tmp", "/run"] {
        if let Err(e) = ok_or_exists(pal.mount("tmpfs", tgt, "tmpfs", tmp_fl, "")) {
            summary.mounted_tmpfs = false;
            logs.warn(pal.now_monotonic_ns(), "boot", &format!("tmpfs {tgt}: {e}"));
        }
    }

    match pal.set_interface_up("lo", true) {
        Ok(()) => logs.info(pal.now_monotonic_ns(), "net", "loopback lo up"),
        Err(e) => logs.warn(pal.now_monotonic_ns(), "net", &format!("lo up: {e}")),
    };

    summary.mode = match config.data_device.as_deref() {
        Some(spec) => {
            let wait = if config.data_device_explicit || spec.starts_with("PARTLABEL:") {
                config.dev_wait_ms
            } else {
                0
            };
            match resolve_device_spec(pal, spec, wait) {
                Ok(Some(dev)) => match pal.mount(&dev, &config.data_root, "ext4", tmp_fl, "") {
                    Ok(()) => {
                        summary.mounted_data_blk = true;
                        let m = format!("mounted {dev} on {}", config.data_root);
                        logs.info(pal.now_monotonic_ns(), "boot", &m);
                        BootMode::Persistent
                    }
                    Err(e) => {
                        let m = format!("data mount {dev}: {e}");
                        logs.error(pal.now_monotonic_ns(), "boot", &m);
                        BootMode::Degraded
                    }
                },
                Ok(None) if config.data_device_explicit => {
                    let m = format!("data device {spec} missing");
                    logs.error(pal.now_monotonic_ns(), "boot", &m);
                    BootMode::Degraded
                }
                Ok(None) => BootMode::Ephemeral,
                Err(e) => {
                    let m = format!("data device {spec}: {e}");
                    logs.error(pal.now_monotonic_ns(), "boot", &m);
                    BootMode::Degraded
                }
            }
        }
        None if config.data_device_explicit => {
            logs.error(pal.now_monotonic_ns(), "boot", "data device unset");
            BootMode::Degraded
        }
        None => BootMode::Ephemeral,
    };

    for sub in ["home", "state", "store"] {
        let _ = pal.create_dir(&format!("{}/{sub}", config.data_root));
    }

    let mut ab = AbStore::open(pal, &config.ab_meta_path, &config.ab_image_prefix)?;
    let selected_slot = if ab.active_healthy().is_some() {
        let d = ab.select_boot_slot(pal)?;
        summary.ab_decision = Some(d);
        let ts = pal.now_monotonic_ns();
        Some(match d {
            BootDecision::Healthy(s) => {
                logs.info(ts, "ab", &format!("healthy {}", s.as_str()));
                s
            }
            BootDecision::Trial {
                slot,
                tries_remaining: tr,
            } => {
                logs.info(ts, "ab", &format!("trial {} tries={tr}", slot.as_str()));
                slot
            }
            BootDecision::RolledBack { failed, fallback } => {
                let m = format!("rollback {}->{}", failed.as_str(), fallback.as_str());
                logs.warn(ts, "ab", &m);
                fallback
            }
        })
    } else {
        None
    };

    let any_sys_dev = config.system_device_a.is_some() || config.system_device_b.is_some();
    if let Some(spec) = config.system_device_for(selected_slot) {
        let ts = pal.now_monotonic_ns();
        match resolve_device_spec(pal, spec, config.dev_wait_ms) {
            Ok(Some(dev)) => match ab.mount_system_ro(pal, &dev, &config.system_mount) {
                Ok(()) => {
                    summary.mounted_system_ro = true;
                    logs.info(ts, "boot", &format!("mounted ro {dev}"));
                }
                Err(e) => {
                    logs.error(ts, "boot", &format!("system ro {dev}: {e}"));
                }
            },
            Ok(None) => {}
            Err(e) => {
                logs.error(ts, "boot", &format!("system dev {spec}: {e}"));
            }
        }
    }

    let mut state = StateStore::open(pal, &config.state_path)?;
    let mut state_ready = true;
    if !state.durability_confirmed()
        && let Err(e) = state.reconcile_durable(pal)
    {
        state_ready = false;
        logs.error(pal.now_monotonic_ns(), "state", &format!("reconcile: {e}"));
    }
    let data = DataStore::open(pal, &config.data_root, config.flush_interval_ns)?;

    let mut broker = CapBroker::new();
    register_default_sandbox_profile(pal, &mut broker, DEFAULT_INIT_PROGRAM)?;
    let mut supervisor = Supervisor::new();
    let sup_ready = supervisor.start_all(pal, &mut broker, &mut logs).is_ok();

    if let Some(BootDecision::Trial { slot, .. }) = summary.ab_decision {
        let slot_ok = if any_sys_dev {
            summary.mounted_system_ro
        } else {
            config.allow_unmounted_ab_promotion
        };
        let ts = pal.now_monotonic_ns();
        if !config.fail_trial_health
            && slot_ok
            && summary.mode != BootMode::Degraded
            && state_ready
            && sup_ready
        {
            ab.mark_boot_healthy(pal, slot)?;
            logs.info(ts, "ab", &format!("promoted {}", slot.as_str()));
        } else {
            let m = format!(
                "trial {} unpromoted (fail={} mount={} mode={})",
                slot.as_str(),
                config.fail_trial_health,
                slot_ok,
                summary.mode.as_str()
            );
            logs.error(ts, "ab", &m);
        }
    }

    let now = pal.now_monotonic_ns();
    summary.boot_ms = now.saturating_sub(t0) / 1_000_000;
    let m = format!(
        "early boot complete in {}ms (mode={}, rev={}, data_blk={})",
        summary.boot_ms,
        summary.mode.as_str(),
        state.revision().0,
        summary.mounted_data_blk
    );
    logs.info(now, "init", &m);
    Ok(InitRuntime {
        config,
        logs,
        supervisor,
        state,
        data,
        ab,
        broker,
        summary,
        shutting_down: false,
    })
}

pub fn register_default_sandbox_profile<C: Clock>(
    clock: &C,
    broker: &mut CapBroker,
    program: &str,
) -> Result<()> {
    let app = AppId::new("sandbox-probe")?;
    let g1 = OwnedCapabilityGrant::new(CapabilityKind::ProcessSpawn, program, false)?;
    let g2 = OwnedCapabilityGrant::new(CapabilityKind::ReadPath, SANDBOX_PROBE_ALLOWED_DIR, true)?;
    let pol = SandboxPolicy::new().with_grant(g1).with_grant(g2);
    broker.register_profile(clock, ProfileSpec::new(app, pol.clone(), pol, false, 0)?)
}

/// Stop services in reverse dependency order, flush persistent stores, sync and unmount `/data`.
pub fn prepare_shutdown<P: Pal>(
    pal: &mut P,
    rt: &mut InitRuntime,
    action: PowerAction,
) -> Result<()> {
    rt.shutting_down = true;
    rt.logs.info(
        pal.now_monotonic_ns(),
        "init",
        &format!("shutdown starting: {action:?}"),
    );
    let mut err: Option<Error> = None;
    let mut rec = |r: Result<()>, pal: &P, logs: &mut LogRing, c: &str, l: &str| {
        if let Err(e) = r {
            logs.error(pal.now_monotonic_ns(), c, &format!("{l}: {e}"));
            err.get_or_insert(e);
        }
    };
    let grace = rt.config.shutdown_grace_ns;
    let r = rt
        .supervisor
        .shutdown_all(pal, &mut rt.broker, &mut rt.logs, grace)
        .map(|_| ());
    rec(r, pal, &mut rt.logs, "supervisor", "shutdown_all");
    let r = rt.data.flush_now(pal).map(|_| ());
    rec(r, pal, &mut rt.logs, "store", "flush_now");
    if !rt.state.durability_confirmed() {
        let r = rt.state.reconcile_durable(pal).map(|_| ());
        rec(r, pal, &mut rt.logs, "state", "reconcile");
    }
    let r = pal.sync_fs(&rt.config.data_root);
    rec(r, pal, &mut rt.logs, "store", "sync_fs");
    if rt.summary.mounted_data_blk {
        let r = pal.umount(&rt.config.data_root);
        rt.summary.mounted_data_blk &= r.is_err();
        rec(r, pal, &mut rt.logs, "boot", "umount");
    }
    if let Some(e) = err {
        return Err(e);
    }
    rt.logs.info(
        pal.now_monotonic_ns(),
        "init",
        &format!("shutdown ready: {action:?}"),
    );
    Ok(())
}

pub fn clean_shutdown<P: Pal>(
    pal: &mut P,
    rt: &mut InitRuntime,
    action: PowerAction,
) -> Result<()> {
    prepare_shutdown(pal, rt, action)?;
    pal.request_power(action)
}

pub fn poll_power_button<P: Input>(pal: &mut P) -> bool {
    let mut events = Vec::new();
    pal.poll_input(&mut events).is_ok()
        && events
            .iter()
            .any(|ev| matches!(ev, InputEvent::PowerButton { pressed: true, .. }))
}

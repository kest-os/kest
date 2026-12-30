//! Declarative PID 1 service supervisor with dependency DAG ordering, exponential backoff,
//! sliding-window crash-loop detection, orphan reaping, and graceful reverse-order shutdown.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use kest_cap::{AppId, CapBroker, LaunchOptions, LeaseId, spawn_sandboxed_with_options};
use kest_pal::{Clock, ExitStatus, Pid, Process, ProcessSpec, Signal};
use kest_proto::{Error, Result, ServiceId, ServiceState};

use crate::log::LogRing;

pub const DEFAULT_BACKOFF_INITIAL_NS: u64 = 100_000_000;
pub const DEFAULT_BACKOFF_MAX_NS: u64 = 30_000_000_000;
pub const DEFAULT_CRASH_WINDOW_NS: u64 = 60_000_000_000;
pub const DEFAULT_MAX_CRASHES_IN_WINDOW: u32 = 5;
const SHUTDOWN_POLL_STEP_NS: u64 = 10_000_000;
const KILL_REAP_MAX_NS: u64 = 1_000_000_000;
const KILL_REAP_MIN_NS: u64 = 50_000_000;

/// Policy governing whether a supervised service restarts after exiting.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RestartPolicy {
    Never,
    OnFailure,
    Always,
}

/// Declarative specification for a supervised system service.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceSpec {
    pub id: ServiceId,
    pub program: String,
    pub args: Vec<String>,
    pub deps: Vec<ServiceId>,
    pub restart: RestartPolicy,
    pub critical: bool,
    pub backoff_initial_ns: u64,
    pub backoff_max_ns: u64,
    pub crash_window_ns: u64,
    pub max_crashes_in_window: u32,
    pub sandbox_app: Option<AppId>,
    pub uid_gid: Option<(u32, u32)>,
}

impl ServiceSpec {
    pub fn new(id: ServiceId, program: impl Into<String>) -> Self {
        Self {
            id,
            program: program.into(),
            args: Vec::new(),
            deps: Vec::new(),
            restart: RestartPolicy::OnFailure,
            critical: false,
            backoff_initial_ns: DEFAULT_BACKOFF_INITIAL_NS,
            backoff_max_ns: DEFAULT_BACKOFF_MAX_NS,
            crash_window_ns: DEFAULT_CRASH_WINDOW_NS,
            max_crashes_in_window: DEFAULT_MAX_CRASHES_IN_WINDOW,
            sandbox_app: None,
            uid_gid: None,
        }
    }

    pub fn with_deps(mut self, deps: impl Into<Vec<ServiceId>>) -> Self {
        self.deps = deps.into();
        self
    }

    pub fn with_restart(mut self, restart: RestartPolicy) -> Self {
        self.restart = restart;
        self
    }

    pub fn with_critical(mut self, critical: bool) -> Self {
        self.critical = critical;
        self
    }

    pub fn with_sandbox(mut self, app_id: AppId, uid_gid: Option<(u32, u32)>) -> Self {
        self.sandbox_app = Some(app_id);
        self.uid_gid = uid_gid;
        self
    }
}

/// Live runtime status of a supervised service.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceRuntimeStatus {
    Stopped,
    Running {
        pid: Pid,
    },
    Backoff {
        next_retry_ns: u64,
        consecutive_failures: u32,
    },
    CrashLoop {
        crashes_in_window: u32,
    },
    Failed {
        last_exit: ExitStatus,
    },
}

impl ServiceRuntimeStatus {
    pub const fn wire_state(self) -> ServiceState {
        match self {
            Self::Stopped => ServiceState::Stopped,
            Self::Running { .. } => ServiceState::Running,
            Self::Backoff { .. } => ServiceState::Starting,
            Self::CrashLoop { .. } | Self::Failed { .. } => ServiceState::Failed,
        }
    }
    pub const fn label(self) -> &'static str {
        match self {
            Self::Stopped => "stopped",
            Self::Running { .. } => "running",
            Self::Backoff { .. } => "backoff",
            Self::CrashLoop { .. } => "crashloop",
            Self::Failed { .. } => "failed",
        }
    }
    pub const fn pid(self) -> Option<Pid> {
        match self {
            Self::Running { pid } => Some(pid),
            _ => None,
        }
    }
}

/// Immutable point-in-time snapshot of one supervised service for diagnostics/shell output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceSnapshot {
    pub id: ServiceId,
    pub program: String,
    pub status: ServiceRuntimeStatus,
    pub restarts: u64,
    pub critical: bool,
    pub deps: Vec<ServiceId>,
}

/// Deterministic event emitted by supervisor state transitions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SupervisorEvent {
    Started {
        id: ServiceId,
        pid: Pid,
    },
    Exited {
        id: ServiceId,
        pid: Pid,
        status: ExitStatus,
    },
    BackoffScheduled {
        id: ServiceId,
        next_retry_ns: u64,
        consecutive_failures: u32,
    },
    CrashLoopEntered {
        id: ServiceId,
        crashes_in_window: u32,
    },
    OrphanReaped {
        pid: Pid,
        status: ExitStatus,
    },
    Stopped {
        id: ServiceId,
        pid: Pid,
    },
    Killed {
        id: ServiceId,
        pid: Pid,
    },
}

struct ManagedService {
    spec: ServiceSpec,
    status: ServiceRuntimeStatus,
    desired_running: bool,
    starts: u64,
    consecutive_failures: u32,
    crash_timestamps: VecDeque<u64>,
    active_lease: Option<LeaseId>,
}

/// Declarative PID 1 service supervisor over `kest-pal` traits.
#[derive(Default)]
pub struct Supervisor {
    services: BTreeMap<ServiceId, ManagedService>,
    pid_index: BTreeMap<Pid, ServiceId>,
}

impl Supervisor {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, mut spec: ServiceSpec) -> Result<()> {
        if spec.program.is_empty()
            || spec.program.as_bytes().contains(&0)
            || spec.backoff_max_ns < spec.backoff_initial_ns
            || spec.max_crashes_in_window == 0
            || spec.deps.contains(&spec.id)
        {
            return Err(Error::InvalidInput);
        }
        if self.services.contains_key(&spec.id) {
            return Err(Error::AlreadyExists);
        }
        spec.deps.sort();
        spec.deps.dedup();
        let id = spec.id;
        self.services.insert(
            id,
            ManagedService {
                spec,
                status: ServiceRuntimeStatus::Stopped,
                desired_running: false,
                starts: 0,
                consecutive_failures: 0,
                crash_timestamps: VecDeque::new(),
                active_lease: None,
            },
        );
        Ok(())
    }

    /// Validate dependencies exist and are acyclic; returns deterministic topological startup order.
    pub fn validate_graph(&self) -> Result<Vec<ServiceId>> {
        let mut indegree: BTreeMap<ServiceId, usize> = BTreeMap::new();
        let mut dependents: BTreeMap<ServiceId, Vec<ServiceId>> = BTreeMap::new();
        for (&id, svc) in &self.services {
            indegree.insert(id, svc.spec.deps.len());
            for &dep in &svc.spec.deps {
                if !self.services.contains_key(&dep) {
                    return Err(Error::NotFound);
                }
                dependents.entry(dep).or_default().push(id);
            }
        }
        let mut ready: BTreeSet<ServiceId> = indegree
            .iter()
            .filter_map(|(&id, &d)| (d == 0).then_some(id))
            .collect();
        let mut order = Vec::with_capacity(self.services.len());
        while let Some(id) = ready.pop_first() {
            order.push(id);
            for &child in dependents.get(&id).into_iter().flatten() {
                if let Some(deg) = indegree.get_mut(&child) {
                    *deg -= 1;
                    if *deg == 0 {
                        ready.insert(child);
                    }
                }
            }
        }
        (order.len() == self.services.len())
            .then_some(order)
            .ok_or(Error::InvalidInput)
    }

    pub fn start_all<P: Process + Clock>(
        &mut self,
        pal: &mut P,
        broker: &mut CapBroker,
        logs: &mut LogRing,
    ) -> Result<Vec<SupervisorEvent>> {
        let order = self.validate_graph()?;
        self.services
            .values_mut()
            .for_each(|s| s.desired_running = true);
        let mut events = Vec::new();
        self.launch_ready_in_order(pal, broker, logs, &order, &mut events);
        Ok(events)
    }

    pub fn tick<P: Process + Clock>(
        &mut self,
        pal: &mut P,
        broker: &mut CapBroker,
        logs: &mut LogRing,
    ) -> Result<Vec<SupervisorEvent>> {
        let order = self.validate_graph()?;
        let mut events = Vec::new();
        self.reap_all(pal, broker, logs, &mut events)?;
        self.launch_ready_in_order(pal, broker, logs, &order, &mut events);
        Ok(events)
    }

    pub fn stop_service<P: Process + Clock>(
        &mut self,
        pal: &mut P,
        broker: &mut CapBroker,
        logs: &mut LogRing,
        id: ServiceId,
        grace_ns: u64,
    ) -> Result<Vec<SupervisorEvent>> {
        self.services
            .get_mut(&id)
            .ok_or(Error::NotFound)?
            .desired_running = false;
        let mut events = Vec::new();
        self.terminate_one(pal, broker, logs, id, grace_ns, &mut events)?;
        Ok(events)
    }

    pub fn restart_service<P: Process + Clock>(
        &mut self,
        pal: &mut P,
        broker: &mut CapBroker,
        logs: &mut LogRing,
        id: ServiceId,
        grace_ns: u64,
    ) -> Result<Vec<SupervisorEvent>> {
        let mut events = self.stop_service(pal, broker, logs, id, grace_ns)?;
        if let Some(svc) = self.services.get_mut(&id) {
            svc.crash_timestamps.clear();
            svc.consecutive_failures = 0;
            svc.status = ServiceRuntimeStatus::Stopped;
            svc.desired_running = true;
        }
        events.extend(self.tick(pal, broker, logs)?);
        Ok(events)
    }

    pub fn shutdown_all<P: Process + Clock>(
        &mut self,
        pal: &mut P,
        broker: &mut CapBroker,
        logs: &mut LogRing,
        grace_ns: u64,
    ) -> Result<Vec<SupervisorEvent>> {
        let mut order = self
            .validate_graph()
            .unwrap_or_else(|_| self.services.keys().copied().collect());
        order.reverse();
        self.services
            .values_mut()
            .for_each(|s| s.desired_running = false);
        let (mut events, mut first_err) = (Vec::new(), None);
        if let Err(e) = self.reap_all(pal, broker, logs, &mut events) {
            first_err.get_or_insert(e);
        }
        for id in order {
            if let Err(e) = self.terminate_one(pal, broker, logs, id, grace_ns, &mut events) {
                first_err.get_or_insert(e);
            }
        }
        if let Err(e) = self.reap_all(pal, broker, logs, &mut events) {
            first_err.get_or_insert(e);
        }
        first_err.map_or(Ok(events), Err)
    }

    pub fn list_services(&self) -> Vec<ServiceSnapshot> {
        self.services
            .values()
            .map(|s| ServiceSnapshot {
                id: s.spec.id,
                program: s.spec.program.clone(),
                status: s.status,
                restarts: s.starts.saturating_sub(1),
                critical: s.spec.critical,
                deps: s.spec.deps.clone(),
            })
            .collect()
    }

    pub fn running_count(&self) -> usize {
        self.services
            .values()
            .filter(|s| matches!(s.status, ServiceRuntimeStatus::Running { .. }))
            .count()
    }

    pub fn total_count(&self) -> usize {
        self.services.len()
    }

    pub fn status(&self, id: ServiceId) -> Option<ServiceRuntimeStatus> {
        self.services.get(&id).map(|s| s.status)
    }

    fn deps_all_running(&self, id: ServiceId) -> bool {
        self.services.get(&id).is_some_and(|svc| {
            svc.spec.deps.iter().all(|dep| {
                self.services
                    .get(dep)
                    .is_some_and(|d| matches!(d.status, ServiceRuntimeStatus::Running { .. }))
            })
        })
    }

    fn reap_all<P: Process + Clock>(
        &mut self,
        pal: &mut P,
        broker: &mut CapBroker,
        logs: &mut LogRing,
        events: &mut Vec<SupervisorEvent>,
    ) -> Result<()> {
        while let Some((pid, st)) = pal.wait_any()? {
            self.handle_reaped_pid(pal, broker, logs, pid, st, events);
        }
        Ok(())
    }

    fn handle_reaped_pid<P: Clock>(
        &mut self,
        pal: &P,
        broker: &mut CapBroker,
        logs: &mut LogRing,
        pid: Pid,
        status: ExitStatus,
        events: &mut Vec<SupervisorEvent>,
    ) {
        let now = pal.now_monotonic_ns();
        let Some(svc_id) = self.pid_index.remove(&pid) else {
            let m = format!("reaped orphan pid={} {status:?}", pid.0);
            logs.debug(now, "supervisor", &m);
            events.push(SupervisorEvent::OrphanReaped { pid, status });
            return;
        };
        events.push(SupervisorEvent::Exited {
            id: svc_id,
            pid,
            status,
        });
        let Some(svc) = self.services.get_mut(&svc_id) else {
            return;
        };
        if let Some(lease) = svc.active_lease.take() {
            let _ = broker.revoke_lease(pal, lease);
        }
        if !svc.desired_running {
            svc.status = ServiceRuntimeStatus::Stopped;
            logs.info(now, "supervisor", &format!("service {} stopped", svc_id.0));
            return;
        }
        let restart = match svc.spec.restart {
            RestartPolicy::Never => false,
            RestartPolicy::OnFailure => !status.success(),
            RestartPolicy::Always => true,
        };
        if !restart {
            svc.desired_running = false;
            svc.status = if status.success() {
                ServiceRuntimeStatus::Stopped
            } else {
                ServiceRuntimeStatus::Failed { last_exit: status }
            };
            let m = format!("service {} exited {status:?}", svc_id.0);
            logs.info(now, "supervisor", &m);
            return;
        }
        record_crash_and_backoff(svc, now, logs, events);
    }

    fn launch_ready_in_order<P: Process + Clock>(
        &mut self,
        pal: &mut P,
        broker: &mut CapBroker,
        logs: &mut LogRing,
        order: &[ServiceId],
        events: &mut Vec<SupervisorEvent>,
    ) {
        let now = pal.now_monotonic_ns();
        for &id in order {
            if !self.deps_all_running(id) {
                continue;
            }
            let ready = self.services.get(&id).is_some_and(|s| {
                s.desired_running
                    && match s.status {
                        ServiceRuntimeStatus::Stopped => true,
                        ServiceRuntimeStatus::Backoff { next_retry_ns, .. } => now >= next_retry_ns,
                        _ => false,
                    }
            });
            if !ready {
                continue;
            }
            let spec = self.services[&id].spec.clone();
            let mut pspec = ProcessSpec::new(&spec.program);
            pspec.args = spec.args.clone();
            if let Some((u, g)) = spec.uid_gid {
                pspec = pspec.with_ids(u, g);
            }
            let spawn_res = match &spec.sandbox_app {
                Some(app_id) => broker.mint_lease(pal, app_id, None).and_then(|lease| {
                    let opts = spec.uid_gid.map_or_else(LaunchOptions::default, |(u, g)| {
                        LaunchOptions::default().with_ids(u, g)
                    });
                    spawn_sandboxed_with_options(pal, broker, lease, pspec, opts)
                        .map(|pid| (pid, Some(lease)))
                        .inspect_err(|_| {
                            let _ = broker.revoke_lease(pal, lease);
                        })
                }),
                None => pal.spawn(&pspec).map(|pid| (pid, None)),
            };
            let ts = pal.now_monotonic_ns();
            match spawn_res {
                Ok((pid, lease)) => {
                    if let Some(svc) = self.services.get_mut(&id) {
                        svc.starts = svc.starts.saturating_add(1);
                        svc.active_lease = lease;
                        svc.status = ServiceRuntimeStatus::Running { pid };
                    }
                    self.pid_index.insert(pid, id);
                    let m = format!("started {} ({}) pid={}", id.0, spec.program, pid.0);
                    logs.info(ts, "supervisor", &m);
                    events.push(SupervisorEvent::Started { id, pid });
                }
                Err(err) => {
                    let m = format!("spawn {} failed: {err}", id.0);
                    logs.error(ts, "supervisor", &m);
                    if let Some(svc) = self.services.get_mut(&id) {
                        if svc.spec.restart == RestartPolicy::Never {
                            svc.desired_running = false;
                            svc.status = ServiceRuntimeStatus::Failed {
                                last_exit: ExitStatus::Exited(1),
                            };
                        } else {
                            record_crash_and_backoff(svc, ts, logs, events);
                        }
                    }
                }
            }
        }
    }

    fn wait_pid_reaped<P: Process + Clock>(
        &mut self,
        pal: &mut P,
        broker: &mut CapBroker,
        logs: &mut LogRing,
        pid: Pid,
        timeout_ns: u64,
        events: &mut Vec<SupervisorEvent>,
    ) -> Result<bool> {
        let deadline = pal.now_monotonic_ns().saturating_add(timeout_ns);
        loop {
            self.reap_all(pal, broker, logs, events)?;
            if !self.pid_index.contains_key(&pid) {
                return Ok(true);
            }
            let now = pal.now_monotonic_ns();
            if now >= deadline {
                return Ok(false);
            }
            pal.sleep_ns(SHUTDOWN_POLL_STEP_NS.min(deadline.saturating_sub(now)));
        }
    }

    fn terminate_one<P: Process + Clock>(
        &mut self,
        pal: &mut P,
        broker: &mut CapBroker,
        logs: &mut LogRing,
        id: ServiceId,
        grace_ns: u64,
        events: &mut Vec<SupervisorEvent>,
    ) -> Result<()> {
        let Some(pid) = self.services.get(&id).and_then(|s| s.status.pid()) else {
            if let Some(svc) = self.services.get_mut(&id) {
                svc.status = ServiceRuntimeStatus::Stopped;
                if let Some(lease) = svc.active_lease.take() {
                    let _ = broker.revoke_lease(pal, lease);
                }
            }
            return Ok(());
        };
        signal_or_gone(pal, pid, Signal::Term)?;
        if self.wait_pid_reaped(pal, broker, logs, pid, grace_ns, events)? {
            events.push(SupervisorEvent::Stopped { id, pid });
            return Ok(());
        }
        signal_or_gone(pal, pid, Signal::Kill)?;
        let kill_timeout = grace_ns.clamp(KILL_REAP_MIN_NS, KILL_REAP_MAX_NS);
        if self.wait_pid_reaped(pal, broker, logs, pid, kill_timeout, events)? {
            let m = format!("force-killed {} pid={}", id.0, pid.0);
            logs.warn(pal.now_monotonic_ns(), "supervisor", &m);
            events.push(SupervisorEvent::Killed { id, pid });
            return Ok(());
        }
        let m = format!("{} pid={} survived SIGKILL", id.0, pid.0);
        logs.error(pal.now_monotonic_ns(), "supervisor", &m);
        Err(Error::TimedOut)
    }
}

fn signal_or_gone<P: Process>(pal: &mut P, pid: Pid, sig: Signal) -> Result<()> {
    match pal.signal(pid, sig) {
        Ok(()) | Err(Error::NotFound) => Ok(()),
        Err(e) => Err(e),
    }
}

fn record_crash_and_backoff(
    svc: &mut ManagedService,
    now: u64,
    logs: &mut LogRing,
    events: &mut Vec<SupervisorEvent>,
) {
    let window = svc.spec.crash_window_ns;
    while svc
        .crash_timestamps
        .front()
        .is_some_and(|&t| now.saturating_sub(t) > window)
    {
        svc.crash_timestamps.pop_front();
    }
    svc.crash_timestamps.push_back(now);
    let crashes = u32::try_from(svc.crash_timestamps.len()).unwrap_or(u32::MAX);
    if crashes >= svc.spec.max_crashes_in_window {
        svc.status = ServiceRuntimeStatus::CrashLoop {
            crashes_in_window: crashes,
        };
        let m = format!("service {} crash-loop ({crashes})", svc.spec.id.0);
        logs.error(now, "supervisor", &m);
        events.push(SupervisorEvent::CrashLoopEntered {
            id: svc.spec.id,
            crashes_in_window: crashes,
        });
        return;
    }
    svc.consecutive_failures = svc.consecutive_failures.saturating_add(1);
    let shift = svc.consecutive_failures.saturating_sub(1).min(62);
    let delay = svc
        .spec
        .backoff_initial_ns
        .saturating_mul(1u64 << shift)
        .min(svc.spec.backoff_max_ns);
    let next_retry_ns = now.saturating_add(delay);
    svc.status = ServiceRuntimeStatus::Backoff {
        next_retry_ns,
        consecutive_failures: svc.consecutive_failures,
    };
    let m = format!(
        "service {} backoff {}ms (#{})",
        svc.spec.id.0,
        delay / 1_000_000,
        svc.consecutive_failures
    );
    logs.warn(now, "supervisor", &m);
    events.push(SupervisorEvent::BackoffScheduled {
        id: svc.spec.id,
        next_retry_ns,
        consecutive_failures: svc.consecutive_failures,
    });
}

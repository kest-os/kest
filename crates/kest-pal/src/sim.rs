//! Deterministic, seeded, fault-injecting in-process PAL simulator (`SimPal`).
//!
//! Uses only ordered collections (`BTreeMap`, `BTreeSet`, `VecDeque`) and a deterministic
//! `SplitMix64` PRNG so identical seeds and workloads always yield identical execution traces
//! and `trace_digest()`.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};

use kest_proto::{CapabilityKind, Error, FRAME_HEADER_LEN, MAX_PAYLOAD_LEN, Result, crc32};

static NEXT_SIM_INSTANCE: AtomicU64 = AtomicU64::new(1);

use crate::traits::{AsyncIO, Clock, Display, Input, Ipc, Net, Power, Process, Sandbox, Storage};
use crate::types::{
    BatteryState, BatteryStatus, ChannelId, DisplayMode, DisplayOutput, ExitStatus, InputEvent,
    IoEvent, IoInterest, IoSource, IoToken, MountEntry, MountFlags, NetInterface, Pid, PowerAction,
    ProcessSpec, SandboxPolicy, Signal, is_internal_tmp_name, normalize_dir_path,
    normalize_storage_path,
};

/// Maximum queued inbound frames per simulated IPC channel endpoint.
pub const MAX_CHANNEL_QUEUE: usize = 64;

const MAX_IPC_FRAME_LEN: usize = FRAME_HEADER_LEN + MAX_PAYLOAD_LEN;

/// Deterministic 64-bit `SplitMix64` PRNG (zero external dependencies).
#[derive(Clone, Debug)]
pub struct SimRng {
    state: u64,
}

impl SimRng {
    pub const fn new(seed: u64) -> Self {
        Self { state: seed }
    }
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    pub fn range_u64(&mut self, upper: u64) -> u64 {
        if upper == 0 {
            0
        } else {
            self.next_u64() % upper
        }
    }
    pub fn chance_bps(&mut self, bps: u16) -> bool {
        bps >= 10_000 || (bps > 0 && self.range_u64(10_000) < u64::from(bps))
    }
}

/// Probabilistic fault injection configuration (rates in basis points, `0..=10_000`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FaultConfig {
    pub power_cut_before_sync_bps: u16,
    pub io_error_on_write_bps: u16,
    pub fsync_error_bps: u16,
    pub process_crash_bps: u16,
    pub ipc_drop_bps: u16,
}

/// Scheduled or immediate fault injected into [`SimPal`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SimFault {
    PowerCutBeforeSync,
    IoErrorOnWrite,
    FsyncError,
    ProcessCrash(Option<Pid>),
    IpcDrop,
    DisplayHotplug {
        output: DisplayOutput,
        connected: bool,
    },
    InputInject(InputEvent),
    NetLinkFlap {
        interface: String,
        up: bool,
    },
}

/// Single deterministic event recorded in [`SimPal`]'s execution trace.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TraceEntry {
    pub seq: u64,
    pub monotonic_ns: u64,
    pub tag: &'static str,
    pub detail: String,
}

#[derive(Clone, Debug)]
struct DirtyWrite {
    data: Vec<u8>,
    in_place_over_durable: bool,
}

#[derive(Clone, Debug)]
struct SimProcess {
    program: String,
    exit_status: Option<ExitStatus>,
    ipc_channel: Option<ChannelId>,
}

#[derive(Clone, Debug)]
struct SimChannelEndpoint {
    peer: ChannelId,
    endpoint: String,
    inbox: VecDeque<Vec<u8>>,
    handed_to_child: bool,
}

#[derive(Clone, Copy, Debug)]
struct IoRegistration {
    source: IoSource,
    interest: IoInterest,
}

fn path_under_prefix(path: &str, prefix: &str) -> bool {
    prefix == "/"
        || path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

#[derive(Clone, Debug, Default)]
struct ScheduledFaults {
    power_cut: u32,
    io_write: u32,
    fsync: u32,
    proc_crash: u32,
    ipc_drop: u32,
}

/// Deterministic, fault-injecting in-process simulator implementing all 10 PAL traits.
pub struct SimPal {
    instance_id: u64,
    seed: u64,
    rng: SimRng,
    fault_config: FaultConfig,
    sched: ScheduledFaults,
    fault_count: u64,
    boot_generation: u64,
    monotonic_ns: u64,
    wall_ns: u64,
    sandbox: Option<SandboxPolicy>,
    durable_files: BTreeMap<String, Vec<u8>>,
    durable_dirs: BTreeSet<String>,
    dirty_files: BTreeMap<String, DirtyWrite>,
    mounts: BTreeMap<String, MountEntry>,
    next_pid: u32,
    processes: BTreeMap<Pid, SimProcess>,
    io_registry: BTreeMap<IoToken, IoRegistration>,
    next_channel_id: u64,
    channels: BTreeMap<ChannelId, SimChannelEndpoint>,
    outputs: BTreeMap<u32, DisplayOutput>,
    input_queue: VecDeque<InputEvent>,
    battery: BatteryStatus,
    last_power_action: Option<PowerAction>,
    net_interfaces: BTreeMap<String, NetInterface>,
    trace: RefCell<Vec<TraceEntry>>,
}

impl SimPal {
    /// Construct a fresh deterministic simulator from `seed`.
    pub fn new(seed: u64) -> Self {
        Self {
            instance_id: NEXT_SIM_INSTANCE.fetch_add(1, Ordering::Relaxed),
            seed,
            rng: SimRng::new(seed),
            fault_config: FaultConfig::default(),
            sched: ScheduledFaults::default(),
            fault_count: 0,
            boot_generation: 1,
            monotonic_ns: 1_000_000_000,
            wall_ns: 1_700_000_000_000_000_000,
            sandbox: None,
            durable_files: BTreeMap::new(),
            durable_dirs: BTreeSet::from([String::from("/")]),
            dirty_files: BTreeMap::new(),
            mounts: BTreeMap::new(),
            next_pid: 100,
            processes: BTreeMap::new(),
            io_registry: BTreeMap::new(),
            next_channel_id: 1,
            channels: BTreeMap::new(),
            outputs: Self::default_outputs(),
            input_queue: VecDeque::new(),
            battery: BatteryStatus {
                percent: 85,
                state: BatteryState::Discharging,
                power_mw: 12_000,
            },
            last_power_action: None,
            net_interfaces: Self::default_net_interfaces(),
            trace: RefCell::new(Vec::new()),
        }
    }

    fn default_outputs() -> BTreeMap<u32, DisplayOutput> {
        let mode = DisplayMode {
            width: 1920,
            height: 1080,
            refresh_mhz: 60_000,
        };
        let out = DisplayOutput {
            id: 1,
            name: String::from("eDP-1"),
            connected: true,
            current_mode: mode,
            scale_percent: 100,
        };
        BTreeMap::from([(1, out)])
    }

    fn default_net_interfaces() -> BTreeMap<String, NetInterface> {
        let mk = |n: &str, up: bool| {
            (
                n.to_owned(),
                NetInterface {
                    name: n.to_owned(),
                    up,
                    link_detected: up,
                    mtu: 1500,
                },
            )
        };
        BTreeMap::from([mk("eth0", true), mk("wlan0", false)])
    }

    pub const fn seed(&self) -> u64 {
        self.seed
    }
    pub fn rng_mut(&mut self) -> &mut SimRng {
        &mut self.rng
    }
    pub fn set_fault_config(&mut self, c: FaultConfig) {
        self.fault_config = c;
        let d = format!(
            "power_cut={} io_err={} fsync_err={} proc_crash={} ipc_drop={}",
            c.power_cut_before_sync_bps,
            c.io_error_on_write_bps,
            c.fsync_error_bps,
            c.process_crash_bps,
            c.ipc_drop_bps
        );
        self.record("fault.config", d);
    }
    pub const fn fault_count(&self) -> u64 {
        self.fault_count
    }
    pub const fn boot_generation(&self) -> u64 {
        self.boot_generation
    }
    pub const fn last_power_action(&self) -> Option<PowerAction> {
        self.last_power_action
    }

    /// Create an IPC channel pair bound to a named logical endpoint for scoped capability checks.
    pub fn create_named_channel(&mut self, endpoint: &str) -> Result<(ChannelId, ChannelId)> {
        self.enforce_sandbox(CapabilityKind::IpcConnect, endpoint, false)?;
        let (a, b) = (
            ChannelId(self.next_channel_id),
            ChannelId(self.next_channel_id + 1),
        );
        self.next_channel_id += 2;
        let mk = |peer| SimChannelEndpoint {
            peer,
            endpoint: endpoint.to_owned(),
            inbox: VecDeque::new(),
            handed_to_child: false,
        };
        self.channels.insert(a, mk(b));
        self.channels.insert(b, mk(a));
        self.record("ipc.create", format!("ep={endpoint} a={} b={}", a.0, b.0));
        Ok((a, b))
    }

    /// Inject a deterministic immediate or operation-triggered fault.
    pub fn inject_fault(&mut self, fault: SimFault) -> Result<()> {
        match fault {
            SimFault::PowerCutBeforeSync
            | SimFault::IoErrorOnWrite
            | SimFault::FsyncError
            | SimFault::ProcessCrash(None)
            | SimFault::IpcDrop => {
                let (slot, label) = match fault {
                    SimFault::PowerCutBeforeSync => {
                        (&mut self.sched.power_cut, "power_cut_before_sync")
                    }
                    SimFault::IoErrorOnWrite => (&mut self.sched.io_write, "io_error_on_write"),
                    SimFault::FsyncError => (&mut self.sched.fsync, "fsync_error"),
                    SimFault::ProcessCrash(None) => (&mut self.sched.proc_crash, "process_crash"),
                    _ => (&mut self.sched.ipc_drop, "ipc_drop"),
                };
                *slot += 1;
                self.record("fault.schedule", label.to_owned());
            }
            SimFault::ProcessCrash(Some(pid)) => {
                match self.terminate_process(pid, ExitStatus::Signaled(11), false) {
                    None => {
                        return self.fail(
                            "fault.err",
                            format!("proc_crash pid={} NotFound", pid.0),
                            Error::NotFound,
                        );
                    }
                    Some(true) => {
                        self.fault_count += 1;
                        self.record("fault.proc_crash", format!("pid={}", pid.0));
                    }
                    Some(false) => {}
                }
            }
            SimFault::DisplayHotplug {
                mut output,
                connected,
            } => {
                output.connected = connected;
                let (id, name) = (output.id, output.name.clone());
                self.outputs.insert(id, output);
                self.fault_count += 1;
                self.record(
                    "fault.display_hotplug",
                    format!("id={id} name={name} connected={connected}"),
                );
            }
            SimFault::InputInject(ev) => {
                self.input_queue.push_back(ev);
                self.fault_count += 1;
                self.record("fault.input_inject", format!("{ev:?}"));
            }
            SimFault::NetLinkFlap { interface, up } => {
                let entry = self
                    .net_interfaces
                    .entry(interface.clone())
                    .or_insert_with(|| NetInterface {
                        name: interface.clone(),
                        up: false,
                        link_detected: up,
                        mtu: 1500,
                    });
                entry.link_detected = up;
                self.fault_count += 1;
                self.record("fault.net_flap", format!("iface={interface} link={up}"));
            }
        }
        Ok(())
    }

    fn apply_partial_disk_outcome(
        &mut self,
        path: &str,
        data: Vec<u8>,
        zero_label: &'static str,
    ) -> &'static str {
        match self.rng.range_u64(4) {
            0 => zero_label,
            1 => {
                self.durable_files.insert(path.to_owned(), Vec::new());
                "empty"
            }
            2 => {
                let cut = self.torn_cut_len(data.len());
                self.durable_files
                    .insert(path.to_owned(), data[..cut].to_vec());
                "torn"
            }
            _ => {
                self.durable_files.insert(path.to_owned(), data);
                "new"
            }
        }
    }

    fn resolve_dirty_entry_on_disk(&mut self, path: &str, entry: DirtyWrite) -> &'static str {
        if entry.in_place_over_durable {
            self.apply_partial_disk_outcome(path, entry.data, "old")
        } else {
            "lost"
        }
    }

    fn torn_cut_len(&mut self, len: usize) -> usize {
        if len > 1 {
            1 + (self.rng.range_u64((len - 1) as u64) as usize)
        } else {
            0
        }
    }

    /// Simulate an abrupt power cut and cold reboot.
    pub fn power_cut(&mut self) {
        let dirty = std::mem::take(&mut self.dirty_files);
        let mut outcomes = Vec::new();
        for (path, entry) in dirty {
            let kind = self.resolve_dirty_entry_on_disk(&path, entry);
            outcomes.push(format!("{path}:{kind}"));
        }

        // Volatile tmpfs/ramfs mounts lose all files on power loss.
        let volatile_mounts: Vec<String> = self
            .mounts
            .iter()
            .filter(|(_, m)| m.fstype == "tmpfs" || m.fstype == "ramfs")
            .map(|(t, _)| t.clone())
            .collect();
        if !volatile_mounts.is_empty() {
            self.durable_files
                .retain(|p, _| !volatile_mounts.iter().any(|t| path_under_prefix(p, t)));
        }

        self.monotonic_ns = 0;
        self.wall_ns = self.wall_ns.saturating_add(1_000_000);
        self.sandbox = None;
        self.mounts.clear();
        self.io_registry.clear();
        self.channels.clear();
        self.next_channel_id = 1;
        self.processes.clear();
        self.next_pid = 100;
        self.input_queue.clear();
        self.outputs = Self::default_outputs();
        self.net_interfaces = Self::default_net_interfaces();
        self.sched = ScheduledFaults::default();
        self.boot_generation += 1;

        self.record(
            "sim.power_cut",
            format!(
                "boot={} outcomes=[{}]",
                self.boot_generation,
                outcomes.join(",")
            ),
        );
    }

    fn terminate_process(&mut self, pid: Pid, status: ExitStatus, overwrite: bool) -> Option<bool> {
        let entry = self.processes.get_mut(&pid)?;
        let changed = overwrite || entry.exit_status.is_none();
        if changed {
            entry.exit_status = Some(status);
            if let Some(ch) = entry.ipc_channel.take() {
                self.channels.remove(&ch);
            }
        }
        Some(changed)
    }

    pub fn complete_process(&mut self, pid: Pid, status: ExitStatus) -> Result<()> {
        if self.terminate_process(pid, status, true).is_none() {
            return self.fail_code("proc.exit.err", &format!("pid={}", pid.0), Error::NotFound);
        }
        self.record("proc.exit", format!("pid={} status={status:?}", pid.0));
        Ok(())
    }

    pub fn durable_files(&self) -> &BTreeMap<String, Vec<u8>> {
        &self.durable_files
    }

    pub fn mounts(&self) -> &BTreeMap<String, MountEntry> {
        &self.mounts
    }

    pub fn trace(&self) -> Vec<TraceEntry> {
        self.trace.borrow().clone()
    }

    pub fn trace_len(&self) -> usize {
        self.trace.borrow().len()
    }

    /// Compute a deterministic 64-bit FNV-1a digest over execution trace events and durable state.
    pub fn trace_digest(&self) -> u64 {
        let mut h: u64 = 0xCBF2_9CE4_8422_2325;
        fn mix(h: &mut u64, bytes: &[u8]) {
            for &b in bytes {
                *h = (*h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01B3);
            }
        }
        fn tagged(h: &mut u64, b: &[u8], sep: u8) {
            mix(h, b);
            mix(h, &[sep]);
        }
        mix(&mut h, &self.fault_count.to_le_bytes());
        mix(&mut h, &self.boot_generation.to_le_bytes());
        for e in self.trace.borrow().iter() {
            mix(&mut h, &e.seq.to_le_bytes());
            mix(&mut h, &e.monotonic_ns.to_le_bytes());
            tagged(&mut h, e.tag.as_bytes(), 0xFF);
            tagged(&mut h, e.detail.as_bytes(), 0xFE);
        }
        for dir in &self.durable_dirs {
            tagged(&mut h, dir.as_bytes(), 0xFC);
        }
        for (path, data) in &self.durable_files {
            tagged(&mut h, path.as_bytes(), 0xFD);
            mix(&mut h, &(data.len() as u64).to_le_bytes());
            mix(&mut h, data);
        }
        for (t, m) in &self.mounts {
            tagged(&mut h, t.as_bytes(), 0xFB);
            tagged(&mut h, m.source.as_bytes(), 0xFA);
            tagged(&mut h, m.fstype.as_bytes(), 0xF9);
            mix(&mut h, &m.flags.bits().to_le_bytes());
            tagged(&mut h, m.data.as_bytes(), 0xF8);
        }
        h
    }

    fn record(&self, tag: &'static str, detail: String) {
        let mut trace = self.trace.borrow_mut();
        let seq = trace.len() as u64;
        trace.push(TraceEntry {
            seq,
            monotonic_ns: self.monotonic_ns,
            tag,
            detail,
        });
    }

    fn fail<T>(&self, tag: &'static str, detail: String, err: Error) -> Result<T> {
        self.record(tag, detail);
        Err(err)
    }

    fn fail_code<T>(&self, tag: &'static str, subj: &str, err: Error) -> Result<T> {
        self.fail(tag, format!("{subj} err={err:?}"), err)
    }

    fn norm_path(&self, path: &str, allow_root: bool, err_tag: &'static str) -> Result<String> {
        let res = if allow_root {
            normalize_dir_path(path)
        } else {
            normalize_storage_path(path)
        };
        res.inspect_err(|e| self.record(err_tag, format!("{path} err={e:?}")))
    }

    fn apply_atomic_cut(
        &mut self,
        norm: &str,
        tag: &'static str,
        pre: &str,
        post: &str,
        data: Option<&[u8]>,
        power_cut: bool,
    ) -> Result<()> {
        if self.cut_coin(tag, norm, pre, post) {
            self.dirty_files.remove(norm);
            match data {
                Some(b) => {
                    self.durable_files.insert(norm.to_owned(), b.to_vec());
                }
                None => {
                    self.durable_files.remove(norm);
                }
            }
        }
        if power_cut {
            self.power_cut();
            Err(Error::PowerCut)
        } else {
            Err(Error::Io)
        }
    }

    fn cut_coin(&mut self, tag: &'static str, norm: &str, pre: &str, post: &str) -> bool {
        let after = (self.rng.next_u64() & 1) == 1;
        self.record(
            tag,
            format!("{norm} cut={}", if after { post } else { pre }),
        );
        after
    }

    fn enforce_sandbox(&self, kind: CapabilityKind, scope: &str, mutating: bool) -> Result<()> {
        if let Some(policy) = &self.sandbox
            && !policy.allows_access(kind, scope, mutating)
        {
            return self.fail(
                "sandbox.deny",
                format!("{kind:?} mut={mutating} {scope}"),
                Error::PermissionDenied,
            );
        }
        Ok(())
    }

    fn file_exists_now(&self, norm: &str) -> bool {
        self.dirty_files.contains_key(norm) || self.durable_files.contains_key(norm)
    }

    fn is_under_read_only_mount(&self, norm: &str) -> bool {
        let mut best: Option<(&str, MountFlags)> = None;
        for (target, entry) in &self.mounts {
            if path_under_prefix(norm, target)
                && best.is_none_or(|(prev, _)| target.len() >= prev.len())
            {
                best = Some((target.as_str(), entry.flags));
            }
        }
        best.is_some_and(|(_, flags)| flags.contains(MountFlags::READ_ONLY))
    }

    fn check_ancestors(&self, norm: &str, err_tag: &'static str) -> Result<()> {
        self.check_ancestors_not_files(norm)
            .inspect_err(|e| self.record(err_tag, format!("{norm} err={e:?}")))
    }

    fn check_writable(&self, norm: &str, err_tag: &'static str) -> Result<()> {
        self.enforce_sandbox(CapabilityKind::WritePath, norm, true)?;
        if self.is_under_read_only_mount(norm) {
            return self.fail(
                err_tag,
                format!("{norm} err=ReadOnlyMount"),
                Error::PermissionDenied,
            );
        }
        if self.durable_dirs.contains(norm) {
            return self.fail_code(err_tag, norm, Error::InvalidInput);
        }
        Ok(())
    }

    fn hit(&mut self, slot: fn(&mut ScheduledFaults) -> &mut u32, bps: u16) -> bool {
        let s = slot(&mut self.sched);
        if *s > 0 {
            *s -= 1;
            self.fault_count += 1;
            return true;
        }
        if self.rng.chance_bps(bps) {
            self.fault_count += 1;
            return true;
        }
        false
    }

    fn walk_ancestors(norm: &str, mut f: impl FnMut(&str) -> Result<()>) -> Result<()> {
        if norm == "/" {
            return Ok(());
        }
        let segs: Vec<&str> = norm.trim_start_matches('/').split('/').collect();
        let mut acc = String::new();
        for seg in segs.iter().take(segs.len().saturating_sub(1)) {
            acc.push('/');
            acc.push_str(seg);
            f(&acc)?;
        }
        Ok(())
    }

    fn check_ancestors_not_files(&self, norm: &str) -> Result<()> {
        Self::walk_ancestors(norm, |acc| {
            if self.file_exists_now(acc) {
                Err(Error::InvalidInput)
            } else {
                Ok(())
            }
        })
    }

    fn ensure_ancestors_dirs(&mut self, norm_file: &str) -> Result<()> {
        self.check_ancestors_not_files(norm_file)?;
        Self::walk_ancestors(norm_file, |acc| {
            self.durable_dirs.insert(acc.to_owned());
            Ok(())
        })
    }

    fn evaluate_io_ready(&self, out: &mut Vec<IoEvent>) -> usize {
        let mut count = 0;
        for (&token, reg) in &self.io_registry {
            let ev = match reg.source {
                IoSource::Ipc(ch) => {
                    match self.channels.get(&ch).filter(|ep| !ep.handed_to_child) {
                        None => Some(IoEvent::hangup(token, false)),
                        Some(ep) => {
                            let peer_alive = self.channels.contains_key(&ep.peer);
                            let has_msg = !ep.inbox.is_empty();
                            let peer_space = self
                                .channels
                                .get(&ep.peer)
                                .is_some_and(|p| p.inbox.len() < MAX_CHANNEL_QUEUE);
                            let r = (has_msg || !peer_alive) && reg.interest.readable;
                            let w = peer_alive && peer_space && reg.interest.writable;
                            let hup = !peer_alive;
                            (r || w || hup).then_some(IoEvent::new(token, r, w, hup))
                        }
                    }
                }
                IoSource::Process(pid) => self
                    .processes
                    .get(&pid)
                    .is_none_or(|p| p.exit_status.is_some())
                    .then_some(IoEvent::hangup(token, reg.interest.readable)),
                IoSource::Input => (!self.input_queue.is_empty() && reg.interest.readable)
                    .then_some(IoEvent::new(token, true, false, false)),
                IoSource::Timer(dl) => (self.monotonic_ns >= dl && reg.interest.readable)
                    .then_some(IoEvent::new(token, true, false, false)),
            };
            if let Some(event) = ev {
                out.push(event);
                count += 1;
            }
        }
        count
    }

    fn next_timer_wait_ns(&self) -> Option<u64> {
        self.io_registry
            .values()
            .filter_map(|reg| match reg.source {
                IoSource::Timer(dl) if reg.interest.readable => {
                    Some(dl.saturating_sub(self.monotonic_ns))
                }
                _ => None,
            })
            .min()
    }
}

impl Clock for SimPal {
    fn now_monotonic_ns(&self) -> u64 {
        self.monotonic_ns
    }

    fn now_wall_ns(&self) -> u64 {
        self.wall_ns
    }

    fn sleep_ns(&mut self, duration_ns: u64) {
        self.monotonic_ns = self.monotonic_ns.saturating_add(duration_ns);
        self.wall_ns = self.wall_ns.saturating_add(duration_ns);
        self.record("clock.sleep", format!("dt_ns={duration_ns}"));
    }
}

impl Process for SimPal {
    fn spawn(&mut self, spec: &ProcessSpec) -> Result<Pid> {
        if spec.program.is_empty() {
            return self.fail_code("proc.spawn.err", "", Error::InvalidInput);
        }
        self.enforce_sandbox(CapabilityKind::ProcessSpawn, &spec.program, true)?;
        if let Some(child_policy) = &spec.sandbox {
            if let Err(err) = child_policy.validate() {
                return self.fail_code("proc.spawn.err", "sandbox_invalid", err);
            }
            if let Some(active) = &self.sandbox
                && !child_policy.is_subset_of(active)
            {
                return self.fail(
                    "proc.spawn.err",
                    format!("prog={} err=SandboxWidenDenied", spec.program),
                    Error::PermissionDenied,
                );
            }
        }
        if let Some(ch) = spec.ipc_channel
            && self.channels.get(&ch).is_none_or(|ep| ep.handed_to_child)
        {
            return self.fail_code(
                "proc.spawn.err",
                &format!("prog={} ch={}", spec.program, ch.0),
                Error::NotFound,
            );
        }

        let pid = Pid(self.next_pid);
        self.next_pid += 1;
        let crashed = self.hit(|s| &mut s.proc_crash, self.fault_config.process_crash_bps);
        if let Some(ch) = spec.ipc_channel {
            if crashed {
                self.channels.remove(&ch);
            } else if let Some(ep) = self.channels.get_mut(&ch) {
                ep.handed_to_child = true;
            }
        }
        self.processes.insert(
            pid,
            SimProcess {
                program: spec.program.clone(),
                exit_status: crashed.then_some(ExitStatus::Signaled(11)),
                ipc_channel: (!crashed).then_some(spec.ipc_channel).flatten(),
            },
        );
        let detail = format!(
            "pid={} prog={} args={:?} env={:?} cwd={:?} clear_env={} sandbox={:?} ipc={:?}",
            pid.0,
            spec.program,
            spec.args,
            spec.env,
            spec.cwd,
            spec.clear_env,
            spec.sandbox,
            spec.ipc_channel
        );
        self.record(
            if crashed {
                "fault.proc_crash"
            } else {
                "proc.spawn"
            },
            detail,
        );
        Ok(pid)
    }

    fn try_wait(&mut self, pid: Pid) -> Result<Option<ExitStatus>> {
        let Some(entry) = self.processes.get(&pid) else {
            return self.fail_code("proc.wait.err", &format!("pid={}", pid.0), Error::NotFound);
        };
        let status = entry.exit_status;
        if let Some(st) = status {
            let prog = entry.program.clone();
            self.processes.remove(&pid);
            self.record(
                "proc.reap",
                format!("pid={} prog={prog} status={st:?}", pid.0),
            );
        } else {
            self.record("proc.wait.none", format!("pid={}", pid.0));
        }
        Ok(status)
    }

    fn wait_any(&mut self) -> Result<Option<(Pid, ExitStatus)>> {
        match self
            .processes
            .iter()
            .find_map(|(&pid, p)| p.exit_status.map(|_| pid))
        {
            Some(pid) => Ok(self.try_wait(pid)?.map(|st| (pid, st))),
            None => {
                self.record("proc.wait_any.none", String::new());
                Ok(None)
            }
        }
    }

    fn signal(&mut self, pid: Pid, sig: Signal) -> Result<()> {
        let st = ExitStatus::Signaled(sig.as_num());
        if self.terminate_process(pid, st, false).is_none() {
            return self.fail_code(
                "proc.signal.err",
                &format!("pid={} sig={sig:?}", pid.0),
                Error::NotFound,
            );
        }
        self.record("proc.signal", format!("pid={} sig={sig:?}", pid.0));
        Ok(())
    }
}

impl Sandbox for SimPal {
    fn apply_sandbox(&mut self, policy: &SandboxPolicy) -> Result<()> {
        if let Err(err) = policy.validate() {
            return self.fail_code("sandbox.apply.err", "", err);
        }
        if let Some(current) = &self.sandbox
            && !policy.is_subset_of(current)
        {
            return self.fail(
                "sandbox.widen_denied",
                format!("policy={policy:?}"),
                Error::PermissionDenied,
            );
        }
        self.sandbox = Some(policy.clone());
        self.record("sandbox.apply", format!("policy={policy:?}"));
        Ok(())
    }

    fn check_capability(&self, kind: CapabilityKind, scope: &str) -> Result<()> {
        self.enforce_sandbox(kind, scope, kind == CapabilityKind::WritePath)?;
        self.record("sandbox.allow", format!("{kind:?} {scope}"));
        Ok(())
    }

    fn active_policy(&self) -> Option<&SandboxPolicy> {
        self.sandbox.as_ref()
    }
}

impl AsyncIO for SimPal {
    fn register_io(
        &mut self,
        token: IoToken,
        source: IoSource,
        interest: IoInterest,
    ) -> Result<()> {
        if self.io_registry.contains_key(&token)
            || (matches!(source, IoSource::Ipc(_))
                && self.io_registry.values().any(|r| r.source == source))
        {
            return self.fail_code(
                "io.register.err",
                &format!("token={}", token.0),
                Error::AlreadyExists,
            );
        }
        self.io_registry
            .insert(token, IoRegistration { source, interest });
        self.record(
            "io.register",
            format!("token={} src={source:?} int={interest:?}", token.0),
        );
        Ok(())
    }

    fn deregister_io(&mut self, token: IoToken) -> Result<()> {
        if self.io_registry.remove(&token).is_none() {
            return self.fail_code(
                "io.deregister.err",
                &format!("token={}", token.0),
                Error::NotFound,
            );
        }
        self.record("io.deregister", format!("token={}", token.0));
        Ok(())
    }

    fn poll_io(&mut self, timeout_ns: u64, out: &mut Vec<IoEvent>) -> Result<usize> {
        let immediate = self.evaluate_io_ready(out);
        if immediate > 0 {
            self.record("io.poll", format!("count={immediate} dt=0"));
            return Ok(immediate);
        }
        let dt = if timeout_ns > 0 {
            self.next_timer_wait_ns()
                .map_or(timeout_ns, |t| timeout_ns.min(t))
        } else {
            0
        };
        if dt > 0 {
            self.monotonic_ns = self.monotonic_ns.saturating_add(dt);
            self.wall_ns = self.wall_ns.saturating_add(dt);
        }
        let count = self.evaluate_io_ready(out);
        self.record("io.poll", format!("count={count} dt={dt}"));
        Ok(count)
    }
}

impl Ipc for SimPal {
    fn create_channel(&mut self) -> Result<(ChannelId, ChannelId)> {
        self.create_named_channel("default")
    }

    fn send(&mut self, channel: ChannelId, payload: &[u8]) -> Result<()> {
        if payload.len() > MAX_IPC_FRAME_LEN {
            return self.fail_code(
                "ipc.send.err",
                &format!("ch={}", channel.0),
                Error::InvalidInput,
            );
        }
        let Some((peer, endpoint)) = self
            .channels
            .get(&channel)
            .filter(|ep| !ep.handed_to_child)
            .map(|ep| (ep.peer, ep.endpoint.clone()))
        else {
            return self.fail_code(
                "ipc.send.err",
                &format!("ch={}", channel.0),
                Error::NotFound,
            );
        };
        self.enforce_sandbox(CapabilityKind::IpcConnect, &endpoint, true)?;
        if !self.channels.contains_key(&peer) {
            return self.fail_code(
                "ipc.send.err",
                &format!("ch={}", channel.0),
                Error::BrokenPipe,
            );
        }
        if self.hit(|s| &mut s.ipc_drop, self.fault_config.ipc_drop_bps) {
            return self.fail(
                "fault.ipc_drop",
                format!("ch={} crc={:08x}", channel.0, crc32(payload)),
                Error::Io,
            );
        }
        let peer_ep = self.channels.get_mut(&peer).ok_or(Error::BrokenPipe)?;
        if peer_ep.inbox.len() >= MAX_CHANNEL_QUEUE {
            return self.fail_code(
                "ipc.send.err",
                &format!("ch={}", channel.0),
                Error::WouldBlock,
            );
        }
        peer_ep.inbox.push_back(payload.to_vec());
        self.record(
            "ipc.send",
            format!(
                "ch={} len={} crc={:08x}",
                channel.0,
                payload.len(),
                crc32(payload)
            ),
        );
        Ok(())
    }

    fn recv(&mut self, channel: ChannelId, buf: &mut [u8]) -> Result<usize> {
        let ch = format!("ch={}", channel.0);
        let Some((peer, endpoint)) = self
            .channels
            .get(&channel)
            .filter(|ep| !ep.handed_to_child)
            .map(|ep| (ep.peer, ep.endpoint.clone()))
        else {
            return self.fail_code("ipc.recv.err", &ch, Error::NotFound);
        };
        self.enforce_sandbox(CapabilityKind::IpcConnect, &endpoint, false)?;
        let peer_alive = self.channels.contains_key(&peer);
        let ep = self.channels.get_mut(&channel).ok_or(Error::NotFound)?;
        let Some(msg) = ep.inbox.front() else {
            let err = if peer_alive {
                Error::WouldBlock
            } else {
                Error::BrokenPipe
            };
            return self.fail_code("ipc.recv.err", &ch, err);
        };
        if buf.len() < msg.len() {
            return self.fail_code("ipc.recv.err", &ch, Error::InvalidInput);
        }
        let msg = ep.inbox.pop_front().ok_or(Error::WouldBlock)?;
        buf[..msg.len()].copy_from_slice(&msg);
        self.record(
            "ipc.recv",
            format!("{ch} len={} crc={:08x}", msg.len(), crc32(&msg)),
        );
        Ok(msg.len())
    }

    fn close_channel(&mut self, channel: ChannelId) -> Result<()> {
        if self
            .channels
            .get(&channel)
            .is_none_or(|ep| ep.handed_to_child)
        {
            return self.fail_code(
                "ipc.close.err",
                &format!("ch={}", channel.0),
                Error::NotFound,
            );
        }
        self.channels.remove(&channel);
        self.record("ipc.close", format!("ch={}", channel.0));
        Ok(())
    }
}

impl Display for SimPal {
    fn list_outputs(&self) -> Result<Vec<DisplayOutput>> {
        if self
            .sandbox
            .as_ref()
            .is_some_and(|p| !p.has_any_grant(CapabilityKind::Display))
        {
            return self.fail(
                "sandbox.deny",
                String::from("Display list_outputs"),
                Error::PermissionDenied,
            );
        }
        let out: Vec<_> = self
            .outputs
            .values()
            .filter(|o| {
                self.sandbox
                    .as_ref()
                    .is_none_or(|p| p.allows_access(CapabilityKind::Display, &o.name, false))
            })
            .cloned()
            .collect();
        self.record("display.list", format!("count={}", out.len()));
        Ok(out)
    }

    fn set_mode(&mut self, output_id: u32, mode: DisplayMode) -> Result<()> {
        let Some(o) = self.outputs.get_mut(&output_id) else {
            return self.fail_code(
                "display.mode.err",
                &format!("id={output_id}"),
                Error::NotFound,
            );
        };
        let out_name = o.name.clone();
        self.enforce_sandbox(CapabilityKind::Display, &out_name, true)?;
        self.outputs
            .get_mut(&output_id)
            .ok_or(Error::NotFound)?
            .current_mode = mode;
        self.record(
            "display.mode",
            format!(
                "id={output_id} name={out_name} {}x{}@{}",
                mode.width, mode.height, mode.refresh_mhz
            ),
        );
        Ok(())
    }
}

impl Input for SimPal {
    fn poll_input(&mut self, out: &mut Vec<InputEvent>) -> Result<usize> {
        self.enforce_sandbox(CapabilityKind::Input, "*", false)?;
        let count = self.input_queue.len();
        out.extend(self.input_queue.drain(..));
        self.record("input.poll", format!("count={count}"));
        Ok(count)
    }
}

impl Storage for SimPal {
    fn read_file(&self, path: &str) -> Result<Vec<u8>> {
        let norm = self.norm_path(path, false, "fs.read.err")?;
        self.enforce_sandbox(CapabilityKind::ReadPath, &norm, false)?;
        self.check_ancestors(&norm, "fs.read.err")?;
        if self.durable_dirs.contains(&norm) {
            return self.fail_code("fs.read.err", &norm, Error::InvalidInput);
        }
        let data = if let Some(dirty) = self.dirty_files.get(&norm) {
            dirty.data.clone()
        } else if let Some(durable) = self.durable_files.get(&norm) {
            durable.clone()
        } else {
            return self.fail_code("fs.read.err", &norm, Error::NotFound);
        };
        self.record(
            "fs.read",
            format!("{norm} len={} crc={:08x}", data.len(), crc32(&data)),
        );
        Ok(data)
    }

    fn write_file(&mut self, path: &str, data: &[u8]) -> Result<()> {
        let norm = self.norm_path(path, false, "fs.write.err")?;
        self.check_writable(&norm, "fs.write.err")?;
        if let Err(e) = self.ensure_ancestors_dirs(&norm) {
            return self.fail_code("fs.write.err", &norm, e);
        }
        let in_place = self.durable_files.contains_key(&norm);
        if self.hit(|s| &mut s.io_write, self.fault_config.io_error_on_write_bps) {
            let (outcome, partial) = match self.rng.range_u64(3) {
                0 => ("old", None),
                1 => ("empty", Some(Vec::new())),
                _ => ("torn", Some(data[..self.torn_cut_len(data.len())].to_vec())),
            };
            if let Some(bytes) = partial {
                self.dirty_files.insert(
                    norm.clone(),
                    DirtyWrite {
                        data: bytes,
                        in_place_over_durable: in_place,
                    },
                );
            }
            return self.fail(
                "fault.io_write",
                format!("{norm} outcome={outcome}"),
                Error::Io,
            );
        }
        self.dirty_files.insert(
            norm.clone(),
            DirtyWrite {
                data: data.to_vec(),
                in_place_over_durable: in_place,
            },
        );
        self.record(
            "fs.write_dirty",
            format!("{norm} len={} crc={:08x}", data.len(), crc32(data)),
        );
        Ok(())
    }

    fn sync_file(&mut self, path: &str) -> Result<()> {
        let norm = self.norm_path(path, false, "fs.sync.err")?;
        self.enforce_sandbox(CapabilityKind::WritePath, &norm, true)?;
        self.check_ancestors(&norm, "fs.sync.err")?;
        if self.durable_dirs.contains(&norm) {
            return self.fail_code("fs.sync.err", &norm, Error::InvalidInput);
        }
        if !self.file_exists_now(&norm) {
            return self.fail_code("fs.sync.err", &norm, Error::NotFound);
        }
        if self.hit(|s| &mut s.fsync, self.fault_config.fsync_error_bps) {
            let outcome = match self.dirty_files.remove(&norm) {
                Some(p) if p.in_place_over_durable => self.resolve_dirty_entry_on_disk(&norm, p),
                Some(p) => self.apply_partial_disk_outcome(&norm, p.data, "lost"),
                None => "clean",
            };
            return self.fail(
                "fault.fsync_err",
                format!("{norm} outcome={outcome}"),
                Error::Io,
            );
        }
        if self.hit(
            |s| &mut s.power_cut,
            self.fault_config.power_cut_before_sync_bps,
        ) {
            self.record("fault.power_cut_before_sync", norm);
            self.power_cut();
            return Err(Error::PowerCut);
        }
        if let Some(pending) = self.dirty_files.remove(&norm) {
            self.durable_files.insert(norm.clone(), pending.data);
        }
        self.record("fs.sync", norm);
        Ok(())
    }

    fn sync_fs(&mut self, path: &str) -> Result<()> {
        let norm = self.norm_path(path, true, "fs.sync_fs.err")?;
        self.enforce_sandbox(CapabilityKind::WritePath, &norm, true)?;
        self.check_ancestors(&norm, "fs.sync_fs.err")?;
        if !self.durable_dirs.contains(&norm) && !self.file_exists_now(&norm) {
            return self.fail_code("fs.sync_fs.err", &norm, Error::NotFound);
        }
        let matching: Vec<String> = self
            .dirty_files
            .keys()
            .filter(|k| path_under_prefix(k, &norm))
            .cloned()
            .collect();
        if self.hit(|s| &mut s.fsync, self.fault_config.fsync_error_bps) {
            for k in &matching {
                if let Some(pending) = self.dirty_files.remove(k) {
                    let _ = self.resolve_dirty_entry_on_disk(k, pending);
                }
            }
            return self.fail("fault.fsync_err_fs", norm, Error::Io);
        }
        if self.hit(
            |s| &mut s.power_cut,
            self.fault_config.power_cut_before_sync_bps,
        ) {
            self.record("fault.power_cut_sync_fs", norm);
            self.power_cut();
            return Err(Error::PowerCut);
        }
        let flushed = matching.len();
        for k in matching {
            if let Some(pending) = self.dirty_files.remove(&k) {
                self.durable_files.insert(k, pending.data);
            }
        }
        self.record("fs.sync_fs", format!("{norm} flushed={flushed}"));
        Ok(())
    }

    fn write_atomic(&mut self, path: &str, data: &[u8]) -> Result<()> {
        let norm = self.norm_path(path, false, "fs.write_atomic.err")?;
        self.check_writable(&norm, "fs.write_atomic.err")?;
        if let Err(e) = self.ensure_ancestors_dirs(&norm) {
            return self.fail("fs.write_atomic.err", format!("{norm} err={e:?}"), e);
        }
        if self.hit(|s| &mut s.io_write, self.fault_config.io_error_on_write_bps) {
            return self.fail("fault.io_write_atomic", norm, Error::Io);
        }
        if self.hit(|s| &mut s.fsync, self.fault_config.fsync_error_bps) {
            return self.apply_atomic_cut(
                &norm,
                "fault.fsync_err_atomic",
                "pre_rename",
                "post_rename",
                Some(data),
                false,
            );
        }
        if self.hit(
            |s| &mut s.power_cut,
            self.fault_config.power_cut_before_sync_bps,
        ) {
            return self.apply_atomic_cut(
                &norm,
                "fault.power_cut_atomic",
                "pre_rename",
                "post_rename",
                Some(data),
                true,
            );
        }
        self.dirty_files.remove(&norm);
        self.durable_files.insert(norm.clone(), data.to_vec());
        self.record(
            "fs.write_atomic",
            format!("{norm} len={} crc={:08x}", data.len(), crc32(data)),
        );
        Ok(())
    }

    fn remove_file(&mut self, path: &str) -> Result<()> {
        let norm = self.norm_path(path, false, "fs.remove.err")?;
        self.check_writable(&norm, "fs.remove.err")?;
        self.check_ancestors(&norm, "fs.remove.err")?;
        if !self.file_exists_now(&norm) {
            return self.fail_code("fs.remove.err", &norm, Error::NotFound);
        }
        if self.hit(|s| &mut s.fsync, self.fault_config.fsync_error_bps) {
            return self.apply_atomic_cut(
                &norm,
                "fault.fsync_err_remove",
                "pre_unlink",
                "post_unlink",
                None,
                false,
            );
        }
        if self.hit(
            |s| &mut s.power_cut,
            self.fault_config.power_cut_before_sync_bps,
        ) {
            return self.apply_atomic_cut(
                &norm,
                "fault.power_cut_remove",
                "pre_unlink",
                "post_unlink",
                None,
                true,
            );
        }
        self.dirty_files.remove(&norm);
        self.durable_files.remove(&norm);
        self.record("fs.remove", norm);
        Ok(())
    }

    fn exists(&self, path: &str) -> Result<bool> {
        let norm = self.norm_path(path, true, "fs.exists.err")?;
        self.enforce_sandbox(CapabilityKind::ReadPath, &norm, false)?;
        self.check_ancestors(&norm, "fs.exists.err")?;
        let present = self.durable_dirs.contains(&norm) || self.file_exists_now(&norm);
        self.record("fs.exists", format!("{norm} present={present}"));
        Ok(present)
    }

    fn list_dir(&self, prefix: &str) -> Result<Vec<String>> {
        let norm = self.norm_path(prefix, true, "fs.list.err")?;
        self.enforce_sandbox(CapabilityKind::ReadPath, &norm, false)?;
        self.check_ancestors(&norm, "fs.list.err")?;
        if self.file_exists_now(&norm) {
            return self.fail_code("fs.list.err", &norm, Error::InvalidInput);
        }
        if !self.durable_dirs.contains(&norm) {
            return self.fail_code("fs.list.err", &norm, Error::NotFound);
        }
        let base = if norm == "/" {
            String::from("/")
        } else {
            format!("{norm}/")
        };
        let mut names = BTreeSet::new();
        for key in self
            .durable_files
            .keys()
            .chain(self.dirty_files.keys())
            .chain(self.durable_dirs.iter())
        {
            if let Some(rest) = key.strip_prefix(&base)
                && let Some(child) = rest.split('/').next()
                && !child.is_empty()
                && !is_internal_tmp_name(child)
            {
                names.insert(child.to_owned());
            }
        }
        let out: Vec<String> = names.into_iter().collect();
        self.record("fs.list", format!("{norm} count={}", out.len()));
        Ok(out)
    }

    fn canonical_location(&self, path: &str) -> Result<String> {
        let norm = normalize_storage_path(path)?;
        Ok(format!("sim:{}{norm}", self.instance_id))
    }

    fn mount(
        &mut self,
        source: &str,
        target: &str,
        fstype: &str,
        flags: MountFlags,
        data: &str,
    ) -> Result<()> {
        let is_remount = flags.contains(MountFlags::REMOUNT);
        if [source, fstype, data]
            .iter()
            .any(|s| s.as_bytes().contains(&0))
            || (fstype.is_empty() && !is_remount && !flags.contains(MountFlags::BIND))
        {
            return self.fail_code("fs.mount.err", target, Error::InvalidInput);
        }
        let norm = self.norm_path(target, true, "fs.mount.err")?;
        self.enforce_sandbox(CapabilityKind::WritePath, &norm, true)?;
        if self.file_exists_now(&norm) || self.check_ancestors_not_files(&norm).is_err() {
            return self.fail_code("fs.mount.err", &norm, Error::InvalidInput);
        }
        if is_remount {
            let Some(existing) = self.mounts.get_mut(&norm) else {
                return self.fail_code("fs.mount.err", &norm, Error::NotFound);
            };
            existing.flags = flags;
            existing.data = data.to_owned();
            if !source.is_empty() {
                existing.source = source.to_owned();
            }
            if !fstype.is_empty() {
                existing.fstype = fstype.to_owned();
            }
        } else {
            if self.mounts.contains_key(&norm) {
                return self.fail_code("fs.mount.err", &norm, Error::AlreadyExists);
            }
            let _ = self.ensure_ancestors_dirs(&norm);
            self.durable_dirs.insert(norm.clone());
            self.mounts.insert(
                norm.clone(),
                MountEntry {
                    source: source.to_owned(),
                    target: norm.clone(),
                    fstype: fstype.to_owned(),
                    flags,
                    data: data.to_owned(),
                },
            );
        }
        self.record(
            "fs.mount",
            format!(
                "src={source} tgt={norm} fs={fstype} flags={:#x} data={data}",
                flags.bits()
            ),
        );
        Ok(())
    }

    fn umount(&mut self, target: &str) -> Result<()> {
        let norm = self.norm_path(target, true, "fs.umount.err")?;
        self.enforce_sandbox(CapabilityKind::WritePath, &norm, true)?;
        let Some(entry) = self.mounts.remove(&norm) else {
            return self.fail_code("fs.umount.err", &norm, Error::NotFound);
        };
        if entry.fstype == "tmpfs" || entry.fstype == "ramfs" {
            self.durable_files
                .retain(|p, _| !path_under_prefix(p, &norm));
            self.dirty_files.retain(|p, _| !path_under_prefix(p, &norm));
        }
        self.record("fs.umount", norm);
        Ok(())
    }
}

impl Power for SimPal {
    fn battery_status(&self) -> Result<BatteryStatus> {
        self.enforce_sandbox(CapabilityKind::Power, "*", false)?;
        self.record("power.battery", format!("pct={}", self.battery.percent));
        Ok(self.battery)
    }

    fn request_power(&mut self, action: PowerAction) -> Result<()> {
        self.enforce_sandbox(CapabilityKind::Power, "*", true)?;
        self.last_power_action = Some(action);
        self.record("power.request", format!("{action:?}"));
        if matches!(action, PowerAction::PowerOff | PowerAction::Reboot) {
            // Model `sync()` prior to clean shutdown/reboot, matching `LinuxPal::request_power`.
            for (path, dirty) in std::mem::take(&mut self.dirty_files) {
                self.durable_files.insert(path, dirty.data);
            }
            self.power_cut();
        }
        Ok(())
    }
}

impl Net for SimPal {
    fn list_interfaces(&self) -> Result<Vec<NetInterface>> {
        if self
            .sandbox
            .as_ref()
            .is_some_and(|p| !p.has_any_grant(CapabilityKind::NetClient))
        {
            return self.fail(
                "sandbox.deny",
                String::from("NetClient list_interfaces"),
                Error::PermissionDenied,
            );
        }
        let out: Vec<_> = self
            .net_interfaces
            .values()
            .filter(|i| {
                self.sandbox
                    .as_ref()
                    .is_none_or(|p| p.allows_access(CapabilityKind::NetClient, &i.name, false))
            })
            .cloned()
            .collect();
        self.record("net.list", format!("count={}", out.len()));
        Ok(out)
    }

    fn set_interface_up(&mut self, name: &str, up: bool) -> Result<()> {
        self.enforce_sandbox(CapabilityKind::NetBind, name, true)?;
        let Some(iface) = self.net_interfaces.get_mut(name) else {
            return self.fail_code("net.set_up.err", &format!("iface={name}"), Error::NotFound);
        };
        iface.up = up;
        self.record("net.set_up", format!("iface={name} up={up}"));
        Ok(())
    }
}

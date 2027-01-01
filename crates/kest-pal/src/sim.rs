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
    IoEvent, IoInterest, IoSource, IoToken, MemoryStats, MountEntry, MountFlags, NamespaceIds,
    NetInterface, Pid, PowerAction, ProcessSpec, SandboxPolicy, Signal, is_internal_tmp_name,
    normalize_dir_path, normalize_storage_path,
};

/// Maximum queued inbound frames per simulated IPC channel endpoint.
pub const MAX_CHANNEL_QUEUE: usize = 64;

const MAX_IPC_FRAME_LEN: usize = FRAME_HEADER_LEN + MAX_PAYLOAD_LEN;

/// Deterministic 64-bit `SplitMix64` PRNG (zero external dependencies).
#[derive(Clone, Debug, Default)]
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

fn path_under_prefix(path: &str, prefix: &str) -> bool {
    prefix == "/"
        || path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

// Scheduled fault slot indices: 0=power_cut, 1=io_write, 2=fsync, 3=proc_crash, 4=ipc_drop.
const F_POWER: usize = 0;
const F_IO: usize = 1;
const F_FSYNC: usize = 2;
const F_CRASH: usize = 3;
const F_IPC: usize = 4;

/// Deterministic, fault-injecting in-process simulator implementing all 10 PAL traits.
#[derive(Default)]
pub struct SimPal {
    instance_id: u64,
    seed: u64,
    rng: SimRng,
    fault_config: FaultConfig,
    sched: [u32; 5],
    fault_count: u64,
    boot_generation: u64,
    monotonic_ns: u64,
    wall_ns: u64,
    sandbox: Option<SandboxPolicy>,
    namespaces: NamespaceIds,
    durable_files: BTreeMap<String, Vec<u8>>,
    durable_dirs: BTreeSet<String>,
    dirty_files: BTreeMap<String, (Vec<u8>, bool)>, // (data, in_place_over_durable)
    mounts: BTreeMap<String, MountEntry>,
    next_pid: u32,
    processes: BTreeMap<Pid, SimProcess>,
    io_registry: BTreeMap<IoToken, (IoSource, IoInterest)>,
    next_channel_id: u64,
    channels: BTreeMap<ChannelId, SimChannelEndpoint>,
    outputs: BTreeMap<u32, DisplayOutput>,
    input_queue: VecDeque<InputEvent>,
    battery: BatteryStatus,
    last_power_action: Option<PowerAction>,
    sched_ext_attached: bool,
    net_interfaces: BTreeMap<String, NetInterface>,
    partlabels: BTreeMap<String, String>,
    trace: RefCell<Vec<TraceEntry>>,
}

const INIT_NS: NamespaceIds = NamespaceIds {
    net: 1,
    uts: 1,
    ipc: 1,
};

impl SimPal {
    /// Construct a fresh deterministic simulator from `seed`.
    pub fn new(seed: u64) -> Self {
        Self {
            instance_id: NEXT_SIM_INSTANCE.fetch_add(1, Ordering::Relaxed),
            seed,
            rng: SimRng::new(seed),
            boot_generation: 1,
            monotonic_ns: 1_000_000_000,
            wall_ns: 1_700_000_000_000_000_000,
            namespaces: INIT_NS,
            durable_dirs: BTreeSet::from([String::from("/")]),
            next_pid: 100,
            next_channel_id: 1,
            outputs: Self::default_outputs(),
            battery: BatteryStatus {
                percent: 85,
                state: BatteryState::Discharging,
                power_mw: 12_000,
            },
            net_interfaces: Self::default_net_interfaces(),
            ..Self::default()
        }
    }

    fn default_outputs() -> BTreeMap<u32, DisplayOutput> {
        let mode = DisplayMode {
            width: 1920,
            height: 1080,
            refresh_mhz: 60_000,
        };
        let o = DisplayOutput {
            id: 1,
            name: String::from("eDP-1"),
            connected: true,
            current_mode: mode,
            scale_percent: 100,
        };
        BTreeMap::from([(1, o)])
    }

    fn new_net_iface(name: &str, up: bool, link_detected: bool) -> NetInterface {
        NetInterface {
            name: name.to_owned(),
            up,
            link_detected,
            mtu: 1500,
        }
    }

    fn default_net_interfaces() -> BTreeMap<String, NetInterface> {
        let mk = |n: &str, up| (n.to_owned(), Self::new_net_iface(n, up, up));
        BTreeMap::from([mk("eth0", true), mk("wlan0", false)])
    }

    pub const fn seed(&self) -> u64 {
        self.seed
    }
    pub fn rng_mut(&mut self) -> &mut SimRng {
        &mut self.rng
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
    pub fn register_partlabel(&mut self, label: &str, dev_path: &str) {
        self.partlabels
            .insert(label.to_owned(), dev_path.to_owned());
    }

    pub fn set_fault_config(&mut self, c: FaultConfig) {
        self.fault_config = c;
        let (p, i, f, r, d) = (
            c.power_cut_before_sync_bps,
            c.io_error_on_write_bps,
            c.fsync_error_bps,
            c.process_crash_bps,
            c.ipc_drop_bps,
        );
        self.record(
            "fault.config",
            format!("power_cut={p} io_err={i} fsync_err={f} proc_crash={r} ipc_drop={d}"),
        );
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
            SimFault::PowerCutBeforeSync => self.sched_fault(F_POWER, "power_cut_before_sync"),
            SimFault::IoErrorOnWrite => self.sched_fault(F_IO, "io_error_on_write"),
            SimFault::FsyncError => self.sched_fault(F_FSYNC, "fsync_error"),
            SimFault::ProcessCrash(None) => self.sched_fault(F_CRASH, "process_crash"),
            SimFault::IpcDrop => self.sched_fault(F_IPC, "ipc_drop"),
            SimFault::ProcessCrash(Some(pid)) => {
                match self.terminate_process(pid, ExitStatus::Signaled(11), false) {
                    None => {
                        let d = format!("proc_crash pid={} NotFound", pid.0);
                        return self.fail("fault.err", d, Error::NotFound);
                    }
                    Some(true) => self.rec_fault("fault.proc_crash", format!("pid={}", pid.0)),
                    Some(false) => {}
                }
            }
            SimFault::DisplayHotplug {
                mut output,
                connected,
            } => {
                output.connected = connected;
                let d = format!(
                    "id={} name={} connected={connected}",
                    output.id, output.name
                );
                self.outputs.insert(output.id, output);
                self.rec_fault("fault.display_hotplug", d);
            }
            SimFault::InputInject(ev) => {
                self.input_queue.push_back(ev);
                self.rec_fault("fault.input_inject", format!("{ev:?}"));
            }
            SimFault::NetLinkFlap { interface, up } => {
                self.net_interfaces
                    .entry(interface.clone())
                    .or_insert_with(|| Self::new_net_iface(&interface, false, up))
                    .link_detected = up;
                self.rec_fault("fault.net_flap", format!("iface={interface} link={up}"));
            }
        }
        Ok(())
    }

    fn sched_fault(&mut self, slot: usize, label: &str) {
        self.sched[slot] += 1;
        self.record("fault.schedule", label.to_owned());
    }

    fn rec_fault(&mut self, tag: &'static str, detail: String) {
        self.fault_count += 1;
        self.record(tag, detail);
    }

    fn apply_partial_disk_outcome(
        &mut self,
        path: &str,
        data: Vec<u8>,
        zero: &'static str,
    ) -> &'static str {
        let (label, val) = match self.rng.range_u64(4) {
            0 => return zero,
            1 => ("empty", Vec::new()),
            2 => {
                let cut = self.torn_cut_len(data.len());
                ("torn", data[..cut].to_vec())
            }
            _ => ("new", data),
        };
        self.durable_files.insert(path.to_owned(), val);
        label
    }

    fn resolve_dirty_entry_on_disk(
        &mut self,
        path: &str,
        (data, in_place): (Vec<u8>, bool),
    ) -> &'static str {
        if in_place {
            self.apply_partial_disk_outcome(path, data, "old")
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
        let outcomes: Vec<String> = std::mem::take(&mut self.dirty_files)
            .into_iter()
            .map(|(p, e)| format!("{p}:{}", self.resolve_dirty_entry_on_disk(&p, e)))
            .collect();
        // Volatile tmpfs/ramfs mounts lose all files on power loss.
        let volatile: Vec<String> = self
            .mounts
            .iter()
            .filter(|(_, m)| matches!(m.fstype.as_str(), "tmpfs" | "ramfs"))
            .map(|(t, _)| t.clone())
            .collect();
        if !volatile.is_empty() {
            self.durable_files
                .retain(|p, _| !volatile.iter().any(|t| path_under_prefix(p, t)));
            self.durable_dirs.retain(|d| {
                d == "/" || !volatile.iter().any(|t| d != t && path_under_prefix(d, t))
            });
        }
        (self.monotonic_ns, self.sandbox, self.namespaces) = (0, None, INIT_NS);
        (self.next_channel_id, self.next_pid, self.sched) = (1, 100, [0; 5]);
        self.wall_ns = self.wall_ns.saturating_add(1_000_000);
        self.mounts.clear();
        self.io_registry.clear();
        self.channels.clear();
        self.processes.clear();
        self.input_queue.clear();
        self.sched_ext_attached = false;
        self.outputs = Self::default_outputs();
        self.net_interfaces = Self::default_net_interfaces();
        self.boot_generation += 1;
        let d = format!(
            "boot={} outcomes=[{}]",
            self.boot_generation,
            outcomes.join(",")
        );
        self.record("sim.power_cut", d);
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
        let mut mix = |bytes: &[u8]| {
            for &b in bytes {
                h = (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01B3);
            }
        };
        mix(&self.fault_count.to_le_bytes());
        mix(&self.boot_generation.to_le_bytes());
        for e in self.trace.borrow().iter() {
            mix(&e.seq.to_le_bytes());
            mix(&e.monotonic_ns.to_le_bytes());
            mix(e.tag.as_bytes());
            mix(&[0xFF]);
            mix(e.detail.as_bytes());
            mix(&[0xFE]);
        }
        for dir in &self.durable_dirs {
            mix(dir.as_bytes());
            mix(&[0xFC]);
        }
        for (path, data) in &self.durable_files {
            mix(path.as_bytes());
            mix(&[0xFD]);
            mix(&(data.len() as u64).to_le_bytes());
            mix(data);
        }
        for (t, m) in &self.mounts {
            for (s, sep) in [(t, 0xFB), (&m.source, 0xFA), (&m.fstype, 0xF9)] {
                mix(s.as_bytes());
                mix(&[sep]);
            }
            mix(&m.flags.bits().to_le_bytes());
            mix(m.data.as_bytes());
            mix(&[0xF8]);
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

    fn fail_ch<T>(&self, tag: &'static str, ch: ChannelId, err: Error) -> Result<T> {
        self.fail_code(tag, &format!("ch={}", ch.0), err)
    }

    fn rec_crc(&self, tag: &'static str, head: &str, data: &[u8]) {
        let d = format!("{head} len={} crc={:08x}", data.len(), crc32(data));
        self.record(tag, d);
    }

    fn prep_write_file(&mut self, path: &str, err_tag: &'static str) -> Result<String> {
        let norm = self.norm_path(path, false, err_tag)?;
        self.check_writable(&norm, err_tag)?;
        if let Err(e) = self.ensure_ancestors_dirs(&norm) {
            return self.fail_code(err_tag, &norm, e);
        }
        Ok(norm)
    }

    fn prep_path(
        &self,
        path: &str,
        allow_root: bool,
        kind: CapabilityKind,
        mutating: bool,
        err_tag: &'static str,
    ) -> Result<String> {
        let norm = self.norm_path(path, allow_root, err_tag)?;
        self.enforce_sandbox(kind, &norm, mutating)?;
        self.check_ancestors(&norm, err_tag)?;
        Ok(norm)
    }

    fn maybe_power_cut(&mut self, tag: &'static str, norm: &str) -> Result<()> {
        if self.hit(F_POWER) {
            self.record(tag, norm.to_owned());
            self.power_cut();
            return Err(Error::PowerCut);
        }
        Ok(())
    }

    fn active_channel(&self, ch: ChannelId) -> Option<(ChannelId, String)> {
        self.channels
            .get(&ch)
            .filter(|ep| !ep.handed_to_child)
            .map(|ep| (ep.peer, ep.endpoint.clone()))
    }

    fn try_atomic_fault(
        &mut self,
        norm: &str,
        tags: (&'static str, &'static str),
        cuts: (&str, &str),
        data: Option<&[u8]>,
    ) -> Option<Result<()>> {
        let (tag, cut_power) = if self.hit(F_FSYNC) {
            (tags.0, false)
        } else if self.hit(F_POWER) {
            (tags.1, true)
        } else {
            return None;
        };
        let after = (self.rng.next_u64() & 1) == 1;
        let cut = if after { cuts.1 } else { cuts.0 };
        self.record(tag, format!("{norm} cut={cut}"));
        if after {
            self.dirty_files.remove(norm);
            if let Some(b) = data {
                self.durable_files.insert(norm.to_owned(), b.to_vec());
            } else {
                self.durable_files.remove(norm);
            }
        }
        if cut_power {
            self.power_cut();
            Some(Err(Error::PowerCut))
        } else {
            Some(Err(Error::Io))
        }
    }

    fn filter_sandbox_list<T: Clone>(
        &self,
        kind: CapabilityKind,
        deny_detail: &'static str,
        items: impl Iterator<Item = (String, T)>,
    ) -> Result<Vec<T>> {
        let sb = self.sandbox.as_ref();
        if sb.is_some_and(|p| !p.has_any_grant(kind)) {
            return self.fail(
                "sandbox.deny",
                deny_detail.to_owned(),
                Error::PermissionDenied,
            );
        }
        Ok(items
            .filter(|(n, _)| sb.is_none_or(|p| p.allows_access(kind, n, false)))
            .map(|(_, v)| v)
            .collect())
    }

    fn norm_path(&self, path: &str, allow_root: bool, err_tag: &'static str) -> Result<String> {
        let res = if allow_root {
            normalize_dir_path(path)
        } else {
            normalize_storage_path(path)
        };
        res.inspect_err(|e| self.record(err_tag, format!("{path} err={e:?}")))
    }

    fn enforce_sandbox(&self, kind: CapabilityKind, scope: &str, mutating: bool) -> Result<()> {
        if let Some(p) = &self.sandbox
            && !p.allows_access(kind, scope, mutating)
        {
            let d = format!("{kind:?} mut={mutating} {scope}");
            return self.fail("sandbox.deny", d, Error::PermissionDenied);
        }
        Ok(())
    }

    fn file_exists_now(&self, norm: &str) -> bool {
        self.dirty_files.contains_key(norm) || self.durable_files.contains_key(norm)
    }

    fn check_writable(&self, norm: &str, err_tag: &'static str) -> Result<()> {
        self.enforce_sandbox(CapabilityKind::WritePath, norm, true)?;
        let ro = self
            .mounts
            .iter()
            .filter(|(t, _)| path_under_prefix(norm, t))
            .max_by_key(|(t, _)| t.len())
            .is_some_and(|(_, e)| e.flags.contains(MountFlags::READ_ONLY));
        if ro {
            let d = format!("{norm} err=ReadOnlyMount");
            return self.fail(err_tag, d, Error::PermissionDenied);
        }
        if self.durable_dirs.contains(norm) {
            return self.fail_code(err_tag, norm, Error::InvalidInput);
        }
        Ok(())
    }

    fn hit(&mut self, kind: usize) -> bool {
        let c = self.fault_config;
        let bps = [
            c.power_cut_before_sync_bps,
            c.io_error_on_write_bps,
            c.fsync_error_bps,
            c.process_crash_bps,
            c.ipc_drop_bps,
        ][kind];
        let ok = if self.sched[kind] > 0 {
            self.sched[kind] -= 1;
            true
        } else {
            self.rng.chance_bps(bps)
        };
        if ok {
            self.fault_count += 1;
        }
        ok
    }

    fn walk_ancestors(norm: &str, mut f: impl FnMut(&str) -> Result<()>) -> Result<()> {
        if norm == "/" {
            return Ok(());
        }
        let segs: Vec<&str> = norm.trim_start_matches('/').split('/').collect();
        let mut acc = String::new();
        for seg in &segs[..segs.len().saturating_sub(1)] {
            acc.push('/');
            acc.push_str(seg);
            f(&acc)?;
        }
        Ok(())
    }

    fn check_ancestors(&self, norm: &str, err_tag: &'static str) -> Result<()> {
        Self::walk_ancestors(norm, |a| {
            if self.file_exists_now(a) {
                Err(Error::InvalidInput)
            } else {
                Ok(())
            }
        })
        .inspect_err(|e| self.record(err_tag, format!("{norm} err={e:?}")))
    }

    fn ensure_ancestors_dirs(&mut self, norm_file: &str) -> Result<()> {
        Self::walk_ancestors(norm_file, |a| {
            if self.file_exists_now(a) {
                return Err(Error::InvalidInput);
            }
            self.durable_dirs.insert(a.to_owned());
            Ok(())
        })
    }

    fn evaluate_io_ready(&self, out: &mut Vec<IoEvent>) -> usize {
        let mut count = 0;
        for (&token, &(source, interest)) in &self.io_registry {
            let ev = match source {
                IoSource::Ipc(ch) => match self.channels.get(&ch).filter(|e| !e.handed_to_child) {
                    None => Some(IoEvent::hangup(token, false)),
                    Some(ep) => {
                        let peer = self.channels.get(&ep.peer);
                        let alive = peer.is_some();
                        let r = (!ep.inbox.is_empty() || !alive) && interest.readable;
                        let w = peer.is_some_and(|p| p.inbox.len() < MAX_CHANNEL_QUEUE)
                            && interest.writable;
                        (r || w || !alive).then_some(IoEvent::new(token, r, w, !alive))
                    }
                },
                IoSource::Process(pid) => self
                    .processes
                    .get(&pid)
                    .is_none_or(|p| p.exit_status.is_some())
                    .then_some(IoEvent::hangup(token, interest.readable)),
                IoSource::Input if !self.input_queue.is_empty() && interest.readable => {
                    Some(IoEvent::new(token, true, false, false))
                }
                IoSource::Timer(dl) if self.monotonic_ns >= dl && interest.readable => {
                    Some(IoEvent::new(token, true, false, false))
                }
                _ => None,
            };
            if let Some(event) = ev {
                out.push(event);
                count += 1;
            }
        }
        count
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
        const T: &str = "proc.spawn.err";
        if spec.program.is_empty() {
            return self.fail_code(T, "", Error::InvalidInput);
        }
        if spec.uid == Some(u32::MAX) || spec.gid == Some(u32::MAX) {
            return self.fail_code(T, "invalid_id", Error::InvalidInput);
        }
        self.enforce_sandbox(CapabilityKind::ProcessSpawn, &spec.program, true)?;
        if let Some(child_policy) = &spec.sandbox {
            if let Err(err) = child_policy.validate() {
                return self.fail_code(T, "sandbox_invalid", err);
            }
            if spec.uid == Some(0) || spec.gid == Some(0) {
                return self.fail_code(T, "sandbox_root_id", Error::PermissionDenied);
            }
            if self
                .sandbox
                .as_ref()
                .is_some_and(|a| !child_policy.is_subset_of(a))
            {
                let d = format!("prog={} err=SandboxWidenDenied", spec.program);
                return self.fail(T, d, Error::PermissionDenied);
            }
        }
        if let Some(ch) = spec.ipc_channel
            && self.active_channel(ch).is_none()
        {
            return self.fail_code(
                T,
                &format!("prog={} ch={}", spec.program, ch.0),
                Error::NotFound,
            );
        }
        let pid = Pid(self.next_pid);
        self.next_pid += 1;
        let crashed = self.hit(F_CRASH);
        if let Some(ch) = spec.ipc_channel {
            if crashed {
                self.channels.remove(&ch);
            } else if let Some(ep) = self.channels.get_mut(&ch) {
                ep.handed_to_child = true;
            }
        }
        let proc = SimProcess {
            program: spec.program.clone(),
            exit_status: crashed.then_some(ExitStatus::Signaled(11)),
            ipc_channel: (!crashed).then_some(spec.ipc_channel).flatten(),
        };
        self.processes.insert(pid, proc);
        let tag = if crashed {
            "fault.proc_crash"
        } else {
            "proc.spawn"
        };
        self.record(tag, format!("pid={} spec={spec:?}", pid.0));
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
            let d = format!("pid={} prog={prog} status={st:?}", pid.0);
            self.record("proc.reap", d);
        } else {
            self.record("proc.wait.none", format!("pid={}", pid.0));
        }
        Ok(status)
    }

    fn wait_any(&mut self) -> Result<Option<(Pid, ExitStatus)>> {
        if let Some(pid) = self
            .processes
            .iter()
            .find_map(|(&p, e)| e.exit_status.map(|_| p))
        {
            Ok(self.try_wait(pid)?.map(|st| (pid, st)))
        } else {
            self.record("proc.wait_any.none", String::new());
            Ok(None)
        }
    }

    fn signal(&mut self, pid: Pid, sig: Signal) -> Result<()> {
        let subj = format!("pid={} sig={sig:?}", pid.0);
        if self
            .terminate_process(pid, ExitStatus::Signaled(sig.as_num()), false)
            .is_none()
        {
            return self.fail_code("proc.signal.err", &subj, Error::NotFound);
        }
        self.record("proc.signal", subj);
        Ok(())
    }
}

impl Sandbox for SimPal {
    fn apply_sandbox(&mut self, policy: &SandboxPolicy) -> Result<()> {
        if let Err(err) = policy.validate() {
            return self.fail_code("sandbox.apply.err", "", err);
        }
        if self
            .sandbox
            .as_ref()
            .is_some_and(|cur| !policy.is_subset_of(cur))
        {
            let d = format!("policy={policy:?}");
            return self.fail("sandbox.widen_denied", d, Error::PermissionDenied);
        }
        if self.sandbox.is_none() {
            let allow_net = policy.has_any_grant(CapabilityKind::NetClient)
                || policy.has_any_grant(CapabilityKind::NetBind);
            self.namespaces.uts += 1;
            self.namespaces.ipc += 1;
            self.namespaces.net += u64::from(!allow_net);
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

    fn current_namespaces(&self) -> Result<NamespaceIds> {
        let ns = self.namespaces;
        self.record(
            "sandbox.namespaces",
            format!("net={} uts={} ipc={}", ns.net, ns.uts, ns.ipc),
        );
        Ok(ns)
    }
}

impl AsyncIO for SimPal {
    fn register_io(
        &mut self,
        token: IoToken,
        source: IoSource,
        interest: IoInterest,
    ) -> Result<()> {
        let tok = format!("token={}", token.0);
        let dup_ipc = matches!(source, IoSource::Ipc(_))
            && self.io_registry.values().any(|&(s, _)| s == source);
        if self.io_registry.contains_key(&token) || dup_ipc {
            return self.fail_code("io.register.err", &tok, Error::AlreadyExists);
        }
        self.io_registry.insert(token, (source, interest));
        let d = format!("{tok} src={source:?} int={interest:?}");
        self.record("io.register", d);
        Ok(())
    }

    fn deregister_io(&mut self, token: IoToken) -> Result<()> {
        let tok = format!("token={}", token.0);
        if self.io_registry.remove(&token).is_none() {
            return self.fail_code("io.deregister.err", &tok, Error::NotFound);
        }
        self.record("io.deregister", tok);
        Ok(())
    }

    fn poll_io(&mut self, timeout_ns: u64, out: &mut Vec<IoEvent>) -> Result<usize> {
        let immediate = self.evaluate_io_ready(out);
        if immediate > 0 {
            self.record("io.poll", format!("count={immediate} dt=0"));
            return Ok(immediate);
        }
        let next_timer = self
            .io_registry
            .values()
            .filter_map(|&(s, i)| match s {
                IoSource::Timer(dl) if i.readable => Some(dl.saturating_sub(self.monotonic_ns)),
                _ => None,
            })
            .min();
        let dt = if timeout_ns > 0 {
            next_timer.map_or(timeout_ns, |t| timeout_ns.min(t))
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
            return self.fail_ch("ipc.send.err", channel, Error::InvalidInput);
        }
        let Some((peer, endpoint)) = self.active_channel(channel) else {
            return self.fail_ch("ipc.send.err", channel, Error::NotFound);
        };
        self.enforce_sandbox(CapabilityKind::IpcConnect, &endpoint, true)?;
        if !self.channels.contains_key(&peer) {
            return self.fail_ch("ipc.send.err", channel, Error::BrokenPipe);
        }
        if self.hit(F_IPC) {
            let d = format!("ch={} crc={:08x}", channel.0, crc32(payload));
            return self.fail("fault.ipc_drop", d, Error::Io);
        }
        let peer_ep = self.channels.get_mut(&peer).ok_or(Error::BrokenPipe)?;
        if peer_ep.inbox.len() >= MAX_CHANNEL_QUEUE {
            return self.fail_ch("ipc.send.err", channel, Error::WouldBlock);
        }
        peer_ep.inbox.push_back(payload.to_vec());
        self.rec_crc("ipc.send", &format!("ch={}", channel.0), payload);
        Ok(())
    }

    fn recv(&mut self, channel: ChannelId, buf: &mut [u8]) -> Result<usize> {
        let Some((peer, endpoint)) = self.active_channel(channel) else {
            return self.fail_ch("ipc.recv.err", channel, Error::NotFound);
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
            return self.fail_ch("ipc.recv.err", channel, err);
        };
        if buf.len() < msg.len() {
            return self.fail_ch("ipc.recv.err", channel, Error::InvalidInput);
        }
        let msg = ep.inbox.pop_front().ok_or(Error::WouldBlock)?;
        buf[..msg.len()].copy_from_slice(&msg);
        self.rec_crc("ipc.recv", &format!("ch={}", channel.0), &msg);
        Ok(msg.len())
    }

    fn close_channel(&mut self, channel: ChannelId) -> Result<()> {
        if self.active_channel(channel).is_none() {
            return self.fail_ch("ipc.close.err", channel, Error::NotFound);
        }
        self.channels.remove(&channel);
        self.record("ipc.close", format!("ch={}", channel.0));
        Ok(())
    }
}

impl Display for SimPal {
    fn list_outputs(&self) -> Result<Vec<DisplayOutput>> {
        let it = self.outputs.values().map(|o| (o.name.clone(), o.clone()));
        let out = self.filter_sandbox_list(CapabilityKind::Display, "Display list_outputs", it)?;
        self.record("display.list", format!("count={}", out.len()));
        Ok(out)
    }

    fn set_mode(&mut self, id: u32, mode: DisplayMode) -> Result<()> {
        let Some(o) = self.outputs.get(&id) else {
            return self.fail_code("display.mode.err", &format!("id={id}"), Error::NotFound);
        };
        let name = o.name.clone();
        self.enforce_sandbox(CapabilityKind::Display, &name, true)?;
        self.outputs
            .get_mut(&id)
            .ok_or(Error::NotFound)?
            .current_mode = mode;
        let d = format!(
            "id={id} name={name} {}x{}@{}",
            mode.width, mode.height, mode.refresh_mhz
        );
        self.record("display.mode", d);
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
        let norm = self.prep_path(path, false, CapabilityKind::ReadPath, false, "fs.read.err")?;
        if self.durable_dirs.contains(&norm) {
            return self.fail_code("fs.read.err", &norm, Error::InvalidInput);
        }
        let data = if let Some((d, _)) = self.dirty_files.get(&norm) {
            d.clone()
        } else if let Some(d) = self.durable_files.get(&norm) {
            d.clone()
        } else {
            return self.fail_code("fs.read.err", &norm, Error::NotFound);
        };
        self.rec_crc("fs.read", &norm, &data);
        Ok(data)
    }

    fn write_file(&mut self, path: &str, data: &[u8]) -> Result<()> {
        let norm = self.prep_write_file(path, "fs.write.err")?;
        let in_place = self.durable_files.contains_key(&norm);
        if self.hit(F_IO) {
            let (outcome, partial) = match self.rng.range_u64(3) {
                0 => ("old", None),
                1 => ("empty", Some(Vec::new())),
                _ => ("torn", Some(data[..self.torn_cut_len(data.len())].to_vec())),
            };
            if let Some(bytes) = partial {
                self.dirty_files.insert(norm.clone(), (bytes, in_place));
            }
            let d = format!("{norm} outcome={outcome}");
            return self.fail("fault.io_write", d, Error::Io);
        }
        self.dirty_files
            .insert(norm.clone(), (data.to_vec(), in_place));
        self.rec_crc("fs.write_dirty", &norm, data);
        Ok(())
    }

    fn sync_file(&mut self, path: &str) -> Result<()> {
        let norm = self.prep_path(path, false, CapabilityKind::WritePath, true, "fs.sync.err")?;
        if self.durable_dirs.contains(&norm) {
            return self.fail_code("fs.sync.err", &norm, Error::InvalidInput);
        }
        if !self.file_exists_now(&norm) {
            return self.fail_code("fs.sync.err", &norm, Error::NotFound);
        }
        if self.hit(F_FSYNC) {
            let outcome = match self.dirty_files.remove(&norm) {
                Some((d, true)) => self.apply_partial_disk_outcome(&norm, d, "old"),
                Some((d, false)) => self.apply_partial_disk_outcome(&norm, d, "lost"),
                None => "clean",
            };
            let d = format!("{norm} outcome={outcome}");
            return self.fail("fault.fsync_err", d, Error::Io);
        }
        self.maybe_power_cut("fault.power_cut_before_sync", &norm)?;
        if let Some((d, _)) = self.dirty_files.remove(&norm) {
            self.durable_files.insert(norm.clone(), d);
        }
        self.record("fs.sync", norm);
        Ok(())
    }

    fn sync_fs(&mut self, path: &str) -> Result<()> {
        let norm = self.prep_path(
            path,
            true,
            CapabilityKind::WritePath,
            true,
            "fs.sync_fs.err",
        )?;
        if !self.durable_dirs.contains(&norm) && !self.file_exists_now(&norm) {
            return self.fail_code("fs.sync_fs.err", &norm, Error::NotFound);
        }
        let matching: Vec<String> = self
            .dirty_files
            .keys()
            .filter(|k| path_under_prefix(k, &norm))
            .cloned()
            .collect();
        if self.hit(F_FSYNC) {
            for k in &matching {
                if let Some(p) = self.dirty_files.remove(k) {
                    let _ = self.resolve_dirty_entry_on_disk(k, p);
                }
            }
            return self.fail("fault.fsync_err_fs", norm, Error::Io);
        }
        self.maybe_power_cut("fault.power_cut_sync_fs", &norm)?;
        let flushed = matching.len();
        for k in matching {
            if let Some((d, _)) = self.dirty_files.remove(&k) {
                self.durable_files.insert(k, d);
            }
        }
        self.record("fs.sync_fs", format!("{norm} flushed={flushed}"));
        Ok(())
    }

    fn write_atomic(&mut self, path: &str, data: &[u8]) -> Result<()> {
        let norm = self.prep_write_file(path, "fs.write_atomic.err")?;
        if self.hit(F_IO) {
            return self.fail("fault.io_write_atomic", norm, Error::Io);
        }
        let tags = ("fault.fsync_err_atomic", "fault.power_cut_atomic");
        if let Some(res) =
            self.try_atomic_fault(&norm, tags, ("pre_rename", "post_rename"), Some(data))
        {
            return res;
        }
        self.dirty_files.remove(&norm);
        self.durable_files.insert(norm.clone(), data.to_vec());
        self.rec_crc("fs.write_atomic", &norm, data);
        Ok(())
    }

    fn remove_file(&mut self, path: &str) -> Result<()> {
        let norm = self.norm_path(path, false, "fs.remove.err")?;
        self.check_writable(&norm, "fs.remove.err")?;
        self.check_ancestors(&norm, "fs.remove.err")?;
        if !self.file_exists_now(&norm) {
            return self.fail_code("fs.remove.err", &norm, Error::NotFound);
        }
        let tags = ("fault.fsync_err_remove", "fault.power_cut_remove");
        if let Some(res) = self.try_atomic_fault(&norm, tags, ("pre_unlink", "post_unlink"), None) {
            return res;
        }
        self.dirty_files.remove(&norm);
        self.durable_files.remove(&norm);
        self.record("fs.remove", norm);
        Ok(())
    }

    fn exists(&self, path: &str) -> Result<bool> {
        let norm = self.prep_path(path, true, CapabilityKind::ReadPath, false, "fs.exists.err")?;
        let present = self.durable_dirs.contains(&norm) || self.file_exists_now(&norm);
        self.record("fs.exists", format!("{norm} present={present}"));
        Ok(present)
    }

    fn file_size(&self, path: &str) -> Result<u64> {
        let norm = self.prep_path(path, false, CapabilityKind::ReadPath, false, "fs.size.err")?;
        if self.durable_dirs.contains(&norm) {
            return self.fail_code("fs.size.err", &norm, Error::InvalidInput);
        }
        let Some(len) = self
            .dirty_files
            .get(&norm)
            .map(|(d, _)| d.len() as u64)
            .or_else(|| self.durable_files.get(&norm).map(|d| d.len() as u64))
        else {
            return self.fail_code("fs.size.err", &norm, Error::NotFound);
        };
        self.record("fs.size", format!("{norm} len={len}"));
        Ok(len)
    }

    fn list_dir(&self, prefix: &str) -> Result<Vec<String>> {
        let norm = self.prep_path(prefix, true, CapabilityKind::ReadPath, false, "fs.list.err")?;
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
        let all = self
            .durable_files
            .keys()
            .chain(self.dirty_files.keys())
            .chain(&self.durable_dirs);
        for key in all {
            if let Some(child) = key.strip_prefix(&base).and_then(|r| r.split('/').next())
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

    fn create_dir(&mut self, path: &str) -> Result<()> {
        let norm = self.prep_path(path, true, CapabilityKind::WritePath, true, "fs.mkdir.err")?;
        if !self.durable_dirs.contains(&norm) {
            self.check_writable(&norm, "fs.mkdir.err")?;
            if self.file_exists_now(&norm) {
                return self.fail_code("fs.mkdir.err", &norm, Error::InvalidInput);
            }
            self.ensure_ancestors_dirs(&norm)
                .inspect_err(|&e| self.record("fs.mkdir.err", format!("{norm} err={e:?}")))?;
            self.durable_dirs.insert(norm.clone());
        }
        self.record("fs.mkdir", norm);
        Ok(())
    }

    fn set_owner(&mut self, path: &str, uid: u32, gid: u32) -> Result<()> {
        let norm = self.prep_path(path, false, CapabilityKind::WritePath, true, "fs.chown.err")?;
        if !self.file_exists_now(&norm) {
            return self.fail_code("fs.chown.err", &norm, Error::NotFound);
        }
        self.record("fs.chown", format!("{norm} {uid}:{gid}"));
        Ok(())
    }

    fn canonical_location(&self, path: &str) -> Result<String> {
        let norm = normalize_storage_path(path)?;
        Ok(format!("sim:{}{norm}", self.instance_id))
    }

    fn mount(&mut self, src: &str, tgt: &str, fs: &str, fl: MountFlags, data: &str) -> Result<()> {
        let remount = fl.contains(MountFlags::REMOUNT);
        let bad_nul = [src, fs, data].iter().any(|s| s.as_bytes().contains(&0));
        if bad_nul || (fs.is_empty() && !remount && !fl.contains(MountFlags::BIND)) {
            return self.fail_code("fs.mount.err", tgt, Error::InvalidInput);
        }
        let norm = self.prep_path(tgt, true, CapabilityKind::WritePath, true, "fs.mount.err")?;
        if self.file_exists_now(&norm) {
            return self.fail_code("fs.mount.err", &norm, Error::InvalidInput);
        }
        if remount {
            let Some(m) = self.mounts.get_mut(&norm) else {
                return self.fail_code("fs.mount.err", &norm, Error::NotFound);
            };
            (m.flags, m.data) = (fl, data.to_owned());
            if !src.is_empty() {
                m.source = src.to_owned();
            }
            if !fs.is_empty() {
                m.fstype = fs.to_owned();
            }
        } else {
            if self.mounts.contains_key(&norm) {
                return self.fail_code("fs.mount.err", &norm, Error::AlreadyExists);
            }
            let _ = self.ensure_ancestors_dirs(&norm);
            self.durable_dirs.insert(norm.clone());
            let ent = MountEntry {
                source: src.to_owned(),
                target: norm.clone(),
                fstype: fs.to_owned(),
                flags: fl,
                data: data.to_owned(),
            };
            self.mounts.insert(norm.clone(), ent);
        }
        let d = format!(
            "src={src} tgt={norm} fs={fs} flags={:#x} data={data}",
            fl.bits()
        );
        self.record("fs.mount", d);
        Ok(())
    }

    fn mount_kernel_fs(&mut self) -> Result<()> {
        let nx = MountFlags::NO_SUID | MountFlags::NO_DEV | MountFlags::NO_EXEC;
        for (src, tgt, fs, fl) in [
            ("proc", "/proc", "proc", nx),
            ("sysfs", "/sys", "sysfs", nx),
            ("devtmpfs", "/dev", "devtmpfs", MountFlags::NO_SUID),
        ] {
            match self.mount(src, tgt, fs, fl, "") {
                Ok(()) => {}
                Err(Error::AlreadyExists)
                    if self.mounts.get(tgt).is_some_and(|m| m.fstype == fs) => {}
                Err(e) => return Err(e),
            }
        }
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

    fn block_size(&self, path: &str) -> Result<u64> {
        let norm = self.prep_path(path, false, CapabilityKind::ReadPath, false, "blk.size.err")?;
        if self.durable_dirs.contains(&norm) {
            return self.fail_code("blk.size.err", &norm, Error::InvalidInput);
        }
        let Some(data) = self
            .dirty_files
            .get(&norm)
            .map(|(d, _)| d)
            .or_else(|| self.durable_files.get(&norm))
        else {
            return self.fail_code("blk.size.err", &norm, Error::NotFound);
        };
        self.record("blk.size", format!("{norm} len={}", data.len()));
        Ok(data.len() as u64)
    }

    fn block_read_at(&self, path: &str, offset: u64, buf: &mut [u8]) -> Result<()> {
        let norm = self.prep_path(path, false, CapabilityKind::ReadPath, false, "blk.read.err")?;
        if self.durable_dirs.contains(&norm) {
            return self.fail_code("blk.read.err", &norm, Error::InvalidInput);
        }
        let Some(data) = self
            .dirty_files
            .get(&norm)
            .map(|(d, _)| d)
            .or_else(|| self.durable_files.get(&norm))
        else {
            return self.fail_code("blk.read.err", &norm, Error::NotFound);
        };
        let start = usize::try_from(offset).map_err(|_| Error::InvalidInput)?;
        let end = start.checked_add(buf.len()).ok_or(Error::InvalidInput)?;
        if end > data.len() {
            return self.fail_code("blk.read.err", &norm, Error::InvalidInput);
        }
        buf.copy_from_slice(&data[start..end]);
        self.record(
            "blk.read_at",
            format!("{norm} off={offset} len={}", buf.len()),
        );
        Ok(())
    }

    fn block_write_at(&mut self, path: &str, offset: u64, chunk: &[u8]) -> Result<()> {
        let norm = self.prep_path(
            path,
            false,
            CapabilityKind::WritePath,
            true,
            "blk.write.err",
        )?;
        self.check_writable(&norm, "blk.write.err")?;
        if self.durable_dirs.contains(&norm) {
            return self.fail_code("blk.write.err", &norm, Error::InvalidInput);
        }
        if self.hit(F_IO) {
            return self.fail("fault.io_blk_write", norm, Error::Io);
        }
        let start = usize::try_from(offset).map_err(|_| Error::InvalidInput)?;
        let end = start.checked_add(chunk.len()).ok_or(Error::InvalidInput)?;
        let was_durable = self.durable_files.contains_key(&norm);
        let Some(mut disk) = self
            .dirty_files
            .get(&norm)
            .map(|(d, _)| d.clone())
            .or_else(|| self.durable_files.get(&norm).cloned())
        else {
            return self.fail_code("blk.write.err", &norm, Error::NotFound);
        };
        if end > disk.len() {
            return self.fail_code("blk.write.err", &norm, Error::InvalidInput);
        }
        disk[start..end].copy_from_slice(chunk);
        self.dirty_files.insert(norm.clone(), (disk, was_durable));
        self.record(
            "blk.write_at",
            format!("{norm} off={offset} len={}", chunk.len()),
        );
        Ok(())
    }

    fn block_sync(&mut self, path: &str) -> Result<()> {
        self.sync_file(path)
    }

    fn resolve_partlabel(&self, label: &str) -> Result<Option<String>> {
        self.enforce_sandbox(CapabilityKind::ReadPath, "/sys/class/block", false)?;
        if label.is_empty() || label.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return self.fail_code("blk.partlabel.err", label, Error::InvalidInput);
        }
        let found = self.partlabels.get(label).cloned();
        self.record(
            "blk.partlabel",
            format!("{label}->{}", found.as_deref().unwrap_or("none")),
        );
        Ok(found)
    }
}

impl Power for SimPal {
    fn battery_status(&self) -> Result<BatteryStatus> {
        self.enforce_sandbox(CapabilityKind::Power, "*", false)?;
        self.record("power.battery", format!("pct={}", self.battery.percent));
        Ok(self.battery)
    }

    fn memory_stats(&self) -> Result<MemoryStats> {
        self.enforce_sandbox(CapabilityKind::Power, "*", false)?;
        let stats = MemoryStats {
            total_kb: 524_288,
            available_kb: 500_000,
        };
        self.record(
            "power.memory",
            format!("total={} avail={}", stats.total_kb, stats.available_kb),
        );
        Ok(stats)
    }

    fn sched_ext_state(&self) -> Result<String> {
        self.enforce_sandbox(CapabilityKind::Power, "*", false)?;
        let st = if self.sched_ext_attached {
            "enabled:kest_scx"
        } else {
            "disabled"
        };
        self.record("power.sched_ext", String::from(st));
        Ok(String::from(st))
    }

    fn attach_sched_ext(&mut self) -> Result<String> {
        self.enforce_sandbox(CapabilityKind::Power, "*", true)?;
        self.sched_ext_attached = true;
        self.record("power.sched_ext.attach", String::from("kest_scx"));
        Ok(String::from("enabled:kest_scx"))
    }

    fn detach_sched_ext(&mut self) -> Result<()> {
        self.enforce_sandbox(CapabilityKind::Power, "*", true)?;
        self.sched_ext_attached = false;
        self.record("power.sched_ext.detach", String::from("disabled"));
        Ok(())
    }

    fn request_power(&mut self, action: PowerAction) -> Result<()> {
        self.enforce_sandbox(CapabilityKind::Power, "*", true)?;
        self.last_power_action = Some(action);
        self.record("power.request", format!("{action:?}"));
        if matches!(action, PowerAction::PowerOff | PowerAction::Reboot) {
            for (path, (data, _)) in std::mem::take(&mut self.dirty_files) {
                self.durable_files.insert(path, data);
            }
            self.power_cut();
        }
        Ok(())
    }
}

impl Net for SimPal {
    fn list_interfaces(&self) -> Result<Vec<NetInterface>> {
        let it = self
            .net_interfaces
            .values()
            .map(|i| (i.name.clone(), i.clone()));
        let out =
            self.filter_sandbox_list(CapabilityKind::NetClient, "NetClient list_interfaces", it)?;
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

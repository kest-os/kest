//! Deterministic, seeded, fault-injecting in-process PAL simulator (`SimPal`).
//!
//! Uses only ordered collections (`BTreeMap`, `BTreeSet`, `VecDeque`) and a deterministic
//! `SplitMix64` PRNG so identical seeds and workloads always yield identical execution traces
//! and `trace_digest()`.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

use kest_proto::{CapabilityKind, Error, FRAME_HEADER_LEN, MAX_PAYLOAD_LEN, Result, crc32};

use crate::traits::{AsyncIO, Clock, Display, Input, Ipc, Net, Power, Process, Sandbox, Storage};
use crate::types::{
    BatteryState, BatteryStatus, ChannelId, DisplayMode, DisplayOutput, ExitStatus, InputEvent,
    IoEvent, IoInterest, IoSource, IoToken, NetInterface, Pid, PowerAction, ProcessSpec,
    SandboxPolicy, Signal, is_internal_tmp_name, normalize_dir_path, normalize_storage_path,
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
    /// Construct a new PRNG from a 64-bit seed.
    #[inline]
    pub const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    /// Generate the next deterministic `u64`.
    #[inline]
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Generate a uniform value in `0..upper` (returns `0` if `upper == 0`).
    #[inline]
    pub fn range_u64(&mut self, upper: u64) -> u64 {
        if upper == 0 {
            return 0;
        }
        self.next_u64() % upper
    }

    /// Return `true` with probability `bps / 10_000` (basis points, integer arithmetic only).
    #[inline]
    pub fn chance_bps(&mut self, bps: u16) -> bool {
        if bps == 0 {
            return false;
        }
        if bps >= 10_000 {
            return true;
        }
        self.range_u64(10_000) < u64::from(bps)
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
}

#[derive(Clone, Debug)]
struct SimChannelEndpoint {
    peer: ChannelId,
    endpoint: String,
    inbox: VecDeque<Vec<u8>>,
}

#[derive(Clone, Copy, Debug)]
struct IoRegistration {
    source: IoSource,
    interest: IoInterest,
}

/// Deterministic, fault-injecting in-process simulator implementing all 10 PAL traits.
pub struct SimPal {
    seed: u64,
    rng: SimRng,
    fault_config: FaultConfig,
    scheduled_power_cut_before_sync: u32,
    scheduled_io_error_on_write: u32,
    scheduled_fsync_error: u32,
    scheduled_process_crash: u32,
    scheduled_ipc_drop: u32,
    fault_count: u64,
    boot_generation: u64,
    monotonic_ns: u64,
    wall_ns: u64,
    sandbox: Option<SandboxPolicy>,
    durable_files: BTreeMap<String, Vec<u8>>,
    durable_dirs: BTreeSet<String>,
    dirty_files: BTreeMap<String, DirtyWrite>,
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
        let mut durable_dirs = BTreeSet::new();
        durable_dirs.insert(String::from("/"));

        Self {
            seed,
            rng: SimRng::new(seed),
            fault_config: FaultConfig::default(),
            scheduled_power_cut_before_sync: 0,
            scheduled_io_error_on_write: 0,
            scheduled_fsync_error: 0,
            scheduled_process_crash: 0,
            scheduled_ipc_drop: 0,
            fault_count: 0,
            boot_generation: 1,
            monotonic_ns: 1_000_000_000,
            wall_ns: 1_700_000_000_000_000_000,
            sandbox: None,
            durable_files: BTreeMap::new(),
            durable_dirs,
            dirty_files: BTreeMap::new(),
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
        let mut outputs = BTreeMap::new();
        outputs.insert(
            1,
            DisplayOutput {
                id: 1,
                name: String::from("eDP-1"),
                connected: true,
                current_mode: DisplayMode {
                    width: 1920,
                    height: 1080,
                    refresh_mhz: 60_000,
                },
                scale_percent: 100,
            },
        );
        outputs
    }

    fn default_net_interfaces() -> BTreeMap<String, NetInterface> {
        let mut net_interfaces = BTreeMap::new();
        net_interfaces.insert(
            String::from("eth0"),
            NetInterface {
                name: String::from("eth0"),
                up: true,
                link_detected: true,
                mtu: 1500,
            },
        );
        net_interfaces.insert(
            String::from("wlan0"),
            NetInterface {
                name: String::from("wlan0"),
                up: false,
                link_detected: false,
                mtu: 1500,
            },
        );
        net_interfaces
    }

    /// Seed used to initialize this simulator.
    #[inline]
    pub const fn seed(&self) -> u64 {
        self.seed
    }

    /// Mutable access to the simulator's deterministic PRNG for test drivers.
    #[inline]
    pub fn rng_mut(&mut self) -> &mut SimRng {
        &mut self.rng
    }

    /// Configure probabilistic fault injection rates.
    pub fn set_fault_config(&mut self, config: FaultConfig) {
        self.fault_config = config;
        self.record(
            "fault.config",
            format!(
                "power_cut={} io_err={} fsync_err={} proc_crash={} ipc_drop={}",
                config.power_cut_before_sync_bps,
                config.io_error_on_write_bps,
                config.fsync_error_bps,
                config.process_crash_bps,
                config.ipc_drop_bps
            ),
        );
    }

    /// Total number of injected/triggered faults observed so far.
    #[inline]
    pub const fn fault_count(&self) -> u64 {
        self.fault_count
    }

    /// Number of simulated boots (increments on each [`SimPal::power_cut`]).
    #[inline]
    pub const fn boot_generation(&self) -> u64 {
        self.boot_generation
    }

    /// Most recent [`PowerAction`] requested, if any.
    #[inline]
    pub const fn last_power_action(&self) -> Option<PowerAction> {
        self.last_power_action
    }

    /// Create an IPC channel pair bound to a named logical endpoint for scoped capability checks.
    pub fn create_named_channel(&mut self, endpoint: &str) -> Result<(ChannelId, ChannelId)> {
        self.enforce_sandbox(CapabilityKind::IpcConnect, endpoint, false)?;
        let id_a = ChannelId(self.next_channel_id);
        let id_b = ChannelId(self.next_channel_id + 1);
        self.next_channel_id += 2;
        let ep = endpoint.to_owned();
        self.channels.insert(
            id_a,
            SimChannelEndpoint {
                peer: id_b,
                endpoint: ep.clone(),
                inbox: VecDeque::new(),
            },
        );
        self.channels.insert(
            id_b,
            SimChannelEndpoint {
                peer: id_a,
                endpoint: ep,
                inbox: VecDeque::new(),
            },
        );
        self.record(
            "ipc.create",
            format!("ep={endpoint} a={} b={}", id_a.0, id_b.0),
        );
        Ok((id_a, id_b))
    }

    /// Inject a deterministic immediate or operation-triggered fault.
    pub fn inject_fault(&mut self, fault: SimFault) -> Result<()> {
        match fault {
            SimFault::PowerCutBeforeSync => {
                self.scheduled_power_cut_before_sync += 1;
                self.record("fault.schedule", String::from("power_cut_before_sync"));
            }
            SimFault::IoErrorOnWrite => {
                self.scheduled_io_error_on_write += 1;
                self.record("fault.schedule", String::from("io_error_on_write"));
            }
            SimFault::FsyncError => {
                self.scheduled_fsync_error += 1;
                self.record("fault.schedule", String::from("fsync_error"));
            }
            SimFault::ProcessCrash(Some(pid)) => {
                let Some(proc_entry) = self.processes.get_mut(&pid) else {
                    self.record("fault.err", format!("proc_crash pid={} NotFound", pid.0));
                    return Err(Error::NotFound);
                };
                if proc_entry.exit_status.is_none() {
                    proc_entry.exit_status = Some(ExitStatus::Signaled(11));
                    self.fault_count += 1;
                    self.record("fault.proc_crash", format!("pid={}", pid.0));
                }
            }
            SimFault::ProcessCrash(None) => {
                self.scheduled_process_crash += 1;
                self.record("fault.schedule", String::from("process_crash"));
            }
            SimFault::IpcDrop => {
                self.scheduled_ipc_drop += 1;
                self.record("fault.schedule", String::from("ipc_drop"));
            }
            SimFault::DisplayHotplug {
                mut output,
                connected,
            } => {
                output.connected = connected;
                let id = output.id;
                let name = output.name.clone();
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

    fn resolve_dirty_entry_on_disk(&mut self, path: &str, entry: DirtyWrite) -> &'static str {
        if entry.in_place_over_durable {
            match self.rng.range_u64(4) {
                0 => "old",
                1 => {
                    self.durable_files.insert(path.to_owned(), Vec::new());
                    "empty"
                }
                2 => {
                    let cut = self.torn_cut_len(entry.data.len());
                    self.durable_files
                        .insert(path.to_owned(), entry.data[..cut].to_vec());
                    "torn"
                }
                _ => {
                    self.durable_files.insert(path.to_owned(), entry.data);
                    "new"
                }
            }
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
    ///
    /// - Unsynced in-place overwrites (`write_file` over durable files) resolve via `SimRng`
    ///   to realistic crash outcomes: old contents, 0-byte truncated, torn prefix, or new contents.
    /// - Newly created unsynced files are lost.
    /// - All volatile state resets (monotonic clock to `0`, sandbox cleared, processes/IPC/IO/
    ///   input/display/net/scheduled-faults cleared) while durable storage survives.
    pub fn power_cut(&mut self) {
        let dirty = std::mem::take(&mut self.dirty_files);
        let mut outcomes = Vec::new();
        for (path, entry) in dirty {
            let kind = self.resolve_dirty_entry_on_disk(&path, entry);
            outcomes.push(format!("{path}:{kind}"));
        }

        // Reset all volatile OS state for fresh boot.
        self.monotonic_ns = 0;
        self.wall_ns = self.wall_ns.saturating_add(1_000_000);
        self.sandbox = None;
        self.io_registry.clear();
        self.channels.clear();
        self.next_channel_id = 1;
        self.processes.clear();
        self.next_pid = 100;
        self.input_queue.clear();
        self.outputs = Self::default_outputs();
        self.net_interfaces = Self::default_net_interfaces();
        self.scheduled_power_cut_before_sync = 0;
        self.scheduled_io_error_on_write = 0;
        self.scheduled_fsync_error = 0;
        self.scheduled_process_crash = 0;
        self.scheduled_ipc_drop = 0;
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

    /// Mark a simulated process as exited with `status`.
    pub fn complete_process(&mut self, pid: Pid, status: ExitStatus) -> Result<()> {
        let Some(proc_entry) = self.processes.get_mut(&pid) else {
            self.record("proc.exit.err", format!("pid={} err=NotFound", pid.0));
            return Err(Error::NotFound);
        };
        proc_entry.exit_status = Some(status);
        self.record("proc.exit", format!("pid={} status={status:?}", pid.0));
        Ok(())
    }

    /// Read-only view of committed durable files.
    pub fn durable_files(&self) -> &BTreeMap<String, Vec<u8>> {
        &self.durable_files
    }

    /// Snapshot copy of the deterministic execution trace.
    pub fn trace(&self) -> Vec<TraceEntry> {
        self.trace.borrow().clone()
    }

    /// Number of recorded trace entries.
    pub fn trace_len(&self) -> usize {
        self.trace.borrow().len()
    }

    /// Compute a deterministic 64-bit FNV-1a digest over execution trace events and durable state.
    ///
    /// Deliberately excludes the raw seed so identical behavior produces identical digests
    /// and digest differences prove real behavioral divergence.
    pub fn trace_digest(&self) -> u64 {
        let mut h: u64 = 0xCBF2_9CE4_8422_2325;
        fn mix(h: &mut u64, bytes: &[u8]) {
            for &b in bytes {
                *h ^= u64::from(b);
                *h = h.wrapping_mul(0x0000_0100_0000_01B3);
            }
        }
        mix(&mut h, &self.fault_count.to_le_bytes());
        mix(&mut h, &self.boot_generation.to_le_bytes());
        for entry in self.trace.borrow().iter() {
            mix(&mut h, &entry.seq.to_le_bytes());
            mix(&mut h, &entry.monotonic_ns.to_le_bytes());
            mix(&mut h, entry.tag.as_bytes());
            mix(&mut h, &[0xFF]);
            mix(&mut h, entry.detail.as_bytes());
            mix(&mut h, &[0xFE]);
        }
        for dir in &self.durable_dirs {
            mix(&mut h, dir.as_bytes());
            mix(&mut h, &[0xFC]);
        }
        for (path, data) in &self.durable_files {
            mix(&mut h, path.as_bytes());
            mix(&mut h, &[0xFD]);
            mix(&mut h, &(data.len() as u64).to_le_bytes());
            mix(&mut h, data);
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

    fn enforce_sandbox(&self, kind: CapabilityKind, scope: &str, mutating: bool) -> Result<()> {
        if let Some(policy) = &self.sandbox
            && !policy.allows_access(kind, scope, mutating)
        {
            self.record("sandbox.deny", format!("{kind:?} mut={mutating} {scope}"));
            return Err(Error::PermissionDenied);
        }
        Ok(())
    }

    fn file_exists_now(&self, norm: &str) -> bool {
        self.dirty_files.contains_key(norm) || self.durable_files.contains_key(norm)
    }

    /// Reject any path whose strict ancestor is an existing regular file (`ENOTDIR` parity).
    fn check_ancestors_not_files(&self, norm: &str) -> Result<()> {
        if norm == "/" {
            return Ok(());
        }
        let segments: Vec<&str> = norm.trim_start_matches('/').split('/').collect();
        if segments.len() <= 1 {
            return Ok(());
        }
        let mut acc = String::new();
        for seg in &segments[..segments.len() - 1] {
            acc.push('/');
            acc.push_str(seg);
            if self.file_exists_now(&acc) {
                return Err(Error::InvalidInput);
            }
        }
        Ok(())
    }

    fn ensure_ancestors_dirs(&mut self, norm_file: &str) -> Result<()> {
        self.check_ancestors_not_files(norm_file)?;
        let segments: Vec<&str> = norm_file.trim_start_matches('/').split('/').collect();
        if segments.len() <= 1 {
            return Ok(());
        }
        let mut acc = String::new();
        for seg in &segments[..segments.len() - 1] {
            acc.push('/');
            acc.push_str(seg);
            self.durable_dirs.insert(acc.clone());
        }
        Ok(())
    }

    /// Compute level-triggered readiness directly from current state in deterministic token order.
    fn evaluate_io_ready(&self, out: &mut Vec<IoEvent>) -> usize {
        let mut count = 0;
        for (&token, reg) in &self.io_registry {
            let ev = match reg.source {
                IoSource::Ipc(ch) => match self.channels.get(&ch) {
                    None => Some(IoEvent {
                        token,
                        readable: false,
                        writable: false,
                        hangup: true,
                    }),
                    Some(ep) => {
                        let peer_alive = self.channels.contains_key(&ep.peer);
                        let has_msg = !ep.inbox.is_empty();
                        let peer_has_space = self
                            .channels
                            .get(&ep.peer)
                            .is_some_and(|p| p.inbox.len() < MAX_CHANNEL_QUEUE);
                        let r = (has_msg || !peer_alive) && reg.interest.readable;
                        let w = peer_alive && peer_has_space && reg.interest.writable;
                        let hup = !peer_alive;
                        if r || w || hup {
                            Some(IoEvent {
                                token,
                                readable: r,
                                writable: w,
                                hangup: hup,
                            })
                        } else {
                            None
                        }
                    }
                },
                IoSource::Process(pid) => {
                    let exited = self
                        .processes
                        .get(&pid)
                        .is_none_or(|p| p.exit_status.is_some());
                    if exited {
                        Some(IoEvent {
                            token,
                            readable: reg.interest.readable,
                            writable: false,
                            hangup: true,
                        })
                    } else {
                        None
                    }
                }
                IoSource::Input => {
                    if !self.input_queue.is_empty() && reg.interest.readable {
                        Some(IoEvent {
                            token,
                            readable: true,
                            writable: false,
                            hangup: false,
                        })
                    } else {
                        None
                    }
                }
                IoSource::Timer(deadline_ns) => {
                    if self.monotonic_ns >= deadline_ns && reg.interest.readable {
                        Some(IoEvent {
                            token,
                            readable: true,
                            writable: false,
                            hangup: false,
                        })
                    } else {
                        None
                    }
                }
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
                IoSource::Timer(deadline_ns) if reg.interest.readable => {
                    Some(deadline_ns.saturating_sub(self.monotonic_ns))
                }
                _ => None,
            })
            .min()
    }

    fn should_inject_io_write_error(&mut self) -> bool {
        if self.scheduled_io_error_on_write > 0 {
            self.scheduled_io_error_on_write -= 1;
            self.fault_count += 1;
            return true;
        }
        if self.rng.chance_bps(self.fault_config.io_error_on_write_bps) {
            self.fault_count += 1;
            return true;
        }
        false
    }

    fn should_inject_fsync_error(&mut self) -> bool {
        if self.scheduled_fsync_error > 0 {
            self.scheduled_fsync_error -= 1;
            self.fault_count += 1;
            return true;
        }
        if self.rng.chance_bps(self.fault_config.fsync_error_bps) {
            self.fault_count += 1;
            return true;
        }
        false
    }

    fn should_inject_power_cut_before_sync(&mut self) -> bool {
        if self.scheduled_power_cut_before_sync > 0 {
            self.scheduled_power_cut_before_sync -= 1;
            self.fault_count += 1;
            return true;
        }
        if self
            .rng
            .chance_bps(self.fault_config.power_cut_before_sync_bps)
        {
            self.fault_count += 1;
            return true;
        }
        false
    }

    fn should_inject_process_crash(&mut self) -> bool {
        if self.scheduled_process_crash > 0 {
            self.scheduled_process_crash -= 1;
            self.fault_count += 1;
            return true;
        }
        if self.rng.chance_bps(self.fault_config.process_crash_bps) {
            self.fault_count += 1;
            return true;
        }
        false
    }

    fn should_inject_ipc_drop(&mut self) -> bool {
        if self.scheduled_ipc_drop > 0 {
            self.scheduled_ipc_drop -= 1;
            self.fault_count += 1;
            return true;
        }
        if self.rng.chance_bps(self.fault_config.ipc_drop_bps) {
            self.fault_count += 1;
            return true;
        }
        false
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
            self.record("proc.spawn.err", String::from("err=InvalidInput"));
            return Err(Error::InvalidInput);
        }
        self.enforce_sandbox(CapabilityKind::ProcessSpawn, &spec.program, true)?;

        if let Some(child_policy) = &spec.sandbox {
            if let Err(err) = child_policy.validate() {
                self.record("proc.spawn.err", format!("sandbox_invalid err={err:?}"));
                return Err(err);
            }
            if let Some(active) = &self.sandbox
                && !child_policy.is_subset_of(active)
            {
                self.record(
                    "proc.spawn.err",
                    format!("prog={} err=SandboxWidenDenied", spec.program),
                );
                return Err(Error::PermissionDenied);
            }
        }

        if let Some(ch) = spec.ipc_channel
            && !self.channels.contains_key(&ch)
        {
            self.record(
                "proc.spawn.err",
                format!("prog={} ch={} err=NotFound", spec.program, ch.0),
            );
            return Err(Error::NotFound);
        }

        let pid = Pid(self.next_pid);
        self.next_pid += 1;
        let crashed = self.should_inject_process_crash();
        let exit_status = if crashed {
            Some(ExitStatus::Signaled(11))
        } else {
            None
        };
        self.processes.insert(
            pid,
            SimProcess {
                program: spec.program.clone(),
                exit_status,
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
        if crashed {
            self.record("fault.proc_crash", detail);
        } else {
            self.record("proc.spawn", detail);
        }
        Ok(pid)
    }

    fn try_wait(&mut self, pid: Pid) -> Result<Option<ExitStatus>> {
        let Some(entry) = self.processes.get(&pid) else {
            self.record("proc.wait.err", format!("pid={} err=NotFound", pid.0));
            return Err(Error::NotFound);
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
        let exited_pid = self
            .processes
            .iter()
            .find_map(|(&pid, p)| p.exit_status.map(|_| pid));
        match exited_pid {
            Some(pid) => Ok(self.try_wait(pid)?.map(|st| (pid, st))),
            None => {
                self.record("proc.wait_any.none", String::new());
                Ok(None)
            }
        }
    }

    fn signal(&mut self, pid: Pid, sig: Signal) -> Result<()> {
        let Some(entry) = self.processes.get_mut(&pid) else {
            self.record(
                "proc.signal.err",
                format!("pid={} sig={sig:?} err=NotFound", pid.0),
            );
            return Err(Error::NotFound);
        };
        if entry.exit_status.is_none() {
            entry.exit_status = Some(ExitStatus::Signaled(sig.as_num()));
        }
        self.record("proc.signal", format!("pid={} sig={sig:?}", pid.0));
        Ok(())
    }
}

impl Sandbox for SimPal {
    fn apply_sandbox(&mut self, policy: &SandboxPolicy) -> Result<()> {
        if let Err(err) = policy.validate() {
            self.record("sandbox.apply.err", format!("err={err:?}"));
            return Err(err);
        }
        if let Some(current) = &self.sandbox
            && !policy.is_subset_of(current)
        {
            self.record("sandbox.widen_denied", format!("policy={policy:?}"));
            return Err(Error::PermissionDenied);
        }
        self.sandbox = Some(policy.clone());
        self.record("sandbox.apply", format!("policy={policy:?}"));
        Ok(())
    }

    fn check_capability(&self, kind: CapabilityKind, scope: &str) -> Result<()> {
        let res = self.enforce_sandbox(kind, scope, kind == CapabilityKind::WritePath);
        if res.is_ok() {
            self.record("sandbox.allow", format!("{kind:?} {scope}"));
        }
        res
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
        if self.io_registry.contains_key(&token) {
            self.record(
                "io.register.err",
                format!("token={} err=AlreadyExists", token.0),
            );
            return Err(Error::AlreadyExists);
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
            self.record(
                "io.deregister.err",
                format!("token={} err=NotFound", token.0),
            );
            return Err(Error::NotFound);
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
            match self.next_timer_wait_ns() {
                Some(timer_dt) => timeout_ns.min(timer_dt),
                None => timeout_ns,
            }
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
            self.record("ipc.send.err", format!("ch={} err=InvalidInput", channel.0));
            return Err(Error::InvalidInput);
        }
        let Some((peer, endpoint)) = self
            .channels
            .get(&channel)
            .map(|ep| (ep.peer, ep.endpoint.clone()))
        else {
            self.record("ipc.send.err", format!("ch={} err=NotFound", channel.0));
            return Err(Error::NotFound);
        };
        self.enforce_sandbox(CapabilityKind::IpcConnect, &endpoint, true)?;
        if !self.channels.contains_key(&peer) {
            self.record("ipc.send.err", format!("ch={} err=BrokenPipe", channel.0));
            return Err(Error::BrokenPipe);
        }
        if self.should_inject_ipc_drop() {
            self.record(
                "fault.ipc_drop",
                format!("ch={} crc={:08x}", channel.0, crc32(payload)),
            );
            return Err(Error::Io);
        }
        let peer_ep = self.channels.get_mut(&peer).ok_or(Error::BrokenPipe)?;
        if peer_ep.inbox.len() >= MAX_CHANNEL_QUEUE {
            self.record("ipc.send.err", format!("ch={} err=WouldBlock", channel.0));
            return Err(Error::WouldBlock);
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
        let Some((peer, endpoint)) = self
            .channels
            .get(&channel)
            .map(|ep| (ep.peer, ep.endpoint.clone()))
        else {
            self.record("ipc.recv.err", format!("ch={} err=NotFound", channel.0));
            return Err(Error::NotFound);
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
            self.record("ipc.recv.err", format!("ch={} err={err:?}", channel.0));
            return Err(err);
        };
        if buf.len() < msg.len() {
            self.record("ipc.recv.err", format!("ch={} err=InvalidInput", channel.0));
            return Err(Error::InvalidInput);
        }
        let msg = ep.inbox.pop_front().ok_or(Error::WouldBlock)?;
        buf[..msg.len()].copy_from_slice(&msg);
        self.record(
            "ipc.recv",
            format!("ch={} len={} crc={:08x}", channel.0, msg.len(), crc32(&msg)),
        );
        Ok(msg.len())
    }

    fn close_channel(&mut self, channel: ChannelId) -> Result<()> {
        if self.channels.remove(&channel).is_none() {
            self.record("ipc.close.err", format!("ch={} err=NotFound", channel.0));
            return Err(Error::NotFound);
        }
        self.record("ipc.close", format!("ch={}", channel.0));
        Ok(())
    }
}

impl Display for SimPal {
    fn list_outputs(&self) -> Result<Vec<DisplayOutput>> {
        if let Some(policy) = &self.sandbox {
            if !policy.has_any_grant(CapabilityKind::Display) {
                self.record("sandbox.deny", String::from("Display list_outputs"));
                return Err(Error::PermissionDenied);
            }
            let filtered: Vec<DisplayOutput> = self
                .outputs
                .values()
                .filter(|o| policy.allows_access(CapabilityKind::Display, &o.name, false))
                .cloned()
                .collect();
            self.record("display.list", format!("count={}", filtered.len()));
            return Ok(filtered);
        }
        let all: Vec<DisplayOutput> = self.outputs.values().cloned().collect();
        self.record("display.list", format!("count={}", all.len()));
        Ok(all)
    }

    fn set_mode(&mut self, output_id: u32, mode: DisplayMode) -> Result<()> {
        let Some(out_name) = self.outputs.get(&output_id).map(|o| o.name.clone()) else {
            self.record("display.mode.err", format!("id={output_id} err=NotFound"));
            return Err(Error::NotFound);
        };
        self.enforce_sandbox(CapabilityKind::Display, &out_name, true)?;
        let out = self.outputs.get_mut(&output_id).ok_or(Error::NotFound)?;
        out.current_mode = mode;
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
        let mut count = 0;
        while let Some(ev) = self.input_queue.pop_front() {
            out.push(ev);
            count += 1;
        }
        self.record("input.poll", format!("count={count}"));
        Ok(count)
    }
}

impl Storage for SimPal {
    fn read_file(&self, path: &str) -> Result<Vec<u8>> {
        let norm = match normalize_storage_path(path) {
            Ok(n) => n,
            Err(e) => {
                self.record("fs.read.err", format!("{path} err={e:?}"));
                return Err(e);
            }
        };
        self.enforce_sandbox(CapabilityKind::ReadPath, &norm, false)?;
        if let Err(e) = self.check_ancestors_not_files(&norm) {
            self.record("fs.read.err", format!("{norm} err={e:?}"));
            return Err(e);
        }
        if self.durable_dirs.contains(&norm) {
            self.record("fs.read.err", format!("{norm} err=InvalidInput"));
            return Err(Error::InvalidInput);
        }
        let data = if let Some(dirty) = self.dirty_files.get(&norm) {
            dirty.data.clone()
        } else if let Some(durable) = self.durable_files.get(&norm) {
            durable.clone()
        } else {
            self.record("fs.read.err", format!("{norm} err=NotFound"));
            return Err(Error::NotFound);
        };
        self.record(
            "fs.read",
            format!("{norm} len={} crc={:08x}", data.len(), crc32(&data)),
        );
        Ok(data)
    }

    fn write_file(&mut self, path: &str, data: &[u8]) -> Result<()> {
        let norm = match normalize_storage_path(path) {
            Ok(n) => n,
            Err(e) => {
                self.record("fs.write.err", format!("{path} err={e:?}"));
                return Err(e);
            }
        };
        self.enforce_sandbox(CapabilityKind::WritePath, &norm, true)?;
        if self.durable_dirs.contains(&norm) {
            self.record("fs.write.err", format!("{norm} err=InvalidInput"));
            return Err(Error::InvalidInput);
        }
        if let Err(e) = self.ensure_ancestors_dirs(&norm) {
            self.record("fs.write.err", format!("{norm} err={e:?}"));
            return Err(e);
        }
        if self.should_inject_io_write_error() {
            let in_place = self.durable_files.contains_key(&norm);
            let outcome = match self.rng.range_u64(3) {
                0 => "old",
                1 => {
                    self.dirty_files.insert(
                        norm.clone(),
                        DirtyWrite {
                            data: Vec::new(),
                            in_place_over_durable: in_place,
                        },
                    );
                    "empty"
                }
                _ => {
                    let cut = self.torn_cut_len(data.len());
                    self.dirty_files.insert(
                        norm.clone(),
                        DirtyWrite {
                            data: data[..cut].to_vec(),
                            in_place_over_durable: in_place,
                        },
                    );
                    "torn"
                }
            };
            self.record("fault.io_write", format!("{norm} outcome={outcome}"));
            return Err(Error::Io);
        }
        let in_place_over_durable = self.durable_files.contains_key(&norm);
        self.dirty_files.insert(
            norm.clone(),
            DirtyWrite {
                data: data.to_vec(),
                in_place_over_durable,
            },
        );
        self.record(
            "fs.write_dirty",
            format!("{norm} len={} crc={:08x}", data.len(), crc32(data)),
        );
        Ok(())
    }

    fn sync_file(&mut self, path: &str) -> Result<()> {
        let norm = match normalize_storage_path(path) {
            Ok(n) => n,
            Err(e) => {
                self.record("fs.sync.err", format!("{path} err={e:?}"));
                return Err(e);
            }
        };
        self.enforce_sandbox(CapabilityKind::WritePath, &norm, true)?;
        if let Err(e) = self.check_ancestors_not_files(&norm) {
            self.record("fs.sync.err", format!("{norm} err={e:?}"));
            return Err(e);
        }
        if self.durable_dirs.contains(&norm) {
            self.record("fs.sync.err", format!("{norm} err=InvalidInput"));
            return Err(Error::InvalidInput);
        }
        if !self.file_exists_now(&norm) {
            self.record("fs.sync.err", format!("{norm} err=NotFound"));
            return Err(Error::NotFound);
        }
        if self.should_inject_fsync_error() {
            // Model Linux page-cache writeback failure: dirty pages are dropped/uncertain
            // so a bare sync_file retry without rewriting cannot guarantee durability.
            let outcome = if let Some(pending) = self.dirty_files.remove(&norm) {
                if pending.in_place_over_durable {
                    self.resolve_dirty_entry_on_disk(&norm, pending)
                } else {
                    match self.rng.range_u64(4) {
                        0 => "lost",
                        1 => {
                            self.durable_files.insert(norm.clone(), Vec::new());
                            "empty"
                        }
                        2 => {
                            let cut = self.torn_cut_len(pending.data.len());
                            self.durable_files
                                .insert(norm.clone(), pending.data[..cut].to_vec());
                            "torn"
                        }
                        _ => {
                            self.durable_files.insert(norm.clone(), pending.data);
                            "new"
                        }
                    }
                }
            } else {
                "clean"
            };
            self.record("fault.fsync_err", format!("{norm} outcome={outcome}"));
            return Err(Error::Io);
        }
        if self.should_inject_power_cut_before_sync() {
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

    fn write_atomic(&mut self, path: &str, data: &[u8]) -> Result<()> {
        let norm = match normalize_storage_path(path) {
            Ok(n) => n,
            Err(e) => {
                self.record("fs.write_atomic.err", format!("{path} err={e:?}"));
                return Err(e);
            }
        };
        self.enforce_sandbox(CapabilityKind::WritePath, &norm, true)?;
        if self.durable_dirs.contains(&norm) {
            self.record("fs.write_atomic.err", format!("{norm} err=InvalidInput"));
            return Err(Error::InvalidInput);
        }
        if let Err(e) = self.ensure_ancestors_dirs(&norm) {
            self.record("fs.write_atomic.err", format!("{norm} err={e:?}"));
            return Err(e);
        }
        if self.should_inject_io_write_error() {
            self.record("fault.io_write_atomic", norm);
            return Err(Error::Io);
        }
        if self.should_inject_fsync_error() {
            // Uncertain commit outcome: pre-rename (old) OR post-rename (complete new), never torn.
            let post_rename = (self.rng.next_u64() & 1) == 1;
            if post_rename {
                self.dirty_files.remove(&norm);
                self.durable_files.insert(norm.clone(), data.to_vec());
            }
            self.record(
                "fault.fsync_err_atomic",
                format!(
                    "{norm} cut={}",
                    if post_rename {
                        "post_rename"
                    } else {
                        "pre_rename"
                    }
                ),
            );
            return Err(Error::Io);
        }
        if self.should_inject_power_cut_before_sync() {
            // Model both pre-rename (old survives) and post-rename (complete new survives) cuts.
            let post_rename = (self.rng.next_u64() & 1) == 1;
            if post_rename {
                self.dirty_files.remove(&norm);
                self.durable_files.insert(norm.clone(), data.to_vec());
            }
            self.record(
                "fault.power_cut_atomic",
                format!(
                    "{norm} cut={}",
                    if post_rename {
                        "post_rename"
                    } else {
                        "pre_rename"
                    }
                ),
            );
            self.power_cut();
            return Err(Error::PowerCut);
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
        let norm = match normalize_storage_path(path) {
            Ok(n) => n,
            Err(e) => {
                self.record("fs.remove.err", format!("{path} err={e:?}"));
                return Err(e);
            }
        };
        self.enforce_sandbox(CapabilityKind::WritePath, &norm, true)?;
        if let Err(e) = self.check_ancestors_not_files(&norm) {
            self.record("fs.remove.err", format!("{norm} err={e:?}"));
            return Err(e);
        }
        if self.durable_dirs.contains(&norm) {
            self.record("fs.remove.err", format!("{norm} err=InvalidInput"));
            return Err(Error::InvalidInput);
        }
        if !self.file_exists_now(&norm) {
            self.record("fs.remove.err", format!("{norm} err=NotFound"));
            return Err(Error::NotFound);
        }
        if self.should_inject_fsync_error() {
            // Uncertain commit outcome: pre-unlink (still exists) OR post-unlink (removed).
            let post_unlink = (self.rng.next_u64() & 1) == 1;
            if post_unlink {
                self.dirty_files.remove(&norm);
                self.durable_files.remove(&norm);
            }
            self.record(
                "fault.fsync_err_remove",
                format!(
                    "{norm} cut={}",
                    if post_unlink {
                        "post_unlink"
                    } else {
                        "pre_unlink"
                    }
                ),
            );
            return Err(Error::Io);
        }
        if self.should_inject_power_cut_before_sync() {
            let post_unlink = (self.rng.next_u64() & 1) == 1;
            if post_unlink {
                self.dirty_files.remove(&norm);
                self.durable_files.remove(&norm);
            }
            self.record(
                "fault.power_cut_remove",
                format!(
                    "{norm} cut={}",
                    if post_unlink {
                        "post_unlink"
                    } else {
                        "pre_unlink"
                    }
                ),
            );
            self.power_cut();
            return Err(Error::PowerCut);
        }
        self.dirty_files.remove(&norm);
        self.durable_files.remove(&norm);
        self.record("fs.remove", norm);
        Ok(())
    }

    fn exists(&self, path: &str) -> Result<bool> {
        let norm = match normalize_dir_path(path) {
            Ok(n) => n,
            Err(e) => {
                self.record("fs.exists.err", format!("{path} err={e:?}"));
                return Err(e);
            }
        };
        self.enforce_sandbox(CapabilityKind::ReadPath, &norm, false)?;
        if let Err(e) = self.check_ancestors_not_files(&norm) {
            self.record("fs.exists.err", format!("{norm} err={e:?}"));
            return Err(e);
        }
        let present = self.durable_dirs.contains(&norm) || self.file_exists_now(&norm);
        self.record("fs.exists", format!("{norm} present={present}"));
        Ok(present)
    }

    fn list_dir(&self, prefix: &str) -> Result<Vec<String>> {
        let norm = match normalize_dir_path(prefix) {
            Ok(n) => n,
            Err(e) => {
                self.record("fs.list.err", format!("{prefix} err={e:?}"));
                return Err(e);
            }
        };
        self.enforce_sandbox(CapabilityKind::ReadPath, &norm, false)?;
        if let Err(e) = self.check_ancestors_not_files(&norm) {
            self.record("fs.list.err", format!("{norm} err={e:?}"));
            return Err(e);
        }
        if self.file_exists_now(&norm) {
            self.record("fs.list.err", format!("{norm} err=InvalidInput"));
            return Err(Error::InvalidInput);
        }
        if !self.durable_dirs.contains(&norm) {
            self.record("fs.list.err", format!("{norm} err=NotFound"));
            return Err(Error::NotFound);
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
            self.power_cut();
        }
        Ok(())
    }
}

impl Net for SimPal {
    fn list_interfaces(&self) -> Result<Vec<NetInterface>> {
        if let Some(policy) = &self.sandbox {
            if !policy.has_any_grant(CapabilityKind::NetClient) {
                self.record("sandbox.deny", String::from("NetClient list_interfaces"));
                return Err(Error::PermissionDenied);
            }
            let filtered: Vec<NetInterface> = self
                .net_interfaces
                .values()
                .filter(|i| policy.allows_access(CapabilityKind::NetClient, &i.name, false))
                .cloned()
                .collect();
            self.record("net.list", format!("count={}", filtered.len()));
            return Ok(filtered);
        }
        let all: Vec<NetInterface> = self.net_interfaces.values().cloned().collect();
        self.record("net.list", format!("count={}", all.len()));
        Ok(all)
    }

    fn set_interface_up(&mut self, name: &str, up: bool) -> Result<()> {
        self.enforce_sandbox(CapabilityKind::NetBind, name, true)?;
        let Some(iface) = self.net_interfaces.get_mut(name) else {
            self.record("net.set_up.err", format!("iface={name} err=NotFound"));
            return Err(Error::NotFound);
        };
        iface.up = up;
        self.record("net.set_up", format!("iface={name} up={up}"));
        Ok(())
    }
}

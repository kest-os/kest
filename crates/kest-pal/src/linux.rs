//! Real Linux PAL implementation backed by `std` and direct `x86_64` syscalls in [`crate::syscall`].
//!
//! Hardware device traits (`Display`, `Input`, `Net`) return explicit `Err(Error::Unavailable)`
//! until their kernel/DRM/evdev/netlink backends land in Phases 2–4.

use std::collections::hash_map::RandomState;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, Permissions};
use std::hash::BuildHasher;
use std::io::{self, ErrorKind, Read, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::{FileExt, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::os::unix::process::ExitStatusExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use kest_proto::{CapabilityKind, Error, FRAME_HEADER_LEN, MAX_PAYLOAD_LEN, Result};

use crate::syscall::{self as sys, EpollEvent, PreparedSandbox};
use crate::traits::{AsyncIO, Clock, Display, Input, Ipc, Net, Power, Process, Sandbox, Storage};
use crate::types::{
    BatteryState, BatteryStatus, ChannelId, DisplayMode, DisplayOutput, ExitStatus, InputEvent,
    IoEvent, IoInterest, IoSource, IoToken, MemoryStats, MountFlags, NamespaceIds, NetInterface,
    Pid, PowerAction, ProcessSpec, SandboxPolicy, Signal, is_internal_tmp_name, normalize_dir_path,
    normalize_storage_path,
};

static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(1);
static ADOPTED_IPC_FD: AtomicBool = AtomicBool::new(false);

const DEFAULT_ATOMIC_MODE: u32 = 0o600;
const MAX_TMP_ATTEMPTS: usize = 64;
const MAX_IPC_FRAME_LEN: usize = FRAME_HEADER_LEN + MAX_PAYLOAD_LEN;
const EPOLL_BATCH: usize = 64;

struct LinuxChannel {
    peer: ChannelId,
    stream: UnixStream,
    header_buf: [u8; 4],
    header_filled: usize,
    pending_len: Option<usize>,
    body_buf: Vec<u8>,
    write_pending: Vec<u8>,
    write_offset: usize,
    peer_closed_tail: Vec<u8>,
    peer_tail_offset: usize,
    poisoned: bool,
}

impl LinuxChannel {
    fn new(peer: ChannelId, stream: UnixStream) -> Self {
        Self {
            peer,
            stream,
            header_buf: [0; 4],
            header_filled: 0,
            pending_len: None,
            body_buf: Vec::new(),
            write_pending: Vec::new(),
            write_offset: 0,
            peer_closed_tail: Vec::new(),
            peer_tail_offset: 0,
            poisoned: false,
        }
    }

    fn has_pending_write(&self) -> bool {
        self.write_offset < self.write_pending.len()
    }

    fn read_stream_or_tail(&mut self, dst: &mut [u8]) -> Result<usize> {
        loop {
            match self.stream.read(dst) {
                Ok(0) => {
                    let rem = self.peer_closed_tail.len() - self.peer_tail_offset;
                    if rem == 0 {
                        return Ok(0);
                    }
                    let (n, off) = (rem.min(dst.len()), self.peer_tail_offset);
                    dst[..n].copy_from_slice(&self.peer_closed_tail[off..off + n]);
                    self.peer_tail_offset += n;
                    if self.peer_tail_offset == self.peer_closed_tail.len() {
                        self.peer_closed_tail.clear();
                        self.peer_tail_offset = 0;
                    }
                    return Ok(n);
                }
                Ok(n) => return Ok(n),
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == ErrorKind::WouldBlock => return Err(Error::WouldBlock),
                Err(e) => return Err(LinuxPal::map_io_err(e)),
            }
        }
    }

    fn flush_pending(&mut self) -> Result<()> {
        if !self.has_pending_write() {
            return Ok(());
        }
        let n = write_stream_nonblock(&mut self.stream, &self.write_pending[self.write_offset..])?;
        self.write_offset += n;
        if self.has_pending_write() {
            return Err(Error::WouldBlock);
        }
        self.write_pending.clear();
        self.write_offset = 0;
        Ok(())
    }
}

fn write_stream_nonblock(stream: &mut UnixStream, buf: &[u8]) -> Result<usize> {
    let mut off = 0;
    while off < buf.len() {
        match stream.write(&buf[off..]) {
            Ok(0) => return Err(Error::BrokenPipe),
            Ok(n) => off += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(off),
            Err(e) => return Err(LinuxPal::map_io_err(e)),
        }
    }
    Ok(off)
}

struct LinuxIoReg {
    source: IoSource,
    interest: IoInterest,
    raw_fd: i32,
    _owned: Option<OwnedFd>,
}

/// Real Linux backend for Kest PAL traits.
pub struct LinuxPal {
    boot_instant: Instant,
    storage_root: PathBuf,
    orphan_reaping: bool,
    children: BTreeMap<Pid, Child>,
    channels: BTreeMap<ChannelId, LinuxChannel>,
    next_channel_id: u64,
    epoll_fd: Option<OwnedFd>,
    io_registry: BTreeMap<IoToken, LinuxIoReg>,
    active_sandbox: Option<SandboxPolicy>,
    sandbox_poisoned: bool,
    pre_userns_ids: Option<(u32, u32)>,
    proc_task_fd: Option<OwnedFd>,
    input_fds: BTreeMap<String, OwnedFd>,
    input_scan_tick: u8,
    pending_input_err: Option<Error>,
    scx_handle: Option<crate::scx::ScxHandle>,
}

impl LinuxPal {
    /// Create a [`LinuxPal`] whose [`Storage`] operations are rooted at `storage_root`.
    pub fn new(storage_root: PathBuf) -> Self {
        Self {
            boot_instant: Instant::now(),
            storage_root,
            orphan_reaping: sys::getpid() == 1,
            children: BTreeMap::new(),
            channels: BTreeMap::new(),
            next_channel_id: 1,
            epoll_fd: None,
            io_registry: BTreeMap::new(),
            active_sandbox: None,
            sandbox_poisoned: false,
            pre_userns_ids: None,
            proc_task_fd: None,
            input_fds: BTreeMap::new(),
            input_scan_tick: 0,
            pending_input_err: None,
            scx_handle: None,
        }
    }

    /// Explicitly enable or disable PID 1-style `wait4(-1, WNOHANG)` orphan reaping.
    pub fn with_orphan_reaping(mut self, enabled: bool) -> Self {
        self.orphan_reaping = enabled;
        self
    }

    /// Adopt an owned `AF_UNIX`/`SOCK_STREAM` file descriptor into this PAL's IPC table.
    pub fn adopt_ipc_fd(&mut self, fd: OwnedFd) -> Result<ChannelId> {
        Ok(self.insert_external_stream(sys::adopt_owned_unix_stream(fd)?))
    }

    /// Adopt the inherited child IPC channel (`KEST_IPC_FD=3`) once per process.
    pub fn adopt_inherited_ipc_channel(&mut self) -> Result<ChannelId> {
        let raw_fd: i32 = std::env::var("KEST_IPC_FD")
            .map_err(|_| Error::NotFound)?
            .parse()
            .map_err(|_| Error::InvalidInput)?;
        if raw_fd != 3 {
            return Err(Error::InvalidInput);
        }
        if ADOPTED_IPC_FD
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(Error::AlreadyExists);
        }
        match sys::claim_inherited_unix_stream(raw_fd) {
            Ok(stream) => Ok(self.insert_external_stream(stream)),
            Err(e) => {
                ADOPTED_IPC_FD.store(false, Ordering::Release);
                Err(e)
            }
        }
    }

    fn insert_external_stream(&mut self, stream: UnixStream) -> ChannelId {
        let id = ChannelId(self.next_channel_id);
        self.next_channel_id += 1;
        // Peer lives in another process; `ChannelId(0)` is never present in `self.channels`.
        self.channels
            .insert(id, LinuxChannel::new(ChannelId(0), stream));
        id
    }

    fn ensure_epoll(&mut self) -> Result<i32> {
        if let Some(ref ep) = self.epoll_fd {
            return Ok(ep.as_raw_fd());
        }
        let ep = sys::epoll_create_cloexec()?;
        let raw = ep.as_raw_fd();
        self.epoll_fd = Some(ep);
        Ok(raw)
    }

    fn flush_peer_channel(&mut self, peer_id: ChannelId) {
        let cleared = self.channels.get_mut(&peer_id).is_some_and(|p| {
            p.has_pending_write() && {
                let _ = p.flush_pending();
                !p.has_pending_write()
            }
        });
        if cleared {
            self.update_ipc_epoll_mask(peer_id, false);
        }
    }

    fn update_ipc_epoll_mask(&self, ch_id: ChannelId, want_flush_out: bool) {
        let Some(ref ep) = self.epoll_fd else { return };
        for (&token, reg) in &self.io_registry {
            if reg.source == IoSource::Ipc(ch_id) && reg.raw_fd >= 0 {
                let ev = EpollEvent {
                    events: epoll_ipc_mask(reg.interest, want_flush_out),
                    data: token.0,
                };
                let _ = sys::epoll_ctl(ep.as_raw_fd(), sys::EPOLL_CTL_MOD, reg.raw_fd, Some(&ev));
            }
        }
    }

    fn rel_path(logical: &str, allow_root: bool) -> Result<PathBuf> {
        let norm = if allow_root {
            normalize_dir_path(logical)?
        } else {
            normalize_storage_path(logical)?
        };
        Ok(PathBuf::from(norm.trim_start_matches('/')))
    }

    fn split_parent_file(&self, logical: &str) -> Result<(PathBuf, String)> {
        let rel = Self::rel_path(logical, false)?;
        let (p, name) = split_rel_parent(&rel)?;
        Ok((p.to_path_buf(), name.to_owned()))
    }

    fn open_storage_root_fd(&self) -> Result<OwnedFd> {
        let s = self.storage_root.to_str().ok_or(Error::InvalidInput)?;
        sys::open_abs(s, sys::O_RDONLY | sys::O_DIRECTORY)
    }

    fn open_file_beneath(&self, path: &str, flags: u64) -> Result<(PathBuf, OwnedFd)> {
        let rel = Self::rel_path(path, false)?;
        let fd = self.open_beneath(&rel, flags | sys::O_NONBLOCK, 0)?;
        if (sys::fstat_mode(fd.as_raw_fd())? & sys::S_IFMT) != sys::S_IFREG {
            return Err(Error::InvalidInput);
        }
        Ok((rel, fd))
    }

    fn open_dir_beneath(&self, rel: &Path) -> Result<OwnedFd> {
        self.open_beneath(rel, sys::O_RDONLY | sys::O_DIRECTORY, 0)
    }

    fn umount_pinned(&self, rel: &Path) -> Result<()> {
        if rel.as_os_str().is_empty() {
            return sys::umount_nofollow(self.storage_root.to_str().ok_or(Error::InvalidInput)?);
        }
        let (rel_parent, name) = split_rel_parent(rel)?;
        let pfd = self.open_dir_beneath(rel_parent)?;
        // Verify target beneath pinned parent is not a symlink, then drop target fd to avoid EBUSY.
        drop(sys::openat_nofollow(pfd.as_raw_fd(), name, sys::O_PATH, 0)?);
        sys::umount_nofollow(&format!("{}/{name}", proc_fd(pfd.as_raw_fd())))
    }

    fn check_sandbox_access(
        &self,
        kind: CapabilityKind,
        scope: &str,
        mutating: bool,
    ) -> Result<()> {
        if self.sandbox_poisoned {
            return Err(Error::PermissionDenied);
        }
        if self
            .active_sandbox
            .as_ref()
            .is_some_and(|p| !p.allows_access(kind, scope, mutating))
        {
            return Err(Error::PermissionDenied);
        }
        Ok(())
    }

    fn check_child_policy(&self, policy: &SandboxPolicy) -> Result<()> {
        if self.sandbox_poisoned {
            return Err(Error::Internal);
        }
        policy.validate()?;
        if self
            .active_sandbox
            .as_ref()
            .is_some_and(|cur| !policy.is_subset_of(cur))
        {
            return Err(Error::PermissionDenied);
        }
        Ok(())
    }

    fn open_beneath(&self, rel: &Path, flags: u64, mode: u64) -> Result<OwnedFd> {
        let root_fd = self.open_storage_root_fd()?;
        sys::open_beneath(
            root_fd.as_raw_fd(),
            rel.to_str().ok_or(Error::InvalidInput)?,
            flags,
            mode,
        )
    }

    fn map_io_err(err: io::Error) -> Error {
        use ErrorKind::*;
        err.raw_os_error()
            .map(sys::map_errno)
            .unwrap_or_else(|| match err.kind() {
                NotFound => Error::NotFound,
                PermissionDenied => Error::PermissionDenied,
                AlreadyExists => Error::AlreadyExists,
                InvalidInput | IsADirectory | NotADirectory => Error::InvalidInput,
                TimedOut => Error::TimedOut,
                BrokenPipe | ConnectionReset | NotConnected => Error::BrokenPipe,
                WouldBlock => Error::WouldBlock,
                _ => Error::Io,
            })
    }

    fn ensure_parent_dirfd_durable(&self, rel_parent: &Path) -> Result<OwnedFd> {
        let mut cur = self.open_storage_root_fd()?;
        let dir_fl = sys::O_RDONLY | sys::O_DIRECTORY;
        for comp in rel_parent.components() {
            let Component::Normal(seg_os) = comp else {
                return Err(Error::InvalidInput);
            };
            let seg = seg_os.to_str().ok_or(Error::InvalidInput)?;
            cur = match sys::openat_nofollow(cur.as_raw_fd(), seg, dir_fl, 0) {
                Ok(next) => next,
                Err(Error::NotFound) => {
                    match sys::mkdirat(cur.as_raw_fd(), seg, 0o755) {
                        Ok(()) => sys::fsync_fd(cur.as_raw_fd())?,
                        Err(Error::AlreadyExists) => {}
                        Err(e) => return Err(e),
                    }
                    sys::openat_nofollow(cur.as_raw_fd(), seg, dir_fl, 0)?
                }
                Err(e) => return Err(e),
            };
        }
        Ok(cur)
    }

    fn next_tmp_name(&self, file_name: &str) -> String {
        let (seq, pid) = (
            ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed),
            std::process::id(),
        );
        let nonce = RandomState::new().hash_one((file_name, pid, seq, self.now_monotonic_ns()));
        format!(".kest-tmp.{pid}.{seq}.{nonce:016x}")
    }
}

fn epoll_ipc_mask(interest: IoInterest, want_out: bool) -> u32 {
    sys::EPOLLRDHUP
        | if interest.readable { sys::EPOLLIN } else { 0 }
        | if interest.writable || want_out {
            sys::EPOLLOUT
        } else {
            0
        }
}

fn proc_fd(fd: i32) -> String {
    format!("/proc/self/fd/{fd}")
}

fn split_rel_parent(rel: &Path) -> Result<(&Path, &str)> {
    let parent = rel.parent().unwrap_or_else(|| Path::new(""));
    let name = rel
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or(Error::InvalidInput)?;
    Ok((parent, name))
}

fn probe_target_mode(pfd: i32, name: &str) -> Result<Option<u32>> {
    match sys::openat_nofollow(pfd, name, sys::O_PATH, 0) {
        Ok(tfd) => Ok(Some(sys::fstat_mode(tfd.as_raw_fd())?)),
        Err(Error::NotFound) => Ok(None),
        Err(e) => Err(e),
    }
}

impl Default for LinuxPal {
    fn default() -> Self {
        Self::new(PathBuf::from("/"))
    }
}

impl Clock for LinuxPal {
    fn now_monotonic_ns(&self) -> u64 {
        u64::try_from(self.boot_instant.elapsed().as_nanos()).unwrap_or(u64::MAX)
    }

    fn now_wall_ns(&self) -> u64 {
        let dur = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::ZERO);
        u64::try_from(dur.as_nanos()).unwrap_or(u64::MAX)
    }

    fn sleep_ns(&mut self, duration_ns: u64) {
        thread::sleep(Duration::from_nanos(duration_ns));
    }
}

impl Process for LinuxPal {
    fn spawn(&mut self, spec: &ProcessSpec) -> Result<Pid> {
        if spec.program.is_empty() {
            return Err(Error::InvalidInput);
        }
        if self.sandbox_poisoned {
            return Err(Error::Internal);
        }
        let (euid, egid) = self.pre_userns_ids.unwrap_or_else(sys::geteuid_egid);
        let drop_ids =
            sys::validate_spawn_ids(euid, egid, spec.sandbox.is_some(), spec.uid, spec.gid)?;
        let prepared_sandbox = match &spec.sandbox {
            Some(policy) => {
                self.check_child_policy(policy)?;
                Some(PreparedSandbox::prepare(
                    policy,
                    self.active_sandbox.is_some(),
                    drop_ids,
                )?)
            }
            None => None,
        };

        let ipc_fd = if let Some(ch_id) = spec.ipc_channel {
            let ch = self.channels.get_mut(&ch_id).ok_or(Error::NotFound)?;
            if ch.poisoned {
                return Err(Error::CorruptFrame);
            }
            ch.flush_pending()?;
            Some(ch.stream.as_raw_fd())
        } else {
            None
        };

        let mut cmd = Command::new(&spec.program);
        if spec.clear_env {
            cmd.env_clear();
        }
        cmd.args(&spec.args);
        for (k, v) in &spec.env {
            cmd.env(k, v);
        }
        if ipc_fd.is_some() {
            cmd.env("KEST_IPC_FD", "3");
        } else {
            cmd.env_remove("KEST_IPC_FD");
        }
        if let Some(cwd) = &spec.cwd {
            cmd.current_dir(cwd);
        }
        if ipc_fd.is_some() || prepared_sandbox.is_some() || drop_ids.is_some() {
            sys::configure_child_pre_exec(&mut cmd, ipc_fd, prepared_sandbox, drop_ids);
        }

        let child = cmd.spawn().map_err(Self::map_io_err)?;
        let pid = Pid(child.id());
        self.children.insert(pid, child);
        // Transfer ownership of passed IPC endpoint to child so peer observes hangup on exit.
        if let Some(ch_id) = spec.ipc_channel {
            let _ = self.close_channel(ch_id);
        }
        Ok(pid)
    }

    fn try_wait(&mut self, pid: Pid) -> Result<Option<ExitStatus>> {
        let child = self.children.get_mut(&pid).ok_or(Error::NotFound)?;
        match child.try_wait() {
            Ok(None) => Ok(None),
            Ok(Some(st)) => {
                self.children.remove(&pid);
                Ok(Some(
                    st.code()
                        .map(ExitStatus::Exited)
                        .or_else(|| st.signal().map(ExitStatus::Signaled))
                        .unwrap_or(ExitStatus::Exited(1)),
                ))
            }
            Err(e) if e.raw_os_error() == Some(sys::ECHILD) => {
                self.children.remove(&pid);
                Err(Error::NotFound)
            }
            Err(e) => Err(Self::map_io_err(e)),
        }
    }

    fn wait_any(&mut self) -> Result<Option<(Pid, ExitStatus)>> {
        let pids: Vec<Pid> = self.children.keys().copied().collect();
        for pid in pids {
            match self.try_wait(pid) {
                Ok(Some(status)) => return Ok(Some((pid, status))),
                Ok(None) | Err(Error::NotFound) => continue,
                Err(e) => return Err(e),
            }
        }
        if self.orphan_reaping
            && let Some((raw_pid, ws)) = sys::wait4_nohang(-1)?
        {
            let pid = Pid(raw_pid);
            self.children.remove(&pid);
            let st = if (ws & 0x7f) == 0 {
                ExitStatus::Exited((ws >> 8) & 0xff)
            } else {
                ExitStatus::Signaled(ws & 0x7f)
            };
            return Ok(Some((pid, st)));
        }
        Ok(None)
    }

    fn signal(&mut self, pid: Pid, sig: Signal) -> Result<()> {
        if !self.children.contains_key(&pid) {
            return Err(Error::NotFound);
        }
        sys::kill(
            i32::try_from(pid.0).map_err(|_| Error::InvalidInput)?,
            sig.as_num(),
        )
    }
}

impl Sandbox for LinuxPal {
    fn apply_sandbox(&mut self, policy: &SandboxPolicy) -> Result<()> {
        self.check_child_policy(policy)?;
        // Hold `/proc/self/task` fd across Landlock layers so multi-thread checks never fail open.
        if self.proc_task_fd.is_none() {
            let fl = sys::O_RDONLY | sys::O_DIRECTORY;
            self.proc_task_fd =
                Some(sys::open_abs("/proc/self/task", fl).map_err(|_| Error::PermissionDenied)?);
        }
        let task_fd = self.proc_task_fd.as_ref().ok_or(Error::PermissionDenied)?;
        if sys::count_dir_entries(task_fd.as_raw_fd()).map_err(|_| Error::PermissionDenied)? != 1 {
            return Err(Error::PermissionDenied);
        }
        let pre_ids = sys::geteuid_egid();
        let creating_userns = self.active_sandbox.is_none() && pre_ids.0 != 0;
        let prepared = PreparedSandbox::prepare(policy, self.active_sandbox.is_some(), None)?;
        if let Err((mutated, errno)) = prepared.apply_async_signal_safe() {
            self.sandbox_poisoned |= mutated;
            return Err(sys::map_errno(errno));
        }
        if creating_userns {
            self.pre_userns_ids = Some(pre_ids);
        }
        self.active_sandbox = Some(policy.clone());
        Ok(())
    }

    fn check_capability(&self, kind: CapabilityKind, scope: &str) -> Result<()> {
        self.check_sandbox_access(kind, scope, kind == CapabilityKind::WritePath)
    }

    fn active_policy(&self) -> Option<&SandboxPolicy> {
        self.active_sandbox.as_ref()
    }

    fn current_namespaces(&self) -> Result<NamespaceIds> {
        Ok(NamespaceIds {
            net: read_ns_inode("net")?,
            uts: read_ns_inode("uts")?,
            ipc: read_ns_inode("ipc")?,
        })
    }
}

fn read_ns_inode(kind: &str) -> Result<u64> {
    let target = fs::read_link(format!("/proc/self/ns/{kind}")).map_err(LinuxPal::map_io_err)?;
    let num = target
        .to_str()
        .and_then(|s| s.strip_prefix(kind)?.strip_prefix(":[")?.strip_suffix(']'))
        .ok_or(Error::Io)?;
    num.parse::<u64>().ok().filter(|&n| n != 0).ok_or(Error::Io)
}

fn map_epoll_event(
    token: IoToken,
    reg: &LinuxIoReg,
    ev_bits: u32,
    buffered_readable: bool,
) -> Option<IoEvent> {
    match reg.source {
        IoSource::Process(_) => Some(IoEvent::hangup(token, reg.interest.readable)),
        IoSource::Timer(_) if (ev_bits & sys::EPOLLIN) != 0 && reg.interest.readable => {
            Some(IoEvent::new(token, true, false, false))
        }
        IoSource::Ipc(_) => {
            let hup = (ev_bits & (sys::EPOLLHUP | sys::EPOLLRDHUP | sys::EPOLLERR)) != 0;
            let readable = ((ev_bits & sys::EPOLLIN) != 0 || buffered_readable || hup)
                && reg.interest.readable;
            let writable = (ev_bits & sys::EPOLLOUT) != 0 && !hup && reg.interest.writable;
            (readable || writable || hup).then_some(IoEvent::new(token, readable, writable, hup))
        }
        _ => None,
    }
}

impl AsyncIO for LinuxPal {
    fn register_io(
        &mut self,
        token: IoToken,
        source: IoSource,
        interest: IoInterest,
    ) -> Result<()> {
        if self.io_registry.contains_key(&token) {
            return Err(Error::AlreadyExists);
        }
        let epfd = self.ensure_epoll()?;
        let (raw_fd, owned, events) = match source {
            IoSource::Ipc(ch_id) => match self.channels.get(&ch_id) {
                Some(ch) => (
                    ch.stream.as_raw_fd(),
                    None,
                    epoll_ipc_mask(interest, ch.has_pending_write()),
                ),
                None => (-1, None, 0),
            },
            IoSource::Timer(dl) => {
                let tfd = sys::create_timerfd_ns(dl.saturating_sub(self.now_monotonic_ns()))?;
                (
                    tfd.as_raw_fd(),
                    Some(tfd),
                    if interest.readable { sys::EPOLLIN } else { 0 },
                )
            }
            IoSource::Process(pid) => {
                if !self.children.contains_key(&pid) {
                    return Err(Error::NotFound);
                }
                match sys::pidfd_open_raw(pid.0, 0) {
                    Ok(pfd) => (pfd.as_raw_fd(), Some(pfd), sys::EPOLLIN),
                    Err(sys::ESRCH) => (-1, None, 0),
                    Err(e) => return Err(sys::map_errno(e)),
                }
            }
            IoSource::Input => return Err(Error::Unavailable),
        };
        if raw_fd >= 0 {
            let ev = EpollEvent {
                events,
                data: token.0,
            };
            sys::epoll_ctl(epfd, sys::EPOLL_CTL_ADD, raw_fd, Some(&ev))?;
        }
        let reg = LinuxIoReg {
            source,
            interest,
            raw_fd,
            _owned: owned,
        };
        self.io_registry.insert(token, reg);
        Ok(())
    }

    fn deregister_io(&mut self, token: IoToken) -> Result<()> {
        let reg = self.io_registry.remove(&token).ok_or(Error::NotFound)?;
        if reg.raw_fd >= 0
            && let Some(ref ep) = self.epoll_fd
        {
            let _ = sys::epoll_ctl(ep.as_raw_fd(), sys::EPOLL_CTL_DEL, reg.raw_fd, None);
        }
        Ok(())
    }

    fn poll_io(&mut self, timeout_ns: u64, out: &mut Vec<IoEvent>) -> Result<usize> {
        let (mut emitted, mut buffered_ipc) = (BTreeSet::new(), BTreeSet::new());
        for (&token, reg) in &self.io_registry {
            if reg.raw_fd < 0 {
                let ev = match reg.source {
                    IoSource::Ipc(_) => IoEvent::hangup(token, false),
                    IoSource::Process(_) => IoEvent::hangup(token, reg.interest.readable),
                    _ => continue,
                };
                out.push(ev);
                emitted.insert(token);
            } else if let IoSource::Ipc(ch_id) = reg.source
                && reg.interest.readable
                && self.channels.get(&ch_id).is_some_and(|c| {
                    c.peer_tail_offset < c.peer_closed_tail.len()
                        || c.pending_len.is_some_and(|n| c.body_buf.len() >= n)
                })
            {
                buffered_ipc.insert(token);
            }
        }
        let Some(epfd) = self.epoll_fd.as_ref().map(AsRawFd::as_raw_fd) else {
            return Ok(emitted.len());
        };
        let mut raw_events = [EpollEvent::default(); EPOLL_BATCH];
        let deadline = (emitted.is_empty() && buffered_ipc.is_empty() && timeout_ns > 0)
            .then(|| Instant::now() + Duration::from_nanos(timeout_ns));
        loop {
            let timeout_ms = deadline
                .filter(|_| emitted.is_empty() && buffered_ipc.is_empty())
                .map_or(0, |dl| {
                    let ns = dl.saturating_duration_since(Instant::now()).as_nanos();
                    ns.div_ceil(1_000_000).min(i32::MAX as u128) as i32
                });
            let n = sys::epoll_wait(epfd, &mut raw_events, timeout_ms)?;
            let mut flushed = Vec::new();
            for raw in &raw_events[..n] {
                let token = IoToken(raw.data);
                if emitted.contains(&token) {
                    continue;
                }
                let Some(reg) = self.io_registry.get(&token) else {
                    continue;
                };
                let mut ev_bits = raw.events;
                if let IoSource::Ipc(ch_id) = reg.source
                    && (ev_bits & sys::EPOLLOUT) != 0
                    && let Some(ch) = self.channels.get_mut(&ch_id)
                {
                    if ch.has_pending_write() {
                        let _ = ch.flush_pending();
                        if ch.has_pending_write() {
                            ev_bits &= !sys::EPOLLOUT;
                        } else {
                            flushed.push(ch_id);
                        }
                    } else if !reg.interest.writable {
                        flushed.push(ch_id);
                    }
                }
                if let Some(ev) = map_epoll_event(token, reg, ev_bits, buffered_ipc.remove(&token))
                {
                    out.push(ev);
                    emitted.insert(token);
                }
            }
            for ch_id in flushed {
                self.update_ipc_epoll_mask(ch_id, false);
            }
            for token in std::mem::take(&mut buffered_ipc) {
                if emitted.insert(token) {
                    out.push(IoEvent::new(token, true, false, false));
                }
            }
            if !emitted.is_empty() || deadline.is_none_or(|dl| Instant::now() >= dl) {
                break;
            }
        }
        Ok(emitted.len())
    }
}

impl Ipc for LinuxPal {
    fn create_channel(&mut self) -> Result<(ChannelId, ChannelId)> {
        let (a, b) = UnixStream::pair().map_err(Self::map_io_err)?;
        a.set_nonblocking(true).map_err(Self::map_io_err)?;
        b.set_nonblocking(true).map_err(Self::map_io_err)?;
        let (id_a, id_b) = (
            ChannelId(self.next_channel_id),
            ChannelId(self.next_channel_id + 1),
        );
        self.next_channel_id += 2;
        self.channels.insert(id_a, LinuxChannel::new(id_b, a));
        self.channels.insert(id_b, LinuxChannel::new(id_a, b));
        Ok((id_a, id_b))
    }

    fn send(&mut self, channel: ChannelId, payload: &[u8]) -> Result<()> {
        if payload.len() > MAX_IPC_FRAME_LEN {
            return Err(Error::InvalidInput);
        }
        let len_u32 = u32::try_from(payload.len()).map_err(|_| Error::InvalidInput)?;
        let ch = self.channels.get_mut(&channel).ok_or(Error::NotFound)?;
        if ch.poisoned {
            return Err(Error::CorruptFrame);
        }
        let was_pending = ch.has_pending_write();
        ch.flush_pending()?;
        if was_pending {
            self.update_ipc_epoll_mask(channel, false);
        }
        let ch = self.channels.get_mut(&channel).ok_or(Error::NotFound)?;
        let mut framed = Vec::with_capacity(4 + payload.len());
        framed.extend_from_slice(&len_u32.to_le_bytes());
        framed.extend_from_slice(payload);
        let written = write_stream_nonblock(&mut ch.stream, &framed)?;
        if written == 0 {
            return Err(Error::WouldBlock);
        }
        if written < framed.len() {
            ch.write_pending = framed;
            ch.write_offset = written;
            self.update_ipc_epoll_mask(channel, true);
        }
        Ok(())
    }

    fn recv(&mut self, channel: ChannelId, buf: &mut [u8]) -> Result<usize> {
        let peer_id = self.channels.get(&channel).ok_or(Error::NotFound)?.peer;
        self.flush_peer_channel(peer_id);
        let ch = self.channels.get_mut(&channel).ok_or(Error::NotFound)?;
        if ch.poisoned {
            return Err(Error::CorruptFrame);
        }
        let msg_len = match ch.pending_len {
            Some(len) => len,
            None => {
                while ch.header_filled < 4 {
                    let (mut tmp, f) = ([0u8; 4], ch.header_filled);
                    match ch.read_stream_or_tail(&mut tmp[..4 - f])? {
                        0 if f == 0 => return Err(Error::BrokenPipe),
                        0 => {
                            ch.poisoned = true;
                            return Err(Error::CorruptFrame);
                        }
                        n => {
                            ch.header_buf[f..f + n].copy_from_slice(&tmp[..n]);
                            ch.header_filled += n;
                        }
                    }
                }
                let len = u32::from_le_bytes(ch.header_buf) as usize;
                if len > MAX_IPC_FRAME_LEN {
                    ch.poisoned = true;
                    return Err(Error::CorruptFrame);
                }
                ch.pending_len = Some(len);
                ch.body_buf.clear();
                ch.body_buf.reserve(len);
                len
            }
        };
        while ch.body_buf.len() < msg_len {
            let mut chunk = [0u8; 8192];
            let want = (msg_len - ch.body_buf.len()).min(chunk.len());
            let n = ch.read_stream_or_tail(&mut chunk[..want])?;
            if n == 0 {
                return Err(Error::BrokenPipe);
            }
            ch.body_buf.extend_from_slice(&chunk[..n]);
        }
        if buf.len() < msg_len {
            return Err(Error::InvalidInput);
        }
        buf[..msg_len].copy_from_slice(&ch.body_buf[..msg_len]);
        (ch.pending_len, ch.header_filled) = (None, 0);
        ch.body_buf.clear();
        self.flush_peer_channel(peer_id);
        Ok(msg_len)
    }

    fn close_channel(&mut self, channel: ChannelId) -> Result<()> {
        let mut ch = self.channels.remove(&channel).ok_or(Error::NotFound)?;
        let raw_fd = ch.stream.as_raw_fd();
        for reg in self.io_registry.values_mut() {
            if reg.source == IoSource::Ipc(channel) && reg.raw_fd == raw_fd {
                if let Some(ref ep) = self.epoll_fd {
                    let _ = sys::epoll_ctl(ep.as_raw_fd(), sys::EPOLL_CTL_DEL, raw_fd, None);
                }
                reg.raw_fd = -1;
            }
        }
        let _ = ch.flush_pending();
        if ch.has_pending_write()
            && let Some(peer) = self.channels.get_mut(&ch.peer)
        {
            peer.peer_closed_tail
                .extend_from_slice(&ch.write_pending[ch.write_offset..]);
        }
        Ok(())
    }
}

impl Display for LinuxPal {
    fn list_outputs(&self) -> Result<Vec<DisplayOutput>> {
        Err(Error::Unavailable)
    }
    fn set_mode(&mut self, _output_id: u32, _mode: DisplayMode) -> Result<()> {
        Err(Error::Unavailable)
    }
}

impl Input for LinuxPal {
    fn poll_input(&mut self, out: &mut Vec<InputEvent>) -> Result<usize> {
        self.check_sandbox_access(CapabilityKind::Input, "*", false)?;
        if let Some(err) = self.pending_input_err.take() {
            return Err(err);
        }
        let rescan = self.input_fds.is_empty() || (self.input_scan_tick & 15) == 0;
        self.input_scan_tick = self.input_scan_tick.wrapping_add(1);
        if rescan {
            match fs::read_dir("/dev/input") {
                Ok(rd) => {
                    let fl = sys::O_RDONLY | sys::O_NONBLOCK;
                    for ent in rd {
                        let name = ent.map_err(Self::map_io_err)?.file_name();
                        let Some(s) = name.to_str() else { continue };
                        let Some(r) = s.strip_prefix("event") else {
                            continue;
                        };
                        if r.is_empty() || !r.bytes().all(|c| c.is_ascii_digit()) {
                            continue;
                        }
                        let p = format!("/dev/input/{s}");
                        if let std::collections::btree_map::Entry::Vacant(ent) =
                            self.input_fds.entry(p)
                        {
                            match sys::open_abs(ent.key(), fl) {
                                Ok(fd) => {
                                    ent.insert(fd);
                                }
                                Err(Error::NotFound | Error::PermissionDenied) => {}
                                Err(e) => return Err(e),
                            }
                        }
                    }
                }
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => return Err(Self::map_io_err(e)),
            }
        }
        let (mut count, mut b, mut dead, mut first_err) = (0, [0u8; 24], Vec::new(), None);
        for (path, fd) in &self.input_fds {
            loop {
                match sys::read_nonblock_raw(fd.as_raw_fd(), &mut b) {
                    Ok(24) => {
                        if let Some(ev) = parse_evdev(&b) {
                            out.push(ev);
                            count += 1;
                        }
                    }
                    Ok(0) | Err(5 | 6 | 19) => {
                        dead.push(path.clone());
                        break;
                    }
                    Ok(_) | Err(11) => break,
                    Err(e) => {
                        dead.push(path.clone());
                        first_err.get_or_insert_with(|| sys::map_errno(e));
                        break;
                    }
                }
            }
        }
        for p in dead {
            self.input_fds.remove(&p);
        }
        if let Some(e) = first_err {
            if count == 0 {
                return Err(e);
            }
            self.pending_input_err = Some(e);
        }
        Ok(count)
    }
}

impl Storage for LinuxPal {
    fn read_file(&self, path: &str) -> Result<Vec<u8>> {
        let (_, fd) = self.open_file_beneath(path, sys::O_RDONLY | sys::O_NONBLOCK)?;
        let mut buf = Vec::new();
        File::from(fd)
            .read_to_end(&mut buf)
            .map_err(Self::map_io_err)?;
        Ok(buf)
    }

    fn write_file(&mut self, path: &str, data: &[u8]) -> Result<()> {
        let (rel_parent, file_name) = self.split_parent_file(path)?;
        let parent_fd = self.ensure_parent_dirfd_durable(&rel_parent)?;
        let pfd = parent_fd.as_raw_fd();
        // Reject existing non-regular targets (FIFOs, dirs, sockets, devices) before O_TRUNC.
        if let Some(m) = probe_target_mode(pfd, &file_name)?
            && (m & sys::S_IFMT) != sys::S_IFREG
        {
            return Err(Error::InvalidInput);
        }
        let fd = sys::openat_nofollow(
            pfd,
            &file_name,
            sys::O_WRONLY | sys::O_CREAT | sys::O_TRUNC | sys::O_NONBLOCK,
            u64::from(DEFAULT_ATOMIC_MODE),
        )?;
        if (sys::fstat_mode(fd.as_raw_fd())? & sys::S_IFMT) != sys::S_IFREG {
            return Err(Error::InvalidInput);
        }
        File::from(fd).write_all(data).map_err(Self::map_io_err)
    }

    fn sync_file(&mut self, path: &str) -> Result<()> {
        let (rel, fd) = self.open_file_beneath(path, sys::O_RDONLY | sys::O_NONBLOCK)?;
        sys::fsync_fd(fd.as_raw_fd())?;
        let pfd = self.open_dir_beneath(rel.parent().unwrap_or_else(|| Path::new("")))?;
        sys::fsync_fd(pfd.as_raw_fd())
    }

    fn sync_fs(&mut self, path: &str) -> Result<()> {
        let rel = Self::rel_path(path, true)?;
        let fd = self.open_beneath(&rel, sys::O_RDONLY | sys::O_NONBLOCK, 0)?;
        sys::syncfs(fd.as_raw_fd())
    }

    fn write_atomic(&mut self, path: &str, data: &[u8]) -> Result<()> {
        let (rel_parent, file_name) = self.split_parent_file(path)?;
        let parent_fd = self.ensure_parent_dirfd_durable(&rel_parent)?;
        let pfd = parent_fd.as_raw_fd();
        let mode = match probe_target_mode(pfd, &file_name)? {
            Some(m) if (m & sys::S_IFMT) == sys::S_IFDIR => return Err(Error::InvalidInput),
            Some(m) => m & 0o7777,
            None => DEFAULT_ATOMIC_MODE,
        };
        let fl = sys::O_WRONLY | sys::O_CREAT | sys::O_EXCL;
        let (tmp_name, mut f) = (0..MAX_TMP_ATTEMPTS)
            .find_map(|_| {
                let tmp = self.next_tmp_name(&file_name);
                match sys::openat_nofollow(pfd, &tmp, fl, u64::from(mode)) {
                    Ok(fd) => Some(Ok((tmp, File::from(fd)))),
                    Err(Error::AlreadyExists) => None,
                    Err(e) => Some(Err(e)),
                }
            })
            .unwrap_or(Err(Error::AlreadyExists))?;
        let commit = (|| -> Result<()> {
            f.set_permissions(Permissions::from_mode(mode))
                .map_err(Self::map_io_err)?;
            f.write_all(data).map_err(Self::map_io_err)?;
            f.sync_all().map_err(Self::map_io_err)?;
            drop(f);
            sys::renameat(pfd, &tmp_name, pfd, &file_name)
        })();
        if let Err(err) = commit {
            let _ = sys::unlinkat(pfd, &tmp_name, 0);
            return Err(err);
        }
        sys::fsync_fd(pfd)
    }

    fn remove_file(&mut self, path: &str) -> Result<()> {
        let (rel_parent, file_name) = self.split_parent_file(path)?;
        let parent_fd = self.open_dir_beneath(&rel_parent)?;
        let pfd = parent_fd.as_raw_fd();
        match probe_target_mode(pfd, &file_name)? {
            None => return Err(Error::NotFound),
            Some(m) if (m & sys::S_IFMT) == sys::S_IFDIR => return Err(Error::InvalidInput),
            Some(_) => {}
        }
        sys::unlinkat(pfd, &file_name, 0)?;
        sys::fsync_fd(pfd)
    }

    fn exists(&self, path: &str) -> Result<bool> {
        match self.open_beneath(&Self::rel_path(path, true)?, sys::O_PATH, 0) {
            Ok(_) => Ok(true),
            Err(Error::NotFound) => Ok(false),
            Err(e) => Err(e),
        }
    }

    fn file_size(&self, path: &str) -> Result<u64> {
        let fd = self.open_beneath(&Self::rel_path(path, false)?, sys::O_PATH, 0)?;
        let (mode, size) = sys::fstat_mode_and_size(fd.as_raw_fd())?;
        if (mode & sys::S_IFMT) == sys::S_IFREG {
            Ok(size)
        } else {
            Err(Error::InvalidInput)
        }
    }

    fn list_dir(&self, prefix: &str) -> Result<Vec<String>> {
        let dir_fd = self.open_dir_beneath(&Self::rel_path(prefix, true)?)?;
        let mut out = Vec::new();
        for entry in fs::read_dir(proc_fd(dir_fd.as_raw_fd())).map_err(Self::map_io_err)? {
            let name = entry.map_err(Self::map_io_err)?.file_name();
            if let Some(s) = name.to_str()
                && !is_internal_tmp_name(s)
            {
                out.push(s.to_owned());
            }
        }
        out.sort();
        Ok(out)
    }

    fn create_dir(&mut self, path: &str) -> Result<()> {
        let _ = self.ensure_parent_dirfd_durable(&Self::rel_path(path, true)?)?;
        Ok(())
    }

    fn set_owner(&mut self, path: &str, uid: u32, gid: u32) -> Result<()> {
        let (rel_parent, file_name) = self.split_parent_file(path)?;
        let pfd = self.open_dir_beneath(&rel_parent)?;
        sys::fchownat_nofollow(pfd.as_raw_fd(), &file_name, uid, gid)
    }

    fn canonical_location(&self, path: &str) -> Result<String> {
        let norm = normalize_storage_path(path)?;
        let root =
            fs::canonicalize(&self.storage_root).unwrap_or_else(|_| self.storage_root.clone());
        root.join(norm.trim_start_matches('/'))
            .to_str()
            .map(str::to_owned)
            .ok_or(Error::InvalidInput)
    }

    fn mount(&mut self, src: &str, tgt: &str, fs: &str, fl: MountFlags, data: &str) -> Result<()> {
        let rel = Self::rel_path(tgt, true)?;
        let is_bind = fl.contains(MountFlags::BIND);
        let opts =
            MountFlags::READ_ONLY | MountFlags::NO_SUID | MountFlags::NO_DEV | MountFlags::NO_EXEC;
        let two_step = is_bind && !fl.contains(MountFlags::REMOUNT) && !(fl & opts).is_empty();
        let pinned = if two_step && !rel.as_os_str().is_empty() {
            let (rp, n) = split_rel_parent(&rel)?;
            Some((
                self.open_beneath(rp, sys::O_RDONLY | sys::O_DIRECTORY, 0)?,
                n.to_owned(),
            ))
        } else {
            None
        };
        let open_tgt = |of: u64| match &pinned {
            Some((pfd, n)) => sys::openat_nofollow(pfd.as_raw_fd(), n, of, 0),
            None => self.open_beneath(&rel, of, 0),
        };
        let tfd = open_tgt(if is_bind {
            sys::O_PATH
        } else {
            sys::O_PATH | sys::O_DIRECTORY
        })?;
        let p_tgt = proc_fd(tfd.as_raw_fd());
        if !two_step {
            return sys::mount(src, &p_tgt, fs, fl.bits(), data);
        }
        sys::mount(src, &p_tgt, fs, MountFlags::BIND.bits(), data)?;
        drop(tfd);
        let rfl = (MountFlags::REMOUNT | fl).bits();
        let res = open_tgt(sys::O_PATH)
            .and_then(|t2| sys::mount("", &proc_fd(t2.as_raw_fd()), "", rfl, ""));
        if let Err(err) = res {
            let _ = match &pinned {
                Some((p, n)) => sys::umount_nofollow(&format!("{}/{n}", proc_fd(p.as_raw_fd()))),
                None => self.umount_pinned(&rel),
            };
            return Err(err);
        }
        Ok(())
    }

    fn mount_kernel_fs(&mut self) -> Result<()> {
        let nx = (MountFlags::NO_SUID | MountFlags::NO_DEV | MountFlags::NO_EXEC).bits();
        let dev_fl = MountFlags::NO_SUID.bits();
        // Mount /proc first (/proc/self/fd does not exist yet); open_beneath pins non-symlink.
        for (src, rel, fs, fl, pfd) in [
            ("proc", "proc", "proc", nx, false),
            ("sysfs", "sys", "sysfs", nx, true),
            ("devtmpfs", "dev", "devtmpfs", dev_fl, true),
        ] {
            let _ = self.ensure_parent_dirfd_durable(Path::new(rel))?;
            let tfd = self.open_beneath(Path::new(rel), sys::O_PATH | sys::O_DIRECTORY, 0)?;
            let abs = self.storage_root.join(rel);
            let abs_s = abs.to_str().ok_or(Error::InvalidInput)?;
            let tgt = if pfd {
                proc_fd(tfd.as_raw_fd())
            } else {
                abs_s.to_owned()
            };
            match sys::mount_raw(src, &tgt, fs, fl, "") {
                Ok(()) => {}
                Err(sys::EBUSY) if mountinfo_has_fstype(abs_s, fs) => {}
                Err(e) => return Err(sys::map_errno(e)),
            }
        }
        Ok(())
    }

    fn umount(&mut self, target: &str) -> Result<()> {
        self.umount_pinned(&Self::rel_path(target, true)?)
    }

    fn block_size(&self, path: &str) -> Result<u64> {
        let (file, kind) = self.open_block_file(path, false)?;
        if kind == sys::S_IFBLK {
            sys::ioctl_blkgetsize64(file.as_raw_fd())
        } else {
            Ok(file.metadata().map_err(Self::map_io_err)?.len())
        }
    }

    fn block_read_at(&self, path: &str, offset: u64, buf: &mut [u8]) -> Result<()> {
        let (file, _) = self.open_block_file(path, false)?;
        file.read_exact_at(buf, offset).map_err(Self::map_io_err)
    }

    fn block_write_at(&mut self, path: &str, offset: u64, data: &[u8]) -> Result<()> {
        let (file, _) = self.open_block_file(path, true)?;
        file.write_all_at(data, offset).map_err(Self::map_io_err)
    }

    fn block_sync(&mut self, path: &str) -> Result<()> {
        let (file, kind) = self.open_block_file(path, true)?;
        sys::fsync_fd(file.as_raw_fd())?;
        if kind == sys::S_IFBLK {
            let _ = sys::ioctl_blkrrpart(file.as_raw_fd());
        }
        Ok(())
    }

    fn resolve_partlabel(&self, label: &str) -> Result<Option<String>> {
        self.check_sandbox_access(CapabilityKind::ReadPath, "/sys/class/block", false)?;
        if label.is_empty() || label.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(Error::InvalidInput);
        }
        let Ok(rd) = fs::read_dir("/sys/class/block") else {
            return Ok(None);
        };
        let mut entries: Vec<_> = rd.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let Ok(text) = fs::read_to_string(entry.path().join("uevent")) else {
                continue;
            };
            let (mut devname, mut devtype, mut partname) = (None, None, None);
            for line in text.lines() {
                if let Some(v) = line.strip_prefix("DEVNAME=") {
                    devname = Some(v.trim());
                } else if let Some(v) = line.strip_prefix("DEVTYPE=") {
                    devtype = Some(v.trim());
                } else if let Some(v) = line.strip_prefix("PARTNAME=") {
                    partname = Some(v.trim());
                }
            }
            if devtype == Some("partition")
                && partname == Some(label)
                && let Some(name) = devname
                && !name.is_empty()
                && name != "."
                && name != ".."
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            {
                return Ok(Some(format!("/dev/{name}")));
            }
        }
        Ok(None)
    }
}

impl LinuxPal {
    fn open_block_file(&self, path: &str, writable: bool) -> Result<(File, u32)> {
        let cap = if writable {
            CapabilityKind::WritePath
        } else {
            CapabilityKind::ReadPath
        };
        self.check_sandbox_access(cap, path, writable)?;
        let flags = if writable { sys::O_RDWR } else { sys::O_RDONLY } | sys::O_NONBLOCK;
        let file = File::from(self.open_beneath(&Self::rel_path(path, false)?, flags, 0)?);
        let kind = file.metadata().map_err(Self::map_io_err)?.mode() & sys::S_IFMT;
        if kind != sys::S_IFBLK && kind != sys::S_IFREG {
            return Err(Error::InvalidInput);
        }
        Ok((file, kind))
    }
}

impl Power for LinuxPal {
    fn battery_status(&self) -> Result<BatteryStatus> {
        self.check_sandbox_access(CapabilityKind::Power, "*", false)?;
        let dir = fs::read_dir("/sys/class/power_supply").map_err(|_| Error::Unavailable)?;
        for entry in dir.flatten() {
            let base = entry.path();
            let rd = |f: &str| {
                fs::read_to_string(base.join(f))
                    .ok()
                    .map(|s| s.trim().to_owned())
            };
            if rd("type").as_deref() != Some("Battery") || rd("scope").as_deref() == Some("Device")
            {
                continue;
            }
            let percent = rd("capacity")
                .and_then(|s| s.parse::<u8>().ok())
                .filter(|&p| p <= 100)
                .ok_or(Error::Unavailable)?;
            let state = match rd("status").as_deref() {
                Some("Charging") => BatteryState::Charging,
                Some("Discharging") => BatteryState::Discharging,
                Some("Full") => BatteryState::Full,
                _ => BatteryState::Unknown,
            };
            let ru = |f: &str| rd(f)?.parse::<i64>().ok().map(i64::unsigned_abs);
            let mw = ru("power_now").map(|u| u / 1_000).or_else(|| {
                let p =
                    u128::from(ru("current_now")?).saturating_mul(u128::from(ru("voltage_now")?));
                Some((p / 1_000_000_000) as u64)
            });
            return Ok(BatteryStatus {
                percent,
                state,
                power_mw: mw.map_or(0, |v| v.min(u64::from(u32::MAX)) as u32),
            });
        }
        Err(Error::Unavailable)
    }

    fn memory_stats(&self) -> Result<MemoryStats> {
        self.check_sandbox_access(CapabilityKind::Power, "*", false)?;
        let raw = fs::read_to_string("/proc/meminfo").map_err(|_| Error::Unavailable)?;
        let (mut total, mut avail) = (None, None);
        for line in raw.lines() {
            let mut it = line.split_whitespace();
            match (it.next(), it.next().and_then(|v| v.parse::<u64>().ok())) {
                (Some("MemTotal:"), Some(v)) => total = Some(v),
                (Some("MemAvailable:"), Some(v)) => avail = Some(v),
                _ => {}
            }
        }
        Ok(MemoryStats {
            total_kb: total.ok_or(Error::Unavailable)?,
            available_kb: avail.ok_or(Error::Unavailable)?,
        })
    }

    fn sched_ext_state(&self) -> Result<String> {
        self.check_sandbox_access(CapabilityKind::Power, "*", false)?;
        let st = fs::read_to_string("/sys/kernel/sched_ext/state")
            .map_err(|_| Error::Unavailable)?
            .trim()
            .to_owned();
        if st.is_empty() {
            return Err(Error::Unavailable);
        }
        if st == "enabled"
            && let Ok(ops) = fs::read_to_string("/sys/kernel/sched_ext/root/ops")
        {
            let ops = ops.trim();
            if !ops.is_empty() {
                return Ok(format!("enabled:{ops}"));
            }
        }
        Ok(st)
    }

    fn attach_sched_ext(&mut self) -> Result<String> {
        self.check_sandbox_access(CapabilityKind::Power, "*", true)?;
        if self.scx_handle.is_some() && self.sched_ext_state().as_deref() == Ok("enabled:kest_scx")
        {
            return Ok(String::from("enabled:kest_scx"));
        }
        self.scx_handle = None;
        self.scx_handle = Some(crate::scx::attach_kest_scx()?);
        match self.sched_ext_state() {
            Ok(st) => Ok(st),
            Err(e) => {
                self.scx_handle = None;
                Err(e)
            }
        }
    }

    fn detach_sched_ext(&mut self) -> Result<()> {
        self.check_sandbox_access(CapabilityKind::Power, "*", true)?;
        self.scx_handle = None;
        Ok(())
    }

    fn request_power(&mut self, action: PowerAction) -> Result<()> {
        self.check_sandbox_access(CapabilityKind::Power, "*", true)?;
        let restart = match action {
            PowerAction::Suspend => return Err(Error::Unavailable),
            PowerAction::PowerOff => false,
            PowerAction::Reboot => true,
        };
        sys::sync_all_fs();
        sys::reboot_machine(restart)
    }
}

impl Net for LinuxPal {
    fn list_interfaces(&self) -> Result<Vec<NetInterface>> {
        Err(Error::Unavailable)
    }
    fn set_interface_up(&mut self, name: &str, up: bool) -> Result<()> {
        self.check_sandbox_access(CapabilityKind::NetBind, name, true)?;
        sys::set_interface_up(name, up)
    }
    fn rtnetlink_exchange(&mut self, req: &[u8]) -> Result<Vec<u8>> {
        self.check_sandbox_access(CapabilityKind::NetBind, "*", true)?;
        sys::rtnetlink_exchange(req)
    }
}

fn parse_evdev(b: &[u8; 24]) -> Option<InputEvent> {
    let ty = u16::from_le_bytes([b[16], b[17]]);
    let code = u16::from_le_bytes([b[18], b[19]]);
    let val = i32::from_le_bytes([b[20], b[21], b[22], b[23]]);
    if ty != 1 || (val != 0 && val != 1) {
        return None;
    }
    let le = |r: &[u8]| i64::from_le_bytes(r.try_into().unwrap_or([0; 8])).max(0) as u64;
    let ts = le(&b[0..8])
        .saturating_mul(1_000_000_000)
        .saturating_add(le(&b[8..16]).saturating_mul(1_000));
    let pressed = val == 1;
    Some(if code == 116 {
        InputEvent::PowerButton {
            timestamp_ns: ts,
            pressed,
        }
    } else {
        InputEvent::Key {
            timestamp_ns: ts,
            keycode: u32::from(code),
            pressed,
        }
    })
}

fn unescape_mountinfo_path(raw: &str) -> String {
    let (b, mut out, mut i) = (raw.as_bytes(), Vec::with_capacity(raw.len()), 0);
    while i < b.len() {
        if b[i] == b'\\'
            && i + 3 < b.len()
            && b[i + 1..i + 4].iter().all(|c| (b'0'..=b'7').contains(c))
        {
            out.push(((b[i + 1] - b'0') << 6) | ((b[i + 2] - b'0') << 3) | (b[i + 3] - b'0'));
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn mountinfo_has_fstype_in(text: &str, target: &str, expected: &str) -> bool {
    text.lines()
        .filter_map(|l| {
            let (a, b) = l.split_once(" - ")?;
            let mp = unescape_mountinfo_path(a.split_whitespace().nth(4)?);
            (mp == target).then(|| b.split_whitespace().next())?
        })
        .next_back()
        == Some(expected)
}

fn mountinfo_has_fstype(target: &str, expected: &str) -> bool {
    fs::read_to_string("/proc/self/mountinfo")
        .ok()
        .is_some_and(|t| mountinfo_has_fstype_in(&t, target, expected))
}

#[cfg(test)]
mod tests {
    use super::{mountinfo_has_fstype_in, unescape_mountinfo_path};

    #[test]
    fn mountinfo_unescapes_octal_and_checks_topmost_mount() {
        assert_eq!(
            unescape_mountinfo_path(r"/a\040b\011c\012d\134e"),
            "/a b\tc\nd\\e"
        );
        let mi = "1 0 0:1 / /a\\040b\\011c\\134d ro - tmpfs tmpfs rw\n\
                  2 1 0:2 / /a\\040b\\011c\\134d ro - proc proc rw\n";
        assert!(mountinfo_has_fstype_in(mi, "/a b\tc\\d", "proc"));
        assert!(!mountinfo_has_fstype_in(mi, "/a b\tc\\d", "tmpfs"));
    }
}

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
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::ExitStatusExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use kest_proto::{CapabilityKind, Error, FRAME_HEADER_LEN, MAX_PAYLOAD_LEN, Result};

use crate::syscall::{
    self, CLOCK_MONOTONIC, ECHILD, EPOLL_CLOEXEC, EPOLL_CTL_ADD, EPOLL_CTL_DEL, EPOLL_CTL_MOD,
    EPOLLERR, EPOLLHUP, EPOLLIN, EPOLLOUT, EPOLLRDHUP, ESRCH, EpollEvent, Itimerspec,
    LINUX_REBOOT_CMD_POWER_OFF, LINUX_REBOOT_CMD_RESTART, O_CREAT, O_DIRECTORY, O_EXCL, O_NONBLOCK,
    O_PATH, O_RDONLY, O_TRUNC, O_WRONLY, PreparedSandbox, S_IFDIR, S_IFMT, S_IFREG, TFD_CLOEXEC,
    TFD_NONBLOCK, TFD_TIMER_ABSTIME, Timespec, UMOUNT_NOFOLLOW,
};
use crate::traits::{AsyncIO, Clock, Display, Input, Ipc, Net, Power, Process, Sandbox, Storage};
use crate::types::{
    BatteryState, BatteryStatus, ChannelId, DisplayMode, DisplayOutput, ExitStatus, InputEvent,
    IoEvent, IoInterest, IoSource, IoToken, MountFlags, NetInterface, Pid, PowerAction,
    ProcessSpec, SandboxPolicy, Signal, is_internal_tmp_name, normalize_dir_path,
    normalize_storage_path,
};

static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(1);
static ADOPTED_IPC_FD: AtomicBool = AtomicBool::new(false);

const DEFAULT_ATOMIC_MODE: u32 = 0o600;
const MAX_TMP_ATTEMPTS: usize = 64;
const MAX_IPC_FRAME_LEN: usize = FRAME_HEADER_LEN + MAX_PAYLOAD_LEN;
const EPOLL_BATCH: usize = 64;

#[derive(Default)]
struct ChannelBufs {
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

struct LinuxChannel {
    peer: ChannelId,
    stream: UnixStream,
    io: ChannelBufs,
}

impl LinuxChannel {
    fn new(peer: ChannelId, stream: UnixStream) -> Self {
        Self {
            peer,
            stream,
            io: ChannelBufs::default(),
        }
    }

    fn has_buffered_readable(&self) -> bool {
        self.io.peer_tail_offset < self.io.peer_closed_tail.len()
            || self
                .io
                .pending_len
                .is_some_and(|len| self.io.body_buf.len() >= len)
    }

    fn has_pending_write(&self) -> bool {
        self.io.write_offset < self.io.write_pending.len()
    }

    fn read_stream_or_tail(&mut self, dst: &mut [u8]) -> Result<usize> {
        loop {
            match self.stream.read(dst) {
                Ok(0) => {
                    let rem = self.io.peer_closed_tail.len() - self.io.peer_tail_offset;
                    if rem == 0 {
                        return Ok(0);
                    }
                    let n = rem.min(dst.len());
                    let off = self.io.peer_tail_offset;
                    dst[..n].copy_from_slice(&self.io.peer_closed_tail[off..off + n]);
                    self.io.peer_tail_offset += n;
                    if self.io.peer_tail_offset == self.io.peer_closed_tail.len() {
                        self.io.peer_closed_tail.clear();
                        self.io.peer_tail_offset = 0;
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
        while self.io.write_offset < self.io.write_pending.len() {
            match self
                .stream
                .write(&self.io.write_pending[self.io.write_offset..])
            {
                Ok(0) => return Err(Error::BrokenPipe),
                Ok(n) => self.io.write_offset += n,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == ErrorKind::WouldBlock => return Err(Error::WouldBlock),
                Err(e) => return Err(LinuxPal::map_io_err(e)),
            }
        }
        self.io.write_pending.clear();
        self.io.write_offset = 0;
        Ok(())
    }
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
    proc_task_fd: Option<OwnedFd>,
}

impl LinuxPal {
    /// Create a [`LinuxPal`] whose [`Storage`] operations are rooted at `storage_root`.
    pub fn new(storage_root: PathBuf) -> Self {
        Self {
            boot_instant: Instant::now(),
            storage_root,
            orphan_reaping: syscall::getpid() == 1,
            children: BTreeMap::new(),
            channels: BTreeMap::new(),
            next_channel_id: 1,
            epoll_fd: None,
            io_registry: BTreeMap::new(),
            active_sandbox: None,
            sandbox_poisoned: false,
            proc_task_fd: None,
        }
    }

    /// Explicitly enable or disable PID 1-style `wait4(-1, WNOHANG)` orphan reaping.
    pub fn with_orphan_reaping(mut self, enabled: bool) -> Self {
        self.orphan_reaping = enabled;
        self
    }

    /// Adopt an owned `AF_UNIX`/`SOCK_STREAM` file descriptor into this PAL's IPC table.
    pub fn adopt_ipc_fd(&mut self, fd: OwnedFd) -> Result<ChannelId> {
        let stream = syscall::adopt_owned_unix_stream(fd)?;
        Ok(self.insert_external_stream(stream))
    }

    /// Adopt the inherited child IPC channel (`KEST_IPC_FD=3`) once per process.
    ///
    /// Verifies `SO_DOMAIN == AF_UNIX` and `SO_TYPE == SOCK_STREAM` before claiming ownership,
    /// returning `Err(Error::AlreadyExists)` on repeat calls and never closing non-socket fds.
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
        match syscall::claim_inherited_unix_stream(raw_fd) {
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
        let ep = syscall::epoll_create1(EPOLL_CLOEXEC)?;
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
                let mask = EPOLLRDHUP
                    | if reg.interest.readable { EPOLLIN } else { 0 }
                    | if reg.interest.writable || want_flush_out {
                        EPOLLOUT
                    } else {
                        0
                    };
                let ev = EpollEvent {
                    events: mask,
                    data: token.0,
                };
                let _ = syscall::epoll_ctl(ep.as_raw_fd(), EPOLL_CTL_MOD, reg.raw_fd, Some(&ev));
            }
        }
    }

    fn resolve_file_rel(&self, logical: &str) -> Result<PathBuf> {
        Ok(PathBuf::from(
            normalize_storage_path(logical)?.trim_start_matches('/'),
        ))
    }

    fn split_parent_file(&self, logical: &str) -> Result<(PathBuf, String)> {
        let rel = self.resolve_file_rel(logical)?;
        let parent = rel.parent().unwrap_or_else(|| Path::new("")).to_path_buf();
        let name = rel
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or(Error::InvalidInput)?
            .to_owned();
        Ok((parent, name))
    }

    fn resolve_dir_rel(&self, logical: &str) -> Result<PathBuf> {
        let norm = normalize_dir_path(logical)?;
        let trimmed = norm.trim_start_matches('/');
        Ok(if trimmed.is_empty() {
            PathBuf::new()
        } else {
            PathBuf::from(trimmed)
        })
    }

    fn open_storage_root_fd(&self) -> Result<OwnedFd> {
        let root_str = self.storage_root.to_str().ok_or(Error::InvalidInput)?;
        syscall::open_dir_abs(root_str)
    }

    fn open_file_beneath(&self, path: &str, flags: u64) -> Result<(PathBuf, OwnedFd)> {
        let rel = self.resolve_file_rel(path)?;
        let fd = self.open_beneath(&rel, flags | O_NONBLOCK, 0)?;
        if (syscall::fstat_mode(fd.as_raw_fd())? & S_IFMT) != S_IFREG {
            return Err(Error::InvalidInput);
        }
        Ok((rel, fd))
    }

    fn umount_pinned(&self, rel: &Path) -> Result<()> {
        if rel.as_os_str().is_empty() {
            let full = self.storage_root.to_str().ok_or(Error::InvalidInput)?;
            return syscall::umount2(full, UMOUNT_NOFOLLOW);
        }
        let rel_parent = rel.parent().unwrap_or_else(|| Path::new(""));
        let name = rel
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or(Error::InvalidInput)?;
        let pfd = self.open_beneath(rel_parent, O_RDONLY | O_DIRECTORY, 0)?;
        // Verify target beneath pinned parent is not a symlink, then drop target fd to avoid EBUSY.
        let tfd = syscall::openat_nofollow(pfd.as_raw_fd(), name, O_PATH, 0)?;
        drop(tfd);
        syscall::umount2(
            &format!("/proc/self/fd/{}/{name}", pfd.as_raw_fd()),
            UMOUNT_NOFOLLOW,
        )
    }

    fn check_power_cap(&self, mutating: bool) -> Result<()> {
        if self.sandbox_poisoned {
            return Err(Error::PermissionDenied);
        }
        if let Some(p) = &self.active_sandbox
            && !p.allows_access(CapabilityKind::Power, "*", mutating)
        {
            return Err(Error::PermissionDenied);
        }
        Ok(())
    }

    fn open_beneath(&self, rel: &Path, flags: u64, mode: u64) -> Result<OwnedFd> {
        let root_fd = self.open_storage_root_fd()?;
        let rel_str = rel.to_str().ok_or(Error::InvalidInput)?;
        syscall::open_beneath(root_fd.as_raw_fd(), rel_str, flags, mode)
    }

    fn map_io_err(err: io::Error) -> Error {
        if let Some(code) = err.raw_os_error() {
            return syscall::map_errno(code);
        }
        use ErrorKind::*;
        match err.kind() {
            NotFound => Error::NotFound,
            PermissionDenied => Error::PermissionDenied,
            AlreadyExists => Error::AlreadyExists,
            InvalidInput | IsADirectory | NotADirectory => Error::InvalidInput,
            TimedOut => Error::TimedOut,
            BrokenPipe | ConnectionReset | NotConnected => Error::BrokenPipe,
            WouldBlock => Error::WouldBlock,
            _ => Error::Io,
        }
    }

    fn ensure_parent_dirfd_durable(&self, rel_parent: &Path) -> Result<OwnedFd> {
        let mut cur = self.open_storage_root_fd()?;
        for comp in rel_parent.components() {
            let Component::Normal(seg_os) = comp else {
                return Err(Error::InvalidInput);
            };
            let seg = seg_os.to_str().ok_or(Error::InvalidInput)?;
            cur = match syscall::openat_nofollow(cur.as_raw_fd(), seg, O_RDONLY | O_DIRECTORY, 0) {
                Ok(next) => next,
                Err(Error::NotFound) => {
                    match syscall::mkdirat(cur.as_raw_fd(), seg, 0o755) {
                        Ok(()) => syscall::fsync_fd(cur.as_raw_fd())?,
                        Err(Error::AlreadyExists) => {}
                        Err(e) => return Err(e),
                    }
                    syscall::openat_nofollow(cur.as_raw_fd(), seg, O_RDONLY | O_DIRECTORY, 0)?
                }
                Err(e) => return Err(e),
            };
        }
        Ok(cur)
    }

    fn next_tmp_name(&self, file_name: &str) -> String {
        let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let name_hash = fnv1a_64(file_name.as_bytes());
        let nonce = RandomState::new().hash_one((pid, seq, self.now_monotonic_ns()));
        format!(".kest-tmp.{name_hash:016x}.{pid}.{seq}.{nonce:016x}")
    }
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xCBF2_9CE4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01B3);
    }
    h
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
        let prepared_sandbox = if let Some(policy) = &spec.sandbox {
            policy.validate()?;
            if let Some(active) = &self.active_sandbox
                && !policy.is_subset_of(active)
            {
                return Err(Error::PermissionDenied);
            }
            Some(PreparedSandbox::prepare(
                policy,
                self.active_sandbox.is_some(),
            )?)
        } else {
            None
        };

        let ipc_fd = if let Some(ch_id) = spec.ipc_channel {
            let ch = self.channels.get_mut(&ch_id).ok_or(Error::NotFound)?;
            if ch.io.poisoned {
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
        if ipc_fd.is_none() {
            cmd.env_remove("KEST_IPC_FD");
        }
        cmd.args(&spec.args);
        for (k, v) in &spec.env {
            cmd.env(k, v);
        }
        if ipc_fd.is_some() {
            cmd.env("KEST_IPC_FD", "3");
        }
        if let Some(cwd) = &spec.cwd {
            cmd.current_dir(cwd);
        }
        if ipc_fd.is_some() || prepared_sandbox.is_some() {
            syscall::configure_child_pre_exec(&mut cmd, ipc_fd, prepared_sandbox);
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
            Ok(Some(status)) => {
                self.children.remove(&pid);
                Ok(Some(map_exit_status(status)))
            }
            Err(e) if e.raw_os_error() == Some(ECHILD) => {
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
            && let Some((raw_pid, wstatus)) = syscall::wait4_nohang(-1)?
        {
            let pid = Pid(raw_pid);
            self.children.remove(&pid);
            return Ok(Some((pid, decode_wait_status(wstatus))));
        }
        Ok(None)
    }

    fn signal(&mut self, pid: Pid, sig: Signal) -> Result<()> {
        if !self.children.contains_key(&pid) {
            return Err(Error::NotFound);
        }
        let raw_pid = i32::try_from(pid.0).map_err(|_| Error::InvalidInput)?;
        syscall::kill(raw_pid, sig.as_num())
    }
}

fn map_exit_status(status: std::process::ExitStatus) -> ExitStatus {
    if let Some(code) = status.code() {
        ExitStatus::Exited(code)
    } else if let Some(sig) = status.signal() {
        ExitStatus::Signaled(sig)
    } else {
        ExitStatus::Exited(1)
    }
}

fn decode_wait_status(wstatus: i32) -> ExitStatus {
    let sig = wstatus & 0x7f;
    if sig == 0 {
        ExitStatus::Exited((wstatus >> 8) & 0xff)
    } else {
        ExitStatus::Signaled(sig)
    }
}

impl Sandbox for LinuxPal {
    fn apply_sandbox(&mut self, policy: &SandboxPolicy) -> Result<()> {
        if self.sandbox_poisoned {
            return Err(Error::Internal);
        }
        policy.validate()?;
        if let Some(current) = &self.active_sandbox
            && !policy.is_subset_of(current)
        {
            return Err(Error::PermissionDenied);
        }
        // Hold `/proc/self/task` fd across Landlock layers so multi-thread checks never fail open.
        if self.proc_task_fd.is_none() {
            self.proc_task_fd = Some(
                syscall::open_dir_abs("/proc/self/task").map_err(|_| Error::PermissionDenied)?,
            );
        }
        let task_fd = self.proc_task_fd.as_ref().ok_or(Error::PermissionDenied)?;
        if syscall::count_dir_entries(task_fd.as_raw_fd()).map_err(|_| Error::PermissionDenied)?
            != 1
        {
            return Err(Error::PermissionDenied);
        }
        let already = self.active_sandbox.is_some();
        let prepared = PreparedSandbox::prepare(policy, already)?;
        if let Err((mutated, err)) = prepared.apply_current_process() {
            if mutated {
                self.sandbox_poisoned = true;
            }
            return Err(err);
        }
        self.active_sandbox = Some(policy.clone());
        Ok(())
    }

    fn check_capability(&self, kind: CapabilityKind, scope: &str) -> Result<()> {
        if self.sandbox_poisoned {
            return Err(Error::PermissionDenied);
        }
        if let Some(policy) = &self.active_sandbox
            && !policy.allows_access(kind, scope, kind == CapabilityKind::WritePath)
        {
            return Err(Error::PermissionDenied);
        }
        Ok(())
    }

    fn active_policy(&self) -> Option<&SandboxPolicy> {
        self.active_sandbox.as_ref()
    }
}

fn map_epoll_event(
    token: IoToken,
    reg: &LinuxIoReg,
    ev_bits: u32,
    buffered_readable: bool,
) -> Option<IoEvent> {
    match reg.source {
        IoSource::Process(_) => Some(IoEvent::hangup(token, reg.interest.readable)),
        IoSource::Timer(_) if (ev_bits & EPOLLIN) != 0 && reg.interest.readable => {
            Some(IoEvent::new(token, true, false, false))
        }
        IoSource::Ipc(_) => {
            let hup = (ev_bits & (EPOLLHUP | EPOLLRDHUP | EPOLLERR)) != 0;
            let readable =
                ((ev_bits & EPOLLIN) != 0 || buffered_readable || hup) && reg.interest.readable;
            let writable = (ev_bits & EPOLLOUT) != 0 && !hup && reg.interest.writable;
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
                Some(ch) => {
                    let mask = EPOLLRDHUP
                        | if interest.readable { EPOLLIN } else { 0 }
                        | if interest.writable || ch.has_pending_write() {
                            EPOLLOUT
                        } else {
                            0
                        };
                    (ch.stream.as_raw_fd(), None, mask)
                }
                None => (-1, None, 0),
            },
            IoSource::Timer(deadline_ns) => {
                let tfd = syscall::timerfd_create(CLOCK_MONOTONIC, TFD_CLOEXEC | TFD_NONBLOCK)?;
                let rem = deadline_ns.saturating_sub(self.now_monotonic_ns());
                let (flags, val) = if rem == 0 {
                    (
                        TFD_TIMER_ABSTIME,
                        Timespec {
                            tv_sec: 0,
                            tv_nsec: 1,
                        },
                    )
                } else {
                    (
                        0,
                        Timespec {
                            tv_sec: (rem / 1_000_000_000) as i64,
                            tv_nsec: (rem % 1_000_000_000) as i64,
                        },
                    )
                };
                syscall::timerfd_settime(
                    tfd.as_raw_fd(),
                    flags,
                    &Itimerspec {
                        it_interval: Timespec::default(),
                        it_value: val,
                    },
                )?;
                let raw = tfd.as_raw_fd();
                (raw, Some(tfd), if interest.readable { EPOLLIN } else { 0 })
            }
            IoSource::Process(pid) => {
                if !self.children.contains_key(&pid) {
                    return Err(Error::NotFound);
                }
                match syscall::pidfd_open_raw(pid.0, 0) {
                    Ok(pfd) => {
                        let raw = pfd.as_raw_fd();
                        (raw, Some(pfd), EPOLLIN)
                    }
                    Err(ESRCH) => (-1, None, 0),
                    Err(e) => return Err(syscall::map_errno(e)),
                }
            }
            IoSource::Input => return Err(Error::Unavailable),
        };
        if raw_fd >= 0 {
            let ev = EpollEvent {
                events,
                data: token.0,
            };
            syscall::epoll_ctl(epfd, EPOLL_CTL_ADD, raw_fd, Some(&ev))?;
        }
        self.io_registry.insert(
            token,
            LinuxIoReg {
                source,
                interest,
                raw_fd,
                _owned: owned,
            },
        );
        Ok(())
    }

    fn deregister_io(&mut self, token: IoToken) -> Result<()> {
        let reg = self.io_registry.remove(&token).ok_or(Error::NotFound)?;
        if reg.raw_fd >= 0
            && let Some(ref ep) = self.epoll_fd
        {
            let _ = syscall::epoll_ctl(ep.as_raw_fd(), EPOLL_CTL_DEL, reg.raw_fd, None);
        }
        Ok(())
    }

    fn poll_io(&mut self, timeout_ns: u64, out: &mut Vec<IoEvent>) -> Result<usize> {
        let mut emitted = BTreeSet::new();
        let mut buffered_ipc = BTreeSet::new();
        let mut count = 0usize;

        for (&token, reg) in &self.io_registry {
            if reg.raw_fd < 0 {
                let ev = match reg.source {
                    IoSource::Ipc(_) => IoEvent::hangup(token, false),
                    IoSource::Process(_) => IoEvent::hangup(token, reg.interest.readable),
                    _ => continue,
                };
                out.push(ev);
                emitted.insert(token);
                count += 1;
            } else if let IoSource::Ipc(ch_id) = reg.source
                && reg.interest.readable
                && self
                    .channels
                    .get(&ch_id)
                    .is_some_and(LinuxChannel::has_buffered_readable)
            {
                buffered_ipc.insert(token);
            }
        }

        let has_immediate = count > 0 || !buffered_ipc.is_empty();
        let Some(epfd) = self.epoll_fd.as_ref().map(AsRawFd::as_raw_fd) else {
            return Ok(count);
        };
        let mut raw_events = [EpollEvent::default(); EPOLL_BATCH];
        let deadline = (!has_immediate && timeout_ns > 0)
            .then(|| Instant::now() + Duration::from_nanos(timeout_ns));

        loop {
            let timeout_ms = match deadline {
                Some(dl) if count == 0 && buffered_ipc.is_empty() => {
                    let rem = dl.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        0
                    } else {
                        rem.as_nanos().div_ceil(1_000_000).min(i32::MAX as u128) as i32
                    }
                }
                _ => 0,
            };
            let n = syscall::epoll_wait(epfd, &mut raw_events, timeout_ms)?;
            let mut flushed_channels = Vec::new();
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
                    && (ev_bits & EPOLLOUT) != 0
                    && let Some(ch) = self.channels.get_mut(&ch_id)
                {
                    if ch.has_pending_write() {
                        let _ = ch.flush_pending();
                        if !ch.has_pending_write() {
                            flushed_channels.push(ch_id);
                        } else {
                            ev_bits &= !EPOLLOUT;
                        }
                    } else if !reg.interest.writable {
                        // Pending write was already flushed externally; disarm stale EPOLLOUT.
                        flushed_channels.push(ch_id);
                    }
                }
                let is_buf = buffered_ipc.remove(&token);
                if let Some(ev) = map_epoll_event(token, reg, ev_bits, is_buf) {
                    out.push(ev);
                    emitted.insert(token);
                    count += 1;
                }
            }
            for ch_id in flushed_channels {
                self.update_ipc_epoll_mask(ch_id, false);
            }
            for token in std::mem::take(&mut buffered_ipc) {
                if emitted.insert(token) {
                    out.push(IoEvent::new(token, true, false, false));
                    count += 1;
                }
            }
            if count > 0 || deadline.is_none_or(|dl| Instant::now() >= dl) {
                break;
            }
        }
        Ok(count)
    }
}

impl Ipc for LinuxPal {
    fn create_channel(&mut self) -> Result<(ChannelId, ChannelId)> {
        let (a, b) = UnixStream::pair().map_err(Self::map_io_err)?;
        a.set_nonblocking(true).map_err(Self::map_io_err)?;
        b.set_nonblocking(true).map_err(Self::map_io_err)?;
        let id_a = ChannelId(self.next_channel_id);
        let id_b = ChannelId(self.next_channel_id + 1);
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
        if ch.io.poisoned {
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

        let mut written = 0usize;
        while written < framed.len() {
            match ch.stream.write(&framed[written..]) {
                Ok(0) => return Err(Error::BrokenPipe),
                Ok(n) => written += n,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    if written == 0 {
                        return Err(Error::WouldBlock);
                    }
                    ch.io.write_pending = framed;
                    ch.io.write_offset = written;
                    self.update_ipc_epoll_mask(channel, true);
                    return Ok(());
                }
                Err(e) => return Err(Self::map_io_err(e)),
            }
        }
        Ok(())
    }

    fn recv(&mut self, channel: ChannelId, buf: &mut [u8]) -> Result<usize> {
        let peer_id = self.channels.get(&channel).ok_or(Error::NotFound)?.peer;
        self.flush_peer_channel(peer_id);
        let ch = self.channels.get_mut(&channel).ok_or(Error::NotFound)?;
        if ch.io.poisoned {
            return Err(Error::CorruptFrame);
        }
        if ch.io.pending_len.is_none() {
            while ch.io.header_filled < 4 {
                let mut tmp = [0u8; 4];
                let need = 4 - ch.io.header_filled;
                match ch.read_stream_or_tail(&mut tmp[..need])? {
                    0 if ch.io.header_filled == 0 => return Err(Error::BrokenPipe),
                    0 => {
                        ch.io.poisoned = true;
                        return Err(Error::CorruptFrame);
                    }
                    n => {
                        let f = ch.io.header_filled;
                        ch.io.header_buf[f..f + n].copy_from_slice(&tmp[..n]);
                        ch.io.header_filled += n;
                    }
                }
            }
            let msg_len = u32::from_le_bytes(ch.io.header_buf) as usize;
            if msg_len > MAX_IPC_FRAME_LEN {
                ch.io.poisoned = true;
                return Err(Error::CorruptFrame);
            }
            ch.io.pending_len = Some(msg_len);
            ch.io.body_buf.clear();
            ch.io.body_buf.reserve(msg_len);
        }

        let msg_len = ch.io.pending_len.ok_or(Error::Internal)?;
        while ch.io.body_buf.len() < msg_len {
            let mut chunk = [0u8; 8192];
            let want = (msg_len - ch.io.body_buf.len()).min(chunk.len());
            match ch.read_stream_or_tail(&mut chunk[..want])? {
                0 => return Err(Error::BrokenPipe),
                n => ch.io.body_buf.extend_from_slice(&chunk[..n]),
            }
        }
        if buf.len() < msg_len {
            return Err(Error::InvalidInput);
        }
        buf[..msg_len].copy_from_slice(&ch.io.body_buf[..msg_len]);
        ch.io.pending_len = None;
        ch.io.header_filled = 0;
        ch.io.body_buf.clear();
        self.flush_peer_channel(peer_id);
        Ok(msg_len)
    }

    fn close_channel(&mut self, channel: ChannelId) -> Result<()> {
        let mut ch = self.channels.remove(&channel).ok_or(Error::NotFound)?;
        let raw_fd = ch.stream.as_raw_fd();
        for reg in self.io_registry.values_mut() {
            if reg.source == IoSource::Ipc(channel) && reg.raw_fd == raw_fd {
                if let Some(ref ep) = self.epoll_fd {
                    let _ = syscall::epoll_ctl(ep.as_raw_fd(), EPOLL_CTL_DEL, raw_fd, None);
                }
                reg.raw_fd = -1;
            }
        }
        let _ = ch.flush_pending();
        if ch.has_pending_write()
            && let Some(peer) = self.channels.get_mut(&ch.peer)
        {
            peer.io
                .peer_closed_tail
                .extend_from_slice(&ch.io.write_pending[ch.io.write_offset..]);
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
    fn poll_input(&mut self, _out: &mut Vec<InputEvent>) -> Result<usize> {
        Err(Error::Unavailable)
    }
}

impl Storage for LinuxPal {
    fn read_file(&self, path: &str) -> Result<Vec<u8>> {
        let (_, fd) = self.open_file_beneath(path, O_RDONLY | O_NONBLOCK)?;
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
        match syscall::openat_nofollow(pfd, &file_name, O_PATH, 0) {
            Ok(tfd) if (syscall::fstat_mode(tfd.as_raw_fd())? & S_IFMT) != S_IFREG => {
                return Err(Error::InvalidInput);
            }
            Ok(_) | Err(Error::NotFound) => {}
            Err(e) => return Err(e),
        }
        let fd = syscall::openat_nofollow(
            pfd,
            &file_name,
            O_WRONLY | O_CREAT | O_TRUNC | O_NONBLOCK,
            u64::from(DEFAULT_ATOMIC_MODE),
        )?;
        if (syscall::fstat_mode(fd.as_raw_fd())? & S_IFMT) != S_IFREG {
            return Err(Error::InvalidInput);
        }
        File::from(fd).write_all(data).map_err(Self::map_io_err)
    }

    fn sync_file(&mut self, path: &str) -> Result<()> {
        let (rel, fd) = self.open_file_beneath(path, O_RDONLY | O_NONBLOCK)?;
        syscall::fsync_fd(fd.as_raw_fd())?;
        let parent_fd = self.open_beneath(
            rel.parent().unwrap_or_else(|| Path::new("")),
            O_RDONLY | O_DIRECTORY,
            0,
        )?;
        syscall::fsync_fd(parent_fd.as_raw_fd())
    }

    fn sync_fs(&mut self, path: &str) -> Result<()> {
        let rel = self.resolve_dir_rel(path)?;
        let fd = self.open_beneath(&rel, O_RDONLY | O_NONBLOCK, 0)?;
        syscall::syncfs(fd.as_raw_fd())
    }

    fn write_atomic(&mut self, path: &str, data: &[u8]) -> Result<()> {
        let (rel_parent, file_name) = self.split_parent_file(path)?;
        let parent_fd = self.ensure_parent_dirfd_durable(&rel_parent)?;
        let pfd = parent_fd.as_raw_fd();

        // Probe existing target with O_PATH + fstat (zero FIFO hang, zero symlink follow).
        let mode = match syscall::openat_nofollow(pfd, &file_name, O_PATH, 0) {
            Ok(tfd) => {
                let m = syscall::fstat_mode(tfd.as_raw_fd())?;
                if (m & S_IFMT) == S_IFDIR {
                    return Err(Error::InvalidInput);
                }
                m & 0o7777
            }
            Err(Error::NotFound) => DEFAULT_ATOMIC_MODE,
            Err(e) => return Err(e),
        };

        let mut created = None;
        for _ in 0..MAX_TMP_ATTEMPTS {
            let tmp_name = self.next_tmp_name(&file_name);
            match syscall::openat_nofollow(
                pfd,
                &tmp_name,
                O_WRONLY | O_CREAT | O_EXCL,
                u64::from(mode),
            ) {
                Ok(fd) => {
                    created = Some((tmp_name, File::from(fd)));
                    break;
                }
                Err(Error::AlreadyExists) => continue,
                Err(e) => return Err(e),
            }
        }
        let Some((tmp_name, mut f)) = created else {
            return Err(Error::AlreadyExists);
        };

        let commit = (|| -> Result<()> {
            f.set_permissions(Permissions::from_mode(mode))
                .map_err(Self::map_io_err)?;
            f.write_all(data).map_err(Self::map_io_err)?;
            f.sync_all().map_err(Self::map_io_err)?;
            drop(f);
            syscall::renameat(pfd, &tmp_name, pfd, &file_name)
        })();
        if let Err(err) = commit {
            let _ = syscall::unlinkat(pfd, &tmp_name, 0);
            return Err(err);
        }
        syscall::fsync_fd(pfd)
    }

    fn remove_file(&mut self, path: &str) -> Result<()> {
        let (rel_parent, file_name) = self.split_parent_file(path)?;
        let parent_fd = self.open_beneath(&rel_parent, O_RDONLY | O_DIRECTORY, 0)?;
        let pfd = parent_fd.as_raw_fd();
        // O_PATH + fstat rejects symlinks (ELOOP) and dirs (InvalidInput) without blocking on FIFOs.
        let tfd = syscall::openat_nofollow(pfd, &file_name, O_PATH, 0)?;
        if (syscall::fstat_mode(tfd.as_raw_fd())? & S_IFMT) == S_IFDIR {
            return Err(Error::InvalidInput);
        }
        drop(tfd);
        syscall::unlinkat(pfd, &file_name, 0)?;
        syscall::fsync_fd(pfd)
    }

    fn exists(&self, path: &str) -> Result<bool> {
        let rel = self.resolve_dir_rel(path)?;
        match self.open_beneath(&rel, O_PATH, 0) {
            Ok(_) => Ok(true),
            Err(Error::NotFound) => Ok(false),
            Err(e) => Err(e),
        }
    }

    fn list_dir(&self, prefix: &str) -> Result<Vec<String>> {
        let rel = self.resolve_dir_rel(prefix)?;
        let dir_fd = self.open_beneath(&rel, O_RDONLY | O_DIRECTORY, 0)?;
        let proc_dir = format!("/proc/self/fd/{}", dir_fd.as_raw_fd());
        let mut out = Vec::new();
        for entry in fs::read_dir(&proc_dir).map_err(Self::map_io_err)? {
            let entry = entry.map_err(Self::map_io_err)?;
            if let Some(name) = entry.file_name().to_str()
                && !is_internal_tmp_name(name)
            {
                out.push(name.to_owned());
            }
        }
        out.sort();
        Ok(out)
    }

    fn canonical_location(&self, path: &str) -> Result<String> {
        let norm = normalize_storage_path(path)?;
        let root =
            fs::canonicalize(&self.storage_root).unwrap_or_else(|_| self.storage_root.clone());
        let joined = root.join(norm.trim_start_matches('/'));
        joined
            .to_str()
            .map(str::to_owned)
            .ok_or(Error::InvalidInput)
    }

    fn mount(
        &mut self,
        source: &str,
        target: &str,
        fstype: &str,
        flags: MountFlags,
        data: &str,
    ) -> Result<()> {
        let rel = self.resolve_dir_rel(target)?;
        let is_bind = flags.contains(MountFlags::BIND);
        let opt_mask =
            MountFlags::READ_ONLY | MountFlags::NO_SUID | MountFlags::NO_DEV | MountFlags::NO_EXEC;
        let two_step =
            is_bind && !flags.contains(MountFlags::REMOUNT) && !(flags & opt_mask).is_empty();
        let pinned_parent = if two_step && !rel.as_os_str().is_empty() {
            let pfd = self.open_beneath(
                rel.parent().unwrap_or_else(|| Path::new("")),
                O_RDONLY | O_DIRECTORY,
                0,
            )?;
            let name = rel
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or(Error::InvalidInput)?;
            Some((pfd, name.to_owned()))
        } else {
            None
        };
        let open_target = |fl: u64| match &pinned_parent {
            Some((pfd, name)) => syscall::openat_nofollow(pfd.as_raw_fd(), name, fl, 0),
            None => self.open_beneath(&rel, fl, 0),
        };
        let tfd = open_target(if is_bind {
            O_PATH
        } else {
            O_PATH | O_DIRECTORY
        })?;
        let proc_tgt = format!("/proc/self/fd/{}", tfd.as_raw_fd());
        if !two_step {
            return syscall::mount(source, &proc_tgt, fstype, flags.bits(), data);
        }
        syscall::mount(source, &proc_tgt, fstype, MountFlags::BIND.bits(), data)?;
        drop(tfd);
        let remount_res = open_target(O_PATH).and_then(|tfd2| {
            let p2 = format!("/proc/self/fd/{}", tfd2.as_raw_fd());
            syscall::mount("", &p2, "", (MountFlags::REMOUNT | flags).bits(), "")
        });
        if let Err(err) = remount_res {
            let _ = match &pinned_parent {
                Some((pfd, name)) => syscall::umount2(
                    &format!("/proc/self/fd/{}/{name}", pfd.as_raw_fd()),
                    UMOUNT_NOFOLLOW,
                ),
                None => self.umount_pinned(&rel),
            };
            return Err(err);
        }
        Ok(())
    }

    fn umount(&mut self, target: &str) -> Result<()> {
        let rel = self.resolve_dir_rel(target)?;
        self.umount_pinned(&rel)
    }
}

impl Power for LinuxPal {
    fn battery_status(&self) -> Result<BatteryStatus> {
        self.check_power_cap(false)?;
        let entries = fs::read_dir("/sys/class/power_supply").map_err(|_| Error::Unavailable)?;
        for entry in entries.flatten() {
            let base = entry.path();
            let read_trim = |f: &str| {
                fs::read_to_string(base.join(f))
                    .ok()
                    .map(|s| s.trim().to_owned())
            };
            if read_trim("type").as_deref() != Some("Battery")
                || read_trim("scope").as_deref() == Some("Device")
            {
                continue;
            }
            let percent = read_trim("capacity")
                .and_then(|s| s.parse::<u8>().ok())
                .filter(|&p| p <= 100)
                .ok_or(Error::Unavailable)?;
            let state = match read_trim("status").as_deref() {
                Some("Charging") => BatteryState::Charging,
                Some("Discharging") => BatteryState::Discharging,
                Some("Full") => BatteryState::Full,
                _ => BatteryState::Unknown,
            };
            let power_mw = read_u64_sysfs(&base.join("power_now"))
                .map(|uw| (uw / 1_000).min(u64::from(u32::MAX)) as u32)
                .or_else(|| {
                    let mw = u128::from(read_u64_sysfs(&base.join("current_now"))?)
                        .saturating_mul(u128::from(read_u64_sysfs(&base.join("voltage_now"))?))
                        / 1_000_000_000;
                    Some(mw.min(u128::from(u32::MAX)) as u32)
                })
                .unwrap_or(0);
            return Ok(BatteryStatus {
                percent,
                state,
                power_mw,
            });
        }
        Err(Error::Unavailable)
    }

    fn request_power(&mut self, action: PowerAction) -> Result<()> {
        self.check_power_cap(true)?;
        let cmd = match action {
            PowerAction::Suspend => return Err(Error::Unavailable),
            PowerAction::PowerOff => LINUX_REBOOT_CMD_POWER_OFF,
            PowerAction::Reboot => LINUX_REBOOT_CMD_RESTART,
        };
        syscall::sync_all_fs();
        syscall::reboot(cmd)
    }
}

fn read_u64_sysfs(path: &Path) -> Option<u64> {
    fs::read_to_string(path)
        .ok()?
        .trim()
        .parse::<i64>()
        .ok()
        .map(i64::unsigned_abs)
}

impl Net for LinuxPal {
    fn list_interfaces(&self) -> Result<Vec<NetInterface>> {
        Err(Error::Unavailable)
    }

    fn set_interface_up(&mut self, _name: &str, _up: bool) -> Result<()> {
        Err(Error::Unavailable)
    }
}

//! Initial Linux PAL implementation built strictly on safe Rust `std` (zero third-party deps).
//!
//! Hardware-specific traits (`Display`, `Input`, `Power`, `Net`, `Sandbox`, `AsyncIO`) return
//! explicit `Err(Error::Unavailable)` until their kernel/device backends land in Phases 1–2.

use std::collections::BTreeMap;
use std::collections::hash_map::RandomState;
use std::fs::{self, File, OpenOptions, Permissions};
use std::hash::BuildHasher;
use std::io::{self, ErrorKind, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::os::unix::process::ExitStatusExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use kest_proto::{CapabilityKind, Error, FRAME_HEADER_LEN, MAX_PAYLOAD_LEN, Result};

use crate::traits::{AsyncIO, Clock, Display, Input, Ipc, Net, Power, Process, Sandbox, Storage};
use crate::types::{
    BatteryStatus, ChannelId, DisplayMode, DisplayOutput, ExitStatus, InputEvent, IoEvent,
    IoInterest, IoSource, IoToken, NetInterface, Pid, PowerAction, ProcessSpec, SandboxPolicy,
    Signal, is_internal_tmp_name, normalize_dir_path, normalize_storage_path,
};

static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

const DEFAULT_ATOMIC_MODE: u32 = 0o600;
const MAX_TMP_ATTEMPTS: usize = 64;
const MAX_IPC_FRAME_LEN: usize = FRAME_HEADER_LEN + MAX_PAYLOAD_LEN;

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
}

impl LinuxChannel {
    fn new(peer: ChannelId, stream: UnixStream) -> Self {
        Self {
            peer,
            stream,
            header_buf: [0u8; 4],
            header_filled: 0,
            pending_len: None,
            body_buf: Vec::new(),
            write_pending: Vec::new(),
            write_offset: 0,
            peer_closed_tail: Vec::new(),
            peer_tail_offset: 0,
        }
    }

    fn read_stream_or_tail(
        stream: &mut UnixStream,
        peer_closed_tail: &mut Vec<u8>,
        peer_tail_offset: &mut usize,
        dst: &mut [u8],
    ) -> Result<usize> {
        loop {
            match stream.read(dst) {
                Ok(0) => {
                    let rem = peer_closed_tail.len() - *peer_tail_offset;
                    if rem == 0 {
                        return Ok(0);
                    }
                    let n = rem.min(dst.len());
                    dst[..n].copy_from_slice(
                        &peer_closed_tail[*peer_tail_offset..*peer_tail_offset + n],
                    );
                    *peer_tail_offset += n;
                    if *peer_tail_offset == peer_closed_tail.len() {
                        peer_closed_tail.clear();
                        *peer_tail_offset = 0;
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
        while self.write_offset < self.write_pending.len() {
            match self.stream.write(&self.write_pending[self.write_offset..]) {
                Ok(0) => return Err(Error::BrokenPipe),
                Ok(n) => self.write_offset += n,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == ErrorKind::WouldBlock => return Err(Error::WouldBlock),
                Err(e) => return Err(LinuxPal::map_io_err(e)),
            }
        }
        self.write_pending.clear();
        self.write_offset = 0;
        Ok(())
    }
}

/// Real Linux backend for Kest PAL traits.
pub struct LinuxPal {
    boot_instant: Instant,
    storage_root: PathBuf,
    children: BTreeMap<Pid, Child>,
    channels: BTreeMap<ChannelId, LinuxChannel>,
    next_channel_id: u64,
}

impl LinuxPal {
    /// Create a [`LinuxPal`] whose [`Storage`] operations are rooted at `storage_root`.
    pub fn new(storage_root: PathBuf) -> Self {
        Self {
            boot_instant: Instant::now(),
            storage_root,
            children: BTreeMap::new(),
            channels: BTreeMap::new(),
            next_channel_id: 1,
        }
    }

    fn resolve_file_rel(&self, logical: &str) -> Result<PathBuf> {
        let norm = normalize_storage_path(logical)?;
        Ok(PathBuf::from(norm.trim_start_matches('/')))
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

    fn map_io_err(err: io::Error) -> Error {
        match err.kind() {
            ErrorKind::NotFound => Error::NotFound,
            ErrorKind::PermissionDenied => Error::PermissionDenied,
            ErrorKind::AlreadyExists => Error::AlreadyExists,
            ErrorKind::InvalidInput | ErrorKind::IsADirectory | ErrorKind::NotADirectory => {
                Error::InvalidInput
            }
            ErrorKind::TimedOut => Error::TimedOut,
            ErrorKind::BrokenPipe | ErrorKind::ConnectionReset | ErrorKind::NotConnected => {
                Error::BrokenPipe
            }
            ErrorKind::WouldBlock => Error::WouldBlock,
            _ => Error::Io,
        }
    }

    /// Reject any symlink component beneath `storage_root` (best-effort Phase 0 guard;
    /// Phase 1 hardens against TOCTOU using kernel `openat2(RESOLVE_BENEATH)`).
    fn check_no_symlinks(&self, rel: &Path) -> Result<PathBuf> {
        let mut cur = self.storage_root.clone();
        for comp in rel.components() {
            let Component::Normal(seg) = comp else {
                return Err(Error::InvalidInput);
            };
            cur.push(seg);
            match fs::symlink_metadata(&cur) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(Error::PermissionDenied);
                    }
                }
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    continue;
                }
                Err(e) => return Err(Self::map_io_err(e)),
            }
        }
        Ok(cur)
    }

    /// Walk and create missing parent directories under `storage_root`, fsyncing each parent.
    fn ensure_parent_dirs_durable(&self, rel_parent: &Path) -> Result<PathBuf> {
        let mut cur = self.storage_root.clone();
        for comp in rel_parent.components() {
            let Component::Normal(seg) = comp else {
                return Err(Error::InvalidInput);
            };
            let parent_before = cur.clone();
            cur.push(seg);
            match fs::symlink_metadata(&cur) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(Error::PermissionDenied);
                    }
                    if !meta.file_type().is_dir() {
                        return Err(Error::InvalidInput);
                    }
                }
                Err(e) if e.kind() == ErrorKind::NotFound => match fs::create_dir(&cur) {
                    Ok(()) => {
                        Self::sync_dir_path(&parent_before)?;
                    }
                    Err(ce) if ce.kind() == ErrorKind::AlreadyExists => {
                        let meta = fs::symlink_metadata(&cur).map_err(Self::map_io_err)?;
                        if meta.file_type().is_symlink() {
                            return Err(Error::PermissionDenied);
                        }
                        if !meta.file_type().is_dir() {
                            return Err(Error::InvalidInput);
                        }
                    }
                    Err(ce) => return Err(Self::map_io_err(ce)),
                },
                Err(e) => return Err(Self::map_io_err(e)),
            }
        }
        Ok(cur)
    }

    fn sync_dir_path(dir: &Path) -> Result<()> {
        let handle = File::open(dir).map_err(Self::map_io_err)?;
        handle.sync_all().map_err(Self::map_io_err)
    }

    fn sync_parent_dir(path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            Self::sync_dir_path(parent)?;
        }
        Ok(())
    }

    /// Generate a fixed-length (<= 64 bytes) collision-resistant temporary filename so
    /// 230+ byte target filenames never trigger `ENAMETOOLONG`.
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
        let elapsed = self.boot_instant.elapsed().as_nanos();
        u64::try_from(elapsed).unwrap_or(u64::MAX)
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
        if spec.sandbox.is_some() || spec.ipc_channel.is_some() {
            return Err(Error::Unavailable);
        }
        let mut cmd = Command::new(&spec.program);
        if spec.clear_env {
            cmd.env_clear();
        }
        cmd.args(&spec.args);
        for (k, v) in &spec.env {
            cmd.env(k, v);
        }
        if let Some(cwd) = &spec.cwd {
            cmd.current_dir(cwd);
        }
        let child = cmd.spawn().map_err(Self::map_io_err)?;
        let pid = Pid(child.id());
        self.children.insert(pid, child);
        Ok(pid)
    }

    fn try_wait(&mut self, pid: Pid) -> Result<Option<ExitStatus>> {
        let child = self.children.get_mut(&pid).ok_or(Error::NotFound)?;
        match child.try_wait().map_err(Self::map_io_err)? {
            None => Ok(None),
            Some(status) => {
                self.children.remove(&pid);
                Ok(Some(map_exit_status(status)))
            }
        }
    }

    fn wait_any(&mut self) -> Result<Option<(Pid, ExitStatus)>> {
        let pids: Vec<Pid> = self.children.keys().copied().collect();
        for pid in pids {
            if let Some(status) = self.try_wait(pid)? {
                return Ok(Some((pid, status)));
            }
        }
        Ok(None)
    }

    fn signal(&mut self, pid: Pid, sig: Signal) -> Result<()> {
        let child = self.children.get_mut(&pid).ok_or(Error::NotFound)?;
        match sig {
            Signal::Kill => child.kill().map_err(Self::map_io_err),
            Signal::Term | Signal::Int | Signal::Hup | Signal::Usr1 => Err(Error::Unavailable),
        }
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

impl Sandbox for LinuxPal {
    fn apply_sandbox(&mut self, _policy: &SandboxPolicy) -> Result<()> {
        Err(Error::Unavailable)
    }

    fn check_capability(&self, _kind: CapabilityKind, _scope: &str) -> Result<()> {
        Err(Error::Unavailable)
    }

    fn active_policy(&self) -> Option<&SandboxPolicy> {
        None
    }
}

impl AsyncIO for LinuxPal {
    fn register_io(
        &mut self,
        _token: IoToken,
        _source: IoSource,
        _interest: IoInterest,
    ) -> Result<()> {
        Err(Error::Unavailable)
    }

    fn deregister_io(&mut self, _token: IoToken) -> Result<()> {
        Err(Error::Unavailable)
    }

    fn poll_io(&mut self, _timeout_ns: u64, _out: &mut Vec<IoEvent>) -> Result<usize> {
        Err(Error::Unavailable)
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

        // Never spin-wait: flush any leftover partial frame first, returning WouldBlock immediately.
        ch.flush_pending()?;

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
                    // Partial frame prefix committed to socket; stash remainder non-blockingly.
                    ch.write_pending = framed;
                    ch.write_offset = written;
                    return Ok(());
                }
                Err(e) => return Err(Self::map_io_err(e)),
            }
        }
        Ok(())
    }

    fn recv(&mut self, channel: ChannelId, buf: &mut [u8]) -> Result<usize> {
        // Best-effort non-blocking flush of peer's stashed partial frame before reading.
        let peer_id = self.channels.get(&channel).ok_or(Error::NotFound)?.peer;
        if let Some(peer) = self.channels.get_mut(&peer_id) {
            let _ = peer.flush_pending();
        }

        let ch = self.channels.get_mut(&channel).ok_or(Error::NotFound)?;

        if ch.pending_len.is_none() {
            while ch.header_filled < 4 {
                match LinuxChannel::read_stream_or_tail(
                    &mut ch.stream,
                    &mut ch.peer_closed_tail,
                    &mut ch.peer_tail_offset,
                    &mut ch.header_buf[ch.header_filled..],
                ) {
                    Ok(0) => {
                        return if ch.header_filled == 0 {
                            Err(Error::BrokenPipe)
                        } else {
                            Err(Error::CorruptFrame)
                        };
                    }
                    Ok(n) => ch.header_filled += n,
                    Err(e) => return Err(e),
                }
            }
            let msg_len = u32::from_le_bytes(ch.header_buf) as usize;
            if msg_len > MAX_IPC_FRAME_LEN {
                ch.header_filled = 0;
                return Err(Error::CorruptFrame);
            }
            ch.pending_len = Some(msg_len);
            ch.body_buf.clear();
            ch.body_buf.reserve(msg_len);
        }

        let msg_len = ch.pending_len.ok_or(Error::Internal)?;
        while ch.body_buf.len() < msg_len {
            let need = msg_len - ch.body_buf.len();
            let old_len = ch.body_buf.len();
            ch.body_buf.resize(old_len + need, 0);
            match LinuxChannel::read_stream_or_tail(
                &mut ch.stream,
                &mut ch.peer_closed_tail,
                &mut ch.peer_tail_offset,
                &mut ch.body_buf[old_len..],
            ) {
                Ok(0) => {
                    ch.body_buf.truncate(old_len);
                    return Err(Error::BrokenPipe);
                }
                Ok(n) => ch.body_buf.truncate(old_len + n),
                Err(e) => {
                    ch.body_buf.truncate(old_len);
                    return Err(e);
                }
            }
        }

        // Preserve complete message intact when caller buffer is too short.
        if buf.len() < msg_len {
            return Err(Error::InvalidInput);
        }

        buf[..msg_len].copy_from_slice(&ch.body_buf[..msg_len]);
        ch.pending_len = None;
        ch.header_filled = 0;
        ch.body_buf.clear();

        // After draining bytes from socket, advance any remaining peer partial frame non-blockingly.
        if let Some(peer) = self.channels.get_mut(&peer_id) {
            let _ = peer.flush_pending();
        }
        Ok(msg_len)
    }

    fn close_channel(&mut self, channel: ChannelId) -> Result<()> {
        let mut ch = self.channels.remove(&channel).ok_or(Error::NotFound)?;
        let _ = ch.flush_pending();
        if ch.write_offset < ch.write_pending.len()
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
    fn poll_input(&mut self, _out: &mut Vec<InputEvent>) -> Result<usize> {
        Err(Error::Unavailable)
    }
}

impl Storage for LinuxPal {
    fn read_file(&self, path: &str) -> Result<Vec<u8>> {
        let rel = self.resolve_file_rel(path)?;
        let full = self.check_no_symlinks(&rel)?;
        let meta = fs::symlink_metadata(&full).map_err(Self::map_io_err)?;
        if meta.file_type().is_symlink() {
            return Err(Error::PermissionDenied);
        }
        if meta.file_type().is_dir() {
            return Err(Error::InvalidInput);
        }
        fs::read(&full).map_err(Self::map_io_err)
    }

    fn write_file(&mut self, path: &str, data: &[u8]) -> Result<()> {
        let rel = self.resolve_file_rel(path)?;
        let full = self.check_no_symlinks(&rel)?;
        if let Some(rel_parent) = rel.parent() {
            self.ensure_parent_dirs_durable(rel_parent)?;
        }
        if let Ok(meta) = fs::symlink_metadata(&full) {
            if meta.file_type().is_symlink() {
                return Err(Error::PermissionDenied);
            }
            if meta.file_type().is_dir() {
                return Err(Error::InvalidInput);
            }
        }
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(DEFAULT_ATOMIC_MODE)
            .open(&full)
            .map_err(Self::map_io_err)?;
        f.write_all(data).map_err(Self::map_io_err)?;
        Ok(())
    }

    fn sync_file(&mut self, path: &str) -> Result<()> {
        let rel = self.resolve_file_rel(path)?;
        let full = self.check_no_symlinks(&rel)?;
        let meta = fs::symlink_metadata(&full).map_err(Self::map_io_err)?;
        if meta.file_type().is_symlink() {
            return Err(Error::PermissionDenied);
        }
        if meta.file_type().is_dir() {
            return Err(Error::InvalidInput);
        }
        let f = OpenOptions::new()
            .read(true)
            .open(&full)
            .map_err(Self::map_io_err)?;
        f.sync_all().map_err(Self::map_io_err)?;
        Self::sync_parent_dir(&full)
    }

    fn write_atomic(&mut self, path: &str, data: &[u8]) -> Result<()> {
        let rel = self.resolve_file_rel(path)?;
        let full = self.check_no_symlinks(&rel)?;
        let rel_parent = rel.parent().unwrap_or_else(|| Path::new(""));
        let parent = self.ensure_parent_dirs_durable(rel_parent)?;

        let mode = match fs::symlink_metadata(&full) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(Error::PermissionDenied);
                }
                if meta.file_type().is_dir() {
                    return Err(Error::InvalidInput);
                }
                meta.permissions().mode() & 0o7777
            }
            Err(e) if e.kind() == ErrorKind::NotFound => DEFAULT_ATOMIC_MODE,
            Err(e) => return Err(Self::map_io_err(e)),
        };

        let file_name = full
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or(Error::InvalidInput)?;

        let mut created: Option<(PathBuf, File)> = None;
        for _ in 0..MAX_TMP_ATTEMPTS {
            let tmp_path = parent.join(self.next_tmp_name(file_name));
            match OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(mode)
                .open(&tmp_path)
            {
                Ok(f) => {
                    created = Some((tmp_path, f));
                    break;
                }
                Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(Self::map_io_err(e)),
            }
        }

        let Some((tmp_path, mut f)) = created else {
            return Err(Error::AlreadyExists);
        };

        let write_res = (|| -> io::Result<()> {
            fs::set_permissions(&tmp_path, Permissions::from_mode(mode))?;
            f.write_all(data)?;
            f.sync_all()?;
            Ok(())
        })();
        drop(f);

        if let Err(err) = write_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(Self::map_io_err(err));
        }

        if let Err(err) = fs::rename(&tmp_path, &full) {
            let _ = fs::remove_file(&tmp_path);
            return Err(Self::map_io_err(err));
        }
        Self::sync_dir_path(&parent)
    }

    fn remove_file(&mut self, path: &str) -> Result<()> {
        let rel = self.resolve_file_rel(path)?;
        let full = self.check_no_symlinks(&rel)?;
        let meta = fs::symlink_metadata(&full).map_err(Self::map_io_err)?;
        if meta.file_type().is_symlink() {
            return Err(Error::PermissionDenied);
        }
        if meta.file_type().is_dir() {
            return Err(Error::InvalidInput);
        }
        fs::remove_file(&full).map_err(Self::map_io_err)?;
        Self::sync_parent_dir(&full)
    }

    fn exists(&self, path: &str) -> Result<bool> {
        let rel = self.resolve_dir_rel(path)?;
        let full = self.check_no_symlinks(&rel)?;
        full.try_exists().map_err(Self::map_io_err)
    }

    fn list_dir(&self, prefix: &str) -> Result<Vec<String>> {
        let rel = self.resolve_dir_rel(prefix)?;
        let full = self.check_no_symlinks(&rel)?;
        let meta = fs::symlink_metadata(&full).map_err(Self::map_io_err)?;
        if meta.file_type().is_symlink() {
            return Err(Error::PermissionDenied);
        }
        if !meta.file_type().is_dir() {
            return Err(Error::InvalidInput);
        }
        let mut out = Vec::new();
        for entry in fs::read_dir(&full).map_err(Self::map_io_err)? {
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
}

impl Power for LinuxPal {
    fn battery_status(&self) -> Result<BatteryStatus> {
        Err(Error::Unavailable)
    }

    fn request_power(&mut self, _action: PowerAction) -> Result<()> {
        Err(Error::Unavailable)
    }
}

impl Net for LinuxPal {
    fn list_interfaces(&self) -> Result<Vec<NetInterface>> {
        Err(Error::Unavailable)
    }

    fn set_interface_up(&mut self, _name: &str, _up: bool) -> Result<()> {
        Err(Error::Unavailable)
    }
}

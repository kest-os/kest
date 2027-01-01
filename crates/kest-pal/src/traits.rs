//! The 10 narrow Platform Abstraction Layer traits and composite [`Pal`] supertrait.

use kest_proto::{CapabilityKind, Result};

use crate::types::{
    BatteryStatus, ChannelId, DisplayMode, DisplayOutput, ExitStatus, InputEvent, IoEvent,
    IoInterest, IoSource, IoToken, MemoryStats, MountFlags, NamespaceIds, NetInterface, Pid,
    PowerAction, ProcessSpec, SandboxPolicy, Signal,
};

/// Monotonic and wall-clock time source.
pub trait Clock {
    fn now_monotonic_ns(&self) -> u64;
    fn now_wall_ns(&self) -> u64;
    fn sleep_ns(&mut self, duration_ns: u64);
}

/// Process creation, reaping, and signal delivery.
pub trait Process {
    fn spawn(&mut self, spec: &ProcessSpec) -> Result<Pid>;
    fn try_wait(&mut self, pid: Pid) -> Result<Option<ExitStatus>>;
    fn wait_any(&mut self) -> Result<Option<(Pid, ExitStatus)>>;
    fn signal(&mut self, pid: Pid, sig: Signal) -> Result<()>;

    /// Convenience forceful termination (`Signal::Kill`).
    fn kill(&mut self, pid: Pid) -> Result<()> {
        self.signal(pid, Signal::Kill)
    }
}

/// Capability-based process sandbox enforcement.
pub trait Sandbox {
    fn apply_sandbox(&mut self, policy: &SandboxPolicy) -> Result<()>;
    fn check_capability(&self, kind: CapabilityKind, scope: &str) -> Result<()>;
    fn active_policy(&self) -> Option<&SandboxPolicy>;
    fn current_namespaces(&self) -> Result<NamespaceIds>;
}

/// Non-blocking I/O event multiplexing (epoll / `io_uring` / simulated queue).
pub trait AsyncIO {
    fn register_io(&mut self, token: IoToken, source: IoSource, interest: IoInterest)
    -> Result<()>;
    fn deregister_io(&mut self, token: IoToken) -> Result<()>;
    fn poll_io(&mut self, timeout_ns: u64, out: &mut Vec<IoEvent>) -> Result<usize>;
}

/// Framed message-oriented inter-process communication channels.
pub trait Ipc {
    fn create_channel(&mut self) -> Result<(ChannelId, ChannelId)>;
    fn send(&mut self, channel: ChannelId, payload: &[u8]) -> Result<()>;
    fn recv(&mut self, channel: ChannelId, buf: &mut [u8]) -> Result<usize>;
    fn close_channel(&mut self, channel: ChannelId) -> Result<()>;
}

/// Display output enumeration and mode setting (DRM/KMS or simulated outputs).
pub trait Display {
    fn list_outputs(&self) -> Result<Vec<DisplayOutput>>;
    fn set_mode(&mut self, output_id: u32, mode: DisplayMode) -> Result<()>;
}

/// Hardware or synthetic input event delivery.
pub trait Input {
    fn poll_input(&mut self, out: &mut Vec<InputEvent>) -> Result<usize>;
}

/// Persistent file storage with explicit durability (`sync_file`, `sync_fs`, `write_atomic`)
/// and mount administration (`mount`, `umount`).
pub trait Storage {
    fn read_file(&self, path: &str) -> Result<Vec<u8>>;
    fn write_file(&mut self, path: &str, data: &[u8]) -> Result<()>;
    fn sync_file(&mut self, path: &str) -> Result<()>;
    fn sync_fs(&mut self, path: &str) -> Result<()>;
    fn write_atomic(&mut self, path: &str, data: &[u8]) -> Result<()>;
    fn remove_file(&mut self, path: &str) -> Result<()>;
    fn exists(&self, path: &str) -> Result<bool>;
    fn file_size(&self, path: &str) -> Result<u64> {
        Ok(self.read_file(path)?.len() as u64)
    }
    fn list_dir(&self, prefix: &str) -> Result<Vec<String>>;
    fn create_dir(&mut self, _path: &str) -> Result<()> {
        Err(kest_proto::Error::Unavailable)
    }
    fn set_owner(&mut self, _path: &str, _uid: u32, _gid: u32) -> Result<()> {
        Err(kest_proto::Error::Unavailable)
    }
    fn canonical_location(&self, path: &str) -> Result<String> {
        crate::types::normalize_storage_path(path)
    }
    fn mount(
        &mut self,
        source: &str,
        target: &str,
        fstype: &str,
        flags: MountFlags,
        data: &str,
    ) -> Result<()>;
    fn mount_kernel_fs(&mut self) -> Result<()> {
        Err(kest_proto::Error::Unavailable)
    }
    fn umount(&mut self, target: &str) -> Result<()>;
    /// Return the total byte size of a block device or regular disk image file.
    fn block_size(&self, _path: &str) -> Result<u64> {
        Err(kest_proto::Error::Unavailable)
    }
    /// Read exact bytes starting at byte `offset` from a block device or disk image file.
    fn block_read_at(&self, _path: &str, _offset: u64, _buf: &mut [u8]) -> Result<()> {
        Err(kest_proto::Error::Unavailable)
    }
    /// Write exact bytes starting at byte `offset` to a block device or disk image file.
    fn block_write_at(&mut self, _path: &str, _offset: u64, _data: &[u8]) -> Result<()> {
        Err(kest_proto::Error::Unavailable)
    }
    /// Flush dirty writes to durable media and re-read kernel partition table if a block device.
    fn block_sync(&mut self, _path: &str) -> Result<()> {
        Err(kest_proto::Error::Unavailable)
    }
    /// Resolve a GPT partition label (`PARTNAME` in `/sys/class/block/*/uevent`) to `/dev/<name>`.
    fn resolve_partlabel(&self, _label: &str) -> Result<Option<String>> {
        Ok(None)
    }
}

/// System battery inspection, memory/scheduler telemetry, and power transitions.
pub trait Power {
    fn battery_status(&self) -> Result<BatteryStatus>;
    fn memory_stats(&self) -> Result<MemoryStats> {
        Err(kest_proto::Error::Unavailable)
    }
    fn sched_ext_state(&self) -> Result<String> {
        Err(kest_proto::Error::Unavailable)
    }
    fn attach_sched_ext(&mut self) -> Result<String> {
        Err(kest_proto::Error::Unavailable)
    }
    fn detach_sched_ext(&mut self) -> Result<()> {
        Err(kest_proto::Error::Unavailable)
    }
    fn request_power(&mut self, action: PowerAction) -> Result<()>;
}

/// Network interface discovery and link administration.
pub trait Net {
    fn list_interfaces(&self) -> Result<Vec<NetInterface>>;
    fn set_interface_up(&mut self, name: &str, up: bool) -> Result<()>;
    fn rtnetlink_exchange(&mut self, _req: &[u8]) -> Result<Vec<u8>> {
        Err(kest_proto::Error::Unavailable)
    }
}

/// Composite supertrait combining all 10 Kest PAL traits.
pub trait Pal:
    Clock + Process + Sandbox + AsyncIO + Ipc + Display + Input + Storage + Power + Net
{
}

impl<T> Pal for T where
    T: Clock + Process + Sandbox + AsyncIO + Ipc + Display + Input + Storage + Power + Net
{
}

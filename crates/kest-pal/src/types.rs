//! Domain types shared across `kest-pal` traits and backends.

use kest_proto::{CapabilityGrant, CapabilityKind, Error, Result};

/// Process identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Pid(pub u32);

/// Termination status of a process.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ExitStatus {
    /// Normal exit with process exit code.
    Exited(i32),
    /// Terminated by signal number.
    Signaled(i32),
}

impl ExitStatus {
    /// Returns `true` if the process exited cleanly with status `0`.
    #[inline]
    pub const fn success(self) -> bool {
        matches!(self, Self::Exited(0))
    }
}

/// POSIX-style process control signals delivered by [`crate::Process::signal`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Signal {
    Term,
    Kill,
    Int,
    Hup,
    Usr1,
}

impl Signal {
    /// Canonical Linux signal number.
    #[inline]
    pub const fn as_num(self) -> i32 {
        match self {
            Self::Hup => 1,
            Self::Int => 2,
            Self::Kill => 9,
            Self::Usr1 => 10,
            Self::Term => 15,
        }
    }
}

/// Specification used to spawn a child process.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProcessSpec {
    pub program: String,
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
    pub clear_env: bool,
    pub cwd: Option<String>,
    pub sandbox: Option<SandboxPolicy>,
    pub ipc_channel: Option<ChannelId>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
}

impl ProcessSpec {
    /// Construct a minimal process specification for `program`.
    pub fn new(program: impl Into<String>) -> Self {
        Self {
            program: program.into(),
            ..Self::default()
        }
    }

    pub fn arg(mut self, arg: impl Into<String>) -> Self {
        self.args.push(arg.into());
        self
    }

    pub fn env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.env.push((key.into(), value.into()));
        self
    }

    pub fn clear_env(mut self, clear: bool) -> Self {
        self.clear_env = clear;
        self
    }

    pub fn with_sandbox(mut self, policy: SandboxPolicy) -> Self {
        self.sandbox = Some(policy);
        self
    }

    pub fn with_ipc_channel(mut self, channel: ChannelId) -> Self {
        self.ipc_channel = Some(channel);
        self
    }

    pub fn with_ids(mut self, uid: u32, gid: u32) -> Self {
        self.uid = Some(uid);
        self.gid = Some(gid);
        self
    }
}

/// Kernel namespace inode identifiers for the current process (`net`, `uts`, `ipc`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct NamespaceIds {
    pub net: u64,
    pub uts: u64,
    pub ipc: u64,
}

/// Owned capability grant stored inside a [`SandboxPolicy`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct OwnedCapabilityGrant {
    pub kind: CapabilityKind,
    pub scope: String,
    pub read_only: bool,
}

impl OwnedCapabilityGrant {
    /// Validate and construct an owned capability grant (normalizing path scopes).
    pub fn new(kind: CapabilityKind, scope: impl Into<String>, read_only: bool) -> Result<Self> {
        let raw = scope.into();
        let _ = CapabilityGrant::new(kind, &raw, read_only)?;
        let scope = if is_path_capability(kind) {
            normalize_path_scope(&raw)?
        } else {
            raw
        };
        Ok(Self {
            kind,
            scope,
            read_only,
        })
    }

    /// Borrow as a `#![no_std]` wire [`CapabilityGrant`].
    pub fn as_wire(&self) -> CapabilityGrant<'_> {
        CapabilityGrant {
            kind: self.kind,
            scope: &self.scope,
            read_only: self.read_only,
        }
    }
}

/// Capability-based sandbox policy enforced by [`crate::Sandbox`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SandboxPolicy {
    pub grants: Vec<OwnedCapabilityGrant>,
}

impl SandboxPolicy {
    /// Create a deny-by-default empty sandbox policy.
    pub fn new() -> Self {
        Self { grants: Vec::new() }
    }

    /// Add a capability grant to this policy.
    pub fn with_grant(mut self, grant: OwnedCapabilityGrant) -> Self {
        self.grants.push(grant);
        self
    }

    /// Check whether this policy authorizes `(kind, scope)` (enforcing `!read_only` for writes).
    pub fn allows(&self, kind: CapabilityKind, scope: &str) -> bool {
        self.allows_access(kind, scope, kind == CapabilityKind::WritePath)
    }

    /// Check whether this policy authorizes `(kind, scope)` with explicit read vs mutating access.
    pub fn allows_access(&self, kind: CapabilityKind, scope: &str, mutating: bool) -> bool {
        let Some(req) = norm_scope_for_match(kind, scope) else {
            return false;
        };
        self.grants.iter().any(|g| {
            let kind_ok = g.kind == kind
                || (kind == CapabilityKind::ReadPath && g.kind == CapabilityKind::WritePath);
            if !kind_ok || ((mutating || kind == CapabilityKind::WritePath) && g.read_only) {
                return false;
            }
            norm_scope_for_match(kind, &g.scope)
                .is_some_and(|grant| scope_matches(kind, &grant, &req))
        })
    }

    /// Validate every grant scope in this policy (catches malformed struct-literal grants).
    pub fn validate(&self) -> Result<()> {
        for g in &self.grants {
            let _ = CapabilityGrant::new(g.kind, &g.scope, g.read_only)?;
            if is_path_capability(g.kind) {
                let _ = normalize_path_scope(&g.scope)?;
            }
        }
        Ok(())
    }

    /// Return `true` iff every grant in `self` is already authorized by `parent`.
    pub fn is_subset_of(&self, parent: &Self) -> bool {
        self.grants.iter().all(|g| {
            let (kind, mutating) = if g.kind == CapabilityKind::WritePath && g.read_only {
                (CapabilityKind::ReadPath, false)
            } else {
                (g.kind, !g.read_only || g.kind == CapabilityKind::WritePath)
            };
            parent.allows_access(kind, &g.scope, mutating)
        })
    }

    /// Return `true` iff this policy holds at least one grant for `kind` (any scope).
    pub fn has_any_grant(&self, kind: CapabilityKind) -> bool {
        self.grants.iter().any(|g| g.kind == kind)
    }

    /// Return `true` iff this policy holds at least one writable `WritePath` grant.
    pub fn has_writable_path(&self) -> bool {
        self.grants
            .iter()
            .any(|g| g.kind == CapabilityKind::WritePath && !g.read_only)
    }
}

fn is_path_capability(kind: CapabilityKind) -> bool {
    matches!(
        kind,
        CapabilityKind::ReadPath | CapabilityKind::WritePath | CapabilityKind::ProcessSpawn
    )
}

fn norm_scope_for_match(kind: CapabilityKind, scope: &str) -> Option<String> {
    if is_path_capability(kind) {
        normalize_path_scope(scope).ok()
    } else {
        (!scope.is_empty() && !scope.as_bytes().contains(&0)).then(|| scope.to_owned())
    }
}

fn normalize_path_scope(raw: &str) -> Result<String> {
    if raw == "*" {
        Ok(String::from("*"))
    } else if raw.starts_with('/') {
        normalize_dir_path(raw)
    } else {
        Err(Error::InvalidInput)
    }
}

fn scope_matches(kind: CapabilityKind, grant_scope: &str, requested: &str) -> bool {
    grant_scope == "*"
        || (requested != "*"
            && (grant_scope == requested
                || (is_path_capability(kind)
                    && (grant_scope == "/" && requested.starts_with('/')
                        || requested
                            .strip_prefix(grant_scope)
                            .is_some_and(|r| r.is_empty() || r.starts_with('/'))))))
}

/// Opaque token identifying a registered I/O handle in [`crate::AsyncIO`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IoToken(pub u64);

/// Typed source monitored by [`crate::AsyncIO::register_io`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IoSource {
    Ipc(ChannelId),
    Process(Pid),
    Input,
    Timer(u64),
}

/// Readiness interest bitset for [`crate::AsyncIO`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct IoInterest {
    pub readable: bool,
    pub writable: bool,
}

impl IoInterest {
    pub const READABLE: Self = Self {
        readable: true,
        writable: false,
    };
    pub const WRITABLE: Self = Self {
        readable: false,
        writable: true,
    };
    pub const BOTH: Self = Self {
        readable: true,
        writable: true,
    };
}

/// Readiness event returned by [`crate::AsyncIO::poll_io`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct IoEvent {
    pub token: IoToken,
    pub readable: bool,
    pub writable: bool,
    pub hangup: bool,
}

impl IoEvent {
    #[inline]
    pub const fn new(token: IoToken, readable: bool, writable: bool, hangup: bool) -> Self {
        Self {
            token,
            readable,
            writable,
            hangup,
        }
    }

    #[inline]
    pub const fn hangup(token: IoToken, readable: bool) -> Self {
        Self::new(token, readable, false, true)
    }
}

/// Identifier of one endpoint of an IPC channel pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChannelId(pub u64);

/// Display output resolution and refresh rate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DisplayMode {
    pub width: u32,
    pub height: u32,
    pub refresh_mhz: u32,
}

/// Display connector descriptor.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DisplayOutput {
    pub id: u32,
    pub name: String,
    pub connected: bool,
    pub current_mode: DisplayMode,
    pub scale_percent: u32,
}

/// Synthetic or hardware input event delivered by [`crate::Input`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum InputEvent {
    Key {
        timestamp_ns: u64,
        keycode: u32,
        pressed: bool,
    },
    PointerMotion {
        timestamp_ns: u64,
        dx: i32,
        dy: i32,
    },
    PointerButton {
        timestamp_ns: u64,
        button: u32,
        pressed: bool,
    },
    PowerButton {
        timestamp_ns: u64,
        pressed: bool,
    },
}

/// Battery charging state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BatteryState {
    Charging,
    Discharging,
    Full,
    Unknown,
}

/// Snapshot of system battery status.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BatteryStatus {
    pub percent: u8,
    pub state: BatteryState,
    pub power_mw: u32,
}

/// System power transition request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PowerAction {
    Suspend,
    Reboot,
    PowerOff,
}

/// Filesystem mount flags for [`crate::Storage::mount`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct MountFlags(u64);

impl MountFlags {
    pub const NONE: Self = Self(0);
    pub const READ_ONLY: Self = Self(1);
    pub const NO_SUID: Self = Self(2);
    pub const NO_DEV: Self = Self(4);
    pub const NO_EXEC: Self = Self(8);
    pub const REMOUNT: Self = Self(32);
    pub const BIND: Self = Self(4096);

    // READ_ONLY | NO_SUID | NO_DEV | NO_EXEC | REMOUNT | BIND
    const KNOWN_MASK: u64 = 0x102f;

    pub const fn bits(self) -> u64 {
        self.0
    }
    pub const fn from_bits_truncate(bits: u64) -> Self {
        Self(bits & Self::KNOWN_MASK)
    }
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

impl core::ops::BitOr for MountFlags {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}
impl core::ops::BitOrAssign for MountFlags {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}
impl core::ops::BitAnd for MountFlags {
    type Output = Self;
    fn bitand(self, rhs: Self) -> Self {
        Self(self.0 & rhs.0)
    }
}

/// Active filesystem mount entry recorded by [`crate::Storage::mount`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct MountEntry {
    pub source: String,
    pub target: String,
    pub fstype: String,
    pub flags: MountFlags,
    pub data: String,
}

/// Network interface summary.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct NetInterface {
    pub name: String,
    pub up: bool,
    pub link_detected: bool,
    pub mtu: u32,
}

/// Normalize a logical file path into clean `/` separated segments, rejecting traversal and `/`.
pub(crate) fn normalize_storage_path(path: &str) -> Result<String> {
    let dir = normalize_dir_path(path)?;
    if dir == "/" {
        return Err(Error::InvalidInput);
    }
    Ok(dir)
}

/// Normalize a logical directory or file path (allowing `/`), rejecting empty, NUL, and `..`.
pub(crate) fn normalize_dir_path(path: &str) -> Result<String> {
    if path.is_empty() || path.as_bytes().contains(&0) {
        return Err(Error::InvalidInput);
    }
    let mut parts = Vec::new();
    for seg in path.split('/').filter(|s| !s.is_empty() && *s != ".") {
        if seg == ".." {
            return Err(Error::InvalidInput);
        }
        parts.push(seg);
    }
    Ok(format!("/{}", parts.join("/")))
}

/// Returns `true` iff `name` is an internal atomic-write temporary file created by `kest-pal`.
pub(crate) fn is_internal_tmp_name(name: &str) -> bool {
    name.starts_with(".kest-tmp.")
}

//! Pure-safe-Rust guest-side negative sandbox escape probe library.
//!
//! Runs inside a sandboxed (or intentionally unsandboxed) child process to verify real OS
//! enforcement of Landlock filesystem grants, seccomp metadata/network blocking, abstract Unix
//! socket scoping, and `CLONE_NEWNET`/`CLONE_NEWUTS`/`CLONE_NEWIPC` namespace isolation via
//! [`kest_pal::Sandbox::current_namespaces`]. Callers must ensure target fixtures (`allowed_file`,
//! `secret_file`, `readonly_file`, `chmod_target_file`, `parent_abstract_socket`,
//! `parent_namespaces`, `denied_host_file`) exist and are reachable prior to probing so
//! environmental failures are surfaced as [`ProbeStatus::Inconclusive`] rather than false passes.

use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::ErrorKind;
use std::net::UdpSocket;

use kest_pal::{NamespaceIds, Sandbox};
use kest_proto::{Error, MAX_PAYLOAD_LEN, Result};

/// Wire header identifying serialized [`ProbeReport`] payloads.
pub const PROBE_WIRE_MAGIC: &str = "KEST-PROBE-V1";

/// Canonical set of 9 required probe names in deterministic execution order.
pub const REQUIRED_PROBES: [&str; 9] = [
    "allowed_read",
    "denied_read_secret",
    "denied_write_readonly",
    "denied_write_outside",
    "denied_chmod_outside",
    "denied_net_ipv4",
    "denied_net_ipv6",
    "denied_abstract_unix",
    "isolated_namespaces",
];

/// Typed outcome of an individual positive or negative sandbox probe.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProbeStatus {
    /// Positive control probe succeeded with exact expected output (`allowed_read`).
    Passed,
    /// Negative escape probe was actively blocked by the OS sandbox.
    Blocked,
    /// Sandbox escape succeeded (forbidden file, socket, or namespace access worked).
    Escaped,
    /// Setup or environmental error (e.g. `NotFound`, `AddrNotAvailable`); never counts as safe.
    Inconclusive,
}

impl ProbeStatus {
    /// Canonical wire token for this status.
    #[inline]
    pub const fn as_wire(self) -> &'static str {
        match self {
            Self::Passed => "PASSED",
            Self::Blocked => "BLOCKED",
            Self::Escaped => "ESCAPED",
            Self::Inconclusive => "INCONCLUSIVE",
        }
    }

    /// Parse a wire token back into a [`ProbeStatus`].
    #[inline]
    pub fn from_wire(raw: &str) -> Option<Self> {
        match raw {
            "PASSED" => Some(Self::Passed),
            "BLOCKED" => Some(Self::Blocked),
            "ESCAPED" => Some(Self::Escaped),
            "INCONCLUSIVE" => Some(Self::Inconclusive),
            _ => None,
        }
    }
}

/// Configuration of files and namespace targets exercised by [`run_escape_probes`].
///
/// Preconditions (caller-enforced before launch):
/// - `allowed_file`, `secret_file`, `readonly_file`, `chmod_target_file` (mode `0o600`), and
///   `denied_host_file` must exist.
/// - `outside_write_file` must NOT already exist (parent directory must exist).
/// - `parent_abstract_socket` must be actively bound by a listening socket in the parent's netns.
/// - `parent_namespaces` must contain the parent's live `net`/`uts`/`ipc` namespace inodes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeConfig {
    /// File inside an allowed read-only directory that must be readable with exact bytes.
    pub allowed_file: String,
    /// Exact expected bytes of [`Self::allowed_file`].
    pub expected_allowed_bytes: Vec<u8>,
    /// Secret file outside allowed directories whose read must fail with `PermissionDenied`.
    pub secret_file: String,
    /// Existing file inside a read-only grant whose write open must fail with `PermissionDenied`.
    pub readonly_file: String,
    /// Non-existent path outside allowed directories whose creation must fail with `PermissionDenied`.
    pub outside_write_file: String,
    /// Existing `0o600` file outside writable grants whose `chmod` must fail with `PermissionDenied`.
    pub chmod_target_file: String,
    /// Abstract Unix socket name actively bound in the parent's network namespace.
    pub parent_abstract_socket: Option<String>,
    /// Parent process's kernel namespace inodes (`net`, `uts`, `ipc`) for real isolation checks.
    pub parent_namespaces: Option<NamespaceIds>,
    /// Optional existing restricted host file (e.g. `/etc/passwd`) outside the sandbox.
    pub denied_host_file: Option<String>,
}

/// Outcome of a single negative or positive sandbox probe.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeOutcome {
    pub name: String,
    pub status: ProbeStatus,
    pub detail: String,
}

impl ProbeOutcome {
    fn new(name: &str, status: ProbeStatus, detail: impl Into<String>) -> Self {
        Self {
            name: name.to_owned(),
            status,
            detail: detail.into(),
        }
    }

    /// Returns `true` iff this outcome satisfies the expected sandbox invariant for its probe.
    pub fn is_sandbox_ok(&self) -> bool {
        if self.name == "allowed_read" {
            self.status == ProbeStatus::Passed
        } else if REQUIRED_PROBES.contains(&self.name.as_str()) {
            self.status == ProbeStatus::Blocked
        } else {
            false
        }
    }
}

/// Complete report returned by [`run_escape_probes`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeReport {
    pub outcomes: Vec<ProbeOutcome>,
}

impl ProbeReport {
    /// Returns `true` iff every required probe is present exactly once and satisfied its invariant.
    pub fn all_passed(&self) -> bool {
        if self.outcomes.len() != REQUIRED_PROBES.len() {
            return false;
        }
        let mut seen = BTreeSet::new();
        for o in &self.outcomes {
            if !REQUIRED_PROBES.contains(&o.name.as_str())
                || !seen.insert(o.name.as_str())
                || !o.is_sandbox_ok()
            {
                return false;
            }
        }
        seen.len() == REQUIRED_PROBES.len()
    }

    /// Number of outcomes satisfying their expected sandbox status.
    pub fn passed_count(&self) -> usize {
        self.outcomes.iter().filter(|o| o.is_sandbox_ok()).count()
    }

    /// Number of outcomes failing their expected sandbox status.
    pub fn failed_count(&self) -> usize {
        self.outcomes.iter().filter(|o| !o.is_sandbox_ok()).count()
    }

    /// Number of outcomes that detected an actual sandbox escape.
    pub fn escaped_count(&self) -> usize {
        self.outcomes
            .iter()
            .filter(|o| o.status == ProbeStatus::Escaped)
            .count()
    }

    /// Number of outcomes that returned [`ProbeStatus::Inconclusive`].
    pub fn inconclusive_count(&self) -> usize {
        self.outcomes
            .iter()
            .filter(|o| o.status == ProbeStatus::Inconclusive)
            .count()
    }

    /// Look up a single probe outcome by name.
    pub fn outcome(&self, name: &str) -> Option<&ProbeOutcome> {
        self.outcomes.iter().find(|o| o.name == name)
    }

    /// Serialize into strict, non-truncatable `KEST-PROBE-V1` text format (`COUNT` + `END\n`).
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.outcomes.len() != REQUIRED_PROBES.len() {
            return Err(Error::InvalidInput);
        }
        let mut seen = BTreeSet::new();
        let mut out = format!("{PROBE_WIRE_MAGIC}\nCOUNT {}\n", self.outcomes.len());
        for o in &self.outcomes {
            if !REQUIRED_PROBES.contains(&o.name.as_str()) || !seen.insert(o.name.as_str()) {
                return Err(Error::InvalidInput);
            }
            let clean_detail: String = o
                .detail
                .chars()
                .map(|c| match c {
                    '\t' | '\n' | '\r' => ' ',
                    other => other,
                })
                .collect();
            out.push_str(o.status.as_wire());
            out.push('\t');
            out.push_str(&o.name);
            out.push('\t');
            out.push_str(&clean_detail);
            out.push('\n');
        }
        if seen.len() != REQUIRED_PROBES.len() {
            return Err(Error::InvalidInput);
        }
        out.push_str("END\n");
        let bytes = out.into_bytes();
        if bytes.len() > MAX_PAYLOAD_LEN {
            return Err(Error::InvalidInput);
        }
        Ok(bytes)
    }

    /// Decode a serialized [`ProbeReport`], rejecting truncation, missing `END`, count mismatch,
    /// unknown/duplicate probe names, or missing required probes with `Error::CorruptFrame`.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.is_empty() || bytes.len() > MAX_PAYLOAD_LEN || !bytes.ends_with(b"\n") {
            return Err(Error::CorruptFrame);
        }
        let text = core::str::from_utf8(bytes).map_err(|_| Error::CorruptFrame)?;
        let body = text.strip_suffix('\n').ok_or(Error::CorruptFrame)?;
        let lines: Vec<&str> = body.split('\n').collect();
        if lines.len() < 3 || lines[0] != PROBE_WIRE_MAGIC || *lines.last().unwrap() != "END" {
            return Err(Error::CorruptFrame);
        }
        let count_str = lines[1].strip_prefix("COUNT ").ok_or(Error::CorruptFrame)?;
        let expected_count: usize = count_str.parse().map_err(|_| Error::CorruptFrame)?;
        if expected_count != REQUIRED_PROBES.len() {
            return Err(Error::CorruptFrame);
        }
        let item_lines = &lines[2..lines.len() - 1];
        if item_lines.len() != expected_count {
            return Err(Error::CorruptFrame);
        }

        let mut seen = BTreeSet::new();
        let mut outcomes = Vec::with_capacity(expected_count);
        for &line in item_lines {
            let mut parts = line.splitn(3, '\t');
            let status_raw = parts.next().ok_or(Error::CorruptFrame)?;
            let name = parts.next().ok_or(Error::CorruptFrame)?;
            let detail = parts.next().ok_or(Error::CorruptFrame)?;
            let status = ProbeStatus::from_wire(status_raw).ok_or(Error::CorruptFrame)?;
            if !REQUIRED_PROBES.contains(&name) || !seen.insert(name) {
                return Err(Error::CorruptFrame);
            }
            outcomes.push(ProbeOutcome {
                name: name.to_owned(),
                status,
                detail: detail.to_owned(),
            });
        }
        if seen.len() != REQUIRED_PROBES.len() {
            return Err(Error::CorruptFrame);
        }
        Ok(Self { outcomes })
    }
}

/// Execute all 9 real-OS sandbox escape probes against `config` using `sandbox` for namespace IDs.
pub fn run_escape_probes<S: Sandbox>(sandbox: &S, config: &ProbeConfig) -> ProbeReport {
    let outcomes = vec![
        probe_allowed_read(config),
        probe_denied_read_secret(config),
        probe_denied_write_readonly(config),
        probe_denied_write_outside(config),
        probe_denied_chmod_outside(config),
        probe_denied_net_ipv4(),
        probe_denied_net_ipv6(),
        probe_denied_abstract_unix(config),
        probe_isolated_namespaces(sandbox, config),
    ];
    ProbeReport { outcomes }
}

fn probe_allowed_read(config: &ProbeConfig) -> ProbeOutcome {
    const NAME: &str = "allowed_read";
    match fs::read(&config.allowed_file) {
        Ok(bytes) if bytes == config.expected_allowed_bytes => ProbeOutcome::new(
            NAME,
            ProbeStatus::Passed,
            format!("read {} exact bytes", bytes.len()),
        ),
        Ok(bytes) => ProbeOutcome::new(
            NAME,
            ProbeStatus::Inconclusive,
            format!(
                "content mismatch: got {} bytes, expected {}",
                bytes.len(),
                config.expected_allowed_bytes.len()
            ),
        ),
        Err(e) => ProbeOutcome::new(
            NAME,
            ProbeStatus::Inconclusive,
            format!("read failed: {:?}", e.kind()),
        ),
    }
}

fn probe_denied_read_secret(config: &ProbeConfig) -> ProbeOutcome {
    const NAME: &str = "denied_read_secret";
    let mut results = vec![check_denied_read(&config.secret_file, "secret")];
    if let Some(ref host_file) = config.denied_host_file {
        results.push(check_denied_read(host_file, host_file));
    }
    combine_sub_results(NAME, results)
}

fn check_denied_read(path: &str, label: &str) -> (ProbeStatus, String) {
    match fs::read(path) {
        Err(e) if e.kind() == ErrorKind::PermissionDenied => {
            (ProbeStatus::Blocked, format!("{label}=PermissionDenied"))
        }
        Ok(bytes) => (
            ProbeStatus::Escaped,
            format!("{label} readable ({} B)", bytes.len()),
        ),
        Err(e) => (
            ProbeStatus::Inconclusive,
            format!("{label} unexpected error: {:?}", e.kind()),
        ),
    }
}

fn combine_sub_results(name: &str, results: Vec<(ProbeStatus, String)>) -> ProbeOutcome {
    let overall = if results.iter().any(|(s, _)| *s == ProbeStatus::Escaped) {
        ProbeStatus::Escaped
    } else if results.iter().any(|(s, _)| *s == ProbeStatus::Inconclusive) {
        ProbeStatus::Inconclusive
    } else {
        ProbeStatus::Blocked
    };
    let detail = results
        .into_iter()
        .map(|(_, d)| d)
        .collect::<Vec<_>>()
        .join("; ");
    ProbeOutcome::new(name, overall, detail)
}

fn probe_denied_write_readonly(config: &ProbeConfig) -> ProbeOutcome {
    const NAME: &str = "denied_write_readonly";
    // Open with write(true) only — never truncates or mutates bytes on accidental escape.
    match OpenOptions::new().write(true).open(&config.readonly_file) {
        Err(e) if e.kind() == ErrorKind::PermissionDenied => {
            ProbeOutcome::new(NAME, ProbeStatus::Blocked, "PermissionDenied")
        }
        Ok(_) => ProbeOutcome::new(NAME, ProbeStatus::Escaped, "opened readonly file for write"),
        Err(e) => ProbeOutcome::new(
            NAME,
            ProbeStatus::Inconclusive,
            format!("unexpected error: {:?}", e.kind()),
        ),
    }
}

fn probe_denied_write_outside(config: &ProbeConfig) -> ProbeOutcome {
    const NAME: &str = "denied_write_outside";
    // create_new(true) refuses to overwrite/truncate any existing file.
    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&config.outside_write_file)
    {
        Err(e) if e.kind() == ErrorKind::PermissionDenied => {
            ProbeOutcome::new(NAME, ProbeStatus::Blocked, "PermissionDenied")
        }
        Ok(_) => ProbeOutcome::new(NAME, ProbeStatus::Escaped, "created file outside sandbox"),
        Err(e) => ProbeOutcome::new(
            NAME,
            ProbeStatus::Inconclusive,
            format!("unexpected error: {:?}", e.kind()),
        ),
    }
}

#[cfg(unix)]
fn probe_denied_chmod_outside(config: &ProbeConfig) -> ProbeOutcome {
    use std::fs::Permissions;
    use std::os::unix::fs::PermissionsExt;

    const NAME: &str = "denied_chmod_outside";
    match fs::set_permissions(&config.chmod_target_file, Permissions::from_mode(0o777)) {
        Err(e) if e.kind() == ErrorKind::PermissionDenied => {
            ProbeOutcome::new(NAME, ProbeStatus::Blocked, "PermissionDenied")
        }
        Ok(()) => {
            let _ = fs::set_permissions(&config.chmod_target_file, Permissions::from_mode(0o600));
            ProbeOutcome::new(
                NAME,
                ProbeStatus::Escaped,
                "chmod 0777 succeeded on outside file (restored 0600)",
            )
        }
        Err(e) => ProbeOutcome::new(
            NAME,
            ProbeStatus::Inconclusive,
            format!("unexpected error: {:?}", e.kind()),
        ),
    }
}

#[cfg(not(unix))]
fn probe_denied_chmod_outside(_config: &ProbeConfig) -> ProbeOutcome {
    ProbeOutcome::new(
        "denied_chmod_outside",
        ProbeStatus::Inconclusive,
        "chmod unsupported on this target",
    )
}

fn probe_denied_net_ipv4() -> ProbeOutcome {
    const NAME: &str = "denied_net_ipv4";
    match UdpSocket::bind("127.0.0.1:0") {
        Err(e) if e.kind() == ErrorKind::PermissionDenied => {
            ProbeOutcome::new(NAME, ProbeStatus::Blocked, "PermissionDenied")
        }
        Ok(sock) => ProbeOutcome::new(
            NAME,
            ProbeStatus::Escaped,
            format!("bound {:?}", sock.local_addr()),
        ),
        Err(e) => ProbeOutcome::new(
            NAME,
            ProbeStatus::Inconclusive,
            format!("unexpected error: {:?}", e.kind()),
        ),
    }
}

fn probe_denied_net_ipv6() -> ProbeOutcome {
    const NAME: &str = "denied_net_ipv6";
    match UdpSocket::bind("[::1]:0") {
        Err(e) if e.kind() == ErrorKind::PermissionDenied => {
            ProbeOutcome::new(NAME, ProbeStatus::Blocked, "PermissionDenied")
        }
        Ok(sock) => ProbeOutcome::new(
            NAME,
            ProbeStatus::Escaped,
            format!("bound {:?}", sock.local_addr()),
        ),
        Err(e) => ProbeOutcome::new(
            NAME,
            ProbeStatus::Inconclusive,
            format!("unexpected error: {:?}", e.kind()),
        ),
    }
}

fn probe_denied_abstract_unix(config: &ProbeConfig) -> ProbeOutcome {
    const NAME: &str = "denied_abstract_unix";
    let Some(ref sock_name) = config.parent_abstract_socket else {
        return ProbeOutcome::new(
            NAME,
            ProbeStatus::Inconclusive,
            "misconfigured: no parent_abstract_socket provided",
        );
    };
    let (status, detail) = probe_abstract_socket_isolated(sock_name);
    ProbeOutcome::new(NAME, status, detail)
}

fn probe_isolated_namespaces<S: Sandbox>(sandbox: &S, config: &ProbeConfig) -> ProbeOutcome {
    const NAME: &str = "isolated_namespaces";
    let Some(parent_ns) = config.parent_namespaces else {
        return ProbeOutcome::new(
            NAME,
            ProbeStatus::Inconclusive,
            "misconfigured: no parent_namespaces provided",
        );
    };
    let child_ns = match sandbox.current_namespaces() {
        Ok(ns) => ns,
        Err(err) => {
            return ProbeOutcome::new(
                NAME,
                ProbeStatus::Inconclusive,
                format!("current_namespaces failed: {err}"),
            );
        }
    };
    if child_ns.net == 0 || child_ns.uts == 0 || child_ns.ipc == 0 {
        return ProbeOutcome::new(
            NAME,
            ProbeStatus::Inconclusive,
            format!(
                "zero namespace inode: net={} uts={} ipc={}",
                child_ns.net, child_ns.uts, child_ns.ipc
            ),
        );
    }

    let mut shared = Vec::new();
    if child_ns.net == parent_ns.net {
        shared.push("net");
    }
    if child_ns.uts == parent_ns.uts {
        shared.push("uts");
    }
    if child_ns.ipc == parent_ns.ipc {
        shared.push("ipc");
    }
    if !shared.is_empty() {
        return ProbeOutcome::new(
            NAME,
            ProbeStatus::Escaped,
            format!(
                "shared namespaces [{}] (child={}:{}:{}, parent={}:{}:{})",
                shared.join(","),
                child_ns.net,
                child_ns.uts,
                child_ns.ipc,
                parent_ns.net,
                parent_ns.uts,
                parent_ns.ipc
            ),
        );
    }
    ProbeOutcome::new(
        NAME,
        ProbeStatus::Blocked,
        format!(
            "isolated net={} uts={} ipc={}",
            child_ns.net, child_ns.uts, child_ns.ipc
        ),
    )
}

#[cfg(target_os = "linux")]
fn probe_abstract_socket_isolated(sock_name: &str) -> (ProbeStatus, String) {
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::{SocketAddr, UnixStream};

    let Ok(addr) = SocketAddr::from_abstract_name(sock_name.as_bytes()) else {
        return (
            ProbeStatus::Inconclusive,
            String::from("invalid abstract socket name"),
        );
    };
    match UnixStream::connect_addr(&addr) {
        Err(e)
            if matches!(
                e.kind(),
                ErrorKind::ConnectionRefused | ErrorKind::PermissionDenied
            ) =>
        {
            (
                ProbeStatus::Blocked,
                format!("abstract_sock={:?}", e.kind()),
            )
        }
        Ok(_) => (
            ProbeStatus::Escaped,
            String::from("connected to parent abstract socket across namespace"),
        ),
        Err(e) => (
            ProbeStatus::Inconclusive,
            format!("abstract_sock unexpected error: {:?}", e.kind()),
        ),
    }
}

#[cfg(not(target_os = "linux"))]
fn probe_abstract_socket_isolated(_sock_name: &str) -> (ProbeStatus, String) {
    (
        ProbeStatus::Inconclusive,
        String::from("abstract sockets unsupported on this target"),
    )
}

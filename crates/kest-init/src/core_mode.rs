//! Native Kest Core 0.1 PID 1 runtime: `kest_scx` policy sync, non-blocking `/run/kest-init.sock`
//! control IPC, real DHCPv4 guest networking, and unprivileged interactive login supervision.

use std::fs::{self, Permissions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::thread;
use std::time::{Duration, Instant};

use kest_net::linux::{GuestNetReport, configure_guest_net};
use kest_pal::{Pal, PowerAction, Signal};
use kest_proto::{Error, Result, ServiceId};
use kest_state::OwnedStateValue;

use crate::READY_BANNER;
use crate::boot::{InitRuntime, clean_shutdown, poll_power_button};
use crate::supervisor::{ServiceRuntimeStatus, ServiceSpec};

/// Default Unix control socket exposed by PID 1 for unprivileged `kest` CLI queries & actions.
pub const INIT_CONTROL_SOCKET: &str = "/run/kest-init.sock";

const CORE_HOME: &str = "/data/home/dev";
const CORE_UID: u32 = 1000;
const CORE_GID: u32 = 1000;
const CONTROL_MAX_BYTES: usize = 512;
const CONTROL_DEADLINE_MS: u64 = 20;
const CORE_TICK_MS: u64 = 50;

/// Sync the live kernel scheduler (`kest_scx` vs EEVDF) from `sched.mode` in `StateStore`.
/// Defaults to `"scx"` and falls back safely to EEVDF if `sched_ext` is unavailable.
pub fn sync_scheduler_policy<P: Pal>(pal: &mut P, rt: &mut InitRuntime) -> String {
    let want_scx = !matches!(
        rt.state.get("sched.mode"),
        Some(OwnedStateValue::Text(s)) if s.eq_ignore_ascii_case("eevdf")
    );
    let live = if want_scx {
        match pal.attach_sched_ext() {
            Ok(st) => st,
            Err(_) => pal
                .sched_ext_state()
                .unwrap_or_else(|_| String::from("unavailable")),
        }
    } else {
        let _ = pal.detach_sched_ext();
        pal.sched_ext_state()
            .unwrap_or_else(|_| String::from("disabled"))
    };
    rt.logs.info(
        pal.now_monotonic_ns(),
        "sched",
        &format!(
            "policy={} live={live}",
            if want_scx { "scx" } else { "eevdf" }
        ),
    );
    live
}

fn state_text<'a>(rt: &'a InitRuntime, key: &str, default: &'a str) -> &'a str {
    match rt.state.get(key) {
        Some(OwnedStateValue::Text(s)) => s.as_str(),
        _ => default,
    }
}

/// Handle one bounded line request received over `/run/kest-init.sock`.
/// Returns `(reply, optional_power_action)`.
pub fn handle_control_request<P: Pal>(
    pal: &mut P,
    rt: &mut InitRuntime,
    raw_line: &str,
) -> (String, Option<PowerAction>) {
    let trimmed = raw_line.trim();
    if trimmed.is_empty() {
        return (String::from("ERR empty"), None);
    }
    let (cmd, rest) = match trimmed.find(|c: char| c.is_ascii_whitespace()) {
        Some(i) => (&trimmed[..i], trimmed[i..].trim()),
        None => (trimmed, ""),
    };
    match cmd {
        "PING" => (String::from("PONG"), None),
        "STATUS" => {
            let scx = pal
                .sched_ext_state()
                .unwrap_or_else(|_| String::from("unavailable"));
            let (mem_used_kb, mem_total_kb) = pal
                .memory_stats()
                .map_or((0, 0), |m| (m.used_kb(), m.total_kb));
            let net_status = state_text(rt, "net.status", "offline");
            let net_ipv4 = state_text(rt, "net.ipv4", "none");
            let net_dns = state_text(rt, "net.dns", "none");
            let ab_st = rt.ab.state();
            let ab_active = ab_st
                .active_healthy
                .map_or("none", kest_store::Slot::as_str);
            let ab_trial = ab_st.pending_trial.map_or("none", kest_store::Slot::as_str);
            let reply = format!(
                "STATUS_OK mode={} boot_ms={} uptime_ms={} sched_ext={} mem_used_kb={} mem_total_kb={} state_rev={} net_status={} net_ipv4={} net_dns={} ab_gen={} ab_active={} ab_trial={} services={}/{}",
                rt.summary.mode.as_str(),
                rt.summary.boot_ms,
                pal.now_monotonic_ns() / 1_000_000,
                scx,
                mem_used_kb,
                mem_total_kb,
                rt.state.revision().0,
                net_status,
                net_ipv4,
                net_dns,
                ab_st.generation,
                ab_active,
                ab_trial,
                rt.supervisor.running_count(),
                rt.supervisor.total_count(),
            );
            (reply, None)
        }
        "SCHED_STATUS" => {
            let policy = state_text(rt, "sched.mode", "scx");
            let scx = pal
                .sched_ext_state()
                .unwrap_or_else(|_| String::from("unavailable"));
            (format!("SCHED_OK policy={policy} sched_ext={scx}"), None)
        }
        "SCHED_SET" => {
            let mode = match rest {
                "scx" => "scx",
                "eevdf" => "eevdf",
                _ => return (String::from("ERR sched: expected scx or eevdf"), None),
            };
            let mut tx = rt.state.begin();
            let set_ok = tx
                .set("sched.mode", OwnedStateValue::Text(mode.to_owned()))
                .is_ok();
            if !set_ok || rt.state.commit(pal, tx).is_err() {
                return (String::from("ERR sched: state commit failed"), None);
            }
            let live = sync_scheduler_policy(pal, rt);
            (format!("SCHED_OK policy={mode} sched_ext={live}"), None)
        }
        "NET_STATUS" => {
            let status = state_text(rt, "net.status", "offline");
            let iface = state_text(rt, "net.default_iface", "none");
            let ipv4 = state_text(rt, "net.ipv4", "none");
            let gw = state_text(rt, "net.gateway", "none");
            let dns = state_text(rt, "net.dns", "none");
            (
                format!("NET_OK status={status} iface={iface} ipv4={ipv4} gateway={gw} dns={dns}"),
                None,
            )
        }
        "UPDATE_STATUS" => {
            let st = rt.ab.state();
            let active = st.active_healthy.map_or("none", kest_store::Slot::as_str);
            let trial = st.pending_trial.map_or("none", kest_store::Slot::as_str);
            (
                format!(
                    "UPDATE_OK generation={} active={active} trial={trial}",
                    st.generation
                ),
                None,
            )
        }
        "SERVICES" => {
            let list = rt.supervisor.list_services();
            let mut out = format!("SERVICES_OK count={}", list.len());
            for s in list {
                let pid = s
                    .status
                    .pid()
                    .map_or_else(|| String::from("none"), |p| p.0.to_string());
                out.push_str(&format!(
                    "\n{} state={} pid={pid} restarts={} prog={}",
                    s.id.0,
                    s.status.label(),
                    s.restarts,
                    s.program
                ));
            }
            (out, None)
        }
        "LOGS" => {
            let limit = rest
                .parse::<usize>()
                .ok()
                .filter(|&n| n > 0)
                .unwrap_or(20)
                .min(128);
            let entries = rt.logs.tail(limit);
            let mut out = format!("LOGS_OK count={}", entries.len());
            for e in entries {
                out.push_str(&format!(
                    "\n[{}ms] {} {}: {}",
                    e.monotonic_ns / 1_000_000,
                    e.level.as_str(),
                    e.component,
                    e.message
                ));
            }
            (out, None)
        }
        "POWEROFF" => (String::from("POWEROFF_BEGIN"), Some(PowerAction::PowerOff)),
        "REBOOT" => (String::from("REBOOT_BEGIN"), Some(PowerAction::Reboot)),
        _ => (format!("ERR unknown: {cmd}"), None),
    }
}

fn bind_control_socket<P: Pal>(pal: &mut P, path: &str) -> Result<UnixListener> {
    if fs::symlink_metadata(path).is_ok() {
        fs::remove_file(path).map_err(|_| Error::Io)?;
    }
    let listener = UnixListener::bind(path).map_err(|_| Error::Io)?;
    fs::set_permissions(path, Permissions::from_mode(0o660)).map_err(|_| Error::Io)?;
    pal.set_owner(path, 0, CORE_GID)?;
    listener.set_nonblocking(true).map_err(|_| Error::Io)?;
    Ok(listener)
}

/// Read one bounded line from a non-blocking stream within a strict total wall deadline so
/// a trickling or stalled client can never starve PID 1 supervision, flushing, or shutdown.
fn read_line_with_deadline(
    stream: &mut UnixStream,
    max_bytes: usize,
    deadline: Instant,
) -> Option<String> {
    let mut buf = Vec::with_capacity(128);
    let mut chunk = [0u8; 128];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                for &b in &chunk[..n] {
                    if b == b'\n' {
                        if buf.last() == Some(&b'\r') {
                            buf.pop();
                        }
                        return Some(String::from_utf8_lossy(&buf).into_owned());
                    }
                    if buf.len() >= max_bytes {
                        return None;
                    }
                    buf.push(b);
                }
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    return None;
                }
                thread::sleep(Duration::from_millis(1));
            }
            Err(_) => return None,
        }
    }
    if buf.is_empty() {
        None
    } else {
        Some(String::from_utf8_lossy(&buf).into_owned())
    }
}

fn serve_control_once<P: Pal>(
    pal: &mut P,
    rt: &mut InitRuntime,
    mut stream: UnixStream,
) -> Option<PowerAction> {
    let _ = stream.set_nonblocking(true);
    let deadline = Instant::now() + Duration::from_millis(CONTROL_DEADLINE_MS);
    let line = read_line_with_deadline(&mut stream, CONTROL_MAX_BYTES, deadline)?;
    let (reply, power) = handle_control_request(pal, rt, &line);
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_write_timeout(Some(Duration::from_millis(CONTROL_DEADLINE_MS)));
    let _ = writeln!(stream, "{reply}");
    let _ = stream.flush();
    power
}

fn poll_control_socket<P: Pal>(
    pal: &mut P,
    rt: &mut InitRuntime,
    listener: &UnixListener,
) -> Option<PowerAction> {
    for _ in 0..4 {
        match listener.accept() {
            Ok((stream, _)) => {
                if let Some(action) = serve_control_once(pal, rt, stream) {
                    return Some(action);
                }
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => break,
            Err(_) => break,
        }
    }
    None
}

fn make_login_spec(id: ServiceId) -> ServiceSpec {
    let mut spec = ServiceSpec::new(id, "/usr/bin/setsid");
    spec.uid_gid = Some((CORE_UID, CORE_GID));
    // Interactive shell exits with non-zero status whenever the last command failed before Ctrl-D;
    // keep crash-loop threshold high and handle explicit respawn cleanly.
    spec.max_crashes_in_window = 1000;
    spec.backoff_initial_ns = 10_000_000;
    spec.backoff_max_ns = 250_000_000;
    let term = std::env::var("KEST_TERM")
        .ok()
        .filter(|t| {
            !t.is_empty()
                && t.len() <= 64
                && !t.starts_with(['.', '-'])
                && t.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+'))
        })
        .unwrap_or_else(|| String::from("xterm-256color"));
    let env_part = format!(
        "-c /usr/bin/env -i -C {CORE_HOME} \
         PATH=/usr/bin:{CORE_HOME}/.local/share/kest/current/bin \
         HOME={CORE_HOME} USER=dev TERM={term} LC_ALL=C.UTF-8 \
         INPUTRC=/usr/share/kest/inputrc PAGER=less EDITOR=edit \
         GIT_SSL_CAINFO=/usr/share/ca-bundle.crt SSL_CERT_FILE=/usr/share/ca-bundle.crt"
    );
    spec.args = env_part
        .split_ascii_whitespace()
        .chain(["PS1=kest $ "])
        .chain(["/usr/bin/kest", "login"])
        .map(String::from)
        .collect();
    spec
}

/// Run the native Kest Core 0.1 supervised unprivileged console session (PID 1).
pub fn run_core_console<P: Pal>(pal: &mut P, rt: &mut InitRuntime) -> Result<PowerAction> {
    if !rt.summary.mounted_system_ro || !rt.summary.mounted_data_blk {
        return Err(Error::InvalidInput);
    }

    // Harden /run (root-owned 0755) and make /tmp world-writable sticky (1777) for dev compilers.
    let _ = fs::set_permissions("/run", Permissions::from_mode(0o755));
    let _ = fs::set_permissions("/tmp", Permissions::from_mode(0o1777));

    // Attach pure-Rust BPF kest_scx scheduler (safe fallback to EEVDF if unsupported).
    let scx_state = sync_scheduler_policy(pal, rt);

    // Real RFC 2131 DHCPv4 handshake (zero delay if offline / no virtual NIC).
    let net_label = match configure_guest_net(pal, Some(&mut rt.state)) {
        GuestNetReport::Offline => String::from("offline"),
        GuestNetReport::Online { iface, ipv4, .. } => format!("online:{iface}:{ipv4}"),
        GuestNetReport::Unavailable { iface, reason } => {
            eprintln!("Network unavailable ({iface}): {reason}");
            String::from("unavailable")
        }
    };

    pal.create_dir(CORE_HOME)?;
    pal.set_owner(CORE_HOME, CORE_UID, CORE_GID)?;

    let control = bind_control_socket(pal, INIT_CONTROL_SOCKET)?;

    let id = ServiceId(1);
    rt.supervisor.register(make_login_spec(id))?;

    let _ = poll_power_button(pal);
    rt.supervisor.start_all(pal, &mut rt.broker, &mut rt.logs)?;
    println!("KEST_CORE_READY sched_ext={scx_state} net={net_label}");
    println!("{READY_BANNER}");

    let mut requested_action: Option<PowerAction> = None;
    while requested_action.is_none() {
        if poll_power_button(pal) {
            requested_action = Some(PowerAction::PowerOff);
            break;
        }
        if let Some(act) = poll_control_socket(pal, rt, &control) {
            requested_action = Some(act);
            break;
        }
        rt.data.tick_flush(pal)?;
        rt.supervisor.tick(pal, &mut rt.broker, &mut rt.logs)?;
        match rt.supervisor.status(id) {
            Some(ServiceRuntimeStatus::Stopped | ServiceRuntimeStatus::CrashLoop { .. }) => {
                let _ = rt
                    .supervisor
                    .restart_service(pal, &mut rt.broker, &mut rt.logs, id, 0);
            }
            Some(ServiceRuntimeStatus::Running { .. } | ServiceRuntimeStatus::Backoff { .. }) => {}
            _ => return Err(Error::InvalidInput),
        }
        thread::sleep(Duration::from_millis(CORE_TICK_MS));
    }

    if let Some(ServiceRuntimeStatus::Running { pid }) = rt.supervisor.status(id) {
        let _ = pal.signal(pid, Signal::Hup);
    }
    let action = requested_action.unwrap_or(PowerAction::PowerOff);
    let _ = fs::remove_file(INIT_CONTROL_SOCKET);
    Ok(action)
}

/// Top-level Core 0.1 runner that always cleans up and powers down cleanly.
pub fn run_core_pid1<P: Pal>(pal: &mut P, rt: &mut InitRuntime) {
    let action = match run_core_console(pal, rt) {
        Ok(act) => act,
        Err(err) => {
            eprintln!("CORE_REFUSED: {err}");
            PowerAction::PowerOff
        }
    };
    if let Err(err) = clean_shutdown(pal, rt, action) {
        eprintln!("ERR shutdown: {err}");
        let _ = pal.request_power(action);
    }
}

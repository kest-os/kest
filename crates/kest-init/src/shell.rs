//! Phase 0 serial commands, Phase 1 interactive PID 1 shell, and live KVM sandbox self-test.

use std::env;
use std::fs::{self, Permissions};
use std::io::{self, BufRead, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::Duration;

use kest_cap::{
    AppId, LaunchOptions, LeaseId, ProbeConfig, ProbeReport, REQUIRED_PROBES, run_escape_probes,
    spawn_sandboxed_with_options,
};
use kest_pal::{
    ChannelId, IoInterest, IoSource, IoToken, Ipc, LinuxPal, NamespaceIds, Pal, Pid, Power,
    PowerAction, ProcessSpec,
};
use kest_proto::{Error, Result};
use kest_state::{OwnedStateValue, validate_prefix};
use kest_store::{BootDecision, SHA256_LEN, Slot, SlotStatus, sha256};

use crate::boot::{
    DEFAULT_INIT_PROGRAM, InitRuntime, SANDBOX_PROBE_ALLOWED_DIR, clean_shutdown,
    poll_power_button, prepare_shutdown,
};
use crate::scene::{
    DSP_SAMPLE_RATE, MAX_TONE_HZ, MAX_TONE_MS, MIN_TONE_HZ, MIN_TONE_MS, SceneMode,
};
use crate::{
    MAX_LINE_BYTES, READY_BANNER, ReadFrame, SystemEnv, decode_hex, encode_hex, read_bounded_line,
};

const SB_ROOT: &str = "/tmp/kest-sb";
const SB_ALLOWED_BYTES: &[u8] = b"kest-sandbox-allowed";
const SB_ABSTRACT_SOCK: &str = "kest-init-sb-probe";
const RELEASE_PATH: &str = "/etc/kest-release";
const SANDBOX_UID: u32 = 65534;
const SANDBOX_GID: u32 = 65534;
const CONSOLE_QUEUE_CAP: usize = 32;
const MAINT_TICK_MS: u64 = 150;

/// Post-reply control action returned by [`handle_pid1_command`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShellAction {
    Continue,
    Power(PowerAction),
}

/// Process a single Phase 0 command line. Returns `None` for blank lines.
pub fn handle_command<E: SystemEnv>(env: &E, raw_line: &str) -> Option<String> {
    let line = raw_line.trim_end_matches(['\r', '\n']);
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    handle_phase0_command(env, line, trimmed)
        .or_else(|| Some(format!("ERR unknown command: {trimmed}")))
}

fn parse_in_range(raw: &str, lo: u32, hi: u32) -> Option<u32> {
    raw.parse::<u32>().ok().filter(|v| (lo..=hi).contains(v))
}

fn handle_phase0_command<E: SystemEnv>(env: &E, line: &str, trimmed: &str) -> Option<String> {
    let io_tag = |tag: &str, r: io::Result<String>| r.unwrap_or_else(|e| format!("ERR {tag}: {e}"));
    match trimmed {
        "PING" => return Some("PONG".to_owned()),
        "ECHO" => return Some("ECHO ".to_owned()),
        "ARM_INPUT" => {
            return Some(io_tag(
                "input",
                env.arm_input().map(|n| format!("INPUT_OK {n}")),
            ));
        }
        "WAIT_KEY" => return Some(execute_wait_key(env)),
        "PANIC" => panic!("planted PID 1 panic for crash verification"),
        "ENTROPY" => {
            let mut b = [0u8; 16];
            let r = env
                .read_hwrng_entropy(&mut b)
                .map(|()| format!("ENTROPY {}", encode_hex(&b)));
            return Some(io_tag("entropy", r));
        }
        "CHECK_FS" => {
            for req in ["/init", "/dev/urandom", "/dev/hwrng", RELEASE_PATH] {
                if let Err(e) = env.path_readable(req) {
                    return Some(format!("FS_ERR {req}: {e}"));
                }
            }
            return Some(match env.read_release() {
                Ok(r) => format!("FS_OK {r}"),
                Err(e) => format!("FS_ERR {RELEASE_PATH}: {e}"),
            });
        }
        _ => {}
    }
    if let Some(rest) = line.strip_prefix("ECHO ") {
        return Some(format!("ECHO {rest}"));
    }
    if let Some(hex_arg) = trimmed.strip_prefix("SEED ") {
        let hex = hex_arg.trim();
        return Some(match decode_hex(hex) {
            Ok(b) => io_tag(
                "seed",
                env.write_urandom_seed(&b)
                    .map(|()| format!("SEED_OK {hex}")),
            ),
            Err(m) => format!("ERR seed: {m}"),
        });
    }
    if let Some(mode_arg) = trimmed.strip_prefix("SCENE_RENDER ") {
        let m = mode_arg.trim();
        let Some(mode) = SceneMode::parse(m) else {
            return Some(format!("ERR scene: unknown mode {m}"));
        };
        let fb = crate::scene::render_pattern(mode, None);
        let r = env.write_framebuffer(&fb).map(|()| {
            env.set_scene_mode(mode);
            format!("SCENE_OK {}", mode.as_str())
        });
        return Some(io_tag("scene", r));
    }
    if let Some(rest) = trimmed.strip_prefix("PLAY_TONE ") {
        let p: Vec<&str> = rest.split_whitespace().collect();
        if p.len() != 2 {
            return Some("ERR tone: usage PLAY_TONE <hz> <ms>".to_owned());
        }
        let Some(hz) = parse_in_range(p[0], MIN_TONE_HZ, MAX_TONE_HZ) else {
            return Some(format!(
                "ERR tone: hz must be in {MIN_TONE_HZ}..={MAX_TONE_HZ}"
            ));
        };
        let Some(ms) = parse_in_range(p[1], MIN_TONE_MS, MAX_TONE_MS) else {
            return Some(format!(
                "ERR tone: ms must be in {MIN_TONE_MS}..={MAX_TONE_MS}"
            ));
        };
        let pcm = crate::scene::synthesize_sine_u8(hz, ms, DSP_SAMPLE_RATE);
        let r = env.write_dsp(&pcm).map(|()| format!("TONE_OK {hz} {ms}"));
        return Some(io_tag("tone", r));
    }
    None
}

fn execute_wait_key<E: SystemEnv>(env: &E) -> String {
    match env.wait_key_press() {
        Ok(code) => {
            let fb = crate::scene::render_pattern(env.scene_mode(), Some(code));
            env.write_framebuffer(&fb)
                .map_or_else(|e| format!("ERR key: {e}"), |()| format!("KEY_OK {code}"))
        }
        Err(e) => format!("ERR key: {e}"),
    }
}

/// Process a single command line in PID 1 interactive shell mode (Phase 0 + Phase 1 commands).
pub fn handle_pid1_command<P: Pal, E: SystemEnv>(
    pal: &mut P,
    rt: &mut InitRuntime,
    env: &E,
    raw_line: &str,
) -> Option<(String, ShellAction)> {
    let line = raw_line.trim_end_matches(['\r', '\n']);
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    if rt.shutting_down {
        return Some((
            String::from("ERR init: shutting down"),
            ShellAction::Continue,
        ));
    }
    if let Some(reply) = handle_phase0_command(env, line, trimmed) {
        return Some((reply, ShellAction::Continue));
    }
    let (cmd_raw, rest) = split_first_word(trimmed);
    let reply = match cmd_raw.to_ascii_lowercase().as_str() {
        "help" => String::from(
            "HELP commands: help status services logs state store sandbox-check poweroff reboot \
             PING ECHO ENTROPY SEED CHECK_FS SCENE_RENDER ARM_INPUT WAIT_KEY PLAY_TONE PANIC",
        ),
        "status" => format_status(pal, rt),
        "services" => format_services(rt),
        "logs" => handle_logs(rt, rest),
        "state" => handle_state(pal, rt, rest),
        "store" => handle_store(pal, rt, rest),
        "sandbox-check" => handle_sandbox_check_sync(pal, rt, rest),
        "bench_core" => {
            let iters = rest.parse::<usize>().unwrap_or(200).clamp(10, 1000);
            match crate::bench::run_bench_core(iters, pal) {
                Ok(msg) => msg,
                Err(e) => format!("ERR bench: {e}"),
            }
        }
        "bench_scx" => match crate::bench::run_bench_scx(pal) {
            Ok(msg) => msg,
            Err(e) => format!("ERR bench: {e}"),
        },
        "scx_status" => {
            let s = pal
                .sched_ext_state()
                .unwrap_or_else(|_| String::from("unavailable"));
            format!("SCX_STATUS sched_ext={s}")
        }
        "scx_attach" => match pal.attach_sched_ext() {
            Ok(s) => format!("SCX_ATTACH_OK sched_ext={s}"),
            Err(e) => format!("ERR scx: {e}"),
        },
        "scx_detach" => match pal.detach_sched_ext() {
            Ok(()) => String::from("SCX_DETACH_OK sched_ext=disabled"),
            Err(e) => format!("ERR scx: {e}"),
        },
        "pty_exec" | "exec" => handle_exec_command(rest),
        "poweroff" | "reboot" => {
            let (act, tag) = if cmd_raw.eq_ignore_ascii_case("poweroff") {
                (PowerAction::PowerOff, "POWEROFF_BEGIN")
            } else {
                (PowerAction::Reboot, "REBOOT_BEGIN")
            };
            return Some(match prepare_shutdown(pal, rt, act) {
                Ok(()) => (String::from(tag), ShellAction::Power(act)),
                Err(e) => (format!("ERR shutdown: {e}"), ShellAction::Continue),
            });
        }
        _ => format!("ERR unknown command: {trimmed}"),
    };
    Some((reply, ShellAction::Continue))
}

fn split_first_word(s: &str) -> (&str, &str) {
    match s.find(|c: char| c.is_ascii_whitespace()) {
        Some(i) => (&s[..i], s[i..].trim_start()),
        None => (s, ""),
    }
}

fn format_ab_decision(d: Option<BootDecision>) -> String {
    match d {
        None => String::from("none"),
        Some(BootDecision::Healthy(s)) => format!("healthy:{}", s.as_str()),
        Some(BootDecision::Trial {
            slot,
            tries_remaining,
        }) => format!("trial:{}:{tries_remaining}", slot.as_str()),
        Some(BootDecision::RolledBack { failed, fallback }) => {
            format!("rollback:{}->{}", failed.as_str(), fallback.as_str())
        }
    }
}

fn slot_label(st: SlotStatus) -> &'static str {
    match st {
        SlotStatus::Empty => "empty",
        SlotStatus::Staged => "staged",
        SlotStatus::Trial => "trial",
        SlotStatus::Healthy => "healthy",
        SlotStatus::Bad => "bad",
    }
}

fn format_status<P: Pal>(pal: &P, rt: &InitRuntime) -> String {
    format!(
        "STATUS rev={} mode={} services={}/{} dirty={} data_blk={} ab={} logs={} uptime_ms={}",
        rt.state.revision().0,
        rt.summary.mode.as_str(),
        rt.supervisor.running_count(),
        rt.supervisor.total_count(),
        rt.data.dirty_count(),
        rt.summary.mounted_data_blk,
        format_ab_decision(rt.summary.ab_decision),
        rt.logs.len(),
        pal.now_monotonic_ns() / 1_000_000,
    )
}

fn format_services(rt: &InitRuntime) -> String {
    let list = rt.supervisor.list_services();
    let mut out = format!("SERVICES_BEGIN {}", list.len());
    for s in list {
        let pid = s
            .status
            .pid()
            .map_or_else(|| String::from("none"), |p| p.0.to_string());
        out.push_str(&format!(
            "\nSVC {} state={} pid={pid} restarts={} prog={}",
            s.id.0,
            s.status.label(),
            s.restarts,
            s.program
        ));
    }
    out.push_str("\nSERVICES_END");
    out
}

fn handle_logs(rt: &InitRuntime, rest: &str) -> String {
    let limit = if rest.is_empty() {
        20usize
    } else if let Ok(n) = rest.parse::<usize>()
        && n > 0
    {
        n.min(256)
    } else {
        return String::from("ERR logs: usage logs [n]");
    };
    let tail = rt.logs.tail(limit);
    let mut out = format!(
        "LOGS_BEGIN {} total={} dropped={}",
        tail.len(),
        rt.logs.total_logged(),
        rt.logs.dropped_count()
    );
    for e in tail {
        out.push('\n');
        out.push_str(&e.format_line());
    }
    out.push_str("\nLOGS_END");
    out
}

fn fmt_val(v: &OwnedStateValue) -> String {
    match v {
        OwnedStateValue::Bool(b) => b.to_string(),
        OwnedStateValue::Int(i) => i.to_string(),
        OwnedStateValue::Uint(u) => u.to_string(),
        OwnedStateValue::Text(s) => s.clone(),
        OwnedStateValue::Bytes(b) => format!("hex:{}", encode_hex(b)),
    }
}

fn handle_state<P: Pal>(pal: &mut P, rt: &mut InitRuntime, rest: &str) -> String {
    let (sub, args) = split_first_word(rest);
    let res: Result<String> = (|| match sub {
        "get" if !args.trim().is_empty() => {
            let k = args.trim();
            Ok(match rt.state.get(k) {
                Some(v) => format!("STATE_VAL {k} {}", fmt_val(v)),
                None => String::from("ERR state: NotFound"),
            })
        }
        "set" => {
            rt.require_writable_storage()?;
            let (k, v) = split_first_word(args);
            if k.is_empty() || v.is_empty() {
                return Ok(String::from("ERR state: usage state set <key> <value>"));
            }
            let mut tx = rt.state.begin();
            tx.set(k, OwnedStateValue::text(v)?)?;
            Ok(format!("STATE_OK rev={}", rt.state.commit(pal, tx)?.0))
        }
        "del" if !args.trim().is_empty() => {
            rt.require_writable_storage()?;
            let mut tx = rt.state.begin();
            tx.delete(args.trim())?;
            Ok(format!("STATE_OK rev={}", rt.state.commit(pal, tx)?.0))
        }
        "list" => {
            let pfx = args.trim();
            validate_prefix(pfx)?;
            let entries = rt.state.list_prefix(pfx);
            let mut out = format!("STATE_LIST_BEGIN {}", entries.len());
            for (k, v) in entries {
                out.push_str(&format!("\n{}={}", k.as_str(), fmt_val(v)));
            }
            Ok(out + "\nSTATE_LIST_END")
        }
        _ => Ok(String::from(
            "ERR state: usage state <get|set|del|list> ...",
        )),
    })();
    res.unwrap_or_else(|e| format!("ERR state: {e}"))
}

fn handle_store<P: Pal>(pal: &mut P, rt: &mut InitRuntime, rest: &str) -> String {
    let (sub, args) = split_first_word(rest);
    let res: Result<String> = (|| {
        if !matches!(sub, "status" | "read") {
            rt.require_writable_storage()?;
        }
        match sub {
            "status" => {
                let ab = match rt.ab.active_healthy() {
                    None => String::from("uninitialized"),
                    Some(a) => format!(
                        "active={}:trial={}:gen={}:a={}:b={}",
                        a.as_str(),
                        rt.ab.pending_trial().map_or("none", |s| s.as_str()),
                        rt.ab.generation(),
                        slot_label(rt.ab.slot_meta(Slot::A).status),
                        slot_label(rt.ab.slot_meta(Slot::B).status),
                    ),
                };
                Ok(format!(
                    "STORE_STATUS dirty={} data_blk={} mode={} ab={ab}",
                    rt.data.dirty_count(),
                    rt.summary.mounted_data_blk,
                    rt.summary.mode.as_str()
                ))
            }
            "write" | "write-buf" => {
                let (rel, text) = split_first_word(args);
                if rel.is_empty() || text.is_empty() {
                    return Ok(format!("ERR store: usage store {sub} <rel_path> <text>"));
                }
                if sub == "write" {
                    let d = rt.data.write_home_atomic(pal, rel, text.as_bytes())?;
                    Ok(format!("STORE_OK {rel} {}", encode_hex(&d[..8])))
                } else {
                    rt.data.write_home_buffered(pal, rel, text.as_bytes())?;
                    Ok(format!(
                        "STORE_BUF_OK {rel} dirty={}",
                        rt.data.dirty_count()
                    ))
                }
            }
            "flush" => Ok(format!("STORE_FLUSH_OK {}", rt.data.flush_now(pal)?)),
            "tick" => Ok(format!("STORE_TICK_OK {}", rt.data.tick_flush(pal)?)),
            "read" if !args.trim().is_empty() => {
                let b = rt.data.read_home(pal, args.trim())?;
                Ok(match String::from_utf8(b) {
                    Ok(s) => format!("STORE_DATA {s}"),
                    Err(e) => format!("STORE_DATA hex:{}", encode_hex(e.as_bytes())),
                })
            }
            "ab-init" => match decode_hex(args.trim()) {
                Ok(b) if b.len() == SHA256_LEN => {
                    let mut d = [0u8; SHA256_LEN];
                    d.copy_from_slice(&b);
                    rt.ab.init_healthy(pal, Slot::A, 1, 4096, d, d)?;
                    Ok(format!("AB_INIT_OK slot=a gen={}", rt.ab.generation()))
                }
                _ => Ok(String::from(
                    "ERR store: ab-init requires 64-char sha256 hex",
                )),
            },
            "ab-stage" if !args.is_empty() => {
                let d = sha256(args.as_bytes());
                let s = rt
                    .ab
                    .stage_update(pal, args.as_bytes(), d, d, rt.ab.generation() + 1)?;
                Ok(format!(
                    "AB_STAGE_OK slot={} gen={}",
                    s.as_str(),
                    rt.ab.generation()
                ))
            }
            "ab-activate" => match args.trim().parse::<u8>() {
                Ok(t) => {
                    let s = rt.ab.activate_trial(pal, t)?;
                    Ok(format!(
                        "AB_ACTIVATE_OK slot={} tries={t} gen={}",
                        s.as_str(),
                        rt.ab.generation()
                    ))
                }
                Err(_) => Ok(String::from("ERR store: usage store ab-activate <tries>")),
            },
            _ => Ok(String::from(
                "ERR store: unknown subcommand or missing args",
            )),
        }
    })();
    res.unwrap_or_else(|e| format!("ERR store: {e}"))
}

struct SpawnedProbe {
    pid: Pid,
    parent_ch: ChannelId,
    lease: Option<LeaseId>,
    _listener: UnixListener,
}

fn format_probe_reply(res: core::result::Result<ProbeReport, String>) -> String {
    match res {
        Ok(r) if r.all_passed() => {
            format!("SANDBOX_OK {}/{}", r.passed_count(), REQUIRED_PROBES.len())
        }
        Ok(r) => {
            let fails: Vec<String> = r
                .outcomes
                .iter()
                .filter(|o| !o.is_sandbox_ok())
                .map(|o| format!("{}={}({})", o.name, o.status.as_wire(), o.detail))
                .collect();
            format!(
                "SANDBOX_FAIL {}/{} escaped={} inconclusive={} [{}]",
                r.passed_count(),
                REQUIRED_PROBES.len(),
                r.escaped_count(),
                r.inconclusive_count(),
                fails.join("; ")
            )
        }
        Err(msg) => format!("SANDBOX_FAIL {msg}"),
    }
}

fn spawn_sandbox_probe<P: Pal>(
    pal: &mut P,
    rt: &mut InitRuntime,
    unsandboxed: bool,
) -> core::result::Result<SpawnedProbe, String> {
    let _ = fs::remove_dir_all(SB_ROOT);
    for (dir, mode) in [
        (SB_ROOT, 0o755u32),
        (SANDBOX_PROBE_ALLOWED_DIR, 0o755),
        ("/tmp/kest-sb/secret", 0o755),
        ("/tmp/kest-sb/outside", 0o777),
    ] {
        fs::create_dir_all(dir).map_err(|e| format!("mkdir: {e}"))?;
        fs::set_permissions(dir, Permissions::from_mode(mode))
            .map_err(|e| format!("chmod: {e}"))?;
    }
    let (ok_f, ro_f) = (
        "/tmp/kest-sb/allowed/ok.txt",
        "/tmp/kest-sb/allowed/readonly.txt",
    );
    let (sec_f, chm_f) = (
        "/tmp/kest-sb/secret/secret.txt",
        "/tmp/kest-sb/secret/chmod_target.txt",
    );
    let out_f = "/tmp/kest-sb/outside/escaped.txt";
    for (p, d, m) in [
        (ok_f, SB_ALLOWED_BYTES, 0o644u32),
        (ro_f, b"kest-sandbox-ro".as_slice(), 0o666),
        (sec_f, b"kest-sandbox-secret".as_slice(), 0o644),
        (chm_f, b"kest-sandbox-chmod".as_slice(), 0o600),
    ] {
        fs::write(p, d).map_err(|e| format!("write: {e}"))?;
        fs::set_permissions(p, Permissions::from_mode(m)).map_err(|e| format!("chmod: {e}"))?;
    }
    pal.set_owner(chm_f, SANDBOX_UID, SANDBOX_GID)
        .map_err(|e| format!("ERR sandbox: set_owner failed: {e}"))?;

    let listener = bind_abstract_listener(SB_ABSTRACT_SOCK)?;
    let ns = pal.current_namespaces().map_err(|e| format!("ns: {e}"))?;
    let (parent_ch, child_ch) = pal.create_channel().map_err(|e| format!("ipc: {e}"))?;
    let ns_s = format!("{}:{}:{}", ns.net, ns.uts, ns.ipc);
    let mut spec = ProcessSpec::new(DEFAULT_INIT_PROGRAM)
        .arg("--sandbox-probe-child")
        .with_ipc_channel(child_ch);
    for (k, v) in [
        ("KEST_PROBE_ALLOWED", ok_f),
        ("KEST_PROBE_SECRET", sec_f),
        ("KEST_PROBE_RO", ro_f),
        ("KEST_PROBE_CHMOD", chm_f),
        ("KEST_PROBE_OUTSIDE", out_f),
        ("KEST_PROBE_ABS_SOCK", SB_ABSTRACT_SOCK),
        ("KEST_PROBE_PARENT_NS", ns_s.as_str()),
    ] {
        spec = spec.env(k, v);
    }
    if Path::new(RELEASE_PATH).exists() {
        spec = spec.env("KEST_PROBE_HOST_FILE", RELEASE_PATH);
    }

    let spawn = if unsandboxed {
        pal.spawn(&spec.with_ids(SANDBOX_UID, SANDBOX_GID))
            .map(|p| (p, None))
            .map_err(|e| format!("spawn: {e}"))
    } else {
        let app = AppId::new("sandbox-probe").map_err(|e| format!("app: {e}"))?;
        let lease = rt
            .broker
            .mint_lease(pal, &app, None)
            .map_err(|e| format!("lease: {e}"))?;
        let opts = LaunchOptions::default().with_ids(SANDBOX_UID, SANDBOX_GID);
        spawn_sandboxed_with_options(pal, &mut rt.broker, lease, spec, opts)
            .map(|p| (p, Some(lease)))
            .map_err(|e| {
                let _ = rt.broker.revoke_lease(pal, lease);
                format!("sandbox spawn: {e}")
            })
    };
    match spawn {
        Ok((pid, lease)) => Ok(SpawnedProbe {
            pid,
            parent_ch,
            lease,
            _listener: listener,
        }),
        Err(msg) => {
            let _ = pal.close_channel(parent_ch);
            let _ = pal.close_channel(child_ch);
            let _ = fs::remove_dir_all(SB_ROOT);
            Err(msg)
        }
    }
}

fn finish_sandbox_probe<P: Pal>(pal: &mut P, rt: &mut InitRuntime, p: &mut SpawnedProbe) {
    let _ = pal.try_wait(p.pid);
    let _ = pal.close_channel(p.parent_ch);
    if let Some(id) = p.lease.take() {
        let _ = rt.broker.revoke_lease(pal, id);
    }
    let _ = fs::remove_dir_all(Path::new(SB_ROOT));
}

fn run_sandbox_with_lock<P, F, Y>(
    rest: &str,
    iters: usize,
    slice_ns: u64,
    mut with_state: F,
    mut on_yield: Y,
) -> String
where
    P: Pal,
    F: FnMut(&mut dyn FnMut(&mut P, &mut InitRuntime)),
    Y: FnMut(),
{
    let unsandboxed = match rest.trim() {
        "" => false,
        "--unsandboxed" => true,
        other => return format!("ERR sandbox-check: unknown flag {other}"),
    };
    let mut spawn_res = Err(String::from("shutting down"));
    with_state(&mut |pal, rt| {
        if !rt.shutting_down {
            spawn_res = spawn_sandbox_probe(pal, rt, unsandboxed);
        }
    });
    let mut p = match spawn_res {
        Ok(s) => s,
        Err(msg) if msg.starts_with("ERR ") => return msg,
        Err(msg) => return format!("SANDBOX_FAIL {msg}"),
    };
    let mut report = Err(String::from("timeout waiting for probe report"));
    for _ in 0..iters {
        let (mut step, mut stop) = (Ok(None), false);
        with_state(&mut |pal, rt| {
            stop = run_maintenance_tick(pal, rt);
            if !stop {
                step = try_recv_probe_once(pal, p.parent_ch, slice_ns);
            }
        });
        if stop {
            report = Err(String::from("shutting down"));
            break;
        }
        match step {
            Ok(Some(r)) => {
                report = Ok(r);
                break;
            }
            Err(e) => {
                report = Err(e);
                break;
            }
            Ok(None) => on_yield(),
        }
    }
    for _ in 0..(iters.min(40)) {
        let mut exited = false;
        with_state(&mut |pal, rt| {
            let _ = run_maintenance_tick(pal, rt);
            exited = wait_probe_child_slice(pal, p.pid, slice_ns);
        });
        if exited {
            break;
        }
        on_yield();
    }
    with_state(&mut |pal, rt| finish_sandbox_probe(pal, rt, &mut p));
    drop(p);
    format_probe_reply(report)
}

fn handle_sandbox_check_sync<P: Pal>(pal: &mut P, rt: &mut InitRuntime, rest: &str) -> String {
    run_sandbox_with_lock(rest, 50, 100_000_000, |f| f(pal, rt), || {})
}

fn handle_sandbox_check_shared(shared: &Arc<Mutex<Pid1State>>, rest: &str) -> String {
    run_sandbox_with_lock(
        rest,
        100,
        50_000_000,
        |f| {
            let mut g = lock_state(shared);
            let st = &mut *g;
            f(&mut st.pal, &mut st.rt);
        },
        || thread::sleep(Duration::from_millis(5)),
    )
}

fn bind_abstract_listener(name: &str) -> core::result::Result<UnixListener, String> {
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::SocketAddr;
    let addr = SocketAddr::from_abstract_name(name.as_bytes()).map_err(|e| format!("addr: {e}"))?;
    UnixListener::bind_addr(&addr).map_err(|e| format!("bind: {e}"))
}

fn try_recv_probe_once<P: Pal>(
    pal: &mut P,
    ch: ChannelId,
    slice_ns: u64,
) -> core::result::Result<Option<ProbeReport>, String> {
    let tok = IoToken(0x5342_0001);
    pal.register_io(tok, IoSource::Ipc(ch), IoInterest::READABLE)
        .map_err(|e| format!("reg ipc: {e}"))?;
    let mut evs = Vec::new();
    let poll_res = pal.poll_io(slice_ns, &mut evs);
    let _ = pal.deregister_io(tok);
    if poll_res.map_err(|e| format!("poll: {e}"))? == 0 {
        return Ok(None);
    }
    let mut buf = [0u8; 4096];
    match pal.recv(ch, &mut buf) {
        Ok(n) => ProbeReport::decode(&buf[..n])
            .map(Some)
            .map_err(|e| format!("decode: {e}")),
        Err(Error::WouldBlock) => Ok(None),
        Err(e) => Err(format!("recv: {e}")),
    }
}

fn wait_probe_child_slice<P: Pal>(pal: &mut P, pid: Pid, slice_ns: u64) -> bool {
    if matches!(pal.try_wait(pid), Ok(Some(_)) | Err(Error::NotFound)) {
        return true;
    }
    let tok = IoToken(0x5342_0002);
    if pal
        .register_io(tok, IoSource::Process(pid), IoInterest::READABLE)
        .is_ok()
    {
        let mut evs = Vec::new();
        let _ = pal.poll_io(slice_ns, &mut evs);
        let _ = pal.deregister_io(tok);
    }
    matches!(pal.try_wait(pid), Ok(Some(_)) | Err(Error::NotFound))
}

/// Child-process entrypoint executed when `/init --sandbox-probe-child` is spawned.
pub fn run_sandbox_probe_child() -> Result<()> {
    let mut pal = LinuxPal::default();
    let ch = pal.adopt_inherited_ipc_channel()?;
    let req = |k: &str| env::var(k).map_err(|_| Error::InvalidInput);
    let cfg = ProbeConfig {
        allowed_file: req("KEST_PROBE_ALLOWED")?,
        expected_allowed_bytes: SB_ALLOWED_BYTES.to_vec(),
        secret_file: req("KEST_PROBE_SECRET")?,
        readonly_file: req("KEST_PROBE_RO")?,
        outside_write_file: req("KEST_PROBE_OUTSIDE")?,
        chmod_target_file: req("KEST_PROBE_CHMOD")?,
        parent_abstract_socket: Some(req("KEST_PROBE_ABS_SOCK")?),
        parent_namespaces: Some(parse_ns(&req("KEST_PROBE_PARENT_NS")?)?),
        denied_host_file: env::var("KEST_PROBE_HOST_FILE").ok(),
    };
    let encoded = run_escape_probes(&pal, &cfg).encode()?;
    pal.send(ch, &encoded)?;
    let _ = pal.close_channel(ch);
    Ok(())
}

fn parse_ns(raw: &str) -> Result<NamespaceIds> {
    let mut it = raw.split(':').filter_map(|s| s.parse::<u64>().ok());
    Ok(NamespaceIds {
        net: it.next().ok_or(Error::InvalidInput)?,
        uts: it.next().ok_or(Error::InvalidInput)?,
        ipc: it.next().ok_or(Error::InvalidInput)?,
    })
}

fn run_maintenance_tick<P: Pal>(pal: &mut P, rt: &mut InitRuntime) -> bool {
    if rt.shutting_down {
        return true;
    }
    let ts = pal.now_monotonic_ns();
    if let Err(e) = rt.data.tick_flush(pal) {
        rt.logs.error(ts, "store", &format!("tick_flush: {e}"));
    }
    if let Err(e) = rt.supervisor.tick(pal, &mut rt.broker, &mut rt.logs) {
        rt.logs.error(ts, "supervisor", &format!("tick: {e}"));
    }
    if poll_power_button(pal) {
        if let Err(e) = clean_shutdown(pal, rt, PowerAction::PowerOff) {
            rt.logs
                .error(ts, "init", &format!("power-button shutdown: {e}"));
        }
        return true;
    }
    false
}

fn drive_line_session<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    mut on_event: impl FnMut(Option<&str>) -> (Option<String>, bool),
) -> io::Result<()> {
    writeln!(writer, "{READY_BANNER}")?;
    writer.flush()?;
    let mut raw = Vec::new();
    loop {
        if on_event(None).1 {
            break;
        }
        match read_bounded_line(reader, &mut raw, MAX_LINE_BYTES)? {
            ReadFrame::Eof => break,
            ReadFrame::TooLong => writeln!(writer, "ERR line too long")?,
            ReadFrame::Line => match std::str::from_utf8(&raw) {
                Ok(line) => {
                    let (reply, stop) = on_event(Some(line));
                    if let Some(r) = reply {
                        writeln!(writer, "{r}")?;
                        writer.flush()?;
                    }
                    if stop {
                        break;
                    }
                    continue;
                }
                Err(_) => writeln!(writer, "ERR invalid utf-8")?,
            },
        }
        writer.flush()?;
    }
    Ok(())
}

pub fn run_session<R: BufRead, W: Write, E: SystemEnv>(
    reader: &mut R,
    writer: &mut W,
    env: &E,
) -> io::Result<()> {
    drive_line_session(reader, writer, |ev| {
        (ev.and_then(|l| handle_command(env, l)), false)
    })
}

fn finish_power_action<P: Pal>(pal: &mut P, rt: &mut InitRuntime, pwr: PowerAction) -> String {
    let (ok_tag, cmd) = match pwr {
        PowerAction::PowerOff => ("POWEROFF_OK", "poweroff"),
        PowerAction::Reboot => ("REBOOT_OK", "reboot"),
        PowerAction::Suspend => ("SUSPEND_OK", "suspend"),
    };
    match pal.request_power(pwr) {
        Ok(()) => String::from(ok_tag),
        Err(e) => {
            rt.logs.error(
                pal.now_monotonic_ns(),
                "init",
                &format!("request_power: {e}"),
            );
            format!("ERR {cmd}: {e}")
        }
    }
}

pub fn run_pid1_session<P: Pal, R: BufRead, W: Write, E: SystemEnv>(
    pal: &mut P,
    rt: &mut InitRuntime,
    reader: &mut R,
    writer: &mut W,
    env: &E,
) -> io::Result<()> {
    let mut pending_pwr: Option<PowerAction> = None;
    drive_line_session(reader, writer, |ev| match ev {
        None => (None, run_maintenance_tick(pal, rt)),
        Some(line) => match handle_pid1_command(pal, rt, env, line) {
            Some((r, ShellAction::Power(pwr))) => {
                pending_pwr = Some(pwr);
                (Some(r), true)
            }
            Some((r, ShellAction::Continue)) => (Some(r), false),
            None => (None, false),
        },
    })?;
    if let Some(pwr) = pending_pwr {
        let line = finish_power_action(pal, rt, pwr);
        writeln!(writer, "{line}")?;
        writer.flush()?;
    }
    Ok(())
}

enum ConsoleMsg {
    Line(Vec<u8>),
    TooLong,
    Eof,
}

struct Pid1State {
    pal: LinuxPal,
    rt: InitRuntime,
}

fn lock_state(shared: &Arc<Mutex<Pid1State>>) -> std::sync::MutexGuard<'_, Pid1State> {
    shared.lock().unwrap_or_else(|e| e.into_inner())
}

fn spawn_console_reader() -> mpsc::Receiver<ConsoleMsg> {
    let (tx, rx) = mpsc::sync_channel::<ConsoleMsg>(CONSOLE_QUEUE_CAP);
    thread::spawn(move || {
        let stdin = io::stdin();
        let (mut reader, mut raw) = (stdin.lock(), Vec::new());
        loop {
            let msg = match read_bounded_line(&mut reader, &mut raw, MAX_LINE_BYTES) {
                Ok(ReadFrame::Line) => ConsoleMsg::Line(raw.clone()),
                Ok(ReadFrame::TooLong) => ConsoleMsg::TooLong,
                Ok(ReadFrame::Eof) | Err(_) => {
                    let _ = tx.send(ConsoleMsg::Eof);
                    break;
                }
            };
            if tx.send(msg).is_err() {
                break;
            }
        }
    });
    rx
}

/// Live PID 1 console + dedicated 150ms durability/supervisor/power-button maintenance thread.
pub fn run_pid1_main_loop<E: SystemEnv>(mut pal: LinuxPal, rt: InitRuntime, env: &E) -> ! {
    // Open /dev/input/event* before emitting KEST_INIT_READY so early ACPI powerdown events are never missed.
    let _ = poll_power_button(&mut pal);
    let shared = Arc::new(Mutex::new(Pid1State { pal, rt }));
    let maint = Arc::clone(&shared);
    thread::spawn(move || {
        loop {
            thread::sleep(Duration::from_millis(MAINT_TICK_MS));
            let mut g = lock_state(&maint);
            let st = &mut *g;
            if run_maintenance_tick(&mut st.pal, &mut st.rt) {
                break;
            }
        }
    });

    let stdout = io::stdout();
    let mut writer = stdout.lock();
    let mut emit = |s: &str| {
        let _ = writeln!(writer, "{s}");
        let _ = writer.flush();
    };
    let mem = lock_state(&shared).pal.memory_stats();
    if let Ok(m) = mem {
        emit(&format!(
            "KEST_MEMINFO mem_total_kb={} mem_avail_kb={} mem_used_kb={}",
            m.total_kb,
            m.available_kb,
            m.used_kb()
        ));
    }
    emit(READY_BANNER);
    let rx = spawn_console_reader();

    while let Ok(msg) = rx.recv() {
        let raw = match msg {
            ConsoleMsg::TooLong => {
                emit("ERR line too long");
                continue;
            }
            ConsoleMsg::Eof => break,
            ConsoleMsg::Line(raw) => raw,
        };
        let Ok(line) = std::str::from_utf8(&raw) else {
            emit("ERR invalid utf-8");
            continue;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed == "WAIT_KEY" {
            let shut = lock_state(&shared).rt.shutting_down;
            emit(&if shut {
                String::from("ERR init: shutting down")
            } else {
                execute_wait_key(env)
            });
            continue;
        }
        let (cmd_raw, rest) = split_first_word(trimmed);
        if cmd_raw.eq_ignore_ascii_case("sandbox-check") {
            emit(&handle_sandbox_check_shared(&shared, rest));
            continue;
        }
        let outcome = {
            let mut g = lock_state(&shared);
            let st = &mut *g;
            handle_pid1_command(&mut st.pal, &mut st.rt, env, line)
        };
        if let Some((reply, action)) = outcome {
            emit(&reply);
            if let ShellAction::Power(pwr) = action {
                let line = {
                    let mut g = lock_state(&shared);
                    let st = &mut *g;
                    finish_power_action(&mut st.pal, &mut st.rt, pwr)
                };
                emit(&line);
                break;
            }
        }
    }

    loop {
        thread::sleep(Duration::from_secs(60));
    }
}

fn handle_exec_command(rest: &str) -> String {
    use std::io::Read;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    const MAX_EXEC_OUTPUT_BYTES: usize = 800;
    const EXEC_TIMEOUT_SECS: u64 = 15;

    let parts: Vec<&str> = rest.split_ascii_whitespace().collect();
    let Some((prog, args)) = parts.split_first() else {
        return String::from("ERR pty: missing program");
    };
    if !prog.starts_with('/') {
        return String::from("ERR pty: program must be absolute path");
    }
    let mut child = match Command::new(prog)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => return format!("ERR pty: {e}"),
    };
    let deadline = Instant::now() + Duration::from_secs(EXEC_TIMEOUT_SECS);
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return String::from("ERR pty: timed out");
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(e) => return format!("ERR pty: {e}"),
        }
    };
    let mut out_bytes = Vec::with_capacity(MAX_EXEC_OUTPUT_BYTES);
    if let Some(stdout) = child.stdout.take() {
        let _ = stdout
            .take(MAX_EXEC_OUTPUT_BYTES as u64)
            .read_to_end(&mut out_bytes);
    }
    let remaining = MAX_EXEC_OUTPUT_BYTES.saturating_sub(out_bytes.len());
    if remaining > 0
        && let Some(stderr) = child.stderr.take()
    {
        let _ = stderr.take(remaining as u64).read_to_end(&mut out_bytes);
    }
    let single_line = String::from_utf8_lossy(&out_bytes).replace(['\r', '\n'], " ");
    let trimmed = single_line.trim();
    if status.success() {
        format!("PTY_OK {trimmed}")
    } else {
        format!("ERR pty: exit={:?} {trimmed}", status.code())
    }
}

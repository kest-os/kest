//! Deterministic execution engine for `kest` CLI subcommands.

use std::collections::BTreeSet;

use kest_apps::AppManager;
use kest_cap::CapBroker;
use kest_pal::{Clock, Power, Process, Storage};
use kest_proto::{Error, Result};
use kest_state::{OwnedStateValue, StateStore};
use kest_store::AbStore;

use crate::args::{Command, USAGE_TEXT, parse_args};

/// Structured output from executing a CLI command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CliOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

impl CliOutput {
    pub fn ok(stdout: impl Into<String>) -> Self {
        Self {
            exit_code: 0,
            stdout: stdout.into(),
            stderr: String::new(),
        }
    }

    pub fn err(exit_code: i32, stderr: impl Into<String>) -> Self {
        Self {
            exit_code,
            stdout: String::new(),
            stderr: stderr.into(),
        }
    }
}

/// Runtime dependencies injected into [`execute_command`].
pub struct CliContext<'a, P> {
    pub pal: &'a mut P,
    pub store: &'a mut StateStore,
    pub apps: &'a mut AppManager,
    pub broker: &'a mut CapBroker,
    pub ab: Option<&'a AbStore>,
}

/// Parse a CLI value string into an [`OwnedStateValue`] (`bool`, `i64`, or `text`).
pub fn parse_state_value(raw: &str) -> Result<OwnedStateValue> {
    if let Some(stripped) = raw.strip_prefix("str:") {
        return OwnedStateValue::text(stripped);
    }
    match raw {
        "true" => Ok(OwnedStateValue::Bool(true)),
        "false" => Ok(OwnedStateValue::Bool(false)),
        _ => {
            if let Ok(n) = raw.parse::<i64>() {
                Ok(OwnedStateValue::Int(n))
            } else {
                OwnedStateValue::text(raw)
            }
        }
    }
}

/// Format an [`OwnedStateValue`] for deterministic CLI output.
pub fn format_state_value(val: &OwnedStateValue) -> String {
    match val {
        OwnedStateValue::Bool(b) => b.to_string(),
        OwnedStateValue::Int(n) => n.to_string(),
        OwnedStateValue::Uint(u) => u.to_string(),
        OwnedStateValue::Text(s) => s.clone(),
        OwnedStateValue::Bytes(b) => format!("<{} bytes>", b.len()),
    }
}

/// Parse `argv` (excluding `argv[0]`) and execute against `ctx`.
pub fn run_argv<P: Storage + Clock + Process + Power, S: AsRef<str>>(
    ctx: &mut CliContext<'_, P>,
    argv: &[S],
) -> CliOutput {
    match parse_args(argv) {
        Ok(cmd) => execute_command(ctx, cmd),
        Err(_) => CliOutput::err(2, format!("error: invalid arguments\n\n{USAGE_TEXT}")),
    }
}

/// Execute a parsed [`Command`] against `ctx`.
pub fn execute_command<P: Storage + Clock + Process + Power>(
    ctx: &mut CliContext<'_, P>,
    cmd: Command,
) -> CliOutput {
    match try_execute(ctx, cmd) {
        Ok(out) => CliOutput::ok(out),
        Err(err) => CliOutput::err(1, format!("error: {err:?}\n")),
    }
}

fn try_execute<P: Storage + Clock + Process + Power>(
    ctx: &mut CliContext<'_, P>,
    cmd: Command,
) -> Result<String> {
    match cmd {
        Command::Help => Ok(USAGE_TEXT.to_owned()),
        Command::Get { key } => {
            let val = ctx.store.get(&key).ok_or(Error::NotFound)?;
            Ok(format!("{}\n", format_state_value(val)))
        }
        Command::Set { key, value } => {
            let parsed = parse_state_value(&value)?;
            let mut tx = ctx.store.begin();
            tx.set(&key, parsed.clone())?;
            let rev = ctx.store.commit(ctx.pal, tx)?;
            Ok(format!(
                "{key} = {} (rev {})\n",
                format_state_value(&parsed),
                rev.0
            ))
        }
        Command::Delete { key } => {
            let mut tx = ctx.store.begin();
            tx.delete(&key)?;
            let rev = ctx.store.commit(ctx.pal, tx)?;
            Ok(format!("deleted {key} (rev {})\n", rev.0))
        }
        Command::List { prefix } => {
            let pfx = prefix.as_deref().unwrap_or("");
            let entries = ctx.store.list_prefix(pfx);
            let mut out = String::new();
            for (k, v) in entries {
                out.push_str(&format!("{} = {}\n", k.as_str(), format_state_value(v)));
            }
            Ok(out)
        }
        Command::AppList => {
            let mut out = String::new();
            for app in ctx.apps.list() {
                out.push_str(&format!(
                    "{}\t{}\t{}\n",
                    app.manifest.id, app.manifest.version, app.manifest.display_name
                ));
            }
            Ok(out)
        }
        Command::AppVerify { app_id } => {
            ctx.apps.verify_app(ctx.pal, &app_id)?;
            Ok(format!("verified {app_id}: OK\n"))
        }
        Command::AppRun { app_id, args } => {
            let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
            let res = ctx.apps.launch(ctx.pal, ctx.broker, &app_id, &arg_refs)?;
            Ok(format!(
                "launched {} pid={} lease={}\n",
                res.app_id, res.pid.0, res.lease_id.0
            ))
        }
        Command::AppRemove { app_id } => {
            ctx.apps.uninstall(ctx.pal, &app_id)?;
            Ok(format!("removed {app_id}\n"))
        }
        Command::Gc { dry_run } => {
            let empty_roots = BTreeSet::new();
            let rep = ctx.apps.collect_garbage(ctx.pal, &empty_roots, dry_run)?;
            let prefix = if dry_run { "gc dry-run" } else { "gc" };
            let verb = if dry_run { "reclaimable" } else { "reclaimed" };
            Ok(format!(
                "{prefix}: {verb}_blobs={} {verb}_bytes={} kept_blobs={}\n",
                rep.reclaimed_blobs, rep.reclaimed_bytes, rep.kept_blobs
            ))
        }
        Command::Dev {
            workspace_id,
            project_dir,
            args,
        } => {
            let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
            let res = ctx.apps.launch_dev_workspace(
                ctx.pal,
                ctx.broker,
                &workspace_id,
                &project_dir,
                b"\x7fELF-kest-dev-shell",
                &arg_refs,
            )?;
            Ok(format!(
                "dev workspace {} pid={} project={}\n",
                res.app_id, res.pid.0, project_dir
            ))
        }
        Command::UpdateStatus => match ctx.ab {
            Some(ab) => {
                let st = ab.state();
                let active = match st.active_healthy {
                    Some(slot) => format!("{slot:?}"),
                    None => String::from("none"),
                };
                let trial = match st.pending_trial {
                    Some(slot) => format!("{slot:?}"),
                    None => String::from("none"),
                };
                Ok(format!(
                    "generation={}\nactive_healthy={active}\npending_trial={trial}\n",
                    st.generation
                ))
            }
            None => Ok(String::from("update status: unavailable\n")),
        },
        Command::NetStatus => {
            let status = state_str(ctx.store, "net.status", "offline");
            let iface = state_str(ctx.store, "net.default_iface", "none");
            let ipv4 = state_str(ctx.store, "net.ipv4", "none");
            let gw = state_str(ctx.store, "net.gateway", "none");
            let dns = state_str(ctx.store, "net.dns", "none");
            Ok(format!(
                "status={status}\niface={iface}\nipv4={ipv4}\ngateway={gw}\ndns={dns}\n"
            ))
        }
        Command::AudioStatus => {
            let vol = ctx
                .store
                .get("audio.volume")
                .map(format_state_value)
                .unwrap_or_else(|| String::from("75"));
            let muted = ctx
                .store
                .get("audio.muted")
                .map(format_state_value)
                .unwrap_or_else(|| String::from("false"));
            let sink = state_str(ctx.store, "audio.default_sink", "none");
            Ok(format!("volume={vol}%\nmuted={muted}\nsink={sink}\n"))
        }
        Command::AudioVolume { percent } => {
            let mut tx = ctx.store.begin();
            tx.set("audio.volume", OwnedStateValue::Int(i64::from(percent)))?;
            let rev = ctx.store.commit(ctx.pal, tx)?;
            Ok(format!("audio.volume = {percent}% (rev {})\n", rev.0))
        }
        Command::AudioMute { muted } => {
            let mut tx = ctx.store.begin();
            tx.set("audio.muted", OwnedStateValue::Bool(muted))?;
            let rev = ctx.store.commit(ctx.pal, tx)?;
            Ok(format!("audio.muted = {muted} (rev {})\n", rev.0))
        }
        Command::SchedStatus => {
            let policy = state_str(ctx.store, "sched.mode", "scx");
            let live = ctx
                .pal
                .sched_ext_state()
                .unwrap_or_else(|_| String::from("unavailable"));
            Ok(format!("policy={policy}\nsched_ext={live}\n"))
        }
        Command::SchedSet { mode } => {
            let mut tx = ctx.store.begin();
            tx.set("sched.mode", OwnedStateValue::text(mode.as_str())?)?;
            let rev = ctx.store.commit(ctx.pal, tx)?;
            Ok(format!("sched.mode = {} (rev {})\n", mode.as_str(), rev.0))
        }
        Command::Diag => {
            let rev = ctx.store.revision().0;
            let keys = ctx.store.len();
            let apps = ctx.apps.list().len();
            let active_leases = ctx.broker.active_lease_count();
            let net = state_str(ctx.store, "net.status", "offline");
            let scx = ctx
                .pal
                .sched_ext_state()
                .unwrap_or_else(|_| String::from("unavailable"));
            let mem = match ctx.pal.memory_stats() {
                Ok(m) => format!("{} / {} MB", m.used_kb() / 1024, m.total_kb / 1024),
                Err(_) => String::from("unavailable"),
            };
            Ok(format!(
                "kest_diag:\n  state_rev={rev}\n  state_keys={keys}\n  installed_apps={apps}\n  active_leases={active_leases}\n  net_status={net}\n  sched_ext={scx}\n  mem_used={mem}\n"
            ))
        }
    }
}

fn state_str<'a>(store: &'a StateStore, key: &str, default: &'a str) -> &'a str {
    match store.get(key) {
        Some(OwnedStateValue::Text(s)) => s.as_str(),
        _ => default,
    }
}

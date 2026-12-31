//! Unified `/usr/bin/kest` executable for Kest Core 0.1.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use kest_cli::control;
use kest_cli::profile::{
    Catalog, CliResult, EMPTY_PROFILE, ProfileStore, catalog_dir, current_generation,
    format_profile, generation_parent, generation_profile, launcher_bin, list_history, lock_root,
    parse_profile_text, user_root,
};
use kest_cli::repo_cmd;
use kest_cli::session;

const KEST_VERSION: &str = "Kest Core 0.1.0";

const LIVE_USAGE: &str = "\
Kest Core 0.1.0 — unified system, settings, and tool profile CLI

System & PID 1:
  kest version                     Show OS release version
  kest status | diag               Show live PID 1, scheduler, RAM, network & profile status
  kest sched [status|scx|eevdf]    Show or live-switch kernel scheduler (kest_scx / EEVDF)
  kest net                         Show live DHCPv4 interface, IPv4, gateway & DNS
  kest update status               Show immutable A/B /system slot status
  kest services                    List PID 1 supervised services
  kest logs [N]                    Show recent PID 1 structured log entries
  kest poweroff | reboot           Flush /data cleanly and power off or reboot

Transactional Settings (kest-state):
  kest get <key>                   Read setting (e.g. editor)
  kest set <key> <value>           Commit setting atomically (e.g. kest set editor nano|ed)
  kest delete <key>                Delete a setting key
  kest config [list [prefix]]      List persisted kest-state settings
  kest edit [FILE...]              Open file in configured editor (falls back to ed)

Transactional Tool Profiles (content-addressed generations):
  kest available                   List bundled versioned tools in offline catalog
  kest search [--offline|--sync] <query>  Search verified repo indexes and offline catalog
  kest repo sync                   Fetch and verify signed Arch core/extra repo indexes
  kest list | export               Show active tool profile
  kest install <pkg[@ver]>         Install or repair a tool (atomic generation switch)
  kest update [pkg]                Upgrade installed tool(s) to latest catalog version
  kest remove <pkg>                Remove tool from active profile (retains rollback blobs)
  kest rollback                    Roll back to previous generation (preserves /data & state)
  kest history                     Show generation ancestry chain
  kest plan <FILE>                 Preview declarative profile transition
  kest apply <FILE>                Apply declarative profile atomically
  kest verify [pkg]                Verify SHA-256 hashes, execute bits, and launchers
";

fn format_kv_lines(prefix: &str, reply: &str) -> String {
    let body = reply.strip_prefix(prefix).unwrap_or(reply).trim();
    body.split_ascii_whitespace().collect::<Vec<_>>().join("\n")
}

fn with_pkg_set(
    catalog: &Catalog,
    active: &[String],
    op: impl FnOnce(&mut BTreeMap<String, String>) -> CliResult<()>,
) -> CliResult<Vec<String>> {
    let mut map: BTreeMap<String, String> = BTreeMap::new();
    for rel in active {
        if let Some(pkg) = catalog.get(rel) {
            map.insert(pkg.pkg_name.clone(), pkg.release.clone());
        }
    }
    op(&mut map)?;
    Ok(map.into_values().collect())
}

fn run_profile_command(words: &[&str]) -> CliResult<()> {
    let root = user_root();
    let _guard = lock_root(&root)?;
    let catalog = Catalog::load(&catalog_dir())?;
    let mut store = ProfileStore::open(root.clone(), launcher_bin())?;

    let current = match current_generation(&root) {
        Ok(id) => id,
        Err(err) => {
            if let ["install", spec] = words {
                let pkg = catalog.resolve_pin(spec)?;
                let target = vec![pkg.release.clone()];
                let next = store.activate(&catalog, 0, &target, true)?;
                println!("Generation {next}  {}", format_profile(&target));
                return Ok(());
            }
            return Err(format!("invalid profile: {err}. Run kest install <pkg>"));
        }
    };

    let active = match generation_profile(&root, &catalog, current) {
        Ok(prof) => prof,
        Err(err) => {
            if let ["install", spec] = words {
                let pkg = catalog.resolve_pin(spec)?;
                let target = vec![pkg.release.clone()];
                let next = store.activate(&catalog, 0, &target, true)?;
                println!("Generation {next}  {}", format_profile(&target));
                return Ok(());
            }
            return Err(format!("invalid profile: {err}. Run kest install <pkg>"));
        }
    };

    match words {
        ["list" | "export"] => {
            println!("{}", format_profile(&active));
            return Ok(());
        }
        ["history"] => {
            for (id, summary) in list_history(&root, &catalog, current)? {
                println!("{id}  {summary}");
            }
            return Ok(());
        }
        ["verify"] => {
            if active.is_empty() {
                println!("{EMPTY_PROFILE} OK");
            } else {
                store.verify_generation(&catalog, current, &active)?;
                for rel in &active {
                    println!("{rel} OK");
                }
            }
            return Ok(());
        }
        ["verify", name] => {
            let matching: Vec<String> = active
                .iter()
                .filter(|r| *r == name || r.split_once('@').is_some_and(|(p, _)| p == *name))
                .cloned()
                .collect();
            if matching.is_empty() {
                return Err(format!("{name} is not installed"));
            }
            store.verify_generation(&catalog, current, &matching)?;
            for rel in &matching {
                println!("{rel} OK");
            }
            return Ok(());
        }
        ["rollback"] => {
            let prev = generation_parent(&root, current)?;
            let prev_prof = generation_profile(&root, &catalog, prev)?;
            store.verify_generation(&catalog, prev, &prev_prof)?;
            store.switch_generation(prev)?;
            println!("Generation {prev}  {}", format_profile(&prev_prof));
            return Ok(());
        }
        _ => {}
    }

    let mut explicit_install = false;
    let mut is_plan = false;
    let target = match words {
        ["install", spec] => {
            explicit_install = true;
            let pkg = catalog.resolve_pin(spec)?;
            with_pkg_set(&catalog, &active, |m| {
                m.insert(pkg.pkg_name.clone(), pkg.release.clone());
                Ok(())
            })?
        }
        ["update"] => {
            if active.is_empty() {
                return Err(String::from("no packages installed"));
            }
            with_pkg_set(&catalog, &active, |m| {
                let names: Vec<String> = m.keys().cloned().collect();
                for name in names {
                    if let Some(latest) = catalog.latest_for(&name) {
                        m.insert(name, latest.release.clone());
                    }
                }
                Ok(())
            })?
        }
        ["update", name] => {
            let latest = catalog
                .latest_for(name)
                .ok_or_else(|| format!("unknown package '{name}'"))?;
            with_pkg_set(&catalog, &active, |m| {
                if !m.contains_key(*name) {
                    return Err(format!("{name} is not installed"));
                }
                m.insert(latest.pkg_name.clone(), latest.release.clone());
                Ok(())
            })?
        }
        ["remove", name] => with_pkg_set(&catalog, &active, |m| {
            if m.remove(*name).is_none() {
                return Err(format!("{name} is not installed"));
            }
            Ok(())
        })?,
        ["plan", path] => {
            is_plan = true;
            let text = fs::read_to_string(path).map_err(|e| format!("read {path}: {e}"))?;
            parse_profile_text(&catalog, &text)?
        }
        ["apply", path] => {
            let text = fs::read_to_string(path).map_err(|e| format!("read {path}: {e}"))?;
            parse_profile_text(&catalog, &text)?
        }
        _ => return Err(format!("unknown command\n{LIVE_USAGE}")),
    };

    if target == active {
        if let Err(err) = store.verify_generation(&catalog, current, &active) {
            if !explicit_install {
                return Err(err);
            }
            let next = store.activate(&catalog, current, &target, true)?;
            println!("Generation {next}  {}", format_profile(&target));
            return Ok(());
        }
        println!("Unchanged  {}", format_profile(&active));
    } else if is_plan {
        println!(
            "{} -> {}",
            format_profile(&active).replace('\n', ", "),
            format_profile(&target).replace('\n', ", ")
        );
    } else {
        let next = store.activate(&catalog, current, &target, explicit_install)?;
        println!("Generation {next}  {}", format_profile(&target));
    }
    Ok(())
}

fn run() -> CliResult<()> {
    let mut raw_args = env::args_os();
    let argv0 = raw_args
        .next()
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("kest"));
    let invoked = argv0.file_name().and_then(|s| s.to_str()).unwrap_or("kest");

    if invoked == "edit" {
        return session::run_edit(1);
    }
    if invoked != "kest" {
        let root = user_root();
        let _guard = lock_root(&root)?;
        let catalog = Catalog::load(&catalog_dir())?;
        let current = current_generation(&root)?;
        let active = generation_profile(&root, &catalog, current)?;
        let store = ProfileStore::open(root, launcher_bin())?;
        return store.exec_tool(&catalog, current, &active, invoked, raw_args);
    }

    let args: Vec<String> = env::args().skip(1).collect();
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    match words.as_slice() {
        [] | ["help" | "-h" | "--help"] => {
            print!("{LIVE_USAGE}");
            Ok(())
        }
        ["version" | "--version" | "-V"] => {
            println!("{KEST_VERSION}");
            Ok(())
        }
        ["login"] => session::run_login(),
        ["edit", ..] => session::run_edit(2),
        ["available"] => {
            let catalog = Catalog::load(&catalog_dir())?;
            for rel in catalog.releases() {
                println!("{rel}");
            }
            Ok(())
        }
        ["repo", "sync"] => repo_cmd::run_repo_sync().map(|_| ()),
        ["search", rest @ ..] => repo_cmd::run_search(rest),
        ["get", "sched.mode"] => {
            let reply = control::request("SCHED_STATUS")?;
            let policy = reply
                .split_ascii_whitespace()
                .find_map(|tok| tok.strip_prefix("policy="))
                .unwrap_or("scx");
            println!("{policy}");
            Ok(())
        }
        ["get", key] => {
            let val = session::get_setting(&user_root(), key)?;
            println!("{val}");
            Ok(())
        }
        ["set", key, value] => {
            let root = user_root();
            let _guard = lock_root(&root)?;
            if *key == "sched.mode" {
                let reply = control::request(&format!("SCHED_SET {value}"))?;
                println!("{}", format_kv_lines("SCHED_OK", &reply));
                return Ok(());
            }
            let rendered = session::set_setting(&root, key, value)?;
            println!("{rendered}");
            Ok(())
        }
        ["delete", key] => {
            let root = user_root();
            let _guard = lock_root(&root)?;
            session::delete_setting(&root, key)?;
            println!("deleted {key}");
            Ok(())
        }
        ["config"] | ["config", "list"] => {
            for (k, v) in session::list_settings(&user_root(), None)? {
                println!("{k} = {v}");
            }
            Ok(())
        }
        ["config", "list", prefix] => {
            for (k, v) in session::list_settings(&user_root(), Some(prefix))? {
                println!("{k} = {v}");
            }
            Ok(())
        }
        ["status" | "diag"] => {
            let reply = control::request("STATUS")?;
            println!("{}", format_kv_lines("STATUS_OK", &reply));
            let root = user_root();
            if let Ok(gen_id) = current_generation(&root) {
                println!("profile_generation={gen_id}");
            }
            Ok(())
        }
        ["sched"] | ["sched", "status"] => {
            let reply = control::request("SCHED_STATUS")?;
            println!("{}", format_kv_lines("SCHED_OK", &reply));
            Ok(())
        }
        ["sched", mode @ ("scx" | "eevdf")] => {
            let reply = control::request(&format!("SCHED_SET {mode}"))?;
            println!("{}", format_kv_lines("SCHED_OK", &reply));
            Ok(())
        }
        ["net"] => {
            let reply = control::request("NET_STATUS")?;
            println!("{}", format_kv_lines("NET_OK", &reply));
            Ok(())
        }
        ["update", "status"] => {
            let reply = control::request("UPDATE_STATUS")?;
            println!("{}", format_kv_lines("UPDATE_OK", &reply));
            Ok(())
        }
        ["services"] => {
            let reply = control::request("SERVICES")?;
            println!("{reply}");
            Ok(())
        }
        ["logs"] => {
            let reply = control::request("LOGS 20")?;
            println!("{reply}");
            Ok(())
        }
        ["logs", n] => {
            let count: usize = n.parse().map_err(|_| format!("invalid log count '{n}'"))?;
            let reply = control::request(&format!("LOGS {count}"))?;
            println!("{reply}");
            Ok(())
        }
        ["poweroff"] => {
            let reply = control::request("POWEROFF")?;
            println!("{reply}");
            Ok(())
        }
        ["reboot"] => {
            let reply = control::request("REBOOT")?;
            println!("{reply}");
            Ok(())
        }
        _ => run_profile_command(&words),
    }
}

fn main() -> ExitCode {
    if let Err(err) = run() {
        eprintln!("kest: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

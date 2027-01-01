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
  kest install [--online] <pkg[@ver]>  Install or repair a tool (catalog or signed Arch repo)
  kest update [--online] [pkg]     Upgrade installed tool(s) to latest catalog/repo version
  kest remove <pkg>                Remove tool from active profile (retains rollback blobs)
  kest rollback                    Roll back to previous generation (preserves /data & state)
  kest history                     Show generation ancestry chain
  kest gc [--dry-run] [--keep N]   Reclaim unreferenced store blobs (keeps active & rollback)
  kest plan <FILE>                 Preview declarative profile transition
  kest apply <FILE>                Apply declarative profile atomically
  kest verify [pkg]                Verify SHA-256 hashes, execute bits, and launchers
";

fn parse_gc_args(args: &[&str]) -> CliResult<(bool, Option<usize>)> {
    let mut dry_run = false;
    let mut keep: Option<usize> = None;
    let mut idx = 0usize;
    while idx < args.len() {
        let arg = args[idx];
        if arg == "--dry-run" {
            dry_run = true;
            idx += 1;
        } else if let Some(raw) = arg.strip_prefix("--keep=").or_else(|| {
            if arg == "--keep" {
                args.get(idx + 1).copied()
            } else {
                None
            }
        }) {
            if keep.is_some() {
                return Err(String::from("duplicate --keep flag"));
            }
            let n: usize = raw
                .parse()
                .map_err(|_| format!("invalid --keep count '{raw}'"))?;
            if n == 0 {
                return Err(String::from("--keep must be at least 1"));
            }
            keep = Some(n);
            idx += if arg == "--keep" { 2 } else { 1 };
        } else if arg == "--keep" {
            return Err(String::from("usage: kest gc [--dry-run] [--keep N]"));
        } else {
            return Err(format!("unknown gc flag '{arg}'"));
        }
    }
    Ok((dry_run, keep))
}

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
    // Parse `gc` flags before locking/creating directories so invalid flags or `--dry-run` on an
    // uninitialized root never mutate disk.
    if let ["gc", rest @ ..] = words {
        let (dry_run, keep) = parse_gc_args(rest)?;
        if dry_run && !root.exists() {
            println!(
                "gc dry-run: reclaimable_gens=0 reclaimable_blobs=0 reclaimable_bytes=0 kept_gens=0 kept_blobs=0"
            );
            return Ok(());
        }
        let _guard = lock_root(&root)?;
        let catalog = Catalog::load_combined(&catalog_dir(), &root)?;
        let mut store = ProfileStore::open(root.clone(), launcher_bin())?;
        let rep = store.gc(&catalog, keep, dry_run)?;
        let prefix = if rep.dry_run { "gc dry-run" } else { "gc" };
        let verb = if rep.dry_run {
            "reclaimable"
        } else {
            "reclaimed"
        };
        println!(
            "{prefix}: {verb}_gens={} {verb}_blobs={} {verb}_bytes={} kept_gens={} kept_blobs={}",
            rep.reclaimed_generations,
            rep.reclaimed_blobs,
            rep.reclaimed_bytes,
            rep.kept_generations,
            rep.kept_blobs
        );
        return Ok(());
    }

    let _guard = lock_root(&root)?;
    let allow_recovery = matches!(
        words,
        ["rollback"] | ["install", _] | ["install", "--online", _]
    );
    let mut catalog = if allow_recovery {
        let (cat, warn) = Catalog::load_combined_recoverable(&catalog_dir(), &root)?;
        if let Some(err) = warn {
            eprintln!("kest: warning: ignoring corrupt imported/manifest.tsv ({err})");
        }
        cat
    } else {
        Catalog::load_combined(&catalog_dir(), &root)?
    };
    let mut store = ProfileStore::open(root.clone(), launcher_bin())?;
    let mut manifest_snapshot: Option<Option<Vec<u8>>> = None;

    let mut ensure_snapshot = || -> CliResult<()> {
        if manifest_snapshot.is_none() {
            manifest_snapshot = Some(repo_cmd::snapshot_imported_manifest(&root)?);
        }
        Ok(())
    };

    let resolve_or_import = |cat: &mut Catalog,
                             spec: &str,
                             force_online: bool,
                             snap: &mut Option<Option<Vec<u8>>>|
     -> CliResult<String> {
        if !force_online && let Ok(pkg) = cat.resolve_pin(spec) {
            return Ok(pkg.release.clone());
        }
        if snap.is_none() {
            *snap = Some(repo_cmd::snapshot_imported_manifest(&root)?);
        }
        let imported = repo_cmd::import_from_online_repo(spec, &root, None)?;
        *cat = Catalog::load_combined(&catalog_dir(), &root)?;
        Ok(imported.release)
    };

    let current = match current_generation(&root) {
        Ok(id) => id,
        Err(err) => match words {
            ["install", spec] | ["install", "--online", spec] => {
                let force_online = words.len() == 3;
                let res = (|| -> CliResult<()> {
                    let rel = resolve_or_import(
                        &mut catalog,
                        spec,
                        force_online,
                        &mut manifest_snapshot,
                    )?;
                    let target = vec![rel];
                    let next = store.activate(&catalog, 0, &target, true)?;
                    println!("Generation {next}  {}", format_profile(&target));
                    Ok(())
                })();
                if res.is_err()
                    && let Some(snap) = &manifest_snapshot
                {
                    repo_cmd::restore_imported_manifest(&root, snap);
                }
                return res;
            }
            _ => return Err(format!("invalid profile: {err}. Run kest install <pkg>")),
        },
    };

    let active = match generation_profile(&root, &catalog, current) {
        Ok(prof) => prof,
        Err(err) => match words {
            ["install", spec] | ["install", "--online", spec] => {
                let force_online = words.len() == 3;
                let res = (|| -> CliResult<()> {
                    let rel = resolve_or_import(
                        &mut catalog,
                        spec,
                        force_online,
                        &mut manifest_snapshot,
                    )?;
                    let target = vec![rel];
                    let next = store.activate(&catalog, 0, &target, true)?;
                    println!("Generation {next}  {}", format_profile(&target));
                    Ok(())
                })();
                if res.is_err()
                    && let Some(snap) = &manifest_snapshot
                {
                    repo_cmd::restore_imported_manifest(&root, snap);
                }
                return res;
            }
            _ => return Err(format!("invalid profile: {err}. Run kest install <pkg>")),
        },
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
    let target_res: CliResult<Vec<String>> = match words {
        ["install", spec] => {
            explicit_install = true;
            (|| -> CliResult<Vec<String>> {
                let rel = resolve_or_import(&mut catalog, spec, false, &mut manifest_snapshot)?;
                let pkg_name = catalog
                    .get(&rel)
                    .map(|p| p.pkg_name.clone())
                    .ok_or_else(|| format!("missing release '{rel}'"))?;
                with_pkg_set(&catalog, &active, |m| {
                    m.insert(pkg_name, rel);
                    Ok(())
                })
            })()
        }
        ["install", "--online", spec] => {
            explicit_install = true;
            (|| -> CliResult<Vec<String>> {
                let rel = resolve_or_import(&mut catalog, spec, true, &mut manifest_snapshot)?;
                let pkg_name = catalog
                    .get(&rel)
                    .map(|p| p.pkg_name.clone())
                    .ok_or_else(|| format!("missing release '{rel}'"))?;
                with_pkg_set(&catalog, &active, |m| {
                    m.insert(pkg_name, rel);
                    Ok(())
                })
            })()
        }
        ["update"] | ["update", "--online"] => {
            let force_online = words.len() == 2;
            (|| -> CliResult<Vec<String>> {
                if active.is_empty() {
                    return Err(String::from("no packages installed"));
                }
                ensure_snapshot()?;
                let synced = if force_online {
                    Some(repo_cmd::run_repo_sync()?)
                } else {
                    None
                };
                let mut next_map: BTreeMap<String, String> = BTreeMap::new();
                for rel in &active {
                    let info = catalog.get(rel).map(|pkg| {
                        let chosen = catalog
                            .latest_for(&pkg.pkg_name)
                            .map_or_else(|| pkg.release.clone(), |p| p.release.clone());
                        (pkg.pkg_name.clone(), pkg.version.clone(), chosen)
                    });
                    if let Some((pkg_name, pkg_ver, mut chosen)) = info {
                        let cur_ver = chosen
                            .split_once('@')
                            .map_or(pkg_ver.as_str(), |(_, v)| v)
                            .to_owned();
                        let newer = if let Some(indices) = synced.as_deref() {
                            repo_cmd::maybe_import_newer_from_indices(
                                indices, &pkg_name, &cur_ver, &root,
                            )?
                        } else {
                            repo_cmd::maybe_import_newer_online(&pkg_name, &cur_ver, &root)?
                        };
                        if let Some(rel_new) = newer {
                            catalog = Catalog::load_combined(&catalog_dir(), &root)?;
                            chosen = rel_new;
                        }
                        next_map.insert(pkg_name, chosen);
                    }
                }
                Ok(next_map.into_values().collect())
            })()
        }
        ["update", name] | ["update", "--online", name] => {
            let force_online = words.len() == 3;
            (|| -> CliResult<Vec<String>> {
                let installed_rel = active
                    .iter()
                    .find(|r| r.split_once('@').is_some_and(|(p, _)| p == *name))
                    .cloned()
                    .ok_or_else(|| format!("{name} is not installed"))?;
                ensure_snapshot()?;
                let synced = if force_online {
                    Some(repo_cmd::run_repo_sync()?)
                } else {
                    None
                };
                let mut chosen = catalog
                    .latest_for(name)
                    .map_or(installed_rel, |p| p.release.clone());
                let cur_ver = chosen.split_once('@').map_or("0", |(_, v)| v).to_owned();
                let newer = if let Some(indices) = synced.as_deref() {
                    repo_cmd::maybe_import_newer_from_indices(indices, name, &cur_ver, &root)?
                } else {
                    repo_cmd::maybe_import_newer_online(name, &cur_ver, &root)?
                };
                if let Some(rel_new) = newer {
                    catalog = Catalog::load_combined(&catalog_dir(), &root)?;
                    chosen = rel_new;
                }
                with_pkg_set(&catalog, &active, |m| {
                    m.insert((*name).to_owned(), chosen);
                    Ok(())
                })
            })()
        }
        ["remove", name] => with_pkg_set(&catalog, &active, |m| {
            if m.remove(*name).is_none() {
                return Err(format!("{name} is not installed"));
            }
            Ok(())
        }),
        ["plan", path] => {
            is_plan = true;
            fs::read_to_string(path)
                .map_err(|e| format!("read {path}: {e}"))
                .and_then(|text| parse_profile_text(&catalog, &text))
        }
        ["apply", path] => fs::read_to_string(path)
            .map_err(|e| format!("read {path}: {e}"))
            .and_then(|text| parse_profile_text(&catalog, &text)),
        _ => Err(format!("unknown command\n{LIVE_USAGE}")),
    };

    let target = match target_res {
        Ok(t) => t,
        Err(err) => {
            if let Some(snap) = &manifest_snapshot {
                repo_cmd::restore_imported_manifest(&root, snap);
            }
            return Err(err);
        }
    };

    let apply_res = if target == active {
        if let Err(err) = store.verify_generation(&catalog, current, &active) {
            if !explicit_install {
                Err(err)
            } else {
                let next = store.activate(&catalog, current, &target, true)?;
                println!("Generation {next}  {}", format_profile(&target));
                Ok(())
            }
        } else {
            println!("Unchanged  {}", format_profile(&active));
            Ok(())
        }
    } else if is_plan {
        println!(
            "{} -> {}",
            format_profile(&active).replace('\n', ", "),
            format_profile(&target).replace('\n', ", ")
        );
        Ok(())
    } else {
        store
            .activate(&catalog, current, &target, explicit_install)
            .map(|next| {
                println!("Generation {next}  {}", format_profile(&target));
            })
    };
    if apply_res.is_err()
        && let Some(snap) = &manifest_snapshot
    {
        repo_cmd::restore_imported_manifest(&root, snap);
    }
    apply_res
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
        let catalog = Catalog::load_combined(&catalog_dir(), &root)?;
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
            let catalog = Catalog::load_combined(&catalog_dir(), &user_root())?;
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

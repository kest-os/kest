//! Transactional `kest-state` user settings, `edit` dispatch, and `kest login` session bootstrap.

use std::env;
use std::fs;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Command;

use kest_pal::{LinuxPal, Storage};
use kest_state::{OwnedStateValue, StateStore};

use crate::profile::{
    Catalog, CliResult, ProfileStore, catalog_dir, current_generation, generation_profile,
    launcher_bin, lock_root, user_root,
};

pub fn state_path(root: &Path) -> CliResult<String> {
    root.join("state.kdb")
        .to_str()
        .map(str::to_owned)
        .ok_or_else(|| String::from("non-UTF8 state path"))
}

pub fn open_user_state(root: &Path) -> CliResult<(LinuxPal, StateStore)> {
    fs::create_dir_all(root).map_err(|e| format!("mkdir {}: {e}", root.display()))?;
    let pal = LinuxPal::default();
    let path = state_path(root)?;
    let store = StateStore::open(&pal, &path).map_err(|e| format!("open StateStore: {e}"))?;
    Ok((pal, store))
}

pub fn get_setting(root: &Path, key: &str) -> CliResult<String> {
    let (_pal, store) = open_user_state(root)?;
    if let Some(val) = store.get(key) {
        return Ok(format_value(val));
    }
    match key {
        "editor" => Ok(String::from("nano")),
        _ => Err(format!("setting '{key}' not found")),
    }
}

pub fn set_setting(root: &Path, key: &str, raw_value: &str) -> CliResult<String> {
    if key == "editor" && !matches!(raw_value, "nano" | "ed") {
        return Err(String::from("expected nano or ed"));
    }
    let (mut pal, mut store) = open_user_state(root)?;
    let val = parse_typed_value(key, raw_value)?;
    let rendered = format_value(&val);
    let mut tx = store.begin();
    tx.set(key, val)
        .map_err(|e| format!("invalid setting '{key}': {e}"))?;
    store
        .commit(&mut pal, tx)
        .map_err(|e| format!("commit setting '{key}': {e}"))?;
    Ok(rendered)
}

pub fn delete_setting(root: &Path, key: &str) -> CliResult<()> {
    let (mut pal, mut store) = open_user_state(root)?;
    let mut tx = store.begin();
    tx.delete(key)
        .map_err(|e| format!("invalid key '{key}': {e}"))?;
    store
        .commit(&mut pal, tx)
        .map_err(|e| format!("delete setting '{key}': {e}"))?;
    Ok(())
}

pub fn list_settings(root: &Path, prefix: Option<&str>) -> CliResult<Vec<(String, String)>> {
    let (_pal, store) = open_user_state(root)?;
    let pfx = prefix.unwrap_or("");
    if !pfx.is_empty() {
        kest_state::validate_prefix(pfx).map_err(|e| format!("invalid prefix '{pfx}': {e}"))?;
    }
    Ok(store
        .list_prefix(pfx)
        .into_iter()
        .map(|(k, v)| (k.as_str().to_owned(), format_value(v)))
        .collect())
}

fn parse_typed_value(key: &str, raw: &str) -> CliResult<OwnedStateValue> {
    if key == "editor" {
        return OwnedStateValue::text(raw).map_err(|e| format!("{e}"));
    }
    if raw == "true" {
        return Ok(OwnedStateValue::Bool(true));
    }
    if raw == "false" {
        return Ok(OwnedStateValue::Bool(false));
    }
    if let Ok(n) = raw.parse::<i64>() {
        return Ok(OwnedStateValue::Int(n));
    }
    OwnedStateValue::text(raw).map_err(|e| format!("{e}"))
}

fn format_value(val: &OwnedStateValue) -> String {
    match val {
        OwnedStateValue::Bool(b) => b.to_string(),
        OwnedStateValue::Int(i) => i.to_string(),
        OwnedStateValue::Uint(u) => u.to_string(),
        OwnedStateValue::Text(s) => s.clone(),
        OwnedStateValue::Bytes(b) => format!("bytes({})", b.len()),
    }
}

fn prepare_login() -> CliResult<()> {
    let root = user_root();
    let _guard = lock_root(&root)?;
    let (catalog, warn) = Catalog::load_combined_recoverable(&catalog_dir(), &root)?;
    if let Some(err) = warn {
        eprintln!("kest login: warning: ignoring corrupt imported/manifest.tsv ({err})");
    }
    let current = current_generation(&root)?;
    let active = generation_profile(&root, &catalog, current)?;
    let mut store = ProfileStore::open(root.clone(), launcher_bin())?;
    let initialized = root.join("initialized");
    if !initialized.exists() {
        if current == 0
            && let Some(default_nano) = catalog.latest_for("nano")
        {
            let target = vec![default_nano.release.clone()];
            let _ = store.activate(&catalog, current, &target, false)?;
        }
        let mut pal = LinuxPal::default();
        if let Some(p) = initialized.to_str() {
            pal.write_atomic(p, b"1\n")
                .map_err(|e| format!("write initialized: {e}"))?;
        }
    } else {
        store.verify_generation(&catalog, current, &active)?;
    }
    Ok(())
}

/// First-boot initialization, integrity check, and interactive Bash login exec.
pub fn run_login() -> CliResult<()> {
    if let Err(err) = prepare_login() {
        eprintln!("Profile damaged: {err}");
    }
    Err(format!(
        "exec /bin/bash: {}",
        Command::new("/bin/bash")
            .args([
                "--noprofile",
                "--norc",
                "-l",
                "-O",
                "checkhash",
                "-O",
                "huponexit",
                "-i",
            ])
            .exec()
    ))
}

/// Launch the configured editor (`nano` from verified profile, falling back cleanly to `/usr/bin/ed`).
pub fn run_edit(skip: usize) -> CliResult<()> {
    let root = user_root();
    let pref = get_setting(&root, "editor")?;
    let mut args = env::args_os();
    for _ in 0..skip {
        args.next();
    }
    struct ReadyNano {
        catalog: Catalog,
        current: u64,
        active: Vec<String>,
        store: ProfileStore,
    }
    if pref == "nano" {
        let try_nano = (|| -> CliResult<Option<ReadyNano>> {
            let _guard = lock_root(&root)?;
            let (catalog, _) = Catalog::load_combined_recoverable(&catalog_dir(), &root)?;
            let current = current_generation(&root)?;
            let active = generation_profile(&root, &catalog, current)?;
            if active.iter().any(|r| r.starts_with("nano@")) {
                let store = ProfileStore::open(root.clone(), launcher_bin())?;
                store.verify_generation(&catalog, current, &active)?;
                Ok(Some(ReadyNano {
                    catalog,
                    current,
                    active,
                    store,
                }))
            } else {
                Ok(None)
            }
        })();
        match try_nano {
            Ok(Some(ready)) => {
                return ready.store.exec_tool(
                    &ready.catalog,
                    ready.current,
                    &ready.active,
                    "nano",
                    args,
                );
            }
            Ok(None) => {}
            Err(err) => {
                eprintln!("kest edit: nano unavailable ({err}), falling back to ed");
            }
        }
    }
    Err(format!(
        "exec /usr/bin/ed: {}",
        Command::new("/usr/bin/ed").args(args).exec()
    ))
}

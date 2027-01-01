//! Data-driven offline tool catalog & transactional generation store backed by `kest-apps` + `kest-store`.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs::{self, File, Permissions};
use std::io::ErrorKind;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use kest_apps::{
    AppBundleFile, AppInstallSpec, AppKind, AppManager, AppPermissions, parse_sha256_hex,
};
use kest_pal::{LinuxPal, Storage};
use kest_store::{DataStore, MAX_FLUSH_INTERVAL_NS, SHA256_LEN, sha256_digest};

pub const EMPTY_PROFILE: &str = "empty";
pub const DEFAULT_CATALOG_DIR: &str = "/system/usr/share/kest/catalog";
pub const DEFAULT_LAUNCHER_BIN: &str = "/usr/bin/kest";

pub type CliResult<T> = std::result::Result<T, String>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CatalogEntry {
    pub release: String,
    pub pkg_name: String,
    pub version: String,
    pub bin_name: String,
    pub rel_path: String,
    pub sha256: String,
    pub executable: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CatalogPackage {
    pub release: String,
    pub pkg_name: String,
    pub version: String,
    pub bin_name: String,
    pub files: Vec<CatalogEntry>,
}

/// Parsed offline catalog loaded from `<catalog_dir>/manifest.tsv`.
#[derive(Clone, Debug, Default)]
pub struct Catalog {
    pub dir: PathBuf,
    pub extra_blob_dir: Option<PathBuf>,
    pub packages: BTreeMap<String, CatalogPackage>,
}

pub fn user_root() -> PathBuf {
    if let Ok(v) = env::var("KEST_USER_ROOT")
        && !v.trim().is_empty()
    {
        return PathBuf::from(v);
    }
    let home = env::var("HOME").unwrap_or_else(|_| String::from("/data/home/dev"));
    PathBuf::from(home).join(".local/share/kest")
}

pub fn catalog_dir() -> PathBuf {
    env::var("KEST_CATALOG_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(DEFAULT_CATALOG_DIR))
}

pub fn launcher_bin() -> PathBuf {
    env::var("KEST_LAUNCHER_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(DEFAULT_LAUNCHER_BIN))
}

fn validate_token_name(kind: &str, name: &str) -> CliResult<()> {
    let allow_colon = kind == "version";
    let max_len = if allow_colon { 96 } else { 64 };
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.len() > max_len
        || !name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(b, b'.' | b'_' | b'-' | b'+')
                || (allow_colon && b == b':')
        })
    {
        return Err(format!("invalid catalog {kind} '{name}'"));
    }
    Ok(())
}

fn validate_rel_path(rel: &str) -> CliResult<()> {
    if rel.is_empty() || rel.starts_with('/') || rel.contains('\0') {
        return Err(format!("invalid catalog relative path: {rel}"));
    }
    for comp in Path::new(rel).components() {
        if !matches!(comp, std::path::Component::Normal(_)) {
            return Err(format!("invalid catalog path component: {rel}"));
        }
    }
    Ok(())
}

/// Numeric-aware Arch epoch + version comparison (`1:1.0-1` > `2.0-1`, `9.10` > `9.3`).
pub fn compare_versions(a: &str, b: &str) -> std::cmp::Ordering {
    fn split_epoch(v: &str) -> (u64, &str) {
        match v.split_once(':') {
            Some((e, rest)) if !e.is_empty() && e.bytes().all(|b| b.is_ascii_digit()) => {
                (e.parse::<u64>().unwrap_or(0), rest)
            }
            _ => (0, v),
        }
    }
    let (ea, ra) = split_epoch(a);
    let (eb, rb) = split_epoch(b);
    let epoch_ord = ea.cmp(&eb);
    if epoch_ord != std::cmp::Ordering::Equal {
        return epoch_ord;
    }
    let mut ia = ra.split(['.', '-', '_']);
    let mut ib = rb.split(['.', '-', '_']);
    loop {
        match (ia.next(), ib.next()) {
            (None, None) => return ra.cmp(rb),
            (None, Some(_)) => return std::cmp::Ordering::Less,
            (Some(_), None) => return std::cmp::Ordering::Greater,
            (Some(sa), Some(sb)) => {
                let ord = match (sa.parse::<u64>(), sb.parse::<u64>()) {
                    (Ok(na), Ok(nb)) => na.cmp(&nb),
                    _ => sa.cmp(sb),
                };
                if ord != std::cmp::Ordering::Equal {
                    return ord;
                }
            }
        }
    }
}

impl CatalogPackage {
    /// All top-level executable binary names exposed by this package.
    pub fn bin_names(&self) -> Vec<&str> {
        let mut set: BTreeSet<&str> = BTreeSet::new();
        set.insert(self.bin_name.as_str());
        for f in &self.files {
            if f.executable && !f.rel_path.contains('/') {
                set.insert(f.rel_path.as_str());
            }
        }
        set.into_iter().collect()
    }
}

impl Catalog {
    pub fn load(dir: &Path) -> CliResult<Self> {
        let manifest_path = dir.join("manifest.tsv");
        let text = fs::read_to_string(&manifest_path)
            .map_err(|e| format!("cannot read catalog {}: {e}", manifest_path.display()))?;
        Self::parse(dir.to_path_buf(), &text)
    }

    /// Load immutable system catalog and merge any verified online-imported packages under `user_root`.
    /// Immutable system catalog entries always take precedence over imported entries.
    pub fn load_combined(system_dir: &Path, user_root: &Path) -> CliResult<Self> {
        let mut cat = Self::load_system_only(system_dir, user_root)?;
        let imported_manifest = user_root.join("imported/manifest.tsv");
        if imported_manifest.exists() {
            let text = fs::read_to_string(&imported_manifest).map_err(|e| {
                format!(
                    "cannot read imported manifest {}: {e}",
                    imported_manifest.display()
                )
            })?;
            let imported = Self::parse(user_root.join("store/sha256"), &text)?;
            for (rel, pkg) in imported.packages {
                cat.packages.entry(rel).or_insert(pkg);
            }
        }
        Ok(cat)
    }

    /// Load combined catalog, falling back to immutable system catalog with a warning if
    /// `imported/manifest.tsv` is corrupt so recovery commands (`rollback`, `install`, `edit`) work.
    pub fn load_combined_recoverable(
        system_dir: &Path,
        user_root: &Path,
    ) -> CliResult<(Self, Option<String>)> {
        match Self::load_combined(system_dir, user_root) {
            Ok(cat) => Ok((cat, None)),
            Err(err) if user_root.join("imported/manifest.tsv").exists() => {
                let sys = Self::load_system_only(system_dir, user_root)?;
                Ok((sys, Some(err)))
            }
            Err(err) => Err(err),
        }
    }

    fn load_system_only(system_dir: &Path, user_root: &Path) -> CliResult<Self> {
        let mut cat = if system_dir.join("manifest.tsv").exists() {
            Self::load(system_dir)?
        } else {
            Self {
                dir: system_dir.to_path_buf(),
                extra_blob_dir: None,
                packages: BTreeMap::new(),
            }
        };
        cat.extra_blob_dir = Some(user_root.join("store/sha256"));
        Ok(cat)
    }

    pub fn parse(dir: PathBuf, text: &str) -> CliResult<Self> {
        let mut packages: BTreeMap<String, CatalogPackage> = BTreeMap::new();
        for (idx, raw_line) in text.lines().enumerate() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let cols: Vec<&str> = line.split('\t').collect();
            if cols.len() != 5 {
                return Err(format!("malformed catalog manifest line {}", idx + 1));
            }
            let release = cols[0];
            let bin_name = cols[1];
            let rel_path = cols[2];
            let sha256 = cols[3];
            let executable = match cols[4] {
                "1" => true,
                "0" => false,
                _ => return Err(format!("invalid exec flag at manifest line {}", idx + 1)),
            };
            let Some((pkg_name, version)) = release.split_once('@') else {
                return Err(format!("invalid release pin '{release}'"));
            };
            validate_token_name("package", pkg_name)?;
            validate_token_name("version", version)?;
            validate_token_name("binary", bin_name)?;
            if sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!("invalid catalog digest at line {}", idx + 1));
            }
            validate_rel_path(rel_path)?;
            let entry = CatalogEntry {
                release: release.to_owned(),
                pkg_name: pkg_name.to_owned(),
                version: version.to_owned(),
                bin_name: bin_name.to_owned(),
                rel_path: rel_path.to_owned(),
                sha256: sha256.to_ascii_lowercase(),
                executable,
            };
            let pkg = packages
                .entry(release.to_owned())
                .or_insert_with(|| CatalogPackage {
                    release: release.to_owned(),
                    pkg_name: pkg_name.to_owned(),
                    version: version.to_owned(),
                    bin_name: bin_name.to_owned(),
                    files: Vec::new(),
                });
            if pkg.bin_name != bin_name {
                return Err(format!("conflicting bin_name for {release}"));
            }
            pkg.files.push(entry);
        }
        Ok(Self {
            dir,
            extra_blob_dir: None,
            packages,
        })
    }

    pub fn releases(&self) -> Vec<&str> {
        self.packages.keys().map(String::as_str).collect()
    }

    pub fn latest_for(&self, pkg_name: &str) -> Option<&CatalogPackage> {
        self.packages
            .values()
            .filter(|p| p.pkg_name == pkg_name)
            .max_by(|a, b| compare_versions(&a.version, &b.version))
    }

    pub fn get(&self, release: &str) -> Option<&CatalogPackage> {
        self.packages.get(release)
    }

    pub fn resolve_pin(&self, spec: &str) -> CliResult<&CatalogPackage> {
        if spec.contains('@') {
            self.get(spec)
                .ok_or_else(|| format!("unknown catalog release '{spec}'"))
        } else {
            self.latest_for(spec)
                .ok_or_else(|| format!("unknown package '{spec}'"))
        }
    }
}

/// Parse a profile file/text into a canonical sorted set of verified catalog releases.
pub fn parse_profile_text(catalog: &Catalog, text: &str) -> CliResult<Vec<String>> {
    let mut selected: BTreeMap<String, String> = BTreeMap::new();
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    if lines.is_empty() || (lines.len() == 1 && lines[0] == EMPTY_PROFILE) {
        return Ok(Vec::new());
    }
    for line in lines {
        if line == EMPTY_PROFILE {
            return Err(String::from("'empty' cannot be combined with packages"));
        }
        let Some(pkg) = catalog.get(line) else {
            return Err(format!("unknown or unpinned release '{line}'"));
        };
        if selected
            .insert(pkg.pkg_name.clone(), pkg.release.clone())
            .is_some()
        {
            return Err(format!("duplicate package '{}' in profile", pkg.pkg_name));
        }
    }
    Ok(selected.into_values().collect())
}

pub fn format_profile(releases: &[String]) -> String {
    if releases.is_empty() {
        String::from(EMPTY_PROFILE)
    } else {
        releases.join("\n")
    }
}

pub fn lock_root(root: &Path) -> CliResult<File> {
    fs::create_dir_all(root.join("g")).map_err(|e| format!("mkdir {}: {e}", root.display()))?;
    let dir = File::open(root).map_err(|e| format!("open {}: {e}", root.display()))?;
    dir.lock()
        .map_err(|e| format!("flock {}: {e}", root.display()))?;
    Ok(dir)
}

pub fn current_generation(root: &Path) -> CliResult<u64> {
    match fs::read_link(root.join("current")) {
        Ok(link) => {
            let raw = link
                .to_str()
                .and_then(|s| s.strip_prefix("g/"))
                .ok_or_else(|| String::from("invalid profile link"))?;
            let id = raw
                .parse::<u64>()
                .map_err(|_| String::from("invalid generation id"))?;
            if id == 0 || id.to_string() != raw {
                return Err(String::from("invalid generation id"));
            }
            Ok(id)
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(0),
        Err(e) => Err(format!("read current link: {e}")),
    }
}

pub fn generation_profile(root: &Path, catalog: &Catalog, id: u64) -> CliResult<Vec<String>> {
    if id == 0 {
        return Ok(Vec::new());
    }
    let text = fs::read_to_string(root.join(format!("g/{id}/packages")))
        .map_err(|e| format!("read generation {id} packages: {e}"))?;
    parse_profile_text(catalog, &text)
}

pub fn generation_parent(root: &Path, id: u64) -> CliResult<u64> {
    if id == 0 {
        return Err(String::from("no earlier generation"));
    }
    let prev = fs::read_to_string(root.join(format!("g/{id}/parent")))
        .map_err(|e| format!("read generation {id} parent: {e}"))?
        .trim()
        .parse::<u64>()
        .map_err(|_| String::from("invalid parent generation"))?;
    if prev >= id {
        return Err(String::from("invalid generation history"));
    }
    Ok(prev)
}

pub fn list_history(root: &Path, catalog: &Catalog, mut id: u64) -> CliResult<Vec<(u64, String)>> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    loop {
        if !seen.insert(id) {
            return Err(String::from("cycle in generation history"));
        }
        let prof = generation_profile(root, catalog, id)?;
        let summary = if prof.is_empty() {
            String::from(EMPTY_PROFILE)
        } else {
            prof.join(", ")
        };
        out.push((id, summary));
        if id == 0 {
            return Ok(out);
        }
        id = generation_parent(root, id)?;
    }
}

/// Summary returned by [`ProfileStore::gc`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProfileGcReport {
    pub kept_generations: usize,
    pub reclaimed_generations: usize,
    pub total_blobs: usize,
    pub kept_blobs: usize,
    pub reclaimed_blobs: usize,
    pub reclaimed_bytes: u64,
    pub dry_run: bool,
}

/// Content-addressed user registry backed by `kest-apps` + `kest-store`.
pub struct ProfileStore {
    root: PathBuf,
    pal: LinuxPal,
    apps: AppManager,
    launcher: PathBuf,
}

impl ProfileStore {
    pub fn open(root: PathBuf, launcher: PathBuf) -> CliResult<Self> {
        fs::create_dir_all(root.join("g")).map_err(|e| format!("mkdir {}: {e}", root.display()))?;
        let pal = LinuxPal::default();
        let root_str = root
            .to_str()
            .ok_or_else(|| String::from("non-UTF8 profile root"))?;
        let data = DataStore::open(&pal, root_str, MAX_FLUSH_INTERVAL_NS)
            .map_err(|e| format!("open DataStore: {e}"))?;
        let apps = AppManager::open(&pal, data).map_err(|e| format!("open AppManager: {e}"))?;
        Ok(Self {
            root,
            pal,
            apps,
            launcher,
        })
    }

    /// Deterministic collision-resistant `AppId` (`<= 64` chars) derived from `release`.
    pub fn app_id(release: &str) -> String {
        let hash = &sha256_digest(release.as_bytes()).to_hex()[..16];
        let mut prefix = String::with_capacity(47);
        for ch in release.chars() {
            let c = ch.to_ascii_lowercase();
            let mapped =
                if c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_' | '.') {
                    c
                } else {
                    '-'
                };
            prefix.push(mapped);
            if prefix.len() == 47 {
                break;
            }
        }
        while prefix.contains("..") {
            prefix = prefix.replace("..", "-");
        }
        if prefix.is_empty() || prefix.starts_with('.') {
            prefix.insert(0, 'p');
            prefix.truncate(47);
        }
        format!("{prefix}-{hash}")
    }

    fn normalized_app_version(version: &str) -> String {
        let mut out: String = version
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+' | '_') {
                    c
                } else {
                    '-'
                }
            })
            .take(32)
            .collect();
        if out.is_empty() {
            out.push('0');
        }
        out
    }

    fn prepare_package(
        &mut self,
        catalog: &Catalog,
        pkg: &CatalogPackage,
        refresh: bool,
    ) -> CliResult<()> {
        let id = Self::app_id(&pkg.release);
        if refresh || self.apps.get(&id).is_none() {
            let mut files = Vec::with_capacity(pkg.files.len());
            for entry in &pkg.files {
                let primary = catalog.dir.join(&entry.sha256);
                let blob_path = if primary.is_file() {
                    primary
                } else if let Some(extra) = &catalog.extra_blob_dir {
                    extra.join(&entry.sha256)
                } else {
                    primary
                };
                let blob_str = blob_path
                    .to_str()
                    .ok_or_else(|| String::from("non-UTF8 catalog path"))?;
                let bytes = self
                    .pal
                    .read_file(blob_str)
                    .map_err(|e| format!("catalog missing {}: {e}", entry.rel_path))?;
                if sha256_digest(&bytes).to_hex() != entry.sha256 {
                    return Err(format!("catalog integrity failure: {}", entry.rel_path));
                }
                files.push(AppBundleFile {
                    rel_path: entry.rel_path.clone(),
                    bytes,
                    executable: entry.executable,
                });
            }
            let entry_rel = pkg
                .files
                .iter()
                .find(|f| {
                    f.executable
                        && Path::new(&f.rel_path).file_name().and_then(|s| s.to_str())
                            == Some(pkg.bin_name.as_str())
                })
                .or_else(|| pkg.files.iter().find(|f| f.executable))
                .ok_or_else(|| format!("package {} has no executable", pkg.release))?
                .rel_path
                .clone();
            let spec = AppInstallSpec {
                id: id.clone(),
                version: Self::normalized_app_version(&pkg.version),
                display_name: pkg.pkg_name.clone(),
                entrypoint: entry_rel,
                kind: AppKind::DevWorkspace,
                permissions: Default::default(),
                uid: 1000,
                gid: 1000,
            };
            self.apps
                .install(&mut self.pal, spec, &files)
                .map_err(|e| format!("install {}: {e}", pkg.release))?;
        }
        self.apps
            .verify_app(&self.pal, &id)
            .map_err(|e| format!("cannot verify {}: {e}", pkg.release))?;
        Ok(())
    }

    pub fn verify_generation(
        &self,
        catalog: &Catalog,
        generation: u64,
        releases: &[String],
    ) -> CliResult<()> {
        if generation == 0 || releases.is_empty() {
            return Ok(());
        }
        for rel in releases {
            let pkg = catalog
                .get(rel)
                .ok_or_else(|| format!("unknown release '{rel}' in generation {generation}"))?;
            let id = Self::app_id(rel);
            self.apps
                .verify_app(&self.pal, &id)
                .map_err(|e| format!("store verify {rel}: {e}"))?;
            let pkg_dir = self
                .root
                .join(format!("g/{generation}/files/{}", pkg.pkg_name));
            for entry in &pkg.files {
                let fpath = pkg_dir.join(&entry.rel_path);
                let fstr = fpath
                    .to_str()
                    .ok_or_else(|| String::from("non-UTF8 generation path"))?;
                let bytes = self
                    .pal
                    .read_file(fstr)
                    .map_err(|e| format!("missing installed file {}: {e}", entry.rel_path))?;
                if sha256_digest(&bytes).to_hex() != entry.sha256 {
                    return Err(format!("installed file corrupted: {}", entry.rel_path));
                }
                if entry.executable {
                    let meta = fs::symlink_metadata(&fpath)
                        .map_err(|e| format!("stat {}: {e}", entry.rel_path))?;
                    if !meta.is_file() || meta.permissions().mode() & 0o100 == 0 {
                        return Err(format!("installed {} is not executable", entry.rel_path));
                    }
                }
            }
            for bin in pkg.bin_names() {
                let link = fs::read_link(self.root.join(format!("g/{generation}/bin/{bin}")))
                    .map_err(|e| format!("missing launcher for {bin}: {e}"))?;
                if link != self.launcher {
                    return Err(format!("invalid launcher symlink for {bin}"));
                }
            }
        }
        Ok(())
    }

    fn stage_generation(
        &self,
        catalog: &Catalog,
        parent_id: u64,
        releases: &[String],
    ) -> CliResult<u64> {
        let mut id = parent_id;
        let gen_dir = loop {
            id = id
                .checked_add(1)
                .ok_or_else(|| String::from("generation id overflow"))?;
            let candidate = self.root.join(format!("g/{id}"));
            match fs::create_dir(&candidate) {
                Ok(()) => break candidate,
                Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(format!("create generation dir: {e}")),
            }
        };
        let stage_res = (|| -> CliResult<()> {
            fs::create_dir(gen_dir.join("bin")).map_err(|e| format!("mkdir bin: {e}"))?;
            let mut seen_bins: BTreeSet<String> = BTreeSet::new();
            for rel in releases {
                let pkg = catalog
                    .get(rel)
                    .ok_or_else(|| format!("unknown release '{rel}'"))?;
                let pkg_dir = gen_dir.join("files").join(&pkg.pkg_name);
                for entry in &pkg.files {
                    let src = self.root.join("store/sha256").join(&entry.sha256);
                    let dst = pkg_dir.join(&entry.rel_path);
                    if let Some(p) = dst.parent() {
                        fs::create_dir_all(p).map_err(|e| format!("mkdir {}: {e}", p.display()))?;
                    }
                    let mode = if entry.executable { 0o500 } else { 0o400 };
                    fs::set_permissions(&src, Permissions::from_mode(mode))
                        .map_err(|e| format!("chmod {}: {e}", entry.rel_path))?;
                    fs::hard_link(&src, &dst)
                        .map_err(|e| format!("link {}: {e}", entry.rel_path))?;
                }
                for bin in pkg.bin_names() {
                    if !seen_bins.insert(bin.to_owned()) {
                        return Err(format!("binary collision for '{bin}'"));
                    }
                    symlink(&self.launcher, gen_dir.join("bin").join(bin))
                        .map_err(|e| format!("symlink {bin}: {e}"))?;
                }
            }
            fs::write(
                gen_dir.join("packages"),
                format!("{}\n", format_profile(releases)),
            )
            .map_err(|e| format!("write packages: {e}"))?;
            fs::write(gen_dir.join("parent"), parent_id.to_string())
                .map_err(|e| format!("write parent: {e}"))?;
            Ok(())
        })();
        if let Err(err) = stage_res {
            let _ = fs::remove_dir_all(&gen_dir);
            return Err(err);
        }
        Ok(id)
    }

    pub fn switch_generation(&mut self, id: u64) -> CliResult<()> {
        let root_str = self
            .root
            .to_str()
            .ok_or_else(|| String::from("non-UTF8 profile root"))?;
        let active = self.root.join("current");
        let temp = self.root.join("next");
        if id == 0 {
            if fs::symlink_metadata(&active).is_ok() {
                fs::remove_file(&active).map_err(|e| format!("remove current: {e}"))?;
            }
        } else {
            if let Ok(meta) = fs::symlink_metadata(&active)
                && meta.is_dir()
            {
                fs::remove_dir_all(&active)
                    .map_err(|e| format!("remove corrupt current dir: {e}"))?;
            }
            if fs::symlink_metadata(&temp).is_ok() {
                fs::remove_file(&temp).map_err(|e| format!("remove temp link: {e}"))?;
            }
            symlink(format!("g/{id}"), &temp).map_err(|e| format!("symlink next: {e}"))?;
            self.pal
                .sync_fs(root_str)
                .map_err(|e| format!("sync_fs: {e}"))?;
            fs::rename(&temp, &active).map_err(|e| format!("atomic rename current: {e}"))?;
        }
        File::open(&self.root)
            .and_then(|d| d.sync_all())
            .map_err(|e| format!("sync profile dir: {e}"))?;
        Ok(())
    }

    /// Prepare, stage, verify, and atomically activate `releases` as a new generation.
    pub fn activate(
        &mut self,
        catalog: &Catalog,
        parent_id: u64,
        releases: &[String],
        refresh: bool,
    ) -> CliResult<u64> {
        for rel in releases {
            let pkg = catalog
                .get(rel)
                .ok_or_else(|| format!("unknown release '{rel}'"))?;
            self.prepare_package(catalog, pkg, refresh)?;
        }
        let next = self.stage_generation(catalog, parent_id, releases)?;
        if let Err(err) = self.verify_generation(catalog, next, releases) {
            let _ = fs::remove_dir_all(self.root.join(format!("g/{next}")));
            return Err(err);
        }
        if let Err(err) = self.switch_generation(next) {
            let _ = fs::remove_dir_all(self.root.join(format!("g/{next}")));
            return Err(err);
        }
        Ok(next)
    }

    /// Safe mark-and-sweep garbage collection over generations, `apps.idx`, `imported/manifest.tsv`,
    /// and `store/sha256`, preserving the active generation and retained rollback generations.
    ///
    /// Fails closed before mutating anything if any retained generation is unreadable or references
    /// an unknown release. When `dry_run == true`, reports exact reclaimable counts without writing.
    pub fn gc(
        &mut self,
        catalog: &Catalog,
        keep_generations: Option<usize>,
        dry_run: bool,
    ) -> CliResult<ProfileGcReport> {
        if keep_generations == Some(0) {
            return Err(String::from("--keep must be at least 1"));
        }
        let current = current_generation(&self.root)?;
        let mut chain: Vec<u64> = Vec::new();
        let mut seen: BTreeSet<u64> = BTreeSet::new();
        let mut gid = current;
        while gid > 0 {
            if !seen.insert(gid) {
                return Err(String::from("cycle in generation history"));
            }
            chain.push(gid);
            gid = generation_parent(&self.root, gid)?;
        }

        let retained_len = match keep_generations {
            Some(n) => chain.len().min(n),
            None => chain.len(),
        };
        let retained_chain = &chain[..retained_len];
        let retained_set: BTreeSet<u64> = retained_chain.iter().copied().collect();

        // Fail closed: verify every retained generation parses and every release resolves in catalog.
        let mut keep_releases: BTreeSet<String> = BTreeSet::new();
        let mut keep_app_ids: BTreeSet<String> = BTreeSet::new();
        let mut keep_digests: BTreeSet<[u8; SHA256_LEN]> = BTreeSet::new();
        for &id in retained_chain {
            let prof = generation_profile(&self.root, catalog, id)?;
            for rel in prof {
                let pkg = catalog
                    .get(&rel)
                    .ok_or_else(|| format!("unknown release '{rel}' in generation {id}"))?;
                for entry in &pkg.files {
                    let digest = parse_sha256_hex(&entry.sha256)
                        .map_err(|e| format!("invalid digest for {rel}: {e}"))?;
                    keep_digests.insert(digest);
                }
                keep_app_ids.insert(Self::app_id(&rel));
                keep_releases.insert(rel);
            }
        }

        // Preserve any non-ProfileStore apps (desktop apps / standalone `kest dev` workspaces)
        // sharing this store, AND union all layers of retained `apps.idx` entries into
        // `keep_digests` BEFORE dry-run so dry-run and live sweep use the exact same keep set.
        let default_perms = AppPermissions::default();
        for app in self.apps.list() {
            let owned_by_profile = app.manifest.kind == AppKind::DevWorkspace
                && app.manifest.permissions == default_perms
                && app.manifest.uid == 1000
                && app.manifest.gid == 1000
                && is_hashed_profile_app_id(&app.manifest.id);
            if !owned_by_profile {
                keep_app_ids.insert(app.manifest.id.clone());
            }
            if keep_app_ids.contains(&app.manifest.id) {
                for layer in &app.manifest.layers {
                    keep_digests.insert(layer.sha256);
                }
            }
        }

        // Pre-flight validation BEFORE mutating anything on disk:
        // 1. Verify `g/` is a real directory (not a symlink) and every entry is a real canonical
        //    generation directory (failing closed on symlinks, files, or non-canonical names).
        let mut unreachable_gens: Vec<u64> = Vec::new();
        let g_dir = self.root.join("g");
        match fs::symlink_metadata(&g_dir) {
            Ok(meta) if meta.file_type().is_dir() => {
                for entry in fs::read_dir(&g_dir).map_err(|e| format!("read g/: {e}"))? {
                    let entry = entry.map_err(|e| format!("read g/ entry: {e}"))?;
                    let ft = entry
                        .file_type()
                        .map_err(|e| format!("stat g/ entry: {e}"))?;
                    if !ft.is_dir() {
                        return Err(format!(
                            "unexpected non-directory entry in g/: {}",
                            entry.file_name().to_string_lossy()
                        ));
                    }
                    let name = entry
                        .file_name()
                        .into_string()
                        .map_err(|_| String::from("non-UTF8 generation dir name"))?;
                    let id = name
                        .parse::<u64>()
                        .map_err(|_| format!("invalid generation dir name '{name}'"))?;
                    if id == 0 || id.to_string() != name {
                        return Err(format!("non-canonical generation dir name '{name}'"));
                    }
                    if !retained_set.contains(&id) {
                        unreachable_gens.push(id);
                    }
                }
            }
            Ok(_) => return Err(String::from("g/ is not a real directory")),
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(format!("stat g/: {e}")),
        }
        unreachable_gens.sort_unstable();
        unreachable_gens.dedup();

        // 2. Pre-validate `imported/manifest.tsv` via LinuxPal (rejecting symlinks/unreadable)
        //    and prepare any pruned content before any disk mutation.
        let pruned_manifest = self.plan_pruned_imported_manifest(&keep_releases)?;

        // 3. Pre-validate candidate store blobs (rejecting symlinks/dirs/FIFOs in `store/sha256`)
        //    before mutating anything. On `--dry-run`, return this exact report immediately.
        let preflight_sweep = self
            .apps
            .data_store()
            .sweep_blobs(&mut self.pal, &keep_digests, true)
            .map_err(|e| format!("gc preflight sweep: {e}"))?;
        if dry_run {
            return Ok(ProfileGcReport {
                kept_generations: retained_chain.len(),
                reclaimed_generations: unreachable_gens.len(),
                total_blobs: preflight_sweep.total_blobs,
                kept_blobs: preflight_sweep.kept_blobs,
                reclaimed_blobs: preflight_sweep.reclaimed_blobs,
                reclaimed_bytes: preflight_sweep.reclaimed_bytes,
                dry_run: true,
            });
        }

        let root_str = self
            .root
            .to_str()
            .ok_or_else(|| String::from("non-UTF8 profile root"))?;

        // Crash-safe ordering:
        // 1. Reparent oldest retained generation to 0 atomically BEFORE deleting older generations.
        if retained_len > 0 && retained_len < chain.len() {
            let oldest_kept = retained_chain[retained_len - 1];
            let parent_path = self.root.join(format!("g/{oldest_kept}/parent"));
            let parent_str = parent_path
                .to_str()
                .ok_or_else(|| String::from("non-UTF8 generation parent path"))?;
            self.pal
                .write_atomic(parent_str, b"0")
                .map_err(|e| format!("reparent generation {oldest_kept}: {e}"))?;
            self.pal
                .sync_fs(root_str)
                .map_err(|e| format!("sync_fs: {e}"))?;
        }

        // 2. Remove unreachable generation directories (releasing hard links to store blobs).
        for id in &unreachable_gens {
            let path = self.root.join(format!("g/{id}"));
            if fs::symlink_metadata(&path).is_ok() {
                fs::remove_dir_all(&path).map_err(|e| format!("remove generation {id}: {e}"))?;
            }
        }

        // 3. Atomically prune unreachable ProfileStore entries from `apps.idx`.
        let _ = self
            .apps
            .prune_except(&mut self.pal, &keep_app_ids)
            .map_err(|e| format!("prune apps.idx: {e}"))?;

        // 4. Atomically write pruned `imported/manifest.tsv` if any releases were dropped.
        if let Some((manifest_str, rendered)) = pruned_manifest {
            self.pal
                .write_atomic(&manifest_str, rendered.as_bytes())
                .map_err(|e| format!("write {manifest_str}: {e}"))?;
        }

        // 5. Mark-and-sweep unreferenced blobs from `store/sha256`.
        let sweep = self
            .apps
            .collect_garbage(&mut self.pal, &keep_digests, false)
            .map_err(|e| format!("gc sweep: {e}"))?;

        // Ensure generation directory removals are durable even if 0 blobs were swept.
        if !unreachable_gens.is_empty() && sweep.reclaimed_blobs == 0 {
            self.pal
                .sync_fs(root_str)
                .map_err(|e| format!("sync_fs: {e}"))?;
        }

        Ok(ProfileGcReport {
            kept_generations: retained_chain.len(),
            reclaimed_generations: unreachable_gens.len(),
            total_blobs: sweep.total_blobs,
            kept_blobs: sweep.kept_blobs,
            reclaimed_blobs: sweep.reclaimed_blobs,
            reclaimed_bytes: sweep.reclaimed_bytes,
            dry_run: false,
        })
    }

    fn plan_pruned_imported_manifest(
        &self,
        keep_releases: &BTreeSet<String>,
    ) -> CliResult<Option<(String, String)>> {
        let manifest_path = self.root.join("imported/manifest.tsv");
        let p = manifest_path
            .to_str()
            .ok_or_else(|| String::from("non-UTF8 imported manifest path"))?;
        let bytes = match self.pal.read_file(p) {
            Ok(b) => b,
            Err(kest_proto::Error::NotFound) => return Ok(None),
            Err(e) => return Err(format!("read {p}: {e}")),
        };
        let text = String::from_utf8(bytes).map_err(|_| format!("invalid UTF-8 in {p}"))?;
        let mut kept_lines = Vec::new();
        let mut dropped = false;
        for raw_line in text.lines() {
            let t = raw_line.trim();
            if t.is_empty() {
                continue;
            }
            if t.starts_with('#') {
                kept_lines.push(raw_line);
                continue;
            }
            let rel = t.split('\t').next().unwrap_or("");
            if keep_releases.contains(rel) {
                kept_lines.push(raw_line);
            } else {
                dropped = true;
            }
        }
        if !dropped {
            return Ok(None);
        }
        if kept_lines.is_empty() || !kept_lines[0].trim().starts_with('#') {
            kept_lines.insert(0, "# release\tbin\trel_path\tsha256\texec");
        }
        Ok(Some((p.to_owned(), format!("{}\n", kept_lines.join("\n")))))
    }

    /// Launch a verified tool from the active generation via `exec` (replaces current process).
    pub fn exec_tool(
        &self,
        catalog: &Catalog,
        generation: u64,
        releases: &[String],
        bin_name: &str,
        args: env::ArgsOs,
    ) -> CliResult<()> {
        let pkg = releases
            .iter()
            .filter_map(|r| catalog.get(r))
            .find(|p| p.bin_names().contains(&bin_name))
            .ok_or_else(|| format!("{bin_name} is not installed"))?;
        self.verify_generation(catalog, generation, std::slice::from_ref(&pkg.release))?;
        let pkg_dir = self
            .root
            .join(format!("g/{generation}/files/{}", pkg.pkg_name));
        let entry = pkg
            .files
            .iter()
            .find(|f| {
                f.executable
                    && Path::new(&f.rel_path).file_name().and_then(|s| s.to_str()) == Some(bin_name)
            })
            .or_else(|| pkg.files.iter().find(|f| f.executable))
            .ok_or_else(|| format!("{bin_name} executable missing"))?;
        let mut cmd = Command::new(pkg_dir.join(&entry.rel_path));
        cmd.args(args)
            .env("LD_LIBRARY_PATH", &pkg_dir)
            .env("TERMINFO", &pkg_dir);
        if env::var("TERM").as_deref() == Ok("dumb") {
            cmd.env("TERM", "xterm-256color");
        }
        Err(format!("exec {bin_name}: {}", cmd.exec()))
    }
}

fn is_hashed_profile_app_id(id: &str) -> bool {
    let Some((prefix, hash)) = id.rsplit_once('-') else {
        return false;
    };
    !prefix.is_empty()
        && hash.len() == 16
        && hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

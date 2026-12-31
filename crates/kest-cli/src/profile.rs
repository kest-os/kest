//! Data-driven offline tool catalog & transactional generation store backed by `kest-apps` + `kest-store`.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs::{self, File, Permissions};
use std::io::ErrorKind;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use kest_apps::{AppBundleFile, AppInstallSpec, AppKind, AppManager};
use kest_pal::{LinuxPal, Storage};
use kest_store::{DataStore, MAX_FLUSH_INTERVAL_NS, sha256_digest};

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
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.len() > 64
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+'))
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

/// Numeric-aware version comparison (e.g. `9.10` > `9.3` > `9.2`).
pub fn compare_versions(a: &str, b: &str) -> std::cmp::Ordering {
    let mut ia = a.split(['.', '-', '_']);
    let mut ib = b.split(['.', '-', '_']);
    loop {
        match (ia.next(), ib.next()) {
            (None, None) => return a.cmp(b),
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

impl Catalog {
    pub fn load(dir: &Path) -> CliResult<Self> {
        let manifest_path = dir.join("manifest.tsv");
        let text = fs::read_to_string(&manifest_path)
            .map_err(|e| format!("cannot read catalog {}: {e}", manifest_path.display()))?;
        Self::parse(dir.to_path_buf(), &text)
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
        Ok(Self { dir, packages })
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
        Ok(link) => link
            .to_str()
            .and_then(|s| s.strip_prefix("g/"))
            .ok_or_else(|| String::from("invalid profile link"))?
            .parse::<u64>()
            .map_err(|_| String::from("invalid generation id")),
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

    fn app_id(release: &str) -> String {
        release.replace('@', "-")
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
                let blob_path = catalog.dir.join(&entry.sha256);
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
                version: pkg.version.clone(),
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
            let link = fs::read_link(
                self.root
                    .join(format!("g/{generation}/bin/{}", pkg.bin_name)),
            )
            .map_err(|e| format!("missing launcher for {}: {e}", pkg.bin_name))?;
            if link != self.launcher {
                return Err(format!("invalid launcher symlink for {}", pkg.bin_name));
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
        fs::create_dir(gen_dir.join("bin")).map_err(|e| format!("mkdir bin: {e}"))?;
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
                fs::hard_link(&src, &dst).map_err(|e| format!("link {}: {e}", entry.rel_path))?;
            }
            symlink(&self.launcher, gen_dir.join("bin").join(&pkg.bin_name))
                .map_err(|e| format!("symlink {}: {e}", pkg.bin_name))?;
        }
        fs::write(
            gen_dir.join("packages"),
            format!("{}\n", format_profile(releases)),
        )
        .map_err(|e| format!("write packages: {e}"))?;
        fs::write(gen_dir.join("parent"), parent_id.to_string())
            .map_err(|e| format!("write parent: {e}"))?;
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
            .find(|p| p.bin_name == bin_name)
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

//! Content-addressed application registry, installer, verifier, and sandboxed launcher.

use std::collections::{BTreeMap, BTreeSet};

use kest_cap::{AppId, CapBroker, LaunchOptions, LeaseId, spawn_sandboxed_with_options};
use kest_pal::{Clock, Pid, Process, ProcessSpec, Storage};
use kest_proto::{Error, Result, crc32};
use kest_state::{OwnedStateValue, StateStore};
use kest_store::{DataStore, GcReport, SHA256_LEN};

use crate::manifest::{
    AppInstallSpec, AppKind, AppManifest, AppPermissions, INDEX_MAGIC, LayerEntry,
    decode_manifest_body, encode_manifest_body, validate_app_id, validate_rel_path,
};
use crate::sandbox::{DEFAULT_APP_UID_BASE, app_profile_dir, build_app_profile};

/// Single file inside an application bundle passed to [`AppManager::install`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppBundleFile {
    pub rel_path: String,
    pub bytes: Vec<u8>,
    pub executable: bool,
}

/// Persisted record for an installed application.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstalledApp {
    pub manifest: AppManifest,
    pub installed_at_ns: u64,
    pub entry_blob_path: String,
    pub profile_dir: String,
}

/// Result of launching a sandboxed application or `kest dev` workspace.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LaunchResult {
    pub pid: Pid,
    pub lease_id: LeaseId,
    pub app_id: String,
}

/// Manages installed applications in `/data/store` and `/data/state/apps.idx`.
pub struct AppManager {
    data_store: DataStore,
    index_path: String,
    apps: BTreeMap<String, InstalledApp>,
}

impl AppManager {
    /// Open the application manager backed by `data_store` and load persisted index if present.
    pub fn open<P: Storage>(pal: &P, data_store: DataStore) -> Result<Self> {
        let index_path = format!("{}/apps.idx", data_store.state_dir());
        let mut mgr = Self {
            data_store,
            index_path,
            apps: BTreeMap::new(),
        };
        match pal.read_file(&mgr.index_path) {
            Ok(bytes) => {
                mgr.load_index(&bytes)?;
            }
            Err(Error::NotFound) => {}
            Err(err) => return Err(err),
        }
        Ok(mgr)
    }

    pub fn index_path(&self) -> &str {
        &self.index_path
    }

    pub fn data_store(&self) -> &DataStore {
        &self.data_store
    }

    pub fn list(&self) -> Vec<&InstalledApp> {
        self.apps.values().collect()
    }

    pub fn get(&self, app_id: &str) -> Option<&InstalledApp> {
        self.apps.get(app_id)
    }

    /// Install or atomically upgrade an application bundle into `/data/store`.
    pub fn install<P: Storage + Clock>(
        &mut self,
        pal: &mut P,
        spec: AppInstallSpec,
        files: &[AppBundleFile],
    ) -> Result<InstalledApp> {
        if files.is_empty() {
            return Err(Error::InvalidInput);
        }
        let mut layers = Vec::with_capacity(files.len());
        for f in files {
            validate_rel_path(&f.rel_path)?;
            let digest = self.data_store.put_blob(pal, &f.bytes)?;
            layers.push(LayerEntry {
                rel_path: f.rel_path.clone(),
                sha256: digest,
                size: f.bytes.len() as u64,
                executable: f.executable,
            });
        }

        let manifest = AppManifest {
            id: spec.id,
            version: spec.version,
            display_name: spec.display_name,
            entrypoint: spec.entrypoint,
            kind: spec.kind,
            permissions: spec.permissions,
            layers,
            uid: spec.uid,
            gid: spec.gid,
        };
        manifest.validate()?;

        let entry = manifest.entrypoint_layer().ok_or(Error::InvalidInput)?;
        let entry_blob_path = self.data_store.blob_path(&entry.sha256);
        let profile_dir = app_profile_dir(self.data_store.root(), manifest.kind, &manifest.id);
        let installed = InstalledApp {
            installed_at_ns: pal.now_monotonic_ns(),
            entry_blob_path,
            profile_dir,
            manifest,
        };

        let mut next = self.apps.clone();
        next.insert(installed.manifest.id.clone(), installed.clone());
        let encoded = encode_index(&next)?;
        pal.write_atomic(&self.index_path, &encoded)?;
        pal.sync_fs(self.data_store.root())?;
        self.apps = next;
        Ok(installed)
    }

    /// Remove an application from the index atomically (shared store blobs remain intact).
    pub fn uninstall<P: Storage>(&mut self, pal: &mut P, app_id: &str) -> Result<()> {
        validate_app_id(app_id)?;
        if !self.apps.contains_key(app_id) {
            return Err(Error::NotFound);
        }
        let mut next = self.apps.clone();
        next.remove(app_id);
        let encoded = encode_index(&next)?;
        pal.write_atomic(&self.index_path, &encoded)?;
        pal.sync_fs(self.data_store.root())?;
        self.apps = next;
        Ok(())
    }

    /// Verify every layer blob of `app_id` against its recorded SHA-256 digest.
    pub fn verify_app<P: Storage>(&self, pal: &P, app_id: &str) -> Result<()> {
        let app = self.apps.get(app_id).ok_or(Error::NotFound)?;
        for layer in &app.manifest.layers {
            let _ = self.data_store.get_blob_verified(pal, layer.sha256)?;
        }
        Ok(())
    }

    /// Collect the set of all SHA-256 blob digests referenced by currently installed app manifests.
    pub fn referenced_blobs(&self) -> BTreeSet<[u8; SHA256_LEN]> {
        let mut keep = BTreeSet::new();
        for app in self.apps.values() {
            for layer in &app.manifest.layers {
                keep.insert(layer.sha256);
            }
        }
        keep
    }

    /// Atomically remove any installed app IDs not present in `keep_app_ids`.
    /// Returns the number of app entries removed from `apps.idx` (zero disk writes if unchanged).
    pub fn prune_except<P: Storage>(
        &mut self,
        pal: &mut P,
        keep_app_ids: &BTreeSet<String>,
    ) -> Result<usize> {
        let mut next = BTreeMap::new();
        let mut removed = 0usize;
        for (id, app) in &self.apps {
            if keep_app_ids.contains(id) {
                next.insert(id.clone(), app.clone());
            } else {
                removed += 1;
            }
        }
        if removed == 0 {
            return Ok(0);
        }
        let encoded = encode_index(&next)?;
        pal.write_atomic(&self.index_path, &encoded)?;
        pal.sync_fs(self.data_store.root())?;
        self.apps = next;
        Ok(removed)
    }

    /// Mark-and-sweep unreferenced blobs from `/data/store`, preserving every blob referenced by
    /// installed app manifests and any `extra_roots` (such as retained rollback generations).
    pub fn collect_garbage<P: Storage>(
        &self,
        pal: &mut P,
        extra_roots: &BTreeSet<[u8; SHA256_LEN]>,
        dry_run: bool,
    ) -> Result<GcReport> {
        let mut keep = self.referenced_blobs();
        keep.extend(extra_roots.iter().copied());
        self.data_store.sweep_blobs(pal, &keep, dry_run)
    }

    /// Verify integrity, mint a least-privilege capability lease, and launch `app_id`.
    pub fn launch<P: Storage + Process + Clock>(
        &self,
        pal: &mut P,
        broker: &mut CapBroker,
        app_id: &str,
        args: &[&str],
    ) -> Result<LaunchResult> {
        let app = self.apps.get(app_id).ok_or(Error::NotFound)?;
        self.verify_app(pal, app_id)?;

        let profile = build_app_profile(&app.manifest, self.data_store.root())?;
        let cap_app_id = AppId::new(&app.manifest.id)?;
        if broker.profile(&cap_app_id).is_some() {
            let _ = broker.unregister_profile(pal, &cap_app_id);
        }
        broker.register_profile(pal, profile)?;
        let lease_id = broker.mint_lease(pal, &cap_app_id, None)?;

        let mut proc_spec = ProcessSpec::new(&app.entry_blob_path)
            .clear_env(true)
            .env("HOME", &app.profile_dir)
            .env("KEST_APP_ID", &app.manifest.id)
            .with_ids(app.manifest.uid, app.manifest.gid);
        proc_spec.cwd = Some(app.profile_dir.clone());
        for a in args {
            proc_spec = proc_spec.arg(*a);
        }

        let opts = LaunchOptions::default().with_ids(app.manifest.uid, app.manifest.gid);
        let pid = spawn_sandboxed_with_options(pal, broker, lease_id, proc_spec, opts)?;
        Ok(LaunchResult {
            pid,
            lease_id,
            app_id: app.manifest.id.clone(),
        })
    }

    /// Install (if needed) and launch a native `kest dev` workspace with project-tree access.
    pub fn launch_dev_workspace<P: Storage + Process + Clock>(
        &mut self,
        pal: &mut P,
        broker: &mut CapBroker,
        workspace_id: &str,
        project_dir: &str,
        shell_bytes: &[u8],
        args: &[&str],
    ) -> Result<LaunchResult> {
        let spec = AppInstallSpec {
            id: workspace_id.to_owned(),
            version: String::from("dev"),
            display_name: format!("Dev Workspace ({workspace_id})"),
            entrypoint: String::from("bin/dev-shell"),
            kind: AppKind::DevWorkspace,
            permissions: AppPermissions {
                network: true,
                gpu: false,
                audio: false,
                wayland: true,
                extra_read_paths: vec![project_dir.to_owned()],
                extra_write_paths: vec![project_dir.to_owned()],
            },
            uid: DEFAULT_APP_UID_BASE + 500,
            gid: DEFAULT_APP_UID_BASE + 500,
        };
        let files = [AppBundleFile {
            rel_path: String::from("bin/dev-shell"),
            bytes: shell_bytes.to_vec(),
            executable: true,
        }];
        let _ = self.install(pal, spec, &files)?;
        self.launch(pal, broker, workspace_id, args)
    }

    /// Publish installed app count and versions into `kest-state` atomically.
    pub fn publish_state<P: Storage + Clock>(
        &self,
        pal: &mut P,
        store: &mut StateStore,
    ) -> Result<()> {
        let mut tx = store.begin();
        tx.set("apps.count", OwnedStateValue::Int(self.apps.len() as i64))?;
        for app in self.apps.values() {
            let key = format!("apps.installed.{}.version", app.manifest.id);
            tx.set(&key, OwnedStateValue::text(app.manifest.version.clone())?)?;
        }
        let _ = store.commit(pal, tx)?;
        Ok(())
    }

    fn load_index(&mut self, buf: &[u8]) -> Result<()> {
        if buf.len() < 12 || buf[0..4] != INDEX_MAGIC {
            return Err(Error::CorruptFrame);
        }
        let payload_end = buf.len() - 4;
        let expected = u32::from_le_bytes([
            buf[payload_end],
            buf[payload_end + 1],
            buf[payload_end + 2],
            buf[payload_end + 3],
        ]);
        if crc32(&buf[..payload_end]) != expected {
            return Err(Error::CorruptFrame);
        }
        let count = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]) as usize;
        let mut pos = 8;
        let mut loaded = BTreeMap::new();
        for _ in 0..count {
            if pos + 8 > payload_end {
                return Err(Error::CorruptFrame);
            }
            let installed_at_ns = u64::from_le_bytes([
                buf[pos],
                buf[pos + 1],
                buf[pos + 2],
                buf[pos + 3],
                buf[pos + 4],
                buf[pos + 5],
                buf[pos + 6],
                buf[pos + 7],
            ]);
            pos += 8;
            let manifest = decode_manifest_body(&buf[..payload_end], &mut pos)?;
            manifest.validate().map_err(|_| Error::CorruptFrame)?;
            let entry = manifest.entrypoint_layer().ok_or(Error::CorruptFrame)?;
            let entry_blob_path = self.data_store.blob_path(&entry.sha256);
            let profile_dir = app_profile_dir(self.data_store.root(), manifest.kind, &manifest.id);
            loaded.insert(
                manifest.id.clone(),
                InstalledApp {
                    manifest,
                    installed_at_ns,
                    entry_blob_path,
                    profile_dir,
                },
            );
        }
        if pos != payload_end {
            return Err(Error::CorruptFrame);
        }
        self.apps = loaded;
        Ok(())
    }
}

fn encode_index(apps: &BTreeMap<String, InstalledApp>) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(&INDEX_MAGIC);
    let count = u32::try_from(apps.len()).map_err(|_| Error::InvalidInput)?;
    out.extend_from_slice(&count.to_le_bytes());
    for app in apps.values() {
        out.extend_from_slice(&app.installed_at_ns.to_le_bytes());
        encode_manifest_body(&app.manifest, &mut out)?;
    }
    let sum = crc32(&out);
    out.extend_from_slice(&sum.to_le_bytes());
    Ok(out)
}

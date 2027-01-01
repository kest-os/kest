//! Persistent `/data` durability manager (`/data/home`, `/data/state`, `/data/store`).
//!
//! Enforces the <= 1 second durability window for buffered `/data/home` writes, PAL backend
//! binding via `Storage::canonical_location`, and content-addressed SHA-256 deduplication with
//! durability confirmation and bitrot rejection for `/data/store` blobs.

use std::collections::{BTreeMap, BTreeSet};

use kest_pal::{Clock, Storage};
use kest_proto::{Error, Result};

use crate::sha256::{Digest, SHA256_LEN, sha256};

/// Default persistent partition root path.
pub const DEFAULT_DATA_ROOT: &str = "/data";

/// Maximum permitted buffered flush window (`1 second` = `1_000_000_000 ns`).
pub const MAX_FLUSH_INTERVAL_NS: u64 = 1_000_000_000;

/// Summary returned by content-addressed store garbage collection.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GcReport {
    pub total_blobs: usize,
    pub kept_blobs: usize,
    pub reclaimed_blobs: usize,
    pub reclaimed_bytes: u64,
    pub dry_run: bool,
}

/// Persistent `/data` manager covering `/data/home`, `/data/state`, and `/data/store`.
///
/// Bound at [`Self::open`] to the PAL's canonical storage location so mismatched backends are
/// rejected before reading storage or mutating dirty tracking.
pub struct DataStore {
    root: String,
    home_dir: String,
    state_dir: String,
    store_dir: String,
    anchor_path: String,
    backend_key: String,
    flush_interval_ns: u64,
    dirty: BTreeMap<String, u64>,
}

impl DataStore {
    /// Open a `/data` manager rooted at `data_root` with `flush_interval_ns in 1..=1s`,
    /// bound to `pal`'s canonical storage location.
    pub fn open<P: Storage>(pal: &P, data_root: &str, flush_interval_ns: u64) -> Result<Self> {
        if flush_interval_ns == 0 || flush_interval_ns > MAX_FLUSH_INTERVAL_NS {
            return Err(Error::InvalidInput);
        }
        let root = canonicalize_data_root(data_root)?;
        let home_dir = format!("{root}/home");
        let state_dir = format!("{root}/state");
        let store_dir = format!("{root}/store");
        let anchor_path = format!("{home_dir}/.kest-data-anchor");
        let backend_key = pal.canonical_location(&anchor_path)?;
        Ok(Self {
            root,
            home_dir,
            state_dir,
            store_dir,
            anchor_path,
            backend_key,
            flush_interval_ns,
            dirty: BTreeMap::new(),
        })
    }

    /// Open a `/data` manager bound to `pal` using [`DEFAULT_DATA_ROOT`] and
    /// [`MAX_FLUSH_INTERVAL_NS`].
    pub fn open_default<P: Storage>(pal: &P) -> Result<Self> {
        Self::open(pal, DEFAULT_DATA_ROOT, MAX_FLUSH_INTERVAL_NS)
    }

    /// Configured persistent root path (default `"/data"`).
    #[inline]
    pub fn root(&self) -> &str {
        &self.root
    }

    /// User home subtree path (`<root>/home`).
    #[inline]
    pub fn home_dir(&self) -> &str {
        &self.home_dir
    }

    /// Transactional state subtree path (`<root>/state`).
    #[inline]
    pub fn state_dir(&self) -> &str {
        &self.state_dir
    }

    /// Content-addressed read-only blob store path (`<root>/store`).
    #[inline]
    pub fn store_dir(&self) -> &str {
        &self.store_dir
    }

    /// Configured buffered flush interval in nanoseconds (`<= 1_000_000_000`).
    #[inline]
    pub const fn flush_interval_ns(&self) -> u64 {
        self.flush_interval_ns
    }

    /// Number of currently dirty buffered `/data/home` files awaiting durable flush.
    #[inline]
    pub fn dirty_count(&self) -> usize {
        self.dirty.len()
    }

    /// Clear all in-memory dirty tracking (e.g. after observing a power cut or reboot).
    #[inline]
    pub fn reset_dirty(&mut self) {
        self.dirty.clear();
    }

    /// Atomically write and durably commit `<root>/home/<rel_path>`, returning its SHA-256 digest.
    pub fn write_home_atomic<P: Storage>(
        &mut self,
        pal: &mut P,
        rel_path: &str,
        data: &[u8],
    ) -> Result<[u8; SHA256_LEN]> {
        self.verify_backend(pal)?;
        let full = self.resolve_home_file(rel_path)?;
        let digest = sha256(data);
        pal.write_atomic(&full, data)?;
        self.dirty.remove(&full);
        Ok(digest)
    }

    /// Write `<root>/home/<rel_path>` via buffered `write_file` and schedule durability within
    /// `flush_interval_ns` from the file's earliest unflushed write timestamp.
    pub fn write_home_buffered<P: Storage + Clock>(
        &mut self,
        pal: &mut P,
        rel_path: &str,
        data: &[u8],
    ) -> Result<()> {
        self.verify_backend(pal)?;
        let full = self.resolve_home_file(rel_path)?;
        pal.write_file(&full, data)?;
        let now = pal.now_monotonic_ns();
        self.dirty.entry(full).or_insert(now);
        Ok(())
    }

    /// Flush every buffered `/data/home` file whose dirty age has reached `flush_interval_ns`.
    ///
    /// Calls `Storage::sync_file` on each due file followed by `Storage::sync_fs(&self.root)` and
    /// clears flushed entries ONLY if all sync operations succeed.
    pub fn tick_flush<P: Storage + Clock>(&mut self, pal: &mut P) -> Result<usize> {
        self.verify_backend(pal)?;
        if self.dirty.is_empty() {
            return Ok(0);
        }
        let now = pal.now_monotonic_ns();
        let due: Vec<String> = self
            .dirty
            .iter()
            .filter_map(|(path, &first_dirty_ns)| {
                let elapsed = if now < first_dirty_ns {
                    self.flush_interval_ns
                } else {
                    now - first_dirty_ns
                };
                if elapsed >= self.flush_interval_ns {
                    Some(path.clone())
                } else {
                    None
                }
            })
            .collect();

        if due.is_empty() {
            return Ok(0);
        }

        for path in &due {
            if let Err(err) = pal.sync_file(path) {
                match err {
                    Error::NotFound => {
                        // A vanished volatile file must not wedge subsequent flushes forever.
                        self.dirty.remove(path);
                    }
                    Error::PowerCut => {
                        // All volatile page-cache state is lost on power cut.
                        self.dirty.clear();
                    }
                    _ => {}
                }
                return Err(err);
            }
        }
        if let Err(err) = pal.sync_fs(&self.root) {
            if err == Error::PowerCut {
                self.dirty.clear();
            }
            return Err(err);
        }

        for path in &due {
            self.dirty.remove(path);
        }
        Ok(due.len())
    }

    /// Immediately sync ALL dirty `/data/home` files and the `/data` filesystem (clean shutdown).
    pub fn flush_now<P: Storage>(&mut self, pal: &mut P) -> Result<usize> {
        self.verify_backend(pal)?;
        if self.dirty.is_empty() {
            return Ok(0);
        }
        let paths: Vec<String> = self.dirty.keys().cloned().collect();
        for path in &paths {
            if let Err(err) = pal.sync_file(path) {
                match err {
                    Error::NotFound => {
                        self.dirty.remove(path);
                    }
                    Error::PowerCut => {
                        self.dirty.clear();
                    }
                    _ => {}
                }
                return Err(err);
            }
        }
        if let Err(err) = pal.sync_fs(&self.root) {
            if err == Error::PowerCut {
                self.dirty.clear();
            }
            return Err(err);
        }
        self.dirty.clear();
        Ok(paths.len())
    }

    /// Read a file under `<root>/home/<rel_path>`.
    pub fn read_home<P: Storage>(&self, pal: &P, rel_path: &str) -> Result<Vec<u8>> {
        self.verify_backend(pal)?;
        let full = self.resolve_home_file(rel_path)?;
        pal.read_file(&full)
    }

    /// Remove a file under `<root>/home/<rel_path>` and drop any pending dirty mark for it.
    pub fn remove_home<P: Storage>(&mut self, pal: &mut P, rel_path: &str) -> Result<()> {
        self.verify_backend(pal)?;
        let full = self.resolve_home_file(rel_path)?;
        pal.remove_file(&full)?;
        self.dirty.remove(&full);
        Ok(())
    }

    /// List entries inside `<root>/home` (`rel_subdir == ""`) or `<root>/home/<rel_subdir>`.
    ///
    /// Returns an empty list if `rel_subdir == ""` and `<root>/home` has not been created yet.
    pub fn list_home<P: Storage>(&self, pal: &P, rel_subdir: &str) -> Result<Vec<String>> {
        self.verify_backend(pal)?;
        if rel_subdir.is_empty() {
            return match pal.list_dir(&self.home_dir) {
                Ok(entries) => Ok(entries),
                Err(Error::NotFound) => Ok(Vec::new()),
                Err(err) => Err(err),
            };
        }
        let full = self.resolve_home_file(rel_subdir)?;
        pal.list_dir(&full)
    }

    /// Compute the content-addressed storage path `<root>/store/sha256/<hex>` for `digest`.
    pub fn blob_path(&self, digest: &[u8; SHA256_LEN]) -> String {
        format!("{}/sha256/{}", self.store_dir, Digest(*digest).to_hex())
    }

    /// Store `bytes` in content-addressed `/data/store/sha256/<hex>`, deduplicating when an
    /// existing blob matches `sha256(bytes)` after confirming durability via `sync_file`.
    pub fn put_blob<P: Storage>(&self, pal: &mut P, bytes: &[u8]) -> Result<[u8; SHA256_LEN]> {
        self.verify_backend(pal)?;
        let digest = sha256(bytes);
        let path = self.blob_path(&digest);

        match pal.read_file(&path) {
            Ok(existing) if sha256(&existing) == digest => {
                pal.sync_file(&path)?;
                return Ok(digest);
            }
            Ok(_) | Err(Error::NotFound) | Err(Error::CorruptFrame) => {}
            Err(err) => return Err(err),
        }

        pal.write_atomic(&path, bytes)?;
        Ok(digest)
    }

    /// Read a content-addressed blob and verify its SHA-256 digest, rejecting any bitrot with
    /// [`Error::CorruptFrame`].
    pub fn get_blob_verified<P: Storage>(
        &self,
        pal: &P,
        expected_sha256: [u8; SHA256_LEN],
    ) -> Result<Vec<u8>> {
        self.verify_backend(pal)?;
        let path = self.blob_path(&expected_sha256);
        let bytes = pal.read_file(&path)?;
        if sha256(&bytes) != expected_sha256 {
            return Err(Error::CorruptFrame);
        }
        Ok(bytes)
    }

    /// List all valid 64-char lowercase hex blob names under `<root>/store/sha256`.
    /// Ignores temporary staging files or non-digest entries so in-flight writes are never swept.
    pub fn list_blobs<P: Storage>(&self, pal: &P) -> Result<Vec<String>> {
        self.verify_backend(pal)?;
        let sha_dir = format!("{}/sha256", self.store_dir);
        let raw = match pal.list_dir(&sha_dir) {
            Ok(entries) => entries,
            Err(Error::NotFound) => return Ok(Vec::new()),
            Err(err) => return Err(err),
        };
        let mut blobs: Vec<String> = raw
            .into_iter()
            .filter(|name| is_sha256_hex_name(name))
            .collect();
        blobs.sort();
        blobs.dedup();
        Ok(blobs)
    }

    /// Mark-and-sweep unreferenced blobs under `<root>/store/sha256`.
    ///
    /// Pre-validates every candidate unreferenced blob with `file_size` before unlinking anything,
    /// so unexpected directories, symlinks, or FIFOs fail closed with zero prior mutations.
    /// Every digest in `keep_digests` is strictly preserved; a power cut mid-sweep never corrupts
    /// or removes any kept blob.
    pub fn sweep_blobs<P: Storage>(
        &self,
        pal: &mut P,
        keep_digests: &BTreeSet<[u8; SHA256_LEN]>,
        dry_run: bool,
    ) -> Result<GcReport> {
        self.verify_backend(pal)?;
        let keep_hex: BTreeSet<String> = keep_digests.iter().map(|d| Digest(*d).to_hex()).collect();
        let blobs = self.list_blobs(pal)?;
        let mut kept_blobs = 0usize;
        let mut candidates: Vec<(String, u64)> = Vec::new();

        // Phase 1: pre-validate every unreferenced blob before mutating storage.
        for hex in blobs {
            if keep_hex.contains(&hex) {
                kept_blobs += 1;
                continue;
            }
            let path = format!("{}/sha256/{hex}", self.store_dir);
            let size = match pal.file_size(&path) {
                Ok(n) => n,
                Err(Error::NotFound) => continue,
                Err(err) => return Err(err),
            };
            candidates.push((path, size));
        }

        // Phase 2: report (dry-run) or unlink validated unreachable blobs.
        let mut reclaimed_blobs = 0usize;
        let mut reclaimed_bytes = 0u64;
        for (path, size) in candidates {
            if !dry_run {
                match pal.remove_file(&path) {
                    Ok(()) => {}
                    Err(Error::NotFound) => continue,
                    Err(err) => return Err(err),
                }
            }
            reclaimed_blobs += 1;
            reclaimed_bytes = reclaimed_bytes.saturating_add(size);
        }

        if !dry_run && reclaimed_blobs > 0 {
            pal.sync_fs(&self.root)?;
        }

        Ok(GcReport {
            total_blobs: kept_blobs + reclaimed_blobs,
            kept_blobs,
            reclaimed_blobs,
            reclaimed_bytes,
            dry_run,
        })
    }

    fn verify_backend<P: Storage>(&self, pal: &P) -> Result<()> {
        if pal.canonical_location(&self.anchor_path)? != self.backend_key {
            return Err(Error::InvalidInput);
        }
        Ok(())
    }

    fn resolve_home_file(&self, rel_path: &str) -> Result<String> {
        let clean = validate_relative_path(rel_path)?;
        Ok(format!("{}/{clean}", self.home_dir))
    }
}

fn canonicalize_data_root(path: &str) -> Result<String> {
    if path.is_empty()
        || !path.starts_with('/')
        || path.ends_with('/')
        || path.as_bytes().contains(&0)
    {
        return Err(Error::InvalidInput);
    }
    let mut parts = Vec::new();
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(Error::InvalidInput);
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        return Err(Error::InvalidInput);
    }
    Ok(format!("/{}", parts.join("/")))
}

fn is_sha256_hex_name(name: &str) -> bool {
    name.len() == crate::sha256::SHA256_HEX_LEN
        && name
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn validate_relative_path(rel_path: &str) -> Result<&str> {
    if rel_path.is_empty()
        || rel_path.starts_with('/')
        || rel_path.ends_with('/')
        || rel_path.as_bytes().contains(&0)
    {
        return Err(Error::InvalidInput);
    }
    for seg in rel_path.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(Error::InvalidInput);
        }
    }
    Ok(rel_path)
}

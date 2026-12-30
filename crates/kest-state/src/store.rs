//! Transactional state store backed by alternating A/B atomic snapshot slots.
//!
//! Enforces single-writer ownership per canonical backing path within a process via an
//! RAII lease registry; concurrent readers should use [`StateStore::open_readonly`],
//! [`StateStore::snapshot`], or live subscriptions.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex, OnceLock};

use kest_pal::{ChannelId, Clock, Ipc, Storage};
use kest_proto::{Error, Result, Revision, StateEntry};

use crate::codec::{DecodedSnapshot, decode_snapshot, encode_snapshot, encode_snapshot_sorted};
use crate::sub::{NotifyReport, SubscriptionHub, SubscriptionId};
use crate::types::{OwnedStateKey, OwnedStateValue, StateChange, StateSnapshot, to_wire_entry};

static NEXT_STORE_ID: AtomicU64 = AtomicU64::new(1);
static ACTIVE_WRITERS: OnceLock<Mutex<BTreeSet<String>>> = OnceLock::new();

fn active_writers() -> &'static Mutex<BTreeSet<String>> {
    ACTIVE_WRITERS.get_or_init(|| Mutex::new(BTreeSet::new()))
}

fn acquire_writer_lease(canonical_path: &str) -> Result<String> {
    let mut set = active_writers()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if !set.insert(canonical_path.to_owned()) {
        return Err(Error::AlreadyExists);
    }
    Ok(canonical_path.to_owned())
}

fn release_writer_lease(canonical_path: &str) {
    let mut set = active_writers()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    set.remove(canonical_path);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Slot {
    A,
    B,
}

impl Slot {
    const fn other(self) -> Self {
        match self {
            Self::A => Self::B,
            Self::B => Self::A,
        }
    }
}

enum SlotRead {
    Valid(DecodedSnapshot),
    Missing,
    Corrupt,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum TxOp {
    Set(OwnedStateValue),
    Delete,
}

/// Staged transactional mutations with read-your-own-writes and optimistic concurrency control.
///
/// Bound to the originating `(store_id, generation)` so cross-store commits and revision-reuse
/// across corruption rollbacks are rejected deterministically.
#[derive(Clone, Debug)]
pub struct Transaction {
    store_id: u64,
    generation: u64,
    base_revision: Revision,
    expected_revision: Option<Revision>,
    base_entries: Arc<BTreeMap<OwnedStateKey, OwnedStateValue>>,
    ops: BTreeMap<OwnedStateKey, TxOp>,
}

impl Transaction {
    /// Store revision observed when this transaction began.
    #[inline]
    pub const fn base_revision(&self) -> Revision {
        self.base_revision
    }

    /// Require the store to be at `rev` when committing (otherwise [`Error::AlreadyExists`]).
    pub fn expect_revision(&mut self, rev: Revision) -> &mut Self {
        self.expected_revision = Some(rev);
        self
    }

    /// Stage a key upsert after validating both key and value bounds.
    pub fn set(&mut self, key: &str, value: OwnedStateValue) -> Result<&mut Self> {
        let owned_key = OwnedStateKey::new(key)?;
        value.validate()?;
        self.ops.insert(owned_key, TxOp::Set(value));
        Ok(self)
    }

    /// Stage a key deletion after validating the key syntax.
    pub fn delete(&mut self, key: &str) -> Result<&mut Self> {
        let owned_key = OwnedStateKey::new(key)?;
        self.ops.insert(owned_key, TxOp::Delete);
        Ok(self)
    }

    /// Read a key with read-your-own-writes semantics over the transaction's base snapshot.
    pub fn get(&self, key: &str) -> Option<&OwnedStateValue> {
        match self.ops.get(key) {
            Some(TxOp::Set(v)) => Some(v),
            Some(TxOp::Delete) => None,
            None => self.base_entries.get(key),
        }
    }

    /// Returns `true` if no mutations have been staged in this transaction.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.ops.is_empty()
    }

    /// Number of distinct keys with staged operations in this transaction.
    #[inline]
    pub fn staged_len(&self) -> usize {
        self.ops.len()
    }
}

/// Transactional single-source-of-truth state store with A/B slot durability and subscriptions.
pub struct StateStore {
    store_id: u64,
    generation: u64,
    base_path: String,
    backend_key: String,
    slot_a_path: String,
    slot_b_path: String,
    writer_lease: Option<String>,
    read_only: bool,
    active_slot: Option<Slot>,
    revision: Revision,
    updated_wall_ns: u64,
    entries: Arc<BTreeMap<OwnedStateKey, OwnedStateValue>>,
    needs_reload: bool,
    durability_confirmed: bool,
    subscriptions: SubscriptionHub,
}

impl Drop for StateStore {
    fn drop(&mut self) {
        if let Some(key) = self.writer_lease.take() {
            release_writer_lease(&key);
        }
    }
}

impl StateStore {
    /// Open (or initialize empty) a durable writable state store at `path` (`<path>.a`, `<path>.b`).
    ///
    /// Acquires an exclusive in-process writer lease on `pal.canonical_location(path)` (returning
    /// [`Error::AlreadyExists`] if another writable `StateStore` is already open for the same
    /// backing location). The lease is released automatically on [`Drop`] (including if opening
    /// fails). Populated stores (`revision > 0`) start with `durability_confirmed() == false`
    /// until [`Self::reconcile_durable`] or a durable commit succeeds.
    pub fn open<P: Storage + Clock>(pal: &P, path: &str) -> Result<Self> {
        let canonical = canonicalize_store_path(path)?;
        let backend_key = pal.canonical_location(&canonical)?;
        let lease = acquire_writer_lease(&backend_key)?;
        Self::open_with_mode(pal, canonical, backend_key, Some(lease), false)
    }

    /// Open a read-only handle at `path` without acquiring the exclusive writer lease.
    ///
    /// Read-only handles support reads, snapshots, and [`Self::reload`], and reject all
    /// mutating operations (`commit`, `commit_and_notify`, `reconcile_durable`) with
    /// [`Error::PermissionDenied`].
    pub fn open_readonly<P: Storage + Clock>(pal: &P, path: &str) -> Result<Self> {
        let canonical = canonicalize_store_path(path)?;
        let backend_key = pal.canonical_location(&canonical)?;
        Self::open_with_mode(pal, canonical, backend_key, None, true)
    }

    fn open_with_mode<P: Storage + Clock>(
        pal: &P,
        canonical: String,
        backend_key: String,
        writer_lease: Option<String>,
        read_only: bool,
    ) -> Result<Self> {
        let slot_a_path = format!("{canonical}.a");
        let slot_b_path = format!("{canonical}.b");
        let store_id = NEXT_STORE_ID.fetch_add(1, AtomicOrdering::Relaxed);

        let mut store = Self {
            store_id,
            generation: 0,
            base_path: canonical,
            backend_key,
            slot_a_path,
            slot_b_path,
            writer_lease,
            read_only,
            active_slot: None,
            revision: Revision(0),
            updated_wall_ns: 0,
            entries: Arc::new(BTreeMap::new()),
            needs_reload: false,
            durability_confirmed: true,
            subscriptions: SubscriptionHub::new(),
        };
        store.reload_inner(pal)?;
        // Only a brand-new empty store (neither slot present at Revision(0)) begins with
        // confirmed durability; any existing slot on disk may be visible-but-unsynced until a
        // durability barrier (`reconcile_durable` or durable `write_atomic`) runs.
        store.durability_confirmed = store.revision == Revision(0) && store.active_slot.is_none();
        Ok(store)
    }

    /// Returns `true` if this handle was opened with [`Self::open_readonly`].
    #[inline]
    pub const fn is_read_only(&self) -> bool {
        self.read_only
    }

    /// Canonical logical storage path configured for this store.
    #[inline]
    pub fn path(&self) -> &str {
        &self.base_path
    }

    /// Paths of the alternating A and B snapshot slots (`<path>.a`, `<path>.b`).
    pub fn slot_paths(&self) -> (&str, &str) {
        (&self.slot_a_path, &self.slot_b_path)
    }

    /// Current committed monotonic revision.
    #[inline]
    pub const fn revision(&self) -> Revision {
        self.revision
    }

    /// Wall-clock timestamp (nanoseconds since epoch) of the last committed snapshot.
    #[inline]
    pub const fn updated_wall_ns(&self) -> u64 {
        self.updated_wall_ns
    }

    /// Returns `true` if a prior write or reload error failed to read storage and
    /// [`Self::reload`] or [`Self::reconcile_durable`] must succeed before commits resume.
    #[inline]
    pub const fn needs_reload(&self) -> bool {
        self.needs_reload
    }

    /// Returns `true` iff the current active slot is confirmed to have passed a durability barrier.
    ///
    /// Cleared to `false` whenever `write_atomic` returns an error (since visible files after an
    /// interrupted `write_atomic` may not have completed parent-directory sync) and restored only
    /// by [`Self::reconcile_durable`] or a subsequent successful `write_atomic`.
    #[inline]
    pub const fn durability_confirmed(&self) -> bool {
        self.durability_confirmed
    }

    /// Look up the current value of `key`.
    pub fn get(&self, key: &str) -> Option<&OwnedStateValue> {
        self.entries.get(key)
    }

    /// Look up `key` as a `#![no_std]` wire [`StateEntry`] stamped with the current store revision.
    pub fn get_entry(&self, key: &str) -> Result<Option<StateEntry<'_>>> {
        match self.entries.get_key_value(key) {
            Some((k, v)) => Ok(Some(to_wire_entry(k, self.revision, v)?)),
            None => Ok(None),
        }
    }

    /// List all entries whose keys start with `prefix` in deterministic lexicographic order.
    ///
    /// Matching is exact lexicographic `starts_with` (e.g. `"net"` matches `"net.eth0"` and
    /// `"net_debug"`; pass `"net."` to match only the `"net."` dot-delimited namespace).
    pub fn list_prefix(&self, prefix: &str) -> Vec<(&OwnedStateKey, &OwnedStateValue)> {
        self.entries
            .range::<str, _>((Bound::Included(prefix), Bound::Unbounded))
            .take_while(|(k, _)| k.as_str().starts_with(prefix))
            .collect()
    }

    /// Number of stored key-value entries.
    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if the store holds zero entries.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Capture an owned point-in-time snapshot of the store.
    pub fn snapshot(&self) -> StateSnapshot {
        StateSnapshot {
            revision: self.revision,
            updated_wall_ns: self.updated_wall_ns,
            entries: (*self.entries).clone(),
        }
    }

    /// Begin a new transaction bound to this store instance and current generation.
    pub fn begin(&self) -> Transaction {
        Transaction {
            store_id: self.store_id,
            generation: self.generation,
            base_revision: self.revision,
            expected_revision: Some(self.revision),
            base_entries: Arc::clone(&self.entries),
            ops: BTreeMap::new(),
        }
    }

    /// Commit `tx` atomically to the inactive A/B snapshot slot.
    ///
    /// On a storage/power-cut error from `write_atomic`, marks `durability_confirmed = false`,
    /// immediately reconciles visible state from storage (or keeps `needs_reload = true` if
    /// reading also fails), and returns the original error to the caller. If subscribers are
    /// registered and non-empty changes are committed without [`Self::commit_and_notify`],
    /// subscriber sequence numbers are invalidated so receivers trigger `snapshot()` resync.
    pub fn commit<P: Storage + Clock>(&mut self, pal: &mut P, tx: Transaction) -> Result<Revision> {
        let (rev, changes) = self.commit_inner(pal, tx)?;
        if !changes.is_empty() {
            self.subscriptions.invalidate_all_sequences();
        }
        Ok(rev)
    }

    /// Reload visible state from the A/B slots on storage.
    ///
    /// Verifies `pal` resolves to the bound canonical storage location before touching state.
    /// Marks `needs_reload = true` before reading and clears it only on success, preserving the
    /// last readable in-memory snapshot if reading fails. Leaves `durability_confirmed` unchanged
    /// and invalidates subscriber sequences whenever visible state changes.
    pub fn reload<P: Storage + Clock>(&mut self, pal: &P) -> Result<Revision> {
        self.verify_backend(pal)?;
        self.needs_reload = true;
        self.reload_inner(pal)?;
        Ok(self.revision)
    }

    /// Reload state from storage and confirm durability of the active slot via `Storage::sync_file`.
    pub fn reconcile_durable<P: Storage + Clock>(&mut self, pal: &mut P) -> Result<Revision> {
        if self.read_only {
            return Err(Error::PermissionDenied);
        }
        self.verify_backend(pal)?;
        self.needs_reload = true;
        self.durability_confirmed = false;
        self.reload_inner(pal)?;
        if let Some(active) = self.active_slot {
            let active_path = self.slot_path(active).to_owned();
            pal.sync_file(&active_path)?;
        }
        self.durability_confirmed = true;
        Ok(self.revision)
    }

    /// Register a live prefix-filtered subscription on this store's [`SubscriptionHub`].
    pub fn subscribe(&mut self, prefix: &str, channel: ChannelId) -> Result<SubscriptionId> {
        self.subscriptions.subscribe(prefix, channel)
    }

    /// Remove a previously registered subscription by [`SubscriptionId`].
    pub fn unsubscribe(&mut self, id: SubscriptionId) -> Result<()> {
        self.subscriptions.unsubscribe(id)
    }

    /// Read-only access to the integrated [`SubscriptionHub`].
    #[inline]
    pub const fn subscriptions(&self) -> &SubscriptionHub {
        &self.subscriptions
    }

    /// Mutable access to the integrated [`SubscriptionHub`].
    #[inline]
    pub fn subscriptions_mut(&mut self) -> &mut SubscriptionHub {
        &mut self.subscriptions
    }

    /// Atomically commit `tx` and deliver matching delta frames to live subscribers strictly
    /// after durable commit succeeds.
    ///
    /// Slow (`WouldBlock`), errored, or disconnected (`BrokenPipe`) subscribers never fail or
    /// abort a committed transaction; disconnected channels are automatically pruned.
    pub fn commit_and_notify<P: Storage + Clock + Ipc>(
        &mut self,
        pal: &mut P,
        tx: Transaction,
    ) -> Result<(Revision, NotifyReport)> {
        let (rev, changes) = self.commit_inner(pal, tx)?;
        if changes.is_empty() {
            return Ok((rev, NotifyReport::default()));
        }
        let report = self.subscriptions.notify(pal, rev, &changes);
        Ok((rev, report))
    }

    fn verify_backend<P: Storage>(&self, pal: &P) -> Result<()> {
        if pal.canonical_location(&self.base_path)? != self.backend_key {
            return Err(Error::InvalidInput);
        }
        Ok(())
    }

    fn slot_path(&self, slot: Slot) -> &str {
        match slot {
            Slot::A => &self.slot_a_path,
            Slot::B => &self.slot_b_path,
        }
    }

    fn commit_inner<P: Storage + Clock>(
        &mut self,
        pal: &mut P,
        tx: Transaction,
    ) -> Result<(Revision, Vec<StateChange>)> {
        if self.read_only {
            return Err(Error::PermissionDenied);
        }
        self.verify_backend(pal)?;
        if tx.store_id != self.store_id {
            return Err(Error::InvalidInput);
        }
        if self.needs_reload {
            return Err(Error::Io);
        }
        if tx.generation != self.generation {
            return Err(Error::AlreadyExists);
        }

        // Optimistic concurrency precondition check (before any mutation or I/O).
        if let Some(expected) = tx.expected_revision
            && expected != self.revision
        {
            return Err(Error::AlreadyExists);
        }

        // Re-validate all staged values and compute deterministic minimal diff.
        let mut effective: BTreeMap<OwnedStateKey, Option<OwnedStateValue>> = BTreeMap::new();
        for (key, op) in tx.ops {
            let _ = key.as_wire()?;
            match op {
                TxOp::Set(val) => {
                    val.validate()?;
                    if self.entries.get(&key) != Some(&val) {
                        effective.insert(key, Some(val));
                    }
                }
                TxOp::Delete => {
                    if self.entries.contains_key(&key) {
                        effective.insert(key, None);
                    }
                }
            }
        }

        // No-op transaction: only short-circuit when durability is already confirmed (or empty).
        if effective.is_empty() {
            if self.durability_confirmed {
                return Ok((self.revision, Vec::new()));
            }
            let Some(active) = self.active_slot else {
                self.durability_confirmed = true;
                return Ok((self.revision, Vec::new()));
            };
            // Force a durable `write_atomic` barrier on the active slot without touching the
            // backup slot so the prior durable revision remains protected.
            let barrier_bytes =
                encode_snapshot(self.revision, self.updated_wall_ns, &self.entries)?;
            let active_path = self.slot_path(active).to_owned();
            if let Err(err) = pal.write_atomic(&active_path, &barrier_bytes) {
                self.durability_confirmed = false;
                self.needs_reload = true;
                let _ = self.reload_inner(pal);
                return Err(err);
            }
            self.durability_confirmed = true;
            return Ok((self.revision, Vec::new()));
        }

        let next_rev = self.revision.next().ok_or(Error::InvalidInput)?;
        let now_wall_ns = pal.now_wall_ns();

        // Build sorted merged reference view without cloning existing keys/values.
        let merged = merge_sorted_view(&self.entries, &effective);
        let encoded = encode_snapshot_sorted(next_rev, now_wall_ns, &merged)?;

        // Before overwriting the backup slot, ensure the current active slot passed a durability
        // barrier if a prior write error left durability unconfirmed.
        if !self.durability_confirmed
            && let Some(active) = self.active_slot
        {
            let active_path = self.slot_path(active).to_owned();
            if let Err(err) = pal.sync_file(&active_path) {
                self.durability_confirmed = false;
                self.needs_reload = true;
                let _ = self.reload_inner(pal);
                return Err(err);
            }
            self.durability_confirmed = true;
        }

        // Always target the inactive slot so the current durable revision is never overwritten.
        let target_slot = match self.active_slot {
            None => Slot::A,
            Some(active) => active.other(),
        };
        let target_path = self.slot_path(target_slot).to_owned();

        if let Err(err) = pal.write_atomic(&target_path, &encoded) {
            // Reconcile visible state immediately: `write_atomic` may have failed post-rename,
            // leaving `next_rev` visible on disk without a confirmed durability barrier.
            self.durability_confirmed = false;
            self.needs_reload = true;
            let _ = self.reload_inner(pal);
            return Err(err);
        }

        // Commit is now durable; release tx's Arc handle so `Arc::make_mut` avoids cloning when
        // no other open Transaction shares `self.entries`.
        drop(tx.base_entries);

        let entries_mut = Arc::make_mut(&mut self.entries);
        let mut changes = Vec::with_capacity(effective.len());
        for (key, maybe_val) in effective {
            match &maybe_val {
                Some(val) => {
                    entries_mut.insert(key.clone(), val.clone());
                }
                None => {
                    entries_mut.remove(&key);
                }
            }
            changes.push(StateChange {
                key,
                value: maybe_val,
            });
        }

        self.revision = next_rev;
        self.updated_wall_ns = now_wall_ns;
        self.active_slot = Some(target_slot);
        self.generation = self.generation.wrapping_add(1);
        self.needs_reload = false;
        self.durability_confirmed = true;
        Ok((next_rev, changes))
    }

    fn reload_inner<P: Storage>(&mut self, pal: &P) -> Result<()> {
        let slot_a = read_slot(pal, &self.slot_a_path)?;
        let slot_b = read_slot(pal, &self.slot_b_path)?;

        match (slot_a, slot_b) {
            (SlotRead::Missing, SlotRead::Missing) => {
                let changed = self.revision != Revision(0) || !self.entries.is_empty();
                self.active_slot = None;
                self.revision = Revision(0);
                self.updated_wall_ns = 0;
                self.entries = Arc::new(BTreeMap::new());
                self.generation = self.generation.wrapping_add(1);
                self.needs_reload = false;
                if changed {
                    self.subscriptions.invalidate_all_sequences();
                }
                Ok(())
            }
            (SlotRead::Valid(a), SlotRead::Missing | SlotRead::Corrupt) => {
                self.apply_loaded(Slot::A, a);
                Ok(())
            }
            (SlotRead::Missing | SlotRead::Corrupt, SlotRead::Valid(b)) => {
                self.apply_loaded(Slot::B, b);
                Ok(())
            }
            (SlotRead::Valid(a), SlotRead::Valid(b)) => match b.revision.cmp(&a.revision) {
                Ordering::Greater => {
                    self.apply_loaded(Slot::B, b);
                    Ok(())
                }
                Ordering::Less => {
                    self.apply_loaded(Slot::A, a);
                    Ok(())
                }
                Ordering::Equal => {
                    if a.entries != b.entries {
                        return Err(Error::CorruptFrame);
                    }
                    self.apply_loaded(Slot::A, a);
                    Ok(())
                }
            },
            (SlotRead::Corrupt, SlotRead::Corrupt)
            | (SlotRead::Corrupt, SlotRead::Missing)
            | (SlotRead::Missing, SlotRead::Corrupt) => Err(Error::CorruptFrame),
        }
    }

    fn apply_loaded(&mut self, slot: Slot, snap: DecodedSnapshot) {
        let changed = self.revision != snap.revision || *self.entries != snap.entries;
        self.active_slot = Some(slot);
        self.revision = snap.revision;
        self.updated_wall_ns = snap.updated_wall_ns;
        self.entries = Arc::new(snap.entries);
        self.generation = self.generation.wrapping_add(1);
        self.needs_reload = false;
        if changed {
            self.subscriptions.invalidate_all_sequences();
        }
    }
}

fn read_slot<P: Storage>(pal: &P, path: &str) -> Result<SlotRead> {
    match pal.read_file(path) {
        Ok(bytes) => match decode_snapshot(&bytes) {
            Ok(snap) => Ok(SlotRead::Valid(snap)),
            Err(Error::CorruptFrame) => Ok(SlotRead::Corrupt),
            Err(err) => Err(err),
        },
        Err(Error::NotFound) => Ok(SlotRead::Missing),
        Err(Error::CorruptFrame) => Ok(SlotRead::Corrupt),
        Err(err) => Err(err),
    }
}

fn canonicalize_store_path(path: &str) -> Result<String> {
    if path.is_empty() || path.ends_with('/') || path.as_bytes().contains(&0) {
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

fn merge_sorted_view<'a>(
    base: &'a BTreeMap<OwnedStateKey, OwnedStateValue>,
    changes: &'a BTreeMap<OwnedStateKey, Option<OwnedStateValue>>,
) -> Vec<(&'a OwnedStateKey, &'a OwnedStateValue)> {
    let mut out = Vec::with_capacity(base.len() + changes.len());
    let mut base_it = base.iter().peekable();
    let mut chg_it = changes.iter().peekable();

    while let (Some(&(bk, bv)), Some(&(ck, cv))) = (base_it.peek(), chg_it.peek()) {
        match bk.cmp(ck) {
            Ordering::Less => {
                out.push((bk, bv));
                let _ = base_it.next();
            }
            Ordering::Greater => {
                if let Some(val) = cv {
                    out.push((ck, val));
                }
                let _ = chg_it.next();
            }
            Ordering::Equal => {
                if let Some(val) = cv {
                    out.push((ck, val));
                }
                let _ = base_it.next();
                let _ = chg_it.next();
            }
        }
    }

    for (bk, bv) in base_it {
        out.push((bk, bv));
    }
    for (ck, cv) in chg_it {
        if let Some(val) = cv {
            out.push((ck, val));
        }
    }
    out
}

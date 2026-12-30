//! Immutable A/B base OS image slot manager, deterministic `KAB1` codec, and automatic rollback.
//!
//! Persists slot metadata across alternating `<meta_path>.a` and `<meta_path>.b` files under an
//! exclusive in-process canonical-location lease covering all four metadata and image paths
//! (`meta.a`, `meta.b`, `img.a`, `img.b`), with strict CRC-32 validation, dual-slot trial
//! decrement durability, backend identity verification, and explicit durability barriers.

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::sync::{Mutex, OnceLock};

use kest_pal::{MountFlags, Storage};
use kest_proto::{Error, Result, crc32};

use crate::sha256::{SHA256_LEN, sha256};

/// 4-byte binary magic header for persisted A/B slot records.
pub const AB_MAGIC: [u8; 4] = *b"KAB1";

/// Current A/B metadata wire format version.
pub const AB_VERSION: u16 = 1;

/// Reserved flags field (must be zero).
pub const AB_FLAGS: u16 = 0;

/// Maximum permitted trial boot budget (`1..=5`).
pub const MAX_TRIAL_TRIES: u8 = 5;

/// Reserved generation headroom required before [`AbStore::activate_trial`] so subsequent
/// `select_boot_slot` decrements, rollbacks, and promotions can never overflow `u64::MAX`.
pub const GENERATION_HEADROOM: u64 = 16;

const HEADER_LEN: usize = 20;
const SLOT_META_LEN: usize = 84;
const TRAILER_LEN: usize = 4;

/// Exact fixed byte length of an encoded `KAB1` A/B metadata record (`192` bytes).
pub const AB_RECORD_LEN: usize = HEADER_LEN + (SLOT_META_LEN * 2) + TRAILER_LEN;

static ACTIVE_AB_WRITERS: OnceLock<Mutex<BTreeSet<String>>> = OnceLock::new();

fn active_writers() -> &'static Mutex<BTreeSet<String>> {
    ACTIVE_AB_WRITERS.get_or_init(|| Mutex::new(BTreeSet::new()))
}

fn acquire_writer_leases(locations: &[String; 4]) -> Result<[String; 4]> {
    let mut set = active_writers()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if locations.iter().any(|loc| set.contains(loc)) {
        return Err(Error::AlreadyExists);
    }
    for loc in locations {
        set.insert(loc.clone());
    }
    Ok(locations.clone())
}

fn release_writer_leases(locations: &[String; 4]) {
    let mut set = active_writers()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    for loc in locations {
        set.remove(loc);
    }
}

/// Physical A/B base OS partition slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Slot {
    A,
    B,
}

impl Slot {
    /// Return the opposite slot (`A <-> B`).
    #[inline]
    pub const fn other(self) -> Self {
        match self {
            Self::A => Self::B,
            Self::B => Self::A,
        }
    }

    /// Lowercase slot suffix (`"a"` or `"b"`).
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::A => "a",
            Self::B => "b",
        }
    }

    #[inline]
    const fn to_wire(self) -> u8 {
        match self {
            Self::A => 1,
            Self::B => 2,
        }
    }

    #[inline]
    const fn from_wire_opt(raw: u8) -> Result<Option<Self>> {
        match raw {
            0 => Ok(None),
            1 => Ok(Some(Self::A)),
            2 => Ok(Some(Self::B)),
            _ => Err(Error::CorruptFrame),
        }
    }
}

/// Lifecycle state of an individual base OS slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SlotStatus {
    Empty,
    Staged,
    Trial,
    Healthy,
    Bad,
}

impl SlotStatus {
    #[inline]
    const fn to_wire(self) -> u8 {
        match self {
            Self::Empty => 0,
            Self::Staged => 1,
            Self::Trial => 2,
            Self::Healthy => 3,
            Self::Bad => 4,
        }
    }

    #[inline]
    const fn from_wire(raw: u8) -> Result<Self> {
        match raw {
            0 => Ok(Self::Empty),
            1 => Ok(Self::Staged),
            2 => Ok(Self::Trial),
            3 => Ok(Self::Healthy),
            4 => Ok(Self::Bad),
            _ => Err(Error::CorruptFrame),
        }
    }
}

/// Integrity and lifecycle metadata for a single A/B slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlotMeta {
    pub status: SlotStatus,
    pub version: u64,
    pub image_size: u64,
    pub image_sha256: [u8; SHA256_LEN],
    pub verity_root_hash: [u8; SHA256_LEN],
    pub tries_remaining: u8,
    /// Persisted flag set to `true` by [`AbStore::select_boot_slot`] once a trial boot has
    /// actually been selected; required before [`AbStore::mark_boot_healthy`] promotes a trial.
    pub trial_booted: bool,
}

impl SlotMeta {
    /// Construct an empty, unpopulated slot descriptor.
    pub const fn empty() -> Self {
        Self {
            status: SlotStatus::Empty,
            version: 0,
            image_size: 0,
            image_sha256: [0u8; SHA256_LEN],
            verity_root_hash: [0u8; SHA256_LEN],
            tries_remaining: 0,
            trial_booted: false,
        }
    }
}

impl Default for SlotMeta {
    fn default() -> Self {
        Self::empty()
    }
}

/// Persisted state of both A/B OS slots and active boot pointers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AbState {
    pub generation: u64,
    pub active_healthy: Option<Slot>,
    pub pending_trial: Option<Slot>,
    pub slot_a: SlotMeta,
    pub slot_b: SlotMeta,
}

impl AbState {
    /// Construct an empty, uninitialized A/B state (`generation == 0`).
    pub const fn empty() -> Self {
        Self {
            generation: 0,
            active_healthy: None,
            pending_trial: None,
            slot_a: SlotMeta::empty(),
            slot_b: SlotMeta::empty(),
        }
    }

    /// Borrow metadata for `slot`.
    #[inline]
    pub const fn slot(&self, slot: Slot) -> &SlotMeta {
        match slot {
            Slot::A => &self.slot_a,
            Slot::B => &self.slot_b,
        }
    }

    /// Mutably borrow metadata for `slot`.
    #[inline]
    pub const fn slot_mut(&mut self, slot: Slot) -> &mut SlotMeta {
        match slot {
            Slot::A => &mut self.slot_a,
            Slot::B => &mut self.slot_b,
        }
    }
}

impl Default for AbState {
    fn default() -> Self {
        Self::empty()
    }
}

/// Boot slot decision produced once per boot by [`AbStore::select_boot_slot`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootDecision {
    /// Boot the established healthy slot.
    Healthy(Slot),
    /// Boot a pending trial slot with `tries_remaining` attempts left after this boot.
    Trial { slot: Slot, tries_remaining: u8 },
    /// Previous trial exhausted its budget (or metadata degraded); rolled back to `fallback`.
    RolledBack { failed: Slot, fallback: Slot },
}

enum MetaRead {
    Valid(AbState),
    Missing,
    Corrupt,
}

/// Validate every structural and cross-slot invariant of an [`AbState`].
fn validate_ab_state(state: &AbState) -> bool {
    if state.generation == 0 {
        return state.active_healthy.is_none()
            && state.pending_trial.is_none()
            && state.slot_a == SlotMeta::empty()
            && state.slot_b == SlotMeta::empty();
    }

    // Never allow both slots to be in Trial simultaneously.
    if state.slot_a.status == SlotStatus::Trial && state.slot_b.status == SlotStatus::Trial {
        return false;
    }

    // Any initialized state (generation > 0) must always designate a Healthy fallback slot.
    let Some(healthy) = state.active_healthy else {
        return false;
    };
    if state.slot(healthy).status != SlotStatus::Healthy {
        return false;
    }

    // Validate pending_trial pointer consistency.
    if let Some(trial) = state.pending_trial
        && (trial == healthy || state.slot(trial).status != SlotStatus::Trial)
    {
        return false;
    }

    for (slot_id, meta) in [(Slot::A, &state.slot_a), (Slot::B, &state.slot_b)] {
        if !validate_slot_meta(slot_id, meta, state.pending_trial) {
            return false;
        }
    }
    true
}

fn validate_slot_meta(slot_id: Slot, meta: &SlotMeta, pending_trial: Option<Slot>) -> bool {
    let zero_hash = [0u8; SHA256_LEN];
    match meta.status {
        SlotStatus::Empty => {
            meta.version == 0
                && meta.image_size == 0
                && meta.image_sha256 == zero_hash
                && meta.verity_root_hash == zero_hash
                && meta.tries_remaining == 0
                && !meta.trial_booted
        }
        SlotStatus::Staged | SlotStatus::Healthy | SlotStatus::Bad => {
            meta.version > 0
                && meta.image_size > 0
                && meta.image_sha256 != zero_hash
                && meta.verity_root_hash != zero_hash
                && meta.tries_remaining == 0
                && !meta.trial_booted
        }
        SlotStatus::Trial => {
            let tries_ok = if meta.trial_booted {
                meta.tries_remaining < MAX_TRIAL_TRIES
            } else {
                meta.tries_remaining >= 1 && meta.tries_remaining <= MAX_TRIAL_TRIES
            };
            pending_trial == Some(slot_id)
                && meta.version > 0
                && meta.image_size > 0
                && meta.image_sha256 != zero_hash
                && meta.verity_root_hash != zero_hash
                && tries_ok
        }
    }
}

/// Deterministically encode `state` into a fixed-size `KAB1` record with trailing IEEE CRC-32.
pub fn encode_ab_state(state: &AbState) -> Result<[u8; AB_RECORD_LEN]> {
    if !validate_ab_state(state) {
        return Err(Error::InvalidInput);
    }

    let mut out = [0u8; AB_RECORD_LEN];
    out[0..4].copy_from_slice(&AB_MAGIC);
    out[4..6].copy_from_slice(&AB_VERSION.to_le_bytes());
    out[6..8].copy_from_slice(&AB_FLAGS.to_le_bytes());
    out[8..16].copy_from_slice(&state.generation.to_le_bytes());
    out[16] = state.active_healthy.map_or(0, Slot::to_wire);
    out[17] = state.pending_trial.map_or(0, Slot::to_wire);
    out[18] = 0;
    out[19] = 0;

    encode_slot_meta(
        &state.slot_a,
        &mut out[HEADER_LEN..HEADER_LEN + SLOT_META_LEN],
    );
    encode_slot_meta(
        &state.slot_b,
        &mut out[HEADER_LEN + SLOT_META_LEN..HEADER_LEN + (SLOT_META_LEN * 2)],
    );

    let crc_offset = AB_RECORD_LEN - TRAILER_LEN;
    let checksum = crc32(&out[..crc_offset]);
    out[crc_offset..AB_RECORD_LEN].copy_from_slice(&checksum.to_le_bytes());
    Ok(out)
}

fn encode_slot_meta(meta: &SlotMeta, dst: &mut [u8]) {
    dst[0] = meta.status.to_wire();
    dst[1] = meta.tries_remaining;
    dst[2] = u8::from(meta.trial_booted);
    dst[3] = 0;
    dst[4..12].copy_from_slice(&meta.version.to_le_bytes());
    dst[12..20].copy_from_slice(&meta.image_size.to_le_bytes());
    dst[20..52].copy_from_slice(&meta.image_sha256);
    dst[52..84].copy_from_slice(&meta.verity_root_hash);
}

/// Strictly decode and verify a `KAB1` A/B metadata record.
///
/// Rejects wrong length (including truncated or trailing bytes), bad CRC-32, bad magic/version,
/// non-zero flags/reserved bytes, invalid enum/bool tags, and any invariant violation with
/// [`Error::CorruptFrame`].
pub fn decode_ab_state(buf: &[u8]) -> Result<AbState> {
    if buf.len() != AB_RECORD_LEN {
        return Err(Error::CorruptFrame);
    }

    let crc_offset = AB_RECORD_LEN - TRAILER_LEN;
    let stored_crc = u32::from_le_bytes([
        buf[crc_offset],
        buf[crc_offset + 1],
        buf[crc_offset + 2],
        buf[crc_offset + 3],
    ]);
    if crc32(&buf[..crc_offset]) != stored_crc {
        return Err(Error::CorruptFrame);
    }

    if buf[0..4] != AB_MAGIC {
        return Err(Error::CorruptFrame);
    }
    let version = u16::from_le_bytes([buf[4], buf[5]]);
    if version != AB_VERSION {
        return Err(Error::CorruptFrame);
    }
    let flags = u16::from_le_bytes([buf[6], buf[7]]);
    if flags != AB_FLAGS || buf[18] != 0 || buf[19] != 0 {
        return Err(Error::CorruptFrame);
    }

    let generation = u64::from_le_bytes([
        buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
    ]);
    let active_healthy = Slot::from_wire_opt(buf[16])?;
    let pending_trial = Slot::from_wire_opt(buf[17])?;

    let slot_a = decode_slot_meta(&buf[HEADER_LEN..HEADER_LEN + SLOT_META_LEN])?;
    let slot_b =
        decode_slot_meta(&buf[HEADER_LEN + SLOT_META_LEN..HEADER_LEN + (SLOT_META_LEN * 2)])?;

    let state = AbState {
        generation,
        active_healthy,
        pending_trial,
        slot_a,
        slot_b,
    };
    if !validate_ab_state(&state) {
        return Err(Error::CorruptFrame);
    }
    Ok(state)
}

fn decode_slot_meta(src: &[u8]) -> Result<SlotMeta> {
    if src.len() != SLOT_META_LEN || src[3] != 0 {
        return Err(Error::CorruptFrame);
    }
    let status = SlotStatus::from_wire(src[0])?;
    let tries_remaining = src[1];
    let trial_booted = match src[2] {
        0 => false,
        1 => true,
        _ => return Err(Error::CorruptFrame),
    };
    let version = u64::from_le_bytes([
        src[4], src[5], src[6], src[7], src[8], src[9], src[10], src[11],
    ]);
    let image_size = u64::from_le_bytes([
        src[12], src[13], src[14], src[15], src[16], src[17], src[18], src[19],
    ]);
    let mut image_sha256 = [0u8; SHA256_LEN];
    image_sha256.copy_from_slice(&src[20..52]);
    let mut verity_root_hash = [0u8; SHA256_LEN];
    verity_root_hash.copy_from_slice(&src[52..84]);

    Ok(SlotMeta {
        status,
        version,
        image_size,
        image_sha256,
        verity_root_hash,
        tries_remaining,
        trial_booted,
    })
}

/// Derive the canonical slot image storage path (`<prefix>.a` or `<prefix>.b`).
pub fn slot_image_path(image_path_prefix: &str, slot: Slot) -> Result<String> {
    let prefix = canonicalize_abs_file_path(image_path_prefix)?;
    Ok(format!("{prefix}.{}", slot.as_str()))
}

/// Mount `/system` strictly read-only with `NO_SUID | NO_DEV` as `"erofs"`.
pub fn mount_system_ro<P: Storage>(pal: &mut P, source_device: &str, target: &str) -> Result<()> {
    if source_device.is_empty() || source_device.as_bytes().contains(&0) {
        return Err(Error::InvalidInput);
    }
    let norm_target = canonicalize_abs_file_path(target)?;
    let flags = MountFlags::READ_ONLY | MountFlags::NO_SUID | MountFlags::NO_DEV;
    pal.mount(source_device, &norm_target, "erofs", flags, "")
}

/// Crash-consistent A/B base OS slot manager backed by alternating metadata slots and
/// exclusively leased canonical image paths.
pub struct AbStore {
    meta_path: String,
    image_prefix: String,
    slot_a_path: String,
    slot_b_path: String,
    img_a_path: String,
    img_b_path: String,
    backend_keys: [String; 4],
    writer_leases: Option<[String; 4]>,
    active_meta_slot: Option<Slot>,
    state: AbState,
    needs_reload: bool,
    durability_confirmed: bool,
    both_slots_mirrored: bool,
    single_slot_degraded: bool,
}

impl Drop for AbStore {
    fn drop(&mut self) {
        if let Some(leases) = self.writer_leases.take() {
            release_writer_leases(&leases);
        }
    }
}

impl AbStore {
    /// Open (or initialize empty) an A/B store bound to `meta_path` (`<meta>.a`/`.b`) and
    /// `image_prefix` (`<image_prefix>.a`/`.b`).
    ///
    /// Rejects any canonical overlap between the four paths (`Error::InvalidInput`), atomically
    /// acquires exclusive in-process leases on all four canonical locations (`Error::AlreadyExists`
    /// on conflict, released on `Drop`), and opens populated stores with
    /// `durability_confirmed() == false`.
    pub fn open<P: Storage>(pal: &P, meta_path: &str, image_prefix: &str) -> Result<Self> {
        let canonical_meta = canonicalize_abs_file_path(meta_path)?;
        let canonical_img = canonicalize_abs_file_path(image_prefix)?;

        let slot_a_path = format!("{canonical_meta}.a");
        let slot_b_path = format!("{canonical_meta}.b");
        let img_a_path = format!("{canonical_img}.a");
        let img_b_path = format!("{canonical_img}.b");

        let backend_keys = [
            pal.canonical_location(&slot_a_path)?,
            pal.canonical_location(&slot_b_path)?,
            pal.canonical_location(&img_a_path)?,
            pal.canonical_location(&img_b_path)?,
        ];

        // Reject any canonical overlap among metadata and image slots (e.g. `/meta` vs `/./meta`).
        let unique: BTreeSet<&str> = backend_keys.iter().map(String::as_str).collect();
        if unique.len() != 4 {
            return Err(Error::InvalidInput);
        }

        let leases = acquire_writer_leases(&backend_keys)?;

        let mut store = Self {
            meta_path: canonical_meta,
            image_prefix: canonical_img,
            slot_a_path,
            slot_b_path,
            img_a_path,
            img_b_path,
            backend_keys,
            writer_leases: Some(leases),
            active_meta_slot: None,
            state: AbState::empty(),
            needs_reload: false,
            durability_confirmed: true,
            both_slots_mirrored: false,
            single_slot_degraded: false,
        };
        store.reload_inner(pal)?;
        store.durability_confirmed =
            store.state.generation == 0 && store.active_meta_slot.is_none();
        Ok(store)
    }

    /// Canonical metadata base path.
    #[inline]
    pub fn meta_path(&self) -> &str {
        &self.meta_path
    }

    /// Paths of the alternating A and B metadata files (`<meta_path>.a`, `<meta_path>.b`).
    pub fn meta_slot_paths(&self) -> (&str, &str) {
        (&self.slot_a_path, &self.slot_b_path)
    }

    /// Canonical base OS image prefix path.
    #[inline]
    pub fn image_prefix(&self) -> &str {
        &self.image_prefix
    }

    /// Paths of the A and B base OS image files (`<image_prefix>.a`, `<image_prefix>.b`).
    pub fn image_slot_paths(&self) -> (&str, &str) {
        (&self.img_a_path, &self.img_b_path)
    }

    /// Image path for `slot` (`<image_prefix>.a` or `<image_prefix>.b`).
    #[inline]
    pub fn image_slot_path(&self, slot: Slot) -> &str {
        match slot {
            Slot::A => &self.img_a_path,
            Slot::B => &self.img_b_path,
        }
    }

    /// Current in-memory A/B slot state.
    #[inline]
    pub const fn state(&self) -> &AbState {
        &self.state
    }

    /// Current monotonic metadata generation (`0` when uninitialized).
    #[inline]
    pub const fn generation(&self) -> u64 {
        self.state.generation
    }

    /// Currently active healthy base OS slot, if initialized.
    #[inline]
    pub const fn active_healthy(&self) -> Option<Slot> {
        self.state.active_healthy
    }

    /// Pending trial slot awaiting promotion or automatic rollback, if any.
    #[inline]
    pub const fn pending_trial(&self) -> Option<Slot> {
        self.state.pending_trial
    }

    /// Inspect metadata for `slot`.
    #[inline]
    pub const fn slot_meta(&self, slot: Slot) -> &SlotMeta {
        self.state.slot(slot)
    }

    /// Returns `true` iff the active metadata slot has passed a confirmed durability barrier.
    #[inline]
    pub const fn durability_confirmed(&self) -> bool {
        self.durability_confirmed
    }

    /// Returns `true` if a prior write or reload error requires [`Self::reload`] or
    /// [`Self::reconcile_durable`] before mutations resume.
    #[inline]
    pub const fn needs_reload(&self) -> bool {
        self.needs_reload
    }

    /// Reload visible metadata from `<meta_path>.a` and `<meta_path>.b`.
    ///
    /// Always clears `durability_confirmed = false` because visible storage state may not yet have
    /// passed a durability barrier until [`Self::reconcile_durable`] or a durable write succeeds.
    pub fn reload<P: Storage>(&mut self, pal: &P) -> Result<u64> {
        self.verify_backend(pal)?;
        self.needs_reload = true;
        self.durability_confirmed = false;
        self.both_slots_mirrored = false;
        self.reload_inner(pal)?;
        Ok(self.state.generation)
    }

    /// Reload metadata from storage and confirm durability of the active slot via `sync_file`.
    pub fn reconcile_durable<P: Storage>(&mut self, pal: &mut P) -> Result<u64> {
        self.verify_backend(pal)?;
        self.needs_reload = true;
        self.durability_confirmed = false;
        self.both_slots_mirrored = false;
        self.reload_inner(pal)?;
        if let Some(active) = self.active_meta_slot {
            let active_path = self.meta_slot_path(active).to_owned();
            pal.sync_file(&active_path)?;
        }
        self.durability_confirmed = true;
        Ok(self.state.generation)
    }

    /// Bootstrap an uninitialized store with its initial healthy base OS slot (e.g. `Slot::A`).
    pub fn init_healthy<P: Storage>(
        &mut self,
        pal: &mut P,
        slot: Slot,
        version: u64,
        image_size: u64,
        image_sha256: [u8; SHA256_LEN],
        verity_root_hash: [u8; SHA256_LEN],
    ) -> Result<()> {
        self.verify_backend(pal)?;
        if self.needs_reload {
            return Err(Error::Io);
        }
        if self.state.generation != 0 || self.state.active_healthy.is_some() {
            return Err(Error::AlreadyExists);
        }
        let zero = [0u8; SHA256_LEN];
        if version == 0 || image_size == 0 || image_sha256 == zero || verity_root_hash == zero {
            return Err(Error::InvalidInput);
        }

        let mut next = self.state;
        next.active_healthy = Some(slot);
        next.pending_trial = None;
        *next.slot_mut(slot) = SlotMeta {
            status: SlotStatus::Healthy,
            version,
            image_size,
            image_sha256,
            verity_root_hash,
            tries_remaining: 0,
            trial_booted: false,
        };
        self.persist_next_state(pal, next)
    }

    /// Stage a verified OS update image into the inactive slot (`active_healthy.other()`).
    ///
    /// Never overwrites the active healthy slot. Verifies non-empty payload and SHA-256 digest
    /// (`Error::CorruptFrame` on mismatch), invalidates any prior `Staged`/`Healthy` metadata on
    /// the inactive slot, confirms active metadata durability (`sync_file`) BEFORE touching image
    /// bytes, writes image bytes durably (`write_atomic` + `sync_fs`), and only then persists
    /// `SlotStatus::Staged` metadata.
    pub fn stage_update<P: Storage>(
        &mut self,
        pal: &mut P,
        image_bytes: &[u8],
        expected_sha256: [u8; SHA256_LEN],
        verity_root_hash: [u8; SHA256_LEN],
        version: u64,
    ) -> Result<Slot> {
        self.verify_backend(pal)?;
        if self.needs_reload {
            return Err(Error::Io);
        }
        let healthy = self.state.active_healthy.ok_or(Error::InvalidInput)?;
        if self.state.pending_trial.is_some() {
            return Err(Error::AlreadyExists);
        }
        let zero = [0u8; SHA256_LEN];
        if version == 0 || verity_root_hash == zero {
            return Err(Error::InvalidInput);
        }
        if image_bytes.is_empty()
            || expected_sha256 == zero
            || sha256(image_bytes) != expected_sha256
        {
            return Err(Error::CorruptFrame);
        }

        let target = healthy.other();
        let image_path = self.image_slot_path(target).to_owned();

        // Step 1 & 2: Before overwriting `image_path`, ensure BOTH metadata slots (`.a` and `.b`)
        // durably hold `target = Empty` (or `Bad`) so neither a power cut nor single-record
        // corruption can ever resurrect stale `Staged`/`Healthy` metadata pointing at new bytes.
        if matches!(
            self.state.slot(target).status,
            SlotStatus::Staged | SlotStatus::Healthy
        ) {
            let mut cleared = self.state;
            *cleared.slot_mut(target) = SlotMeta::empty();
            self.persist_both_slots(pal, cleared)?;
        } else if !self.durability_confirmed || !self.both_slots_mirrored {
            self.ensure_both_slots_mirrored(pal)?;
        }

        // Step 3: Write-ahead ordering — image payload MUST be durable before Staged metadata.
        pal.write_atomic(&image_path, image_bytes)?;
        pal.sync_fs(&image_path)?;

        let mut next = self.state;
        *next.slot_mut(target) = SlotMeta {
            status: SlotStatus::Staged,
            version,
            image_size: image_bytes.len() as u64,
            image_sha256: expected_sha256,
            verity_root_hash,
            tries_remaining: 0,
            trial_booted: false,
        };
        self.persist_next_state(pal, next)?;
        Ok(target)
    }

    /// Promote the staged inactive slot to [`SlotStatus::Trial`] with `max_tries in 1..=5`.
    ///
    /// Reserves [`GENERATION_HEADROOM`] generations below `u64::MAX` so trial decrements,
    /// rollbacks, and promotion can never overflow mid-trial.
    pub fn activate_trial<P: Storage>(&mut self, pal: &mut P, max_tries: u8) -> Result<Slot> {
        self.verify_backend(pal)?;
        if self.needs_reload {
            return Err(Error::Io);
        }
        if max_tries == 0 || max_tries > MAX_TRIAL_TRIES {
            return Err(Error::InvalidInput);
        }
        if self.state.generation > u64::MAX - GENERATION_HEADROOM {
            return Err(Error::InvalidInput);
        }
        let healthy = self.state.active_healthy.ok_or(Error::InvalidInput)?;
        if self.state.pending_trial.is_some() {
            return Err(Error::AlreadyExists);
        }
        let target = healthy.other();
        if self.state.slot(target).status != SlotStatus::Staged {
            return Err(Error::InvalidInput);
        }

        let mut next = self.state;
        let meta = next.slot_mut(target);
        meta.status = SlotStatus::Trial;
        meta.tries_remaining = max_tries;
        meta.trial_booted = false;
        next.pending_trial = Some(target);
        self.persist_next_state(pal, next)?;
        Ok(target)
    }

    /// Select the slot to boot on this boot cycle (called once per boot by PID 1).
    ///
    /// - If a trial slot has `tries_remaining > 0` and both metadata records are healthy,
    ///   decrements `tries_remaining`, sets `trial_booted = true`, and persists the new
    ///   generation durably to BOTH metadata slots BEFORE returning [`BootDecision::Trial`].
    /// - If a trial slot has `tries_remaining == 0` OR single-record degradation was observed on
    ///   open/reload, conservatively marks the trial slot [`SlotStatus::Bad`], clears
    ///   `pending_trial`, persists durably to BOTH metadata slots, and returns
    ///   [`BootDecision::RolledBack`].
    /// - Otherwise returns [`BootDecision::Healthy`].
    pub fn select_boot_slot<P: Storage>(&mut self, pal: &mut P) -> Result<BootDecision> {
        self.verify_backend(pal)?;
        if self.needs_reload {
            return Err(Error::Io);
        }
        let healthy = self.state.active_healthy.ok_or(Error::InvalidInput)?;

        let Some(trial) = self.state.pending_trial else {
            return Ok(BootDecision::Healthy(healthy));
        };

        let remaining = self.state.slot(trial).tries_remaining;
        if remaining > 0 && !self.single_slot_degraded {
            let after = remaining - 1;
            let mut next = self.state;
            let meta = next.slot_mut(trial);
            meta.tries_remaining = after;
            meta.trial_booted = true;
            self.persist_both_slots(pal, next)?;
            Ok(BootDecision::Trial {
                slot: trial,
                tries_remaining: after,
            })
        } else {
            let mut next = self.state;
            let meta = next.slot_mut(trial);
            meta.status = SlotStatus::Bad;
            meta.tries_remaining = 0;
            meta.trial_booted = false;
            next.pending_trial = None;
            self.persist_both_slots(pal, next)?;
            Ok(BootDecision::RolledBack {
                failed: trial,
                fallback: healthy,
            })
        }
    }

    /// Confirm that `booted_slot` booted cleanly and reached ready state.
    ///
    /// Promotes a pending [`SlotStatus::Trial`] slot to [`SlotStatus::Healthy`] ONLY after
    /// [`Self::select_boot_slot`] has persisted `trial_booted = true`. Calling on the
    /// already-healthy slot enforces a durability barrier when `durability_confirmed() == false`
    /// and returns `Ok(())`.
    pub fn mark_boot_healthy<P: Storage>(&mut self, pal: &mut P, booted_slot: Slot) -> Result<()> {
        self.verify_backend(pal)?;
        if self.needs_reload {
            return Err(Error::Io);
        }

        let meta = self.state.slot(booted_slot);
        if self.state.pending_trial == Some(booted_slot)
            && meta.status == SlotStatus::Trial
            && meta.trial_booted
        {
            let mut next = self.state;
            let target = next.slot_mut(booted_slot);
            target.status = SlotStatus::Healthy;
            target.tries_remaining = 0;
            target.trial_booted = false;
            next.active_healthy = Some(booted_slot);
            next.pending_trial = None;
            return self.persist_next_state(pal, next);
        }

        if self.state.active_healthy == Some(booted_slot)
            && meta.status == SlotStatus::Healthy
            && self.state.pending_trial.is_none()
        {
            if self.durability_confirmed {
                return Ok(());
            }
            let Some(active) = self.active_meta_slot else {
                self.durability_confirmed = true;
                return Ok(());
            };
            let encoded = encode_ab_state(&self.state)?;
            let active_path = self.meta_slot_path(active).to_owned();
            if let Err(err) = pal.write_atomic(&active_path, &encoded) {
                self.durability_confirmed = false;
                self.needs_reload = true;
                let _ = self.reload_inner(pal);
                return Err(err);
            }
            self.durability_confirmed = true;
            return Ok(());
        }

        Err(Error::InvalidInput)
    }

    /// Verify backend identity and mount `/system` strictly read-only (`erofs`, `RO|NOSUID|NODEV`).
    pub fn mount_system_ro<P: Storage>(
        &self,
        pal: &mut P,
        source_device: &str,
        target: &str,
    ) -> Result<()> {
        self.verify_backend(pal)?;
        mount_system_ro(pal, source_device, target)
    }

    fn verify_backend<P: Storage>(&self, pal: &P) -> Result<()> {
        let paths = [
            &self.slot_a_path,
            &self.slot_b_path,
            &self.img_a_path,
            &self.img_b_path,
        ];
        for (path, expected) in paths.iter().zip(&self.backend_keys) {
            if pal.canonical_location(path)? != *expected {
                return Err(Error::InvalidInput);
            }
        }
        Ok(())
    }

    fn meta_slot_path(&self, slot: Slot) -> &str {
        match slot {
            Slot::A => &self.slot_a_path,
            Slot::B => &self.slot_b_path,
        }
    }

    fn ensure_active_durable<P: Storage>(&mut self, pal: &mut P) -> Result<()> {
        if !self.durability_confirmed
            && let Some(active) = self.active_meta_slot
        {
            let active_path = self.meta_slot_path(active).to_owned();
            if let Err(err) = pal.sync_file(&active_path) {
                self.durability_confirmed = false;
                self.needs_reload = true;
                let _ = self.reload_inner(pal);
                return Err(err);
            }
            self.durability_confirmed = true;
        }
        Ok(())
    }

    fn persist_next_state<P: Storage>(&mut self, pal: &mut P, mut next: AbState) -> Result<()> {
        next.generation = self
            .state
            .generation
            .checked_add(1)
            .ok_or(Error::InvalidInput)?;
        let encoded = encode_ab_state(&next)?;

        // Never overwrite the backup metadata slot while the active metadata slot is unconfirmed.
        self.ensure_active_durable(pal)?;

        let target_meta = match self.active_meta_slot {
            None => Slot::A,
            Some(active) => active.other(),
        };
        let target_path = self.meta_slot_path(target_meta).to_owned();

        if let Err(err) = pal.write_atomic(&target_path, &encoded) {
            self.durability_confirmed = false;
            self.both_slots_mirrored = false;
            self.needs_reload = true;
            let _ = self.reload_inner(pal);
            return Err(err);
        }

        self.state = next;
        self.active_meta_slot = Some(target_meta);
        self.needs_reload = false;
        self.durability_confirmed = true;
        self.both_slots_mirrored = false;
        self.single_slot_degraded = false;
        Ok(())
    }

    /// Confirm durability of the active metadata slot and mirror the identical record durably to
    /// the backup metadata slot so both `.a` and `.b` agree on `self.state`.
    fn ensure_both_slots_mirrored<P: Storage>(&mut self, pal: &mut P) -> Result<()> {
        self.ensure_active_durable(pal)?;

        let encoded = encode_ab_state(&self.state)?;
        let mirror_meta = self.active_meta_slot.unwrap_or(Slot::A).other();
        let mirror_path = self.meta_slot_path(mirror_meta).to_owned();

        if let Err(err) = pal.write_atomic(&mirror_path, &encoded) {
            self.durability_confirmed = false;
            self.both_slots_mirrored = false;
            self.needs_reload = true;
            let _ = self.reload_inner(pal);
            return Err(err);
        }

        self.needs_reload = false;
        self.durability_confirmed = true;
        self.both_slots_mirrored = true;
        self.single_slot_degraded = false;
        Ok(())
    }

    /// Persist `next` durably to BOTH `<meta>.a` and `<meta>.b` (inactive slot first, then the
    /// remaining slot with the identical generation) so single-record corruption cannot resurrect
    /// an earlier trial or pre-invalidation generation.
    fn persist_both_slots<P: Storage>(&mut self, pal: &mut P, next: AbState) -> Result<()> {
        self.persist_next_state(pal, next)?;
        self.ensure_both_slots_mirrored(pal)
    }

    fn reload_inner<P: Storage>(&mut self, pal: &P) -> Result<()> {
        self.both_slots_mirrored = false;
        let slot_a = read_meta_slot(pal, &self.slot_a_path)?;
        let slot_b = read_meta_slot(pal, &self.slot_b_path)?;

        match (slot_a, slot_b) {
            (MetaRead::Missing, MetaRead::Missing) => {
                self.active_meta_slot = None;
                self.state = AbState::empty();
                self.needs_reload = false;
                self.single_slot_degraded = false;
                Ok(())
            }
            (MetaRead::Valid(a), other @ (MetaRead::Missing | MetaRead::Corrupt)) => {
                self.active_meta_slot = Some(Slot::A);
                self.state = a;
                self.needs_reload = false;
                self.single_slot_degraded =
                    matches!(other, MetaRead::Corrupt) || a.pending_trial.is_some();
                Ok(())
            }
            (other @ (MetaRead::Missing | MetaRead::Corrupt), MetaRead::Valid(b)) => {
                self.active_meta_slot = Some(Slot::B);
                self.state = b;
                self.needs_reload = false;
                self.single_slot_degraded =
                    matches!(other, MetaRead::Corrupt) || b.pending_trial.is_some();
                Ok(())
            }
            (MetaRead::Valid(a), MetaRead::Valid(b)) => match b.generation.cmp(&a.generation) {
                Ordering::Greater => {
                    self.active_meta_slot = Some(Slot::B);
                    self.state = b;
                    self.needs_reload = false;
                    self.single_slot_degraded = false;
                    Ok(())
                }
                Ordering::Less => {
                    self.active_meta_slot = Some(Slot::A);
                    self.state = a;
                    self.needs_reload = false;
                    self.single_slot_degraded = false;
                    Ok(())
                }
                Ordering::Equal => {
                    if a != b {
                        return Err(Error::CorruptFrame);
                    }
                    self.active_meta_slot = Some(Slot::A);
                    self.state = a;
                    self.needs_reload = false;
                    self.single_slot_degraded = false;
                    Ok(())
                }
            },
            (MetaRead::Corrupt, MetaRead::Corrupt)
            | (MetaRead::Corrupt, MetaRead::Missing)
            | (MetaRead::Missing, MetaRead::Corrupt) => Err(Error::CorruptFrame),
        }
    }
}

fn read_meta_slot<P: Storage>(pal: &P, path: &str) -> Result<MetaRead> {
    match pal.read_file(path) {
        Ok(bytes) => match decode_ab_state(&bytes) {
            Ok(state) => Ok(MetaRead::Valid(state)),
            Err(Error::CorruptFrame) => Ok(MetaRead::Corrupt),
            Err(err) => Err(err),
        },
        Err(Error::NotFound) => Ok(MetaRead::Missing),
        Err(Error::CorruptFrame) => Ok(MetaRead::Corrupt),
        Err(err) => Err(err),
    }
}

fn canonicalize_abs_file_path(path: &str) -> Result<String> {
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

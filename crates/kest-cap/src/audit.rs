//! Fixed-capacity, memory-bounded capability audit ring buffer.

use std::collections::VecDeque;

use kest_proto::{CapabilityKind, Error, MAX_SCOPE_LEN, Result};

use crate::policy::{AppId, LeaseId};

/// Default ring buffer capacity (`256` entries).
pub const DEFAULT_AUDIT_CAPACITY: usize = 256;

/// Minimum allowed audit ring capacity.
pub const MIN_AUDIT_CAPACITY: usize = 1;

/// Maximum allowed audit ring capacity.
pub const MAX_AUDIT_CAPACITY: usize = 4096;

/// Category of capability broker decision recorded in [`AuditRing`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AuditAction {
    RegisterProfile,
    UnregisterProfile,
    MintLease,
    AttenuateLease,
    RevokeLease,
    RevokeApp,
    CheckAllow,
    CheckDeny,
    SpawnAllow,
    SpawnDeny,
}

/// Single structured capability audit event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditEntry {
    pub seq: u64,
    pub timestamp_ns: u64,
    pub app_id: AppId,
    pub lease_id: Option<LeaseId>,
    pub action: AuditAction,
    pub kind: Option<CapabilityKind>,
    pub scope: String,
    pub allowed: bool,
}

/// Truncate an audit scope string to at most `MAX_SCOPE_LEN` UTF-8 bytes, appending `"..."` if
/// truncated, so adversarial callers cannot bloat audit ring memory.
fn bound_scope(raw: String) -> String {
    if raw.len() <= MAX_SCOPE_LEN {
        return raw;
    }
    const ELLIPSIS: &str = "...";
    let mut end = MAX_SCOPE_LEN.saturating_sub(ELLIPSIS.len());
    while end > 0 && !raw.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = String::with_capacity(end + ELLIPSIS.len());
    out.push_str(&raw[..end]);
    out.push_str(ELLIPSIS);
    out
}

/// Bounded ring buffer of [`AuditEntry`] records.
///
/// Oldest entries are evicted once `capacity` is reached and every scope is bounded to
/// [`MAX_SCOPE_LEN`] bytes so memory never grows unboundedly.
#[derive(Clone, Debug)]
pub struct AuditRing {
    capacity: usize,
    entries: VecDeque<AuditEntry>,
    next_seq: u64,
    total_recorded: u64,
    dropped_count: u64,
}

impl Default for AuditRing {
    fn default() -> Self {
        Self {
            capacity: DEFAULT_AUDIT_CAPACITY,
            entries: VecDeque::with_capacity(DEFAULT_AUDIT_CAPACITY),
            next_seq: 1,
            total_recorded: 0,
            dropped_count: 0,
        }
    }
}

impl AuditRing {
    /// Construct an [`AuditRing`] with explicit fixed `capacity` in `1..=4096`.
    pub fn new(capacity: usize) -> Result<Self> {
        if !(MIN_AUDIT_CAPACITY..=MAX_AUDIT_CAPACITY).contains(&capacity) {
            return Err(Error::InvalidInput);
        }
        Ok(Self {
            capacity,
            entries: VecDeque::with_capacity(capacity),
            next_seq: 1,
            total_recorded: 0,
            dropped_count: 0,
        })
    }

    /// Append a new entry, evicting the oldest entry if full and bounding `scope` to
    /// [`MAX_SCOPE_LEN`] bytes. Returns the assigned sequence number.
    #[allow(clippy::too_many_arguments)]
    pub fn record(
        &mut self,
        timestamp_ns: u64,
        app_id: AppId,
        lease_id: Option<LeaseId>,
        action: AuditAction,
        kind: Option<CapabilityKind>,
        scope: impl Into<String>,
        allowed: bool,
    ) -> u64 {
        if self.entries.len() == self.capacity {
            let _ = self.entries.pop_front();
            self.dropped_count = self.dropped_count.saturating_add(1);
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        self.total_recorded = self.total_recorded.saturating_add(1);
        self.entries.push_back(AuditEntry {
            seq,
            timestamp_ns,
            app_id,
            lease_id,
            action,
            kind,
            scope: bound_scope(scope.into()),
            allowed,
        });
        seq
    }

    /// Configured maximum retained entries.
    #[inline]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    /// Number of entries currently retained in the ring.
    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no entries are currently retained.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Total number of entries ever recorded (retained + dropped).
    #[inline]
    pub const fn total_recorded(&self) -> u64 {
        self.total_recorded
    }

    /// Number of oldest entries evicted due to ring capacity wraparound.
    #[inline]
    pub const fn dropped_count(&self) -> u64 {
        self.dropped_count
    }

    /// Iterate over retained entries from oldest to newest.
    pub fn iter(&self) -> std::collections::vec_deque::Iter<'_, AuditEntry> {
        self.entries.iter()
    }

    /// Most recently recorded entry, if any.
    pub fn latest(&self) -> Option<&AuditEntry> {
        self.entries.back()
    }

    /// Return up to `limit` most recent entries in chronological (oldest-to-newest) order.
    pub fn recent(&self, limit: usize) -> Vec<AuditEntry> {
        let len = self.entries.len();
        let skip = len.saturating_sub(limit);
        self.entries.iter().skip(skip).cloned().collect()
    }

    /// Return all retained entries matching `app_id` in chronological order.
    pub fn for_app(&self, app_id: &AppId) -> Vec<&AuditEntry> {
        self.entries
            .iter()
            .filter(|e| &e.app_id == app_id)
            .collect()
    }
}

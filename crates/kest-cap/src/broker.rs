//! Least-privilege capability broker with monotonic attenuation and transitive revocation.

use std::collections::{BTreeMap, VecDeque};

use kest_pal::{Clock, SandboxPolicy};
use kest_proto::{CapabilityKind, Error, Result};

use crate::audit::{AuditAction, AuditRing};
use crate::policy::{AppId, LeaseId, ProfileSpec, first_disallowed_grant, normalize_policy};

/// Maximum delegation depth from a root lease (`depth = 0`) to a descendant lease.
pub const MAX_DELEGATION_DEPTH: u32 = 16;

/// Maximum number of simultaneously active capability leases.
pub const MAX_ACTIVE_LEASES: usize = 4096;

/// Maximum number of revoked lease tombstones retained in memory for metadata lookup.
///
/// Older revoked leases remain permanently revoked (their monotonic IDs are `< next_lease_id`
/// and absent from `active_leases`), while memory remains strictly O(1)-bounded.
pub const MAX_REVOKED_TOMBSTONES: usize = 4096;

#[derive(Debug)]
struct ActiveLease {
    app_id: AppId,
    parent: Option<LeaseId>,
    children: Vec<LeaseId>,
    depth: u32,
    policy: SandboxPolicy,
}

#[derive(Debug)]
struct RevokedLease {
    app_id: AppId,
    parent: Option<LeaseId>,
    revoked_at_ns: u64,
}

/// Deterministic, non-`Clone` capability broker managing app profiles, leases, and audit logs.
///
/// Intentionally does not implement `Clone` so revoked leases cannot remain active in a stale
/// broker copy.
#[derive(Debug)]
pub struct CapBroker {
    profiles: BTreeMap<AppId, ProfileSpec>,
    active_leases: BTreeMap<LeaseId, ActiveLease>,
    revoked_tombstones: BTreeMap<LeaseId, RevokedLease>,
    revoked_order: VecDeque<LeaseId>,
    next_lease_id: u64,
    audit: AuditRing,
}

impl Default for CapBroker {
    fn default() -> Self {
        Self::new()
    }
}

impl CapBroker {
    /// Construct a broker with the default bounded audit ring (`256` entries).
    pub fn new() -> Self {
        Self {
            profiles: BTreeMap::new(),
            active_leases: BTreeMap::new(),
            revoked_tombstones: BTreeMap::new(),
            revoked_order: VecDeque::new(),
            next_lease_id: 1,
            audit: AuditRing::default(),
        }
    }

    /// Construct a broker with an explicit fixed audit ring capacity (`1..=4096`).
    pub fn with_audit_capacity(capacity: usize) -> Result<Self> {
        Ok(Self {
            profiles: BTreeMap::new(),
            active_leases: BTreeMap::new(),
            revoked_tombstones: BTreeMap::new(),
            revoked_order: VecDeque::new(),
            next_lease_id: 1,
            audit: AuditRing::new(capacity)?,
        })
    }

    /// Register a new validated application capability profile.
    ///
    /// Rejects duplicate [`AppId`] with `Error::AlreadyExists`, malformed grants with
    /// `Error::InvalidInput`, and profiles where `default_grants` exceeds `ceiling` with
    /// `Error::PermissionDenied`.
    pub fn register_profile<C: Clock>(&mut self, clock: &C, profile: ProfileSpec) -> Result<()> {
        let ts = clock.now_monotonic_ns();
        let validated = match profile.validate() {
            Ok(p) => p,
            Err(err) => {
                let (kind, scope) = match (
                    normalize_policy(&profile.default_grants),
                    normalize_policy(&profile.ceiling),
                ) {
                    (Ok(def), Ok(ceil)) => first_disallowed_grant(&def, &ceil)
                        .map(|g| (Some(g.kind), g.scope.clone()))
                        .unwrap_or((None, String::from("invalid_profile"))),
                    _ => (None, String::from("invalid_profile")),
                };
                self.audit.record(
                    ts,
                    profile.app_id,
                    None,
                    AuditAction::RegisterProfile,
                    kind,
                    scope,
                    false,
                );
                return Err(err);
            }
        };

        if self.profiles.contains_key(&validated.app_id) {
            self.audit.record(
                ts,
                validated.app_id,
                None,
                AuditAction::RegisterProfile,
                None,
                "duplicate_app_id",
                false,
            );
            return Err(Error::AlreadyExists);
        }

        let app_id = validated.app_id.clone();
        let grants_count = validated.ceiling.grants.len();
        self.profiles.insert(app_id.clone(), validated);
        self.audit.record(
            ts,
            app_id,
            None,
            AuditAction::RegisterProfile,
            None,
            format!("ceiling_grants={grants_count}"),
            true,
        );
        Ok(())
    }

    /// Unregister `app_id`, revoking all its active leases and preventing future `mint_lease` calls.
    ///
    /// Returns the number of active leases revoked. Does not terminate already-running processes.
    pub fn unregister_profile<C: Clock>(&mut self, clock: &C, app_id: &AppId) -> Result<usize> {
        let ts = clock.now_monotonic_ns();
        if !self.profiles.contains_key(app_id) {
            self.audit.record(
                ts,
                app_id.clone(),
                None,
                AuditAction::UnregisterProfile,
                None,
                "unknown_app",
                false,
            );
            return Err(Error::NotFound);
        }

        let revoked_count = self.revoke_all_active_for_app(app_id, ts);
        self.profiles.remove(app_id);
        self.audit.record(
            ts,
            app_id.clone(),
            None,
            AuditAction::UnregisterProfile,
            None,
            format!("revoked={revoked_count}"),
            true,
        );
        Ok(revoked_count)
    }

    /// Inspect a registered profile by [`AppId`].
    pub fn profile(&self, app_id: &AppId) -> Option<&ProfileSpec> {
        self.profiles.get(app_id)
    }

    /// Mint a new root capability lease for `app_id`.
    ///
    /// Uses `profile.default_grants` when `requested` is `None`. When `requested` is `Some`,
    /// strictly verifies `requested.is_subset_of(&profile.ceiling)` and denies any escalation
    /// with `Error::PermissionDenied`.
    pub fn mint_lease<C: Clock>(
        &mut self,
        clock: &C,
        app_id: &AppId,
        requested: Option<SandboxPolicy>,
    ) -> Result<LeaseId> {
        let ts = clock.now_monotonic_ns();
        let Some(profile) = self.profiles.get(app_id).cloned() else {
            self.audit.record(
                ts,
                app_id.clone(),
                None,
                AuditAction::MintLease,
                None,
                "unknown_app",
                false,
            );
            return Err(Error::NotFound);
        };

        if self.active_leases.len() >= MAX_ACTIVE_LEASES {
            self.audit.record(
                ts,
                app_id.clone(),
                None,
                AuditAction::MintLease,
                None,
                "max_active_leases",
                false,
            );
            return Err(Error::PermissionDenied);
        }

        let policy = match requested {
            None => profile.default_grants.clone(),
            Some(req) => {
                let norm = match normalize_policy(&req) {
                    Ok(p) => p,
                    Err(err) => {
                        self.audit.record(
                            ts,
                            app_id.clone(),
                            None,
                            AuditAction::MintLease,
                            None,
                            "invalid_policy",
                            false,
                        );
                        return Err(err);
                    }
                };
                if !norm.is_subset_of(&profile.ceiling) {
                    let (kind, scope) = first_disallowed_grant(&norm, &profile.ceiling)
                        .map(|g| (Some(g.kind), g.scope.clone()))
                        .unwrap_or((None, String::from("exceeds_ceiling")));
                    self.audit.record(
                        ts,
                        app_id.clone(),
                        None,
                        AuditAction::MintLease,
                        kind,
                        scope,
                        false,
                    );
                    return Err(Error::PermissionDenied);
                }
                norm
            }
        };

        let lease_id = self.alloc_lease_id()?;
        let grant_count = policy.grants.len();
        self.active_leases.insert(
            lease_id,
            ActiveLease {
                app_id: app_id.clone(),
                parent: None,
                children: Vec::new(),
                depth: 0,
                policy,
            },
        );
        self.audit.record(
            ts,
            app_id.clone(),
            Some(lease_id),
            AuditAction::MintLease,
            None,
            format!("grants={grant_count}"),
            true,
        );
        Ok(lease_id)
    }

    /// Derive an attenuated child lease strictly within `parent_lease`'s policy.
    ///
    /// Enforces active parent, profile delegation permission, `active_children < max_children`,
    /// `depth < MAX_DELEGATION_DEPTH`, and `active_leases < MAX_ACTIVE_LEASES`.
    pub fn attenuate_lease<C: Clock>(
        &mut self,
        clock: &C,
        parent_lease: LeaseId,
        subset: SandboxPolicy,
    ) -> Result<LeaseId> {
        let ts = clock.now_monotonic_ns();
        let (parent_app, parent_depth, parent_children_len, parent_policy) =
            match self.active_leases.get(&parent_lease) {
                Some(p) => (
                    p.app_id.clone(),
                    p.depth,
                    p.children.len(),
                    p.policy.clone(),
                ),
                None if self.is_known_minted(parent_lease) => {
                    let app = self.tombstone_app_or_unknown(parent_lease);
                    self.audit.record(
                        ts,
                        app,
                        Some(parent_lease),
                        AuditAction::AttenuateLease,
                        None,
                        "revoked_parent",
                        false,
                    );
                    return Err(Error::PermissionDenied);
                }
                None => {
                    self.audit.record(
                        ts,
                        AppId::unknown(),
                        Some(parent_lease),
                        AuditAction::AttenuateLease,
                        None,
                        "unknown_parent",
                        false,
                    );
                    return Err(Error::NotFound);
                }
            };

        let Some(profile) = self.profiles.get(&parent_app) else {
            return Err(Error::Internal);
        };
        if !profile.allow_delegation {
            self.audit.record(
                ts,
                parent_app,
                Some(parent_lease),
                AuditAction::AttenuateLease,
                None,
                "delegation_disabled",
                false,
            );
            return Err(Error::PermissionDenied);
        }

        if parent_depth >= MAX_DELEGATION_DEPTH {
            self.audit.record(
                ts,
                parent_app,
                Some(parent_lease),
                AuditAction::AttenuateLease,
                None,
                format!("max_depth={MAX_DELEGATION_DEPTH}"),
                false,
            );
            return Err(Error::PermissionDenied);
        }

        if self.active_leases.len() >= MAX_ACTIVE_LEASES {
            self.audit.record(
                ts,
                parent_app,
                Some(parent_lease),
                AuditAction::AttenuateLease,
                None,
                "max_active_leases",
                false,
            );
            return Err(Error::PermissionDenied);
        }

        if parent_children_len >= profile.max_children as usize {
            self.audit.record(
                ts,
                parent_app,
                Some(parent_lease),
                AuditAction::AttenuateLease,
                None,
                format!("max_children={}", profile.max_children),
                false,
            );
            return Err(Error::PermissionDenied);
        }

        let norm = match normalize_policy(&subset) {
            Ok(p) => p,
            Err(err) => {
                self.audit.record(
                    ts,
                    parent_app,
                    Some(parent_lease),
                    AuditAction::AttenuateLease,
                    None,
                    "invalid_subset",
                    false,
                );
                return Err(err);
            }
        };

        if !norm.is_subset_of(&parent_policy) {
            let (kind, scope) = first_disallowed_grant(&norm, &parent_policy)
                .map(|g| (Some(g.kind), g.scope.clone()))
                .unwrap_or((None, String::from("widens_parent")));
            self.audit.record(
                ts,
                parent_app,
                Some(parent_lease),
                AuditAction::AttenuateLease,
                kind,
                scope,
                false,
            );
            return Err(Error::PermissionDenied);
        }

        let child_id = self.alloc_lease_id()?;
        let grant_count = norm.grants.len();
        self.active_leases.insert(
            child_id,
            ActiveLease {
                app_id: parent_app.clone(),
                parent: Some(parent_lease),
                children: Vec::new(),
                depth: parent_depth + 1,
                policy: norm,
            },
        );
        if let Some(parent_mut) = self.active_leases.get_mut(&parent_lease) {
            parent_mut.children.push(child_id);
        }
        self.audit.record(
            ts,
            parent_app,
            Some(child_id),
            AuditAction::AttenuateLease,
            None,
            format!("parent={} grants={grant_count}", parent_lease.0),
            true,
        );
        Ok(child_id)
    }

    /// Revoke `lease_id` and all of its transitive descendant leases.
    ///
    /// Immediately unlinks revoked children from their parent and prunes revoked entries into a
    /// bounded tombstone ring. Idempotent (`Ok(0)` if already revoked). Does not kill already
    /// running processes.
    pub fn revoke_lease<C: Clock>(&mut self, clock: &C, lease_id: LeaseId) -> Result<usize> {
        let ts = clock.now_monotonic_ns();
        let Some(root_rec) = self.active_leases.remove(&lease_id) else {
            if self.is_known_minted(lease_id) {
                let app = self.tombstone_app_or_unknown(lease_id);
                self.audit.record(
                    ts,
                    app,
                    Some(lease_id),
                    AuditAction::RevokeLease,
                    None,
                    "revoked=0",
                    true,
                );
                return Ok(0);
            }
            self.audit.record(
                ts,
                AppId::unknown(),
                Some(lease_id),
                AuditAction::RevokeLease,
                None,
                "unknown_lease",
                false,
            );
            return Err(Error::NotFound);
        };

        // Immediately unlink from active parent so parent.children never retains tombstones.
        if let Some(parent_id) = root_rec.parent
            && let Some(parent) = self.active_leases.get_mut(&parent_id)
        {
            parent.children.retain(|&cid| cid != lease_id);
        }

        let root_app = root_rec.app_id.clone();
        let mut queue = VecDeque::new();
        for child in root_rec.children {
            queue.push_back(child);
        }
        self.insert_tombstone(
            lease_id,
            RevokedLease {
                app_id: root_rec.app_id,
                parent: root_rec.parent,
                revoked_at_ns: ts,
            },
        );
        let mut revoked_count = 1usize;

        while let Some(cur) = queue.pop_front() {
            if let Some(rec) = self.active_leases.remove(&cur) {
                for child in rec.children {
                    queue.push_back(child);
                }
                self.insert_tombstone(
                    cur,
                    RevokedLease {
                        app_id: rec.app_id,
                        parent: rec.parent,
                        revoked_at_ns: ts,
                    },
                );
                revoked_count += 1;
            }
        }

        self.audit.record(
            ts,
            root_app,
            Some(lease_id),
            AuditAction::RevokeLease,
            None,
            format!("revoked={revoked_count}"),
            true,
        );
        Ok(revoked_count)
    }

    /// Revoke all active leases belonging to `app_id`, returning the count newly revoked.
    ///
    /// Leaves the profile registered so new leases may still be minted; call
    /// [`Self::unregister_profile`] to prevent future re-minting.
    pub fn revoke_app<C: Clock>(&mut self, clock: &C, app_id: &AppId) -> Result<usize> {
        let ts = clock.now_monotonic_ns();
        if !self.profiles.contains_key(app_id) {
            self.audit.record(
                ts,
                app_id.clone(),
                None,
                AuditAction::RevokeApp,
                None,
                "unknown_app",
                false,
            );
            return Err(Error::NotFound);
        }

        let revoked_count = self.revoke_all_active_for_app(app_id, ts);
        self.audit.record(
            ts,
            app_id.clone(),
            None,
            AuditAction::RevokeApp,
            None,
            format!("revoked={revoked_count}"),
            true,
        );
        Ok(revoked_count)
    }

    /// Check whether an active lease authorizes `(kind, scope)` and record an audit event.
    pub fn check_capability<C: Clock>(
        &mut self,
        clock: &C,
        lease_id: LeaseId,
        kind: CapabilityKind,
        scope: &str,
    ) -> Result<()> {
        let ts = clock.now_monotonic_ns();
        let Some(rec) = self.active_leases.get(&lease_id) else {
            if self.is_known_minted(lease_id) {
                let app = self.tombstone_app_or_unknown(lease_id);
                self.audit.record(
                    ts,
                    app,
                    Some(lease_id),
                    AuditAction::CheckDeny,
                    Some(kind),
                    scope,
                    false,
                );
                return Err(Error::PermissionDenied);
            }
            self.audit.record(
                ts,
                AppId::unknown(),
                Some(lease_id),
                AuditAction::CheckDeny,
                Some(kind),
                scope,
                false,
            );
            return Err(Error::NotFound);
        };

        let app_id = rec.app_id.clone();
        if rec.policy.allows(kind, scope) {
            self.audit.record(
                ts,
                app_id,
                Some(lease_id),
                AuditAction::CheckAllow,
                Some(kind),
                scope,
                true,
            );
            Ok(())
        } else {
            self.audit.record(
                ts,
                app_id,
                Some(lease_id),
                AuditAction::CheckDeny,
                Some(kind),
                scope,
                false,
            );
            Err(Error::PermissionDenied)
        }
    }

    /// Borrow the active [`SandboxPolicy`] for `lease_id`.
    ///
    /// Returns `Err(Error::NotFound)` if never minted and `Err(Error::PermissionDenied)` if revoked.
    pub fn lease_policy(&self, lease_id: LeaseId) -> Result<&SandboxPolicy> {
        if let Some(rec) = self.active_leases.get(&lease_id) {
            Ok(&rec.policy)
        } else if self.is_known_minted(lease_id) {
            Err(Error::PermissionDenied)
        } else {
            Err(Error::NotFound)
        }
    }

    /// Return the owning [`AppId`] of an active or recently revoked lease.
    pub fn lease_app_id(&self, lease_id: LeaseId) -> Result<&AppId> {
        if let Some(rec) = self.active_leases.get(&lease_id) {
            Ok(&rec.app_id)
        } else if let Some(t) = self.revoked_tombstones.get(&lease_id) {
            Ok(&t.app_id)
        } else {
            Err(Error::NotFound)
        }
    }

    /// Return the parent [`LeaseId`] if this active or recently revoked lease was attenuated.
    pub fn lease_parent(&self, lease_id: LeaseId) -> Result<Option<LeaseId>> {
        if let Some(rec) = self.active_leases.get(&lease_id) {
            Ok(rec.parent)
        } else if let Some(t) = self.revoked_tombstones.get(&lease_id) {
            Ok(t.parent)
        } else {
            Err(Error::NotFound)
        }
    }

    /// Return `true` if `lease_id` is currently active, `false` if revoked, or `NotFound` if unknown.
    pub fn is_lease_active(&self, lease_id: LeaseId) -> Result<bool> {
        if self.active_leases.contains_key(&lease_id) {
            Ok(true)
        } else if self.is_known_minted(lease_id) {
            Ok(false)
        } else {
            Err(Error::NotFound)
        }
    }

    /// Return the revocation timestamp if `lease_id` is in the retained tombstone ring.
    pub fn lease_revoked_at_ns(&self, lease_id: LeaseId) -> Result<Option<u64>> {
        if self.active_leases.contains_key(&lease_id) {
            Ok(None)
        } else if let Some(t) = self.revoked_tombstones.get(&lease_id) {
            Ok(Some(t.revoked_at_ns))
        } else if self.is_known_minted(lease_id) {
            Ok(None)
        } else {
            Err(Error::NotFound)
        }
    }

    /// Count of currently active (non-revoked) leases.
    #[inline]
    pub fn active_lease_count(&self) -> usize {
        self.active_leases.len()
    }

    /// Total number of leases ever minted (active + revoked).
    #[inline]
    pub fn total_lease_count(&self) -> usize {
        usize::try_from(self.next_lease_id.saturating_sub(1)).unwrap_or(usize::MAX)
    }

    /// Number of revoked lease tombstones currently retained (strictly `<= MAX_REVOKED_TOMBSTONES`).
    #[inline]
    pub fn revoked_tombstone_count(&self) -> usize {
        self.revoked_tombstones.len()
    }

    /// Borrow the bounded audit ring for inspection.
    #[inline]
    pub fn audit(&self) -> &AuditRing {
        &self.audit
    }

    /// Resolve a lease for [`crate::launcher`], distinguishing active, revoked, and unknown leases.
    pub(crate) fn resolve_for_spawn(
        &self,
        lease_id: LeaseId,
    ) -> core::result::Result<(AppId, SandboxPolicy), (AppId, Error)> {
        if let Some(rec) = self.active_leases.get(&lease_id) {
            Ok((rec.app_id.clone(), rec.policy.clone()))
        } else if self.is_known_minted(lease_id) {
            Err((
                self.tombstone_app_or_unknown(lease_id),
                Error::PermissionDenied,
            ))
        } else {
            Err((AppId::unknown(), Error::NotFound))
        }
    }

    /// Internal helper used by [`crate::launcher`] to audit spawn allow/deny decisions.
    pub(crate) fn record_spawn(
        &mut self,
        timestamp_ns: u64,
        app_id: AppId,
        lease_id: LeaseId,
        kind: Option<CapabilityKind>,
        scope: impl Into<String>,
        allowed: bool,
    ) {
        let action = if allowed {
            AuditAction::SpawnAllow
        } else {
            AuditAction::SpawnDeny
        };
        self.audit.record(
            timestamp_ns,
            app_id,
            Some(lease_id),
            action,
            kind,
            scope,
            allowed,
        );
    }

    fn revoke_all_active_for_app(&mut self, app_id: &AppId, ts: u64) -> usize {
        let target_ids: Vec<LeaseId> = self
            .active_leases
            .iter()
            .filter_map(|(&id, rec)| (&rec.app_id == app_id).then_some(id))
            .collect();
        let count = target_ids.len();
        for id in target_ids {
            if let Some(rec) = self.active_leases.remove(&id) {
                self.insert_tombstone(
                    id,
                    RevokedLease {
                        app_id: rec.app_id,
                        parent: rec.parent,
                        revoked_at_ns: ts,
                    },
                );
            }
        }
        count
    }

    fn insert_tombstone(&mut self, id: LeaseId, rec: RevokedLease) {
        if self.revoked_order.len() >= MAX_REVOKED_TOMBSTONES
            && let Some(oldest) = self.revoked_order.pop_front()
        {
            self.revoked_tombstones.remove(&oldest);
        }
        self.revoked_order.push_back(id);
        self.revoked_tombstones.insert(id, rec);
    }

    #[inline]
    fn is_known_minted(&self, id: LeaseId) -> bool {
        id.0 >= 1 && id.0 < self.next_lease_id
    }

    fn tombstone_app_or_unknown(&self, id: LeaseId) -> AppId {
        self.revoked_tombstones
            .get(&id)
            .map(|t| t.app_id.clone())
            .unwrap_or_else(AppId::unknown)
    }

    fn alloc_lease_id(&mut self) -> Result<LeaseId> {
        let id = LeaseId(self.next_lease_id);
        self.next_lease_id = self.next_lease_id.checked_add(1).ok_or(Error::Internal)?;
        Ok(id)
    }
}

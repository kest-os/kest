//! Capability identities, strict profile validation, canonical normalization, and presets.

use core::fmt;

use kest_pal::{OwnedCapabilityGrant, SandboxPolicy};
use kest_proto::{CapabilityKind, Error, Result};

/// Maximum byte length of a validated [`AppId`].
pub const MAX_APP_ID_LEN: usize = 64;

/// Validated non-empty ASCII application or service identifier (`[a-z0-9._-]`, `1..=64` bytes).
///
/// Identifiers must not start or end with `.` and must not contain `..`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AppId(String);

impl AppId {
    /// Validate and construct an [`AppId`].
    pub fn new(raw: impl Into<String>) -> Result<Self> {
        let s = raw.into();
        validate_app_id(&s)?;
        Ok(Self(s))
    }

    /// Borrow the underlying validated identifier string.
    #[inline]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Internal sentinel identifier used in audit records for unknown lease lookups.
    pub(crate) fn unknown() -> Self {
        Self(String::from("unknown"))
    }
}

impl AsRef<str> for AppId {
    #[inline]
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for AppId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

fn validate_app_id(raw: &str) -> Result<()> {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_APP_ID_LEN {
        return Err(Error::InvalidInput);
    }
    if bytes[0] == b'.' || bytes[bytes.len() - 1] == b'.' {
        return Err(Error::InvalidInput);
    }
    let mut prev_dot = false;
    for &b in bytes {
        let ok =
            b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-' || b == b'_';
        if !ok || (b == b'.' && prev_dot) {
            return Err(Error::InvalidInput);
        }
        prev_dot = b == b'.';
    }
    Ok(())
}

/// Unique monotonic identifier for a minted capability lease.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LeaseId(pub u64);

impl fmt::Display for LeaseId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "lease:{}", self.0)
    }
}

/// Validated capability profile registered for an application or system service.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileSpec {
    pub app_id: AppId,
    pub ceiling: SandboxPolicy,
    pub default_grants: SandboxPolicy,
    pub allow_delegation: bool,
    pub max_children: u32,
}

impl ProfileSpec {
    /// Construct, normalize, and validate a [`ProfileSpec`].
    ///
    /// Fails with `Error::InvalidInput` if any grant scope is malformed, or
    /// `Error::PermissionDenied` if `default_grants` is not a subset of `ceiling`.
    pub fn new(
        app_id: AppId,
        ceiling: SandboxPolicy,
        default_grants: SandboxPolicy,
        allow_delegation: bool,
        max_children: u32,
    ) -> Result<Self> {
        let ceiling = normalize_policy(&ceiling)?;
        let default_grants = normalize_policy(&default_grants)?;
        if !default_grants.is_subset_of(&ceiling) {
            return Err(Error::PermissionDenied);
        }
        Ok(Self {
            app_id,
            ceiling,
            default_grants,
            allow_delegation,
            max_children,
        })
    }

    /// Re-validate and return a canonicalized copy of this profile.
    pub fn validate(&self) -> Result<Self> {
        validate_app_id(self.app_id.as_str())?;
        Self::new(
            self.app_id.clone(),
            self.ceiling.clone(),
            self.default_grants.clone(),
            self.allow_delegation,
            self.max_children,
        )
    }

    /// Configure delegation policy on this profile.
    pub fn with_delegation(mut self, allow_delegation: bool, max_children: u32) -> Self {
        self.allow_delegation = allow_delegation;
        self.max_children = max_children;
        self
    }

    /// Add an extra ceiling-only grant (validated and normalized).
    pub fn with_ceiling_grant(mut self, grant: OwnedCapabilityGrant) -> Result<Self> {
        let mut next = self.ceiling;
        next.grants.push(grant);
        self.ceiling = normalize_policy(&next)?;
        Ok(self)
    }
}

/// Validate, normalize path scopes, sort deterministically, and deduplicate grants.
///
/// `CapabilityKind::ReadPath` grants are canonicalized to `read_only = true` since `ReadPath`
/// never confers write access.
pub fn normalize_policy(policy: &SandboxPolicy) -> Result<SandboxPolicy> {
    policy.validate()?;
    let mut grants = Vec::with_capacity(policy.grants.len());
    for g in &policy.grants {
        let read_only = if g.kind == CapabilityKind::ReadPath {
            true
        } else {
            g.read_only
        };
        let norm = OwnedCapabilityGrant::new(g.kind, g.scope.clone(), read_only)?;
        grants.push(norm);
    }
    grants.sort_by(|a, b| {
        a.kind
            .cmp(&b.kind)
            .then_with(|| a.scope.cmp(&b.scope))
            .then_with(|| a.read_only.cmp(&b.read_only))
    });
    grants.dedup();
    Ok(SandboxPolicy { grants })
}

/// Validate both policies and check whether `child` is a strict subset of `parent`.
pub fn policy_is_subset(child: &SandboxPolicy, parent: &SandboxPolicy) -> Result<bool> {
    let norm_child = normalize_policy(child)?;
    let norm_parent = normalize_policy(parent)?;
    Ok(norm_child.is_subset_of(&norm_parent))
}

/// Find the first grant in `child` not authorized by `parent` (for audit reporting).
pub(crate) fn first_disallowed_grant<'a>(
    child: &'a SandboxPolicy,
    parent: &SandboxPolicy,
) -> Option<&'a OwnedCapabilityGrant> {
    child.grants.iter().find(|g| {
        let single = SandboxPolicy {
            grants: vec![(*g).clone()],
        };
        !single.is_subset_of(parent)
    })
}

/// Deny-by-default empty sandbox profile (zero grants, delegation disabled).
pub fn sandbox_empty_profile(app_id: AppId) -> ProfileSpec {
    ProfileSpec {
        app_id,
        ceiling: SandboxPolicy::new(),
        default_grants: SandboxPolicy::new(),
        allow_delegation: false,
        max_children: 0,
    }
}

/// Least-privilege read-only service profile: `ProcessSpawn(program)`, RO `/system`, and RO `read_paths`.
///
/// Rejects wildcard `"*"`, root `"/"`, or non-absolute `program` paths.
pub fn readonly_service_profile(
    app_id: AppId,
    program: &str,
    read_paths: &[&str],
) -> Result<ProfileSpec> {
    let prog_grant = validate_program_grant(program)?;
    let mut policy =
        SandboxPolicy::new()
            .with_grant(prog_grant)
            .with_grant(OwnedCapabilityGrant::new(
                CapabilityKind::ReadPath,
                "/system",
                true,
            )?);
    for &path in read_paths {
        policy = policy.with_grant(OwnedCapabilityGrant::new(
            CapabilityKind::ReadPath,
            path,
            true,
        )?);
    }
    let norm = normalize_policy(&policy)?;
    ProfileSpec::new(app_id, norm.clone(), norm, false, 0)
}

/// Least-privilege application profile granting ONLY `ProcessSpawn(program)`, RO `/system`,
/// and RW `/data/home/<app_id>` by default.
///
/// Never grants `/data/state`, `~/.ssh`, or network unless explicitly supplied in `extra_ceiling`.
/// Rejects wildcard `"*"`, root `"/"`, or non-absolute `program` paths.
pub fn app_data_profile(
    app_id: AppId,
    program: &str,
    extra_ceiling: Option<SandboxPolicy>,
) -> Result<ProfileSpec> {
    let prog_grant = validate_program_grant(program)?;
    let app_home = format!("/data/home/{}", app_id.as_str());
    let defaults = normalize_policy(
        &SandboxPolicy::new()
            .with_grant(prog_grant)
            .with_grant(OwnedCapabilityGrant::new(
                CapabilityKind::ReadPath,
                "/system",
                true,
            )?)
            .with_grant(OwnedCapabilityGrant::new(
                CapabilityKind::WritePath,
                app_home,
                false,
            )?),
    )?;
    let mut ceiling = defaults.clone();
    if let Some(extra) = extra_ceiling {
        let extra = normalize_policy(&extra)?;
        ceiling.grants.extend(extra.grants);
        ceiling = normalize_policy(&ceiling)?;
    }
    ProfileSpec::new(app_id, ceiling, defaults, true, 4)
}

/// Validate that a program path is an absolute, non-root, non-wildcard path.
pub(crate) fn validate_program_grant(program: &str) -> Result<OwnedCapabilityGrant> {
    if !program.starts_with('/') {
        return Err(Error::InvalidInput);
    }
    let grant = OwnedCapabilityGrant::new(CapabilityKind::ProcessSpawn, program, false)?;
    if grant.scope == "/" || grant.scope == "*" {
        return Err(Error::InvalidInput);
    }
    Ok(grant)
}

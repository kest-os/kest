//! Least-privilege `kest-cap` profile construction for sandboxed apps and `kest dev`.

use kest_cap::{AppId, ProfileSpec};
use kest_pal::{OwnedCapabilityGrant, SandboxPolicy};
use kest_proto::{CapabilityKind, Error, Result};
use kest_store::Digest;

use crate::manifest::{AppKind, AppManifest};

/// Base non-zero UID/GID range allocated for sandboxed desktop applications.
pub const DEFAULT_APP_UID_BASE: u32 = 10_000;

/// Compute the isolated writable profile directory for `app_id` under `data_root`.
pub fn app_profile_dir(data_root: &str, kind: AppKind, app_id: &str) -> String {
    let base = data_root.trim_end_matches('/');
    match kind {
        AppKind::Desktop => format!("{base}/home/.apps/{app_id}"),
        AppKind::DevWorkspace => format!("{base}/home/.dev/{app_id}"),
    }
}

/// Build a least-privilege [`ProfileSpec`] for `manifest` rooted under `data_root`.
///
/// Desktop apps receive:
/// - `ProcessSpawn` + `ReadPath` on their verified `/data/store/sha256/<hex>` blobs
/// - `WritePath` strictly on their isolated `/data/home/.apps/<id>` profile
/// - Optional Wayland/GPU/Audio/Network grants as declared
/// - Never `/`, `/data/home`, or `/data/home/.ssh`
pub fn build_app_profile(manifest: &AppManifest, data_root: &str) -> Result<ProfileSpec> {
    manifest.validate()?;
    let base = data_root.trim_end_matches('/');
    if base.is_empty() || !base.starts_with('/') {
        return Err(Error::InvalidInput);
    }

    let mut policy = SandboxPolicy::new();

    // Isolated per-app writable profile directory (and read access to it).
    let profile_dir = app_profile_dir(base, manifest.kind, &manifest.id);
    policy = policy.with_grant(OwnedCapabilityGrant::new(
        CapabilityKind::WritePath,
        &profile_dir,
        false,
    )?);

    // Content-addressed read-only layers in /data/store/sha256/<hex>.
    for layer in &manifest.layers {
        let blob_path = format!("{base}/store/sha256/{}", Digest(layer.sha256).to_hex());
        if layer.executable {
            policy = policy.with_grant(OwnedCapabilityGrant::new(
                CapabilityKind::ProcessSpawn,
                &blob_path,
                true,
            )?);
        }
        policy = policy.with_grant(OwnedCapabilityGrant::new(
            CapabilityKind::ReadPath,
            &blob_path,
            true,
        )?);
    }

    // Explicit user-selected extra paths.
    for path in &manifest.permissions.extra_read_paths {
        policy = policy.with_grant(OwnedCapabilityGrant::new(
            CapabilityKind::ReadPath,
            path,
            true,
        )?);
    }
    for path in &manifest.permissions.extra_write_paths {
        policy = policy.with_grant(OwnedCapabilityGrant::new(
            CapabilityKind::WritePath,
            path,
            false,
        )?);
    }

    // Hardware & desktop capabilities.
    if manifest.permissions.wayland {
        policy = policy.with_grant(OwnedCapabilityGrant::new(
            CapabilityKind::Display,
            "wayland",
            false,
        )?);
    }
    if manifest.permissions.gpu {
        policy = policy
            .with_grant(OwnedCapabilityGrant::new(
                CapabilityKind::Display,
                "gpu",
                false,
            )?)
            .with_grant(OwnedCapabilityGrant::new(
                CapabilityKind::ReadPath,
                "/dev/dri/renderD128",
                true,
            )?);
    }
    if manifest.permissions.audio {
        policy = policy.with_grant(OwnedCapabilityGrant::new(
            CapabilityKind::Audio,
            "default",
            false,
        )?);
    }
    // kest-cap enforces all-or-nothing network grants (NetClient "*" + NetBind "*").
    if manifest.permissions.network {
        policy = policy
            .with_grant(OwnedCapabilityGrant::new(
                CapabilityKind::NetClient,
                "*",
                false,
            )?)
            .with_grant(OwnedCapabilityGrant::new(
                CapabilityKind::NetBind,
                "*",
                false,
            )?);
    }

    let (allow_delegation, max_children) = match manifest.kind {
        AppKind::Desktop => (false, 8),
        AppKind::DevWorkspace => (true, 16),
    };
    let app_id = AppId::new(&manifest.id)?;
    ProfileSpec::new(
        app_id,
        policy.clone(),
        policy,
        allow_delegation,
        max_children,
    )
}

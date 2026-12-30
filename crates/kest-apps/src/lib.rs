#![forbid(unsafe_code)]

//! Kest content-addressed sandboxed application & developer workspace manager.

pub mod manager;
pub mod manifest;
pub mod sandbox;

pub use manager::{AppBundleFile, AppManager, InstalledApp, LaunchResult};
pub use manifest::{
    AppInstallSpec, AppKind, AppManifest, AppPermissions, INDEX_MAGIC, LayerEntry, MANIFEST_MAGIC,
    decode_manifest, encode_manifest, validate_app_id, validate_version,
};
pub use sandbox::{DEFAULT_APP_UID_BASE, app_profile_dir, build_app_profile};

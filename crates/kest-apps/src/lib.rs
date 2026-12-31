#![forbid(unsafe_code)]

//! Kest content-addressed sandboxed application & developer workspace manager.

pub mod manager;
pub mod manifest;
pub mod pgp;
pub mod repo;
pub mod sandbox;

pub use manager::{AppBundleFile, AppManager, InstalledApp, LaunchResult};
pub use manifest::{
    AppInstallSpec, AppKind, AppManifest, AppPermissions, INDEX_MAGIC, LayerEntry, MANIFEST_MAGIC,
    decode_manifest, encode_manifest, validate_app_id, validate_version,
};
pub use pgp::{
    HashAlgo, Keyring, PublicKey, PublicKeyMaterial, Sha512, SignatureMaterial, SignaturePacket,
    VerifiedSignature, parse_signature_packet, verify_ed25519, verify_rsa_pkcs1v15,
};
pub use repo::{
    DEFAULT_INDEX_MAX_AGE_S, MAX_DB_TAR_BYTES, MemoryTransport, REPO_CACHE_MAGIC, RepoCache,
    RepoIndex, RepoPackage, RepoSource, RepoTransport, RepoVerifyPolicy, build_ustar_archive,
    decode_base64, decode_repo_index, encode_repo_index, parse_arch_db_tar, parse_arch_desc,
    parse_sha256_hex, search_packages, verify_repo_db,
};
pub use sandbox::{DEFAULT_APP_UID_BASE, app_profile_dir, build_app_profile};

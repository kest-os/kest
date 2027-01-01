//! Immutable A/B base OS image manager, automatic rollback, and `/data` durability.
//!
//! All storage, mount, and time operations cross `kest-pal` traits (`Storage`, `Clock`)
//! with zero `unsafe` code and zero third-party dependencies.

#![forbid(unsafe_code)]

pub mod ab;
pub mod data;
pub mod sha256;

pub use ab::{
    AB_FLAGS, AB_MAGIC, AB_RECORD_LEN, AB_VERSION, AbState, AbStore, BootDecision,
    GENERATION_HEADROOM, MAX_TRIAL_TRIES, Slot, SlotMeta, SlotStatus, decode_ab_state,
    encode_ab_state, mount_system_ro, slot_image_path,
};
pub use data::{DEFAULT_DATA_ROOT, DataStore, GcReport, MAX_FLUSH_INTERVAL_NS};
pub use sha256::{
    Digest, MAX_SHA256_BYTES, SHA256_HEX_LEN, SHA256_LEN, Sha256, sha256, sha256_digest,
};

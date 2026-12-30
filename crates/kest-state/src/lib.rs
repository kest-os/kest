//! Transactional system state store with atomic A/B durability and live IPC subscriptions.
//!
//! All storage, clock, and IPC interactions cross `kest-pal` traits (`Storage`, `Clock`, `Ipc`),
//! enabling deterministic simulation testing (`SimPal`) and real host/OS operation (`LinuxPal`).

#![forbid(unsafe_code)]

pub mod codec;
pub mod store;
pub mod sub;
pub mod types;

pub use codec::{
    DecodedSnapshot, MAX_SNAPSHOT_BYTES, MAX_SNAPSHOT_ENTRIES, SNAPSHOT_FLAGS, SNAPSHOT_HEADER_LEN,
    SNAPSHOT_MAGIC, SNAPSHOT_TRAILER_LEN, SNAPSHOT_VERSION, decode_snapshot, encode_snapshot,
};
pub use store::{StateStore, Transaction};
pub use sub::{
    BATCH_HEADER_LEN, BATCH_MAGIC, BATCH_VERSION, NotifyReport, STATE_UPDATE_EVENT_FLAGS,
    StateChangeBatch, SubscriptionHub, SubscriptionId, decode_change_batch,
    decode_change_batch_frame, encode_change_batch, encode_change_batch_frame,
};
pub use types::{
    OwnedStateKey, OwnedStateValue, StateChange, StateSnapshot, from_wire_entry, to_wire_entry,
    validate_prefix,
};

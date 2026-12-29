//! Shared `#![no_std]` wire errors, IPC framing codec, and state/capability schema for Kest.

#![no_std]
#![forbid(unsafe_code)]

pub mod error;
pub mod frame;
pub mod state;

pub use error::{Error, ErrorCode, Result};
pub use frame::{
    FRAME_HEADER_LEN, FRAME_MAGIC, FrameHeader, FrameKind, MAX_PAYLOAD_LEN, PROTO_VERSION, crc32,
    decode_frame, decode_frame_exact, encode_frame, frame_checksum,
};
pub use state::{
    CapabilityGrant, CapabilityKind, MAX_BYTES_VALUE_LEN, MAX_KEY_LEN, MAX_SCOPE_LEN,
    MAX_STR_VALUE_LEN, Revision, ServiceId, ServiceState, StateEntry, StateKey, StateValue,
};

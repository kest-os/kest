//! Minimal spec-generated Wayland server, wire codec, and desktop protocol state machine.
//!
//! Enforces `#![deny(unsafe_code)]` crate-wide with audited `unsafe` strictly isolated
//! to [`shm`] and [`ffi`] (allowlisted in `tools/kest/budgets.toml`).

#![deny(unsafe_code)]

#[allow(unsafe_code)]
pub mod ffi;
pub mod protocol;
pub mod seat;
pub mod server;
#[allow(unsafe_code)]
pub mod shm;
pub mod socket;
pub mod surface;
pub mod wire;

pub use seat::{
    ButtonState, ClientId, ClipboardSelection, DataOfferState, KeyState, ModifiersState,
    PointerAxis, SeatFocus, TextInputState,
};
pub use server::{
    CLIENT_ID_MAX, CLIENT_ID_MIN, MAX_OBJECTS_PER_CLIENT, ObjectKind, SERVER_ID_MIN, ServerEvent,
    WaylandServer,
};
pub use shm::{
    MAX_BUFFER_DIM, MAX_SHM_POOL_BYTES, SharedShmPool, ShmBacking, ShmBufferSpec, ShmFormat,
    ShmPool, SimShmPool,
};
pub use socket::{
    MAX_FRAMES_PER_POLL, MAX_OUTGOING_BYTES, MAX_OUTGOING_FDS, WaylandClientConn,
    WaylandSocketServer,
};
pub use surface::{
    BufferBacking, BufferUid, CommittedBuffer, ConstraintKind, DamageTracker, DecorationMode,
    DmabufBufferSpec, DmabufPlane, MAX_REGION_RECTS, PointerConstraintState, Rect, Region,
    SurfaceBuffer, SurfaceCommittedState, SurfacePendingState, SurfaceRole, SurfaceState,
    XdgPopupState, XdgPositionerState, XdgSurfaceState, XdgToplevelState,
};
pub use wire::{
    EncodedMsg, MAX_ENCODER_BYTES, MAX_ENCODER_FDS, MAX_WIRE_ARRAY_LEN, MAX_WIRE_FDS,
    MAX_WIRE_MSG_BYTES, MAX_WIRE_STRING_LEN, MsgWriter, WIRE_HEADER_LEN, WireDecoder, WireEncoder,
    WireFd, WireHeader, WlFixed, peek_frame_len,
};

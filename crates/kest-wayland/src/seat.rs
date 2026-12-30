//! Wayland seat focus, input event types, clipboard selection, and text-input state.

use crate::surface::Rect;
use crate::wire::WlFixed;

/// Unique identifier for a connected Wayland client.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClientId(pub u32);

/// Wayland keyboard key state (`wl_keyboard.key_state`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyState {
    Released = 0,
    Pressed = 1,
}

/// Wayland pointer button state (`wl_pointer.button_state`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ButtonState {
    Released = 0,
    Pressed = 1,
}

/// Wayland pointer scroll axis (`wl_pointer.axis`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PointerAxis {
    Vertical = 0,
    Horizontal = 1,
}

/// Keyboard modifier bitmasks sent via `wl_keyboard.modifiers`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ModifiersState {
    pub depressed: u32,
    pub latched: u32,
    pub locked: u32,
    pub group: u32,
}

/// Active seat keyboard and pointer focus state across connected clients.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeatFocus {
    pub keyboard_focus: Option<(ClientId, u32)>,
    pub pointer_focus: Option<(ClientId, u32)>,
    pub pointer_pos: (WlFixed, WlFixed),
    pub pressed_keys: Vec<u32>,
    pub modifiers: ModifiersState,
}

/// Active Wayland clipboard selection owned by a client's `wl_data_source`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClipboardSelection {
    pub generation: u64,
    pub source_client: ClientId,
    pub source_id: u32,
    pub mime_types: Vec<String>,
    pub serial: u32,
}

/// Server-created `wl_data_offer` bound to a specific selection generation and source.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataOfferState {
    pub selection_gen: u64,
    pub source_client: ClientId,
    pub source_id: u32,
    pub mime_types: Vec<String>,
    pub valid: bool,
}

/// Double-buffered `zwp_text_input_v3` state (pending promoted on `commit`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TextInputInner {
    pub enabled: bool,
    pub surrounding_text: String,
    pub cursor: i32,
    pub anchor: i32,
    pub change_cause: u32,
    pub content_hint: u32,
    pub content_purpose: u32,
    pub cursor_rect: Rect,
}

/// Per-object `zwp_text_input_v3` state machine.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TextInputState {
    pub focused_surface: Option<u32>,
    pub pending: TextInputInner,
    pub committed: TextInputInner,
    pub commit_serial: u32,
}

impl TextInputState {
    pub fn reset_pending(&mut self) {
        self.pending = TextInputInner::default();
    }

    pub fn commit(&mut self) {
        self.committed = self.pending.clone();
        self.commit_serial = self.commit_serial.saturating_add(1);
    }
}

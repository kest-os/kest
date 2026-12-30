//! Integrated Kest OS Phase 2 desktop session library.
//!
//! Connects `kest-state`, `kest-cap`, `kest-gfx`, `kest-wayland`, `kest-compositor`,
//! `kest-shell`, and `kest-term` into a deterministic, zero-restart desktop session
//! runnable identically on Tier 1 `SimPal` and Tier 2 static-musl Linux/KVM.

#![forbid(unsafe_code)]

pub mod protocol;
pub mod session;

pub use protocol::{
    BTN_LEFT, BTN_MIDDLE, BTN_RIGHT, CommandOutcome, DESKTOP_READY_PREFIX, DSP_SAMPLE_RATE,
    DesktopMounts, EV_KEY, EV_REL, EvdevEvent, EvdevInput, EvdevReader, INIT_READY_BANNER,
    INPUT_EVENT_BYTES, KEY_POWER, MAX_LINE_BYTES, REL_X, REL_Y, ReadFrame, backend_kind_str,
    clean_shutdown, handle_serial_command, handle_serial_command_interactive, parse_input_event,
    read_bounded_line, setup_mounts, synthesize_sine_u8, write_dsp_tone,
};
pub use session::{
    DesktopSession, INSPECTOR_BANNER, KEY_BRIGHTNESSDOWN, KEY_BRIGHTNESSUP, KEY_F1, KEY_F2,
    KEY_MUTE, KEY_SLEEP, KEY_VOLUMEDOWN, KEY_VOLUMEUP, PRIMARY_BANNER, SceneKind,
    deterministic_status, theme_label,
};

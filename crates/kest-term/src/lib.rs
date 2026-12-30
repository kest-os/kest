//! Kest native VT100/ANSI terminal emulator, live-themed `kest-gfx` renderer,
//! deterministic `SimPty`, and audited Linux PTY backend.

#![deny(unsafe_code)]

pub mod grid;
pub mod input;
pub mod parser;
#[allow(unsafe_code)]
pub mod pty;
pub mod render;
pub mod terminal;
pub mod theme;

pub use grid::{
    Cell, CellFlags, CellStyle, DEFAULT_MAX_SCROLLBACK, Grid, MAX_COLS, MAX_ROWS, MIN_COLS,
    MIN_ROWS, TermColor, clamp_dimensions,
};
pub use input::{KeyMods, TermKey, encode_key, encode_paste};
pub use parser::{
    CsiParam, CsiParams, MAX_CSI_PARAMS, MAX_CSI_SUBPARAMS, MAX_OSC_BYTES, VtAction, VtParser,
};
pub use pty::{
    LinuxPty, PtyBackend, SimPty, SlaveFd, TIOCGPTN, TIOCGWINSZ, TIOCSCTTY, TIOCSPTLCK, TIOCSWINSZ,
    Winsize, decode_wait_status,
};
pub use render::{grid_size_for_bounds, render_terminal};
pub use terminal::{Cursor, CursorStyle, MAX_RESPONSE_BYTES, Terminal};
pub use theme::{MIN_CONTRAST_RATIO, TermTheme, dim_color, resolve_color, resolve_xterm_256};

//! Deterministic tiling and floating Wayland compositor for Kest OS.
//!
//! Enforces `#![forbid(unsafe_code)]`, zero third-party dependencies, and strict
//! `kest_pal::Clock` time sourcing so every layout, animation, input, Wayland bridge,
//! screenshot, and live-config path is 100% deterministic under Tier 1 `SimPal`.

#![forbid(unsafe_code)]

pub mod anim;
pub mod clipboard;
pub mod compositor;
pub mod config;
pub mod layout;
pub mod output;
pub mod render;
pub mod screenshot;

pub use anim::{FP_ONE, OpacityAnim, RectAnim, SlideAnim, ease_out_cubic_fp};
pub use clipboard::{
    ClipboardEntry, ClipboardEntryId, ClipboardHistory, MAX_CLIPBOARD_HISTORY, MAX_ENTRY_BYTES,
    PendingClipboardSelection,
};
pub use compositor::{
    Compositor, CompositorAction, InteractiveGrab, KeyEvent, KeyMods, PointerButton, PointerEvent,
    WaylandSyncReport,
};
pub use config::{ChromePalette, CompositorConfig, ThemeMode};
pub use layout::{
    Direction, LayoutMode, LayoutParams, MAX_MASTER_RATIO_PERMILLE, MIN_MASTER_RATIO_PERMILLE,
    ResizeEdges, WaylandBinding, WindowId, WindowMode, WindowState, WorkspaceId,
    clamp_floating_rect, resize_floating_rect, solve_tiled_layout,
};
pub use output::{
    Insets, MAX_REFRESH_HZ, MAX_SCALE_120, MIN_REFRESH_HZ, MIN_SCALE_120, OutputId, OutputState,
    SCALE_100, SCALE_125, SCALE_150, SCALE_200,
};
pub use render::{
    build_output_draw_list, content_rect_for_rect, content_rect_for_window, render_output_frame,
};
pub use screenshot::{
    CapturedImage, PNG_SIGNATURE, ScreenshotRegion, capture_framebuffer_region, decode_png_rgb24,
    encode_png_rgb24,
};

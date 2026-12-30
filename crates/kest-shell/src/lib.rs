//! Native desktop shell UI for Kest OS.
//!
//! Provides WCAG 2.1 contrast-verified Light and Dark themes, HiDPI/multi-monitor top status bar,
//! scrollable fuzzy app launcher, bounded notification center, live `kest-state` quick settings
//! panel, keybinding guide, lock screen with redacted credentials and clock-driven backoff, and
//! fail-closed `kest-cap` permission prompts.
//!
//! Enforces `#![forbid(unsafe_code)]`, zero third-party dependencies, and strict
//! `kest_pal::Clock` time sourcing for 100% deterministic Tier 1 simulation.

#![forbid(unsafe_code)]

pub mod bar;
pub mod hit;
pub mod launcher;
pub mod notifications;
pub mod overlays;
pub mod quick_settings;
pub mod shell;
pub mod theme;

pub use bar::{
    BAR_HEIGHT, BarRenderState, SystemStatus, format_monotonic_clock, render_status_bar,
};
pub use hit::{
    HitEntry, HitMap, HitTarget, OutputViewport, is_typable_char, keycode_to_char, keycodes,
};
pub use launcher::{
    AppEntry, AppLauncher, LauncherAction, MAX_QUERY_LEN, MAX_VISIBLE_RESULTS, default_app_catalog,
    fuzzy_score,
};
pub use notifications::{
    DEFAULT_TOAST_TTL_NS, MAX_NOTIFICATIONS, MAX_VISIBLE_TOASTS, Notification, NotificationCenter,
    NotificationId, Urgency,
};
pub use overlays::{
    DEFAULT_SHORTCUTS, KeybindingGuide, LOCKOUT_DURATION_NS, LockAttemptResult, LockScreen,
    MAX_FAILED_ATTEMPTS, MAX_PENDING_PROMPTS, MAX_PIN_LEN, PermissionDecision, PermissionPromptId,
    PermissionPromptQueue, PermissionRequest, PermissionResolution, ShortcutEntry,
    format_capability,
};
pub use quick_settings::{
    OUTER_GAP_MAX, OUTER_GAP_MIN, OUTER_GAP_STEP, QuickSettingControl, QuickSettingsPanel,
    QuickSettingsSnapshot, SCALE_PRESETS,
};
pub use shell::{DesktopShell, ShellAction};
pub use theme::{ContrastViolation, MIN_TEXT_CONTRAST, MIN_UI_CONTRAST, ThemePalette};

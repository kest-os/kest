# `kest-shell` Contract

## 1. Responsibility
Implements Kest's native desktop shell UI above `kest-gfx` and `kest-compositor`: WCAG 2.1 contrast-verified Light/Dark themes, HiDPI/multi-monitor top status bar, scrollable fuzzy app launcher, bounded notification center, live `kest-state` quick settings panel, keybinding guide, lock screen with redacted credentials and clock-driven backoff, and fail-closed `kest-cap` permission prompts.

## 2. Public Interface & Invariants
- Public API:
  - Theme (`theme.rs`): `ThemePalette` (`dark()`, `light()`, `for_mode()`, `to_chrome_palette()`, `validate_wcag()`), `ContrastViolation`, `MIN_TEXT_CONTRAST` (`4.5`), `MIN_UI_CONTRAST` (`3.0`)
  - Hit-testing & geometry (`hit.rs`): `OutputViewport`, `HitTarget`, `HitEntry`, `HitMap`, `keycodes`, `keycode_to_char()`, `is_typable_char()`
  - Status bar (`bar.rs`): `BAR_HEIGHT` (`32` logical px), `SystemStatus`, `BarRenderState`, `format_monotonic_clock()`, `render_status_bar()`
  - App launcher (`launcher.rs`): `MAX_QUERY_LEN` (`64`), `MAX_VISIBLE_RESULTS`, `AppEntry`, `LauncherAction`, `AppLauncher`, `default_app_catalog()`, `fuzzy_score()`
  - Notifications (`notifications.rs`): `MAX_NOTIFICATIONS` (`32`), `MAX_VISIBLE_TOASTS` (`4`), `DEFAULT_TOAST_TTL_NS`, `NotificationId`, `Urgency`, `Notification`, `NotificationCenter`
  - Quick settings (`quick_settings.rs`): `SCALE_PRESETS`, `OUTER_GAP_MIN`, `OUTER_GAP_MAX`, `OUTER_GAP_STEP`, `QuickSettingControl`, `QuickSettingsSnapshot`, `QuickSettingsPanel`
  - Overlays (`overlays.rs`): `ShortcutEntry`, `DEFAULT_SHORTCUTS`, `KeybindingGuide`, `MAX_PIN_LEN` (`64`), `MAX_FAILED_ATTEMPTS` (`5`), `LOCKOUT_DURATION_NS` (`30s`), `LockAttemptResult`, `LockScreen` (redacted `Debug`, best-effort fixed-length comparison in safe Rust), `MAX_PENDING_PROMPTS` (`16`), `PermissionPromptId`, `PermissionDecision`, `PermissionRequest`, `PermissionResolution`, `PermissionPromptQueue`, `format_capability()`
  - Shell coordinator (`shell.rs`): `ShellAction`, `DesktopShell` (`set_custom_palette()`, `sync_compositor_insets()`, `apply_state_store()`, `apply_state_changes()`, `apply_state_changes_to_compositor()`, `apply_quick_setting()`, `tick()`, `handle_key()`, `handle_pointer()`, `handle_pointer_click()`, `hit_map_for()`, `hit_maps()`, `render_wallpaper()`, `render_shell_overlays()`, `render_desktop_frame()`, `rasterize_desktop_frame()`)
- Invariant 1 (Pure safe Rust & PAL purity): `#![forbid(unsafe_code)]`; zero third-party crates; zero `/proc`, `/sys`, `libc`/`rustix`/`nix`, or `std::time::Instant`/`SystemTime` — all time originates from `kest_pal::Clock::now_monotonic_ns()`.
- Invariant 2 (Automated WCAG 2.1 contrast): Built-in `ThemePalette::dark()`, `ThemePalette::light()`, and any palette accepted by `set_custom_palette()` pass `validate_wcag()` with `>= 4.5:1` on all rendered text pairs and `>= 3.0:1` on UI control pairs.
- Invariant 3 (Coordinate alignment, modal precedence & transactional rendering): Shell widgets lay out in output-local logical pixels matching `Insets::top(BAR_HEIGHT)`, scale to physical pixels on draw, store per-output `HitMap` rects in global logical coordinates, preserve pointer button ownership across press/move/release, invalidate stale hit maps on state change, and stage overlay draw commands transactionally before committing to caller's `DrawList`.
- Invariant 4 (Credential hygiene & fail-closed security): While locked, background hits/keys never fire; `LockScreen` accepts only typable PIN characters, redacts secrets in `Debug`, uses best-effort fixed-length comparison in safe Rust + clock-driven lockout; `PermissionPromptQueue` returns `PermissionDecision::Deny` on `Escape`/dismissal and `Err(Error::WouldBlock)` on queue-full admission (callers must fail-closed and deny); failed `StateStore::commit` reconciles store, shell, and compositor before returning the error.

## 3. Allowed Dependencies & PAL Traits Used
- Internal crates: `kest-proto`, `kest-pal`, `kest-state`, `kest-cap`, `kest-gfx`, `kest-compositor`
- Third-party crates: none (`0` direct, `0` transitive)
- PAL traits: `Clock` (monotonic timestamps for clock display, toast expiry, lock backoff), `Storage` (transactional `StateStore` commits/reloads)

## 4. Explicit Non-Goals
- Window layout, Wayland wire protocol, or pixel rasterization (owned by `kest-compositor`, `kest-wayland`, `kest-gfx`).
- Process supervision, hardware constant-time crypto primitives, or kernel sandboxing enforcement (owned by `kest-init`, `kest-cap`, `kest-pal`).

## 5. LOC Budget
LOC budget: 4500

# `kest-compositor` Contract

## 1. Responsibility
Implements Kest's deterministic tiling and floating Wayland compositor: multi-monitor fractional HiDPI output management, integer BSP/MasterStack/Monocle window layout, 60–240Hz clock-driven animation engine, bounded clipboard history, lossless RGB24/PNG screenshot capture, live `kest-state` next-frame configuration, authenticated input/pointer routing, Wayland protocol bridging, and damaged-region scene rendering.

## 2. Public Interface & Invariants
- Public API:
  - Multi-monitor & HiDPI (`output`): `OutputId`, `Insets`, `OutputState`, `SCALE_100` (`120`), `SCALE_125` (`150`), `SCALE_150` (`180`), `SCALE_200` (`240`), `MIN_REFRESH_HZ` (`60`), `MAX_REFRESH_HZ` (`240`), `logical_size()`, `work_area()`, `logical_to_physical()`, `logical_to_physical_unclipped()`, `physical_to_logical()`
  - Layout & window model (`layout`): `WindowId`, `WorkspaceId` (`1..=9`), `LayoutMode` (`Bsp`, `MasterStack`, `Monocle`), `WindowMode` (`Tiled`, `Floating(Rect)`, `Fullscreen`), `WaylandBinding`, `Direction`, `ResizeEdges`, `LayoutParams`, `WindowState` (including `parked` preservation across monitor unplug), `solve_tiled_layout()`, `clamp_floating_rect()`, `resize_floating_rect()`
  - Animation engine (`anim`): `FP_ONE`, `ease_out_cubic_fp()`, `RectAnim`, `OpacityAnim`, `SlideAnim`
  - Clipboard history (`clipboard`): `MAX_CLIPBOARD_HISTORY` (`32`), `MAX_ENTRY_BYTES` (`64 KiB`), `ClipboardEntryId`, `ClipboardEntry` (redacted `Debug`), `PendingClipboardSelection`, `ClipboardHistory` (`record_wayland_selection`, `attach_wayland_payload`)
  - Lossless screenshots (`screenshot`): `ScreenshotRegion`, `CapturedImage`, `capture_framebuffer_region()`, `encode_png_rgb24()`, `decode_png_rgb24()`
  - Live configuration (`config`): `ThemeMode`, `ChromePalette`, `CompositorConfig` (`from_state_store()`, `apply_change()`)
  - Scene rendering (`render`): `build_output_draw_list()`, `content_rect_for_rect()`, `content_rect_for_window()`, `render_output_frame()`
  - Compositor core (`compositor`): `KeyMods`, `KeyEvent`, `PointerButton`, `PointerEvent`, `CompositorAction`, `InteractiveGrab`, `WaylandSyncReport`, `Compositor` (`sync_wayland()`, `flush_rendered_frame_callbacks()`, `request_pending_clipboard_transfer()`, `complete_clipboard_transfer()`, `tick()`, `apply_state_store()`, `apply_state_changes()`, `build_draw_list()`, `render_output()`, `capture_screenshot()`, `capture_screenshot_png()`)
- Invariant 1 (Pure safe Rust & PAL purity): `#![forbid(unsafe_code)]`; zero third-party dependencies, zero `/proc`, `/sys`, `libc`/`rustix`/`nix`, or `std::time::Instant` — all time originates strictly from `kest_pal::Clock::now_monotonic_ns()`.
- Invariant 2 (Tiled layout & damage soundness): Every active tiled window rect lies strictly inside `work_area()`, is pairwise disjoint across all modes, and `render_output()` damaged rendering yields `0` differing pixels vs `render_full()`.
- Invariant 3 (Animation determinism & Wayland protocol integrity): Fixed-point cubic ease-out transitions converge bit-identically at `elapsed >= duration_ns`; Wayland configures derive strictly from `target_rect` (skipping hidden monocle windows), `CloseFocused` sends `xdg_toplevel.close` without orphaning clients, frame callbacks fire only after rendering visible surfaces, and client drags require an authenticated held pointer button + matching serial.
- Invariant 4 (Live next-frame config & lossless PNG): `StateStore`/`StateChange` updates immediately re-solve layout/scale/theme and invalidate outputs for next-frame redraw without restart; `encode_png_rgb24()` produces RFC-compliant PNGs round-tripping pixel-for-pixel via `decode_png_rgb24()`.

## 3. Allowed Dependencies & PAL Traits Used
- Internal crates: `kest-proto`, `kest-pal`, `kest-state`, `kest-gfx`, `kest-wayland`
- Third-party crates: none (`0` direct, `0` transitive)
- PAL traits: `Clock` (strictly monotonic timestamps for animations, frame callbacks, and clipboard)

## 4. Explicit Non-Goals
- Hardware DRM/KMS scanout or pixel rasterization (owned by `kest-gfx`).
- Wayland wire framing or SHM/Unix socket I/O (owned by `kest-wayland`).
- Desktop status bar, launcher UI, notifications, `xdg_popup` placement/grabbing, and `xdg_toplevel` maximize state (owned by `kest-shell` / deferred).

## 5. LOC Budget
LOC budget: 4000

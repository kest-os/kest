//! Top desktop status bar (`BAR_HEIGHT = 32` logical px) with HiDPI scaling and responsive layout.

use kest_compositor::{Compositor, LayoutMode, OutputId, ThemeMode};
use kest_gfx::{DrawList, GLYPH_WIDTH, Rect};
use kest_pal::Clock;
use kest_proto::Result;

use crate::hit::{HitMap, HitTarget, OutputViewport, UiCanvas};
use crate::theme::ThemePalette;

/// Fixed logical height of the top status bar in pixels (matches `Insets::top(BAR_HEIGHT)`).
pub const BAR_HEIGHT: u32 = 32;

/// Snapshot of system telemetry rendered in the top status bar and lock screen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SystemStatus {
    /// Explicit clock label (when `None`, formatted deterministically from `Clock::now_monotonic_ns`).
    pub clock_label: Option<String>,
    /// Optional battery percentage (`0..=100`).
    pub battery_pct: Option<u8>,
    /// Whether external AC power is charging the battery.
    pub battery_charging: bool,
    /// Short active network label (e.g., `"WiFi"`, `"Eth"`, `"Offline"`).
    pub network_label: String,
    /// Master audio output volume percentage (`0..=100`).
    pub volume_pct: u8,
    /// Optional active scheduler badge (e.g., `"SCX"`, `"EEVDF"`).
    pub sched_label: Option<String>,
    /// Optional live guest RAM used in MiB.
    pub ram_used_mb: Option<u32>,
}

impl Default for SystemStatus {
    fn default() -> Self {
        Self {
            clock_label: None,
            battery_pct: Some(100),
            battery_charging: false,
            network_label: String::from("Net"),
            volume_pct: 75,
            sched_label: None,
            ram_used_mb: None,
        }
    }
}

impl SystemStatus {
    /// Resolve the displayed clock string from `clock_label` or monotonic nanoseconds.
    pub fn resolved_clock(&self, clock: &dyn Clock) -> String {
        match &self.clock_label {
            Some(label) if !label.is_empty() => label.clone(),
            _ => format_monotonic_clock(clock.now_monotonic_ns()),
        }
    }

    /// Format a compact system telemetry summary (`SCX`, `RAM`, `Net`, `Vol`, `Bat`).
    pub fn summary_chip(&self) -> String {
        let vol = self.volume_pct.min(100);
        let mut parts = Vec::with_capacity(5);
        if let Some(sched) = &self.sched_label
            && !sched.is_empty()
        {
            parts.push(sched.clone());
        }
        if let Some(ram_mb) = self.ram_used_mb {
            parts.push(format!("{ram_mb}M"));
        }
        if !self.network_label.is_empty() {
            parts.push(self.network_label.clone());
        }
        parts.push(format!("V:{vol}%"));
        if let Some(pct) = self.battery_pct {
            let clamped = pct.min(100);
            if self.battery_charging {
                parts.push(format!("B:{clamped}%+"));
            } else {
                parts.push(format!("B:{clamped}%"));
            }
        }
        parts.join(" ")
    }
}

/// Deterministic `HH:MM:SS` formatting derived strictly from `Clock::now_monotonic_ns()`.
pub fn format_monotonic_clock(now_ns: u64) -> String {
    let total_secs = now_ns / 1_000_000_000;
    let hours = (total_secs / 3_600) % 24;
    let minutes = (total_secs / 60) % 60;
    let seconds = total_secs % 60;
    format!("{hours:02}:{minutes:02}:{seconds:02}")
}

/// Shell and compositor state snapshot needed to paint the top status bar.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BarRenderState<'a> {
    pub active_workspace: u8,
    pub occupied_mask: u16,
    pub focused_title: Option<&'a str>,
    pub layout: LayoutMode,
    pub theme_mode: ThemeMode,
    pub unread_notifications: usize,
    pub dnd: bool,
    pub launcher_open: bool,
    pub quick_settings_open: bool,
    pub keybinding_guide_open: bool,
}

impl<'a> BarRenderState<'a> {
    /// Extract live workspace, focus, and layout state for `output_id` from `compositor`.
    #[allow(clippy::too_many_arguments)]
    pub fn from_compositor(
        compositor: &'a Compositor,
        output_id: OutputId,
        theme_mode: ThemeMode,
        unread_notifications: usize,
        dnd: bool,
        launcher_open: bool,
        quick_settings_open: bool,
        keybinding_guide_open: bool,
    ) -> Self {
        let active_ws = compositor
            .output(output_id)
            .map_or(1, |o| o.active_workspace.get());
        let active_ws_id = compositor
            .output(output_id)
            .map_or(kest_compositor::WorkspaceId::ONE, |o| o.active_workspace);
        let mut occupied_mask: u16 = 0;
        for w in compositor.windows().values() {
            if !w.parked && w.output == output_id {
                occupied_mask |= 1u16 << w.workspace.get();
            }
        }
        let focused_title = compositor
            .focused_window()
            .and_then(|wid| compositor.window(wid))
            .filter(|w| !w.parked && !w.title.is_empty())
            .map(|w| w.title.as_str());
        let layout = compositor.layout_mode_for(output_id, active_ws_id);
        Self {
            active_workspace: active_ws,
            occupied_mask,
            focused_title,
            layout,
            theme_mode,
            unread_notifications,
            dnd,
            launcher_open,
            quick_settings_open,
            keybinding_guide_open,
        }
    }
}

/// Emit the top status bar into `list` (1.0x unscaled convenience wrapper) and record hits.
pub fn render_status_bar(
    bounds: Rect,
    state: &BarRenderState<'_>,
    status: &SystemStatus,
    clock: &dyn Clock,
    palette: &ThemePalette,
    hits: &mut HitMap,
    list: &mut DrawList,
) -> Result<()> {
    let mut canvas = UiCanvas::new(OutputViewport::from_bounds(bounds), hits, list);
    render_status_bar_canvas(&mut canvas, state, status, clock, palette)
}

/// Emit the top status bar in output-local logical coordinates scaled via `canvas.vp`.
pub(crate) fn render_status_bar_canvas(
    canvas: &mut UiCanvas<'_>,
    state: &BarRenderState<'_>,
    status: &SystemStatus,
    clock: &dyn Clock,
    palette: &ThemePalette,
) -> Result<()> {
    let bounds = canvas.local_bounds();
    if bounds.width == 0 || bounds.height == 0 {
        return Ok(());
    }
    let bar_h = BAR_HEIGHT.min(bounds.height);
    let bar_rect = Rect::new(0, 0, bounds.width, bar_h);
    canvas.fill_rect(bar_rect, palette.bar_bg)?;
    if bar_h >= 2 {
        let hairline = Rect::new(0, (bar_h - 1) as i32, bar_rect.width, 1);
        canvas.fill_rect(hairline, palette.border)?;
    }

    let compact = bounds.width < 560;
    let pad = if compact { 4i32 } else { 8i32 };
    let gap = if compact { 3i32 } else { 6i32 };
    let pill_h = bar_h.saturating_sub(8).max(16);
    let pill_y = (bar_h.saturating_sub(pill_h) / 2) as i32;

    // --- Priority 1 (Right essentials): reserve space for Clock (optional), Lock, & Quick Settings ---
    // Laying out essential right controls BEFORE optional left/center elements guarantees Quick
    // Settings and Lock remain accessible even on 320px-wide displays.
    let mut right_edge = (bar_rect.width as i32).saturating_sub(pad);

    let clock_full = status.resolved_clock(clock);
    let clock_w = pill_width(&clock_full, 10);
    if !compact && right_edge - (clock_w as i32) > 220 {
        let r = Rect::new(right_edge - clock_w as i32, pill_y, clock_w, pill_h);
        canvas.rounded_rect(r, 4, palette.surface_bg, 1, palette.border)?;
        canvas.text_box(r, 2, &clock_full, palette.text_primary, true, 1)?;
        right_edge = r.x.saturating_sub(gap);
    }

    let lock_label = if compact { "L" } else { "Lock" };
    let lock_w = pill_width(lock_label, if compact { 10 } else { 12 });
    if right_edge - (lock_w as i32) > pad {
        let r = Rect::new(right_edge - lock_w as i32, pill_y, lock_w, pill_h);
        draw_pill(canvas, r, lock_label, false, true, false, palette)?;
        canvas.push_hit(r, HitTarget::LockButton);
        right_edge = r.x.saturating_sub(gap);
    }

    let qs_w = pill_width("QS", if compact { 10 } else { 12 });
    if right_edge - (qs_w as i32) > pad {
        let r = Rect::new(right_edge - qs_w as i32, pill_y, qs_w, pill_h);
        draw_pill(
            canvas,
            r,
            "QS",
            state.quick_settings_open,
            true,
            false,
            palette,
        )?;
        canvas.push_hit(r, HitTarget::QuickSettingsToggle);
        right_edge = r.x.saturating_sub(gap);
    }

    // --- Priority 2 (Left essentials): Launcher + Workspace pills 1..=9 ---
    let mut left_x = pad;
    let launcher_w = if compact { 20u32 } else { 28u32 };
    if left_x.saturating_add(launcher_w as i32) <= right_edge {
        let r = Rect::new(left_x, pill_y, launcher_w, pill_h);
        draw_pill(canvas, r, "▸", state.launcher_open, false, false, palette)?;
        canvas.push_hit(r, HitTarget::LauncherButton);
        left_x = left_x.saturating_add(launcher_w as i32 + gap);
    }

    let ws_w = if compact { 18u32 } else { 22u32 };
    let ws_gap = if compact { 2i32 } else { 4i32 };
    for ws in 1u8..=9u8 {
        if left_x.saturating_add(ws_w as i32) > right_edge {
            break;
        }
        let r = Rect::new(left_x, pill_y, ws_w, pill_h);
        let is_active = state.active_workspace == ws;
        let is_occupied = (state.occupied_mask & (1u16 << ws)) != 0;
        let label = [b'0' + ws];
        let label_str = core::str::from_utf8(&label).unwrap_or("?");
        draw_pill(
            canvas,
            r,
            label_str,
            is_active,
            is_occupied,
            is_occupied && !is_active,
            palette,
        )?;
        canvas.push_hit(r, HitTarget::WorkspacePill(ws));
        left_x = left_x.saturating_add(ws_w as i32 + ws_gap);
    }

    // --- Priority 3 (Secondary right & left controls when space permits) ---
    let layout_label = match state.layout {
        LayoutMode::Bsp => "BSP",
        LayoutMode::MasterStack => "M+S",
        LayoutMode::Monocle => "MON",
    };
    let layout_w = 38u32;
    if left_x.saturating_add(layout_w as i32 + 4) < right_edge {
        left_x = left_x.saturating_add(2);
        let r = Rect::new(left_x, pill_y, layout_w, pill_h);
        draw_pill(canvas, r, layout_label, false, true, false, palette)?;
        canvas.push_hit(r, HitTarget::LayoutBadge);
        left_x = left_x.saturating_add(layout_w as i32 + gap);
    }

    let notif_label = if state.dnd {
        String::from("DND")
    } else if state.unread_notifications > 0 {
        format!("N:{}", state.unread_notifications.min(99))
    } else {
        String::from("N:0")
    };
    let notif_w = pill_width(&notif_label, 12);
    if right_edge - (notif_w as i32) > left_x {
        let r = Rect::new(right_edge - notif_w as i32, pill_y, notif_w, pill_h);
        let active = state.unread_notifications > 0 && !state.dnd;
        draw_pill(canvas, r, &notif_label, active, true, false, palette)?;
        canvas.push_hit(r, HitTarget::NotificationBell);
        right_edge = r.x.saturating_sub(gap);
    }

    let theme_label = match state.theme_mode {
        ThemeMode::Dark => "Dark",
        ThemeMode::Light => "Light",
    };
    let theme_w = pill_width(theme_label, 12);
    if right_edge - (theme_w as i32) > left_x {
        let r = Rect::new(right_edge - theme_w as i32, pill_y, theme_w, pill_h);
        draw_pill(canvas, r, theme_label, false, true, false, palette)?;
        canvas.push_hit(r, HitTarget::ThemeToggle);
        right_edge = r.x.saturating_sub(gap);
    }

    let guide_w = pill_width("?", 12);
    if right_edge - (guide_w as i32) > left_x {
        let r = Rect::new(right_edge - guide_w as i32, pill_y, guide_w, pill_h);
        draw_pill(
            canvas,
            r,
            "?",
            state.keybinding_guide_open,
            false,
            false,
            palette,
        )?;
        canvas.push_hit(r, HitTarget::KeybindingGuideButton);
        right_edge = r.x.saturating_sub(gap + 2);
    }

    // --- Priority 4 (Optional telemetry chip & centered focused window title) ---
    let telemetry = status.summary_chip();
    let telemetry_w = pill_width(&telemetry, 10);
    if right_edge - (telemetry_w as i32) > left_x.saturating_add(160) {
        let r = Rect::new(right_edge - telemetry_w as i32, pill_y, telemetry_w, pill_h);
        canvas.text_box(r, 2, &telemetry, palette.text_secondary, true, 1)?;
        right_edge = r.x.saturating_sub(8);
    }

    let center_avail = right_edge.saturating_sub(left_x.saturating_add(8));
    if center_avail >= 32 {
        let title_rect = Rect::new(left_x.saturating_add(4), 0, center_avail as u32, bar_h);
        let raw_title = state.focused_title.unwrap_or("Kest Desktop");
        let color = if state.focused_title.is_some() {
            palette.text_primary
        } else {
            palette.text_secondary
        };
        canvas.text_box(title_rect, 2, raw_title, color, true, 1)?;
    }

    Ok(())
}

fn pill_width(text: &str, pad: u32) -> u32 {
    (text.chars().count() as u32)
        .saturating_mul(GLYPH_WIDTH)
        .saturating_add(pad)
}

fn draw_pill(
    canvas: &mut UiCanvas<'_>,
    rect: Rect,
    label: &str,
    active: bool,
    elevated: bool,
    occupied_indicator: bool,
    palette: &ThemePalette,
) -> Result<()> {
    let (fill, border, text_col) = if active {
        (palette.accent, palette.border_focus, palette.accent_text)
    } else if elevated {
        (
            palette.surface_elevated,
            palette.border,
            palette.text_primary,
        )
    } else {
        (palette.surface_bg, palette.border, palette.text_muted)
    };
    canvas.rounded_rect(rect, 4, fill, 1, border)?;
    canvas.text_box(rect, 1, label, text_col, true, 1)?;
    // High-contrast accent underline distinguishes occupied inactive workspaces clearly.
    if occupied_indicator && rect.width >= 8 && rect.height >= 6 {
        let bar_w = rect.width.saturating_sub(6);
        let indicator = Rect::new(
            rect.x.saturating_add(3),
            rect.y.saturating_add((rect.height - 3) as i32),
            bar_w,
            2,
        );
        canvas.fill_rect(indicator, palette.accent)?;
    }
    Ok(())
}

//! Quick Settings popover panel with direct transactional `kest-state` live commits.

use kest_compositor::{
    CompositorConfig, LayoutMode, SCALE_100, SCALE_125, SCALE_150, SCALE_200, ThemeMode,
};
use kest_gfx::{DrawList, Rect};
use kest_pal::{Clock, Storage};
use kest_proto::Result;
use kest_state::{OwnedStateKey, OwnedStateValue, StateChange, StateStore};

use crate::bar::BAR_HEIGHT;
use crate::hit::{HitMap, HitTarget, OutputViewport, UiCanvas};
use crate::theme::ThemePalette;

/// Supported HiDPI scale presets (`100%`, `125%`, `150%`, `200%`) in `scale_120` units.
pub const SCALE_PRESETS: [u32; 4] = [SCALE_100, SCALE_125, SCALE_150, SCALE_200];

/// Minimum configurable outer layout gap in pixels for quick-settings step buttons.
pub const OUTER_GAP_MIN: u16 = 0;

/// Maximum configurable outer layout gap in pixels (aligned with `CompositorConfig`).
pub const OUTER_GAP_MAX: u16 = 64;

/// Step increment for outer layout gap buttons.
pub const OUTER_GAP_STEP: u16 = 4;

/// Interactive control exposed inside [`QuickSettingsPanel`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum QuickSettingControl {
    SetTheme(ThemeMode),
    ToggleTheme,
    SetLayout(LayoutMode),
    SetScale(u32),
    OuterGapDec,
    OuterGapInc,
    ToggleReducedMotion,
    ToggleDnd,
}

/// Live settings values mirrored between `kest-state`, `DesktopShell`, and `Compositor`.
///
/// Shares parsing and clamping directly with [`CompositorConfig`] so bounds (such as `outer_gap`
/// `0..=64` and `u64`-clamped `scale_120` `60..=480`) and invalid-value fallback match across
/// full store hydration and incremental deltas.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuickSettingsSnapshot {
    pub theme: ThemeMode,
    pub layout: LayoutMode,
    pub scale_120: u32,
    pub outer_gap: u16,
    pub reduced_motion: bool,
    pub dnd: bool,
}

impl Default for QuickSettingsSnapshot {
    fn default() -> Self {
        Self::from_compositor_config(CompositorConfig::default(), false)
    }
}

impl QuickSettingsSnapshot {
    fn from_compositor_config(cfg: CompositorConfig, dnd: bool) -> Self {
        Self {
            theme: cfg.theme,
            layout: cfg.layout,
            scale_120: cfg.scale_120,
            outer_gap: cfg.outer_gap,
            reduced_motion: cfg.reduced_motion,
            dnd,
        }
    }

    fn to_compositor_config(self) -> CompositorConfig {
        CompositorConfig {
            theme: self.theme,
            layout: self.layout,
            scale_120: self.scale_120,
            outer_gap: self.outer_gap,
            reduced_motion: self.reduced_motion,
            ..CompositorConfig::default()
        }
    }

    /// Hydrate all quick-settings fields from `store` using [`CompositorConfig`] normalization.
    pub fn from_state_store(store: &StateStore) -> Self {
        let cfg = CompositorConfig::from_state_store(store);
        let dnd = parse_dnd_value(store.get("shell.dnd"));
        Self::from_compositor_config(cfg, dnd)
    }

    /// Apply a single committed [`StateChange`] with invalid-value handling matching full hydration.
    pub fn apply_change(&mut self, change: &StateChange) -> bool {
        let before = *self;
        match change.key.as_str() {
            "shell.dnd" => {
                self.dnd = parse_dnd_value(change.value.as_ref());
            }
            "theme.mode" => {
                self.theme = parse_theme_value(change.value.as_ref());
            }
            _ => {
                let normalized = normalize_compositor_delta(change);
                let mut cfg = self.to_compositor_config();
                if cfg.apply_change(&normalized) {
                    *self = Self::from_compositor_config(cfg, self.dnd);
                }
            }
        }
        *self != before
    }
}

/// Parse `theme.mode` identically for both hydration and delta updates (invalid -> `Dark`).
pub(crate) fn parse_theme_value(val: Option<&OwnedStateValue>) -> ThemeMode {
    match val {
        Some(OwnedStateValue::Text(raw)) => ThemeMode::parse(raw).unwrap_or(ThemeMode::Dark),
        _ => ThemeMode::Dark,
    }
}

/// Parse `shell.dnd` identically for both hydration and delta updates (invalid -> `false`).
pub(crate) fn parse_dnd_value(val: Option<&OwnedStateValue>) -> bool {
    matches!(val, Some(OwnedStateValue::Bool(true)))
}

/// Normalize a delta so invalid types/strings revert to `CompositorConfig::default()` identically
/// to [`CompositorConfig::from_state_store`].
pub(crate) fn normalize_compositor_delta(change: &StateChange) -> StateChange {
    let invalid = match (change.key.as_str(), change.value.as_ref()) {
        ("theme.mode", Some(OwnedStateValue::Text(s))) => ThemeMode::parse(s).is_none(),
        ("theme.mode", Some(_)) => true,
        ("compositor.layout", Some(OwnedStateValue::Text(s))) => LayoutMode::parse(s).is_none(),
        ("compositor.layout", Some(_)) => true,
        (
            "compositor.outer_gap"
            | "compositor.inner_gap"
            | "compositor.border_width"
            | "compositor.border_radius"
            | "compositor.titlebar_height"
            | "compositor.master_ratio_permille"
            | "compositor.scale_120"
            | "compositor.animation_ms",
            Some(OwnedStateValue::Uint(_) | OwnedStateValue::Int(_)),
        ) => false,
        (
            "compositor.outer_gap"
            | "compositor.inner_gap"
            | "compositor.border_width"
            | "compositor.border_radius"
            | "compositor.titlebar_height"
            | "compositor.master_ratio_permille"
            | "compositor.scale_120"
            | "compositor.animation_ms",
            Some(_),
        ) => true,
        (
            "compositor.reduced_motion" | "compositor.focus_follows_mouse",
            Some(OwnedStateValue::Bool(_)),
        ) => false,
        ("compositor.reduced_motion" | "compositor.focus_follows_mouse", Some(_)) => true,
        _ => false,
    };
    if invalid {
        StateChange {
            key: change.key.clone(),
            value: None,
        }
    } else {
        change.clone()
    }
}

/// Interactive Quick Settings dropdown panel backed by live `kest-state` writes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct QuickSettingsPanel {
    open: bool,
    state: QuickSettingsSnapshot,
}

impl QuickSettingsPanel {
    pub fn new() -> Self {
        Self::default()
    }

    pub const fn is_open(&self) -> bool {
        self.open
    }

    pub fn open(&mut self) {
        self.open = true;
    }

    pub fn close(&mut self) {
        self.open = false;
    }

    pub fn toggle(&mut self) {
        self.open = !self.open;
    }

    pub const fn state(&self) -> &QuickSettingsSnapshot {
        &self.state
    }

    pub fn sync_from_store(&mut self, store: &StateStore) -> bool {
        let next = QuickSettingsSnapshot::from_state_store(store);
        let changed = next != self.state;
        self.state = next;
        changed
    }

    pub fn apply_state_changes(&mut self, changes: &[StateChange]) -> bool {
        let mut changed = false;
        for ch in changes {
            changed |= self.state.apply_change(ch);
        }
        changed
    }

    pub(crate) fn set_theme_local(&mut self, mode: ThemeMode) {
        self.state.theme = mode;
    }

    /// Execute `control`, persist transactionally via [`StateStore::commit`], and return the
    /// committed [`StateChange`] list.
    ///
    /// On commit failure (e.g., pre- or post-rename I/O error), reconciles `self.state` with the
    /// readable `store` snapshot (reloading if `store.needs_reload()`) before returning `Err(err)`.
    pub fn apply_control<P: Storage + Clock>(
        &mut self,
        control: QuickSettingControl,
        store: &mut StateStore,
        pal: &mut P,
    ) -> Result<Vec<StateChange>> {
        let (key, val): (&'static str, OwnedStateValue) = match control {
            QuickSettingControl::SetTheme(mode) => (
                "theme.mode",
                OwnedStateValue::Text(mode.as_str().to_owned()),
            ),
            QuickSettingControl::ToggleTheme => {
                let next = self.state.theme.toggle();
                (
                    "theme.mode",
                    OwnedStateValue::Text(next.as_str().to_owned()),
                )
            }
            QuickSettingControl::SetLayout(layout) => (
                "compositor.layout",
                OwnedStateValue::Text(layout.as_str().to_owned()),
            ),
            QuickSettingControl::SetScale(scale_120) => {
                let clamped = nearest_scale_preset(scale_120);
                (
                    "compositor.scale_120",
                    OwnedStateValue::Uint(u64::from(clamped)),
                )
            }
            QuickSettingControl::OuterGapDec => {
                let next = self
                    .state
                    .outer_gap
                    .saturating_sub(OUTER_GAP_STEP)
                    .clamp(OUTER_GAP_MIN, OUTER_GAP_MAX);
                (
                    "compositor.outer_gap",
                    OwnedStateValue::Uint(u64::from(next)),
                )
            }
            QuickSettingControl::OuterGapInc => {
                let next = self
                    .state
                    .outer_gap
                    .saturating_add(OUTER_GAP_STEP)
                    .clamp(OUTER_GAP_MIN, OUTER_GAP_MAX);
                (
                    "compositor.outer_gap",
                    OwnedStateValue::Uint(u64::from(next)),
                )
            }
            QuickSettingControl::ToggleReducedMotion => (
                "compositor.reduced_motion",
                OwnedStateValue::Bool(!self.state.reduced_motion),
            ),
            QuickSettingControl::ToggleDnd => ("shell.dnd", OwnedStateValue::Bool(!self.state.dnd)),
        };

        let mut tx = store.begin();
        tx.set(key, val.clone())?;
        if let Err(err) = store.commit(pal, tx) {
            if store.needs_reload() {
                let _ = store.reload(pal);
            }
            let _ = self.sync_from_store(store);
            return Err(err);
        }

        let change = StateChange {
            key: OwnedStateKey::new(key)?,
            value: Some(val),
        };
        let _ = self.state.apply_change(&change);
        Ok(vec![change])
    }

    /// Render the Quick Settings popover card (1.0x unscaled convenience wrapper).
    pub fn render(
        &self,
        bounds: Rect,
        palette: &ThemePalette,
        hits: &mut HitMap,
        list: &mut DrawList,
    ) -> Result<()> {
        let mut canvas = UiCanvas::new(OutputViewport::from_bounds(bounds), hits, list);
        self.render_canvas(&mut canvas, palette)
    }

    /// Render the Quick Settings popover in output-local logical coordinates, adapting dynamically
    /// to compact displays (such as `320x240`) so every control stays strictly inside `bounds`.
    pub(crate) fn render_canvas(
        &self,
        canvas: &mut UiCanvas<'_>,
        palette: &ThemePalette,
    ) -> Result<()> {
        let bounds = canvas.local_bounds();
        if !self.open || bounds.width < 120 || bounds.height <= BAR_HEIGHT + 28 {
            return Ok(());
        }

        canvas.push_hit(bounds, HitTarget::QuickSettingsBackdrop);

        let avail_h = bounds.height.saturating_sub(BAR_HEIGHT + 6);
        let ultra_compact = avail_h < 130 || bounds.width < 220;
        let compact = avail_h < 308;
        let pad_x: u32 = if ultra_compact {
            4
        } else if compact {
            10
        } else {
            16
        };
        let card_w = 340u32.min(
            bounds
                .width
                .saturating_sub(if ultra_compact { 8 } else { 12 }),
        );
        let card_h = if ultra_compact {
            avail_h
        } else if compact {
            196u32.min(avail_h)
        } else {
            316u32.min(avail_h)
        };
        let card_x = (bounds.width as i32)
            .saturating_sub(card_w as i32 + if compact { 4 } else { 12 })
            .max(0);
        let card = Rect::new(
            card_x,
            (BAR_HEIGHT + if compact { 3 } else { 8 }) as i32,
            card_w,
            card_h,
        );

        canvas.shadow(card, 10, 2, 12, 0, 5, palette.shadow)?;
        canvas.rounded_rect(card, 10, palette.panel_bg, 1, palette.border_focus)?;

        let (inner_x, inner_w) = (
            card.x.saturating_add(pad_x as i32),
            card.width.saturating_sub(pad_x * 2),
        );
        let (btn_h, row_gap): (u32, i32) = if ultra_compact {
            (20, 3)
        } else if compact {
            (22, 4)
        } else {
            (26, 8)
        };
        let mut y = card.y.saturating_add(if ultra_compact {
            4
        } else if compact {
            6
        } else {
            10
        });

        let draw_row = |canvas: &mut UiCanvas<'_>,
                        y: i32,
                        gap: u32,
                        items: &[(&str, bool, QuickSettingControl)]|
         -> Result<()> {
            let n = items.len() as u32;
            let w = inner_w.saturating_sub(gap * (n - 1)) / n;
            for (i, &(label, active, ctrl)) in items.iter().enumerate() {
                let bx = inner_x.saturating_add((i as u32 * (w + gap)) as i32);
                draw_option_button(
                    canvas,
                    card,
                    Rect::new(bx, y, w, btn_h),
                    label,
                    active,
                    HitTarget::QuickSetting(ctrl),
                    palette,
                )?;
            }
            Ok(())
        };
        let theme_items = [
            (
                "Dark",
                self.state.theme == ThemeMode::Dark,
                QuickSettingControl::SetTheme(ThemeMode::Dark),
            ),
            (
                "Light",
                self.state.theme == ThemeMode::Light,
                QuickSettingControl::SetTheme(ThemeMode::Light),
            ),
        ];
        let layout_items = [
            (
                "BSP",
                self.state.layout == LayoutMode::Bsp,
                QuickSettingControl::SetLayout(LayoutMode::Bsp),
            ),
            (
                if compact { "M+S" } else { "Master" },
                self.state.layout == LayoutMode::MasterStack,
                QuickSettingControl::SetLayout(LayoutMode::MasterStack),
            ),
            (
                if compact { "MON" } else { "Monocle" },
                self.state.layout == LayoutMode::Monocle,
                QuickSettingControl::SetLayout(LayoutMode::Monocle),
            ),
        ];
        let scale_items = [
            (
                if ultra_compact { "1x" } else { "100%" },
                self.state.scale_120 == SCALE_100,
                QuickSettingControl::SetScale(SCALE_100),
            ),
            (
                if ultra_compact { "1.2" } else { "125%" },
                self.state.scale_120 == SCALE_125,
                QuickSettingControl::SetScale(SCALE_125),
            ),
            (
                if ultra_compact { "1.5" } else { "150%" },
                self.state.scale_120 == SCALE_150,
                QuickSettingControl::SetScale(SCALE_150),
            ),
            (
                if ultra_compact { "2x" } else { "200%" },
                self.state.scale_120 == SCALE_200,
                QuickSettingControl::SetScale(SCALE_200),
            ),
        ];

        // In ultra-compact viewports (e.g. 320x240 @ 200% -> 160x120 logical), prioritize Scale,
        // Theme, and Layout at the top so users can always restore 100% scale cleanly.
        if ultra_compact {
            draw_row(canvas, y, 3, &scale_items)?;
            y = y.saturating_add(btn_h as i32 + row_gap);
            draw_row(canvas, y, 4, &theme_items)?;
            y = y.saturating_add(btn_h as i32 + row_gap);
            draw_row(canvas, y, 4, &layout_items)?;
            return Ok(());
        }

        let title_h = if compact { 18u32 } else { 22u32 };
        canvas.text_box(
            Rect::new(inner_x, y, inner_w, title_h),
            0,
            "Quick Settings",
            palette.text_primary,
            false,
            1,
        )?;
        y = y.saturating_add(title_h as i32 + if compact { 4 } else { 6 });

        for (heading, items) in [
            ("Theme", theme_items.as_slice()),
            ("Layout", layout_items.as_slice()),
            ("Scale", scale_items.as_slice()),
        ] {
            if !compact {
                canvas.text_box(
                    Rect::new(inner_x, y, inner_w, 16),
                    0,
                    heading,
                    palette.text_secondary,
                    false,
                    1,
                )?;
                y = y.saturating_add(18);
            }
            draw_row(canvas, y, 6, items)?;
            y = y.saturating_add(btn_h as i32 + row_gap);
        }

        // Row 4: Outer Gap (step 4)
        let gap_label = format!("Gap: {}px", self.state.outer_gap);
        if i64::from(y) + i64::from(btn_h) <= card.bottom().saturating_sub(2) {
            let label_w = inner_w.saturating_sub(72);
            canvas.text_box(
                Rect::new(inner_x, y, label_w, btn_h),
                0,
                &gap_label,
                palette.text_primary,
                false,
                1,
            )?;
            let plus_rect = Rect::new(
                inner_x.saturating_add(inner_w as i32).saturating_sub(30),
                y,
                30,
                btn_h,
            );
            let minus_rect = Rect::new(plus_rect.x.saturating_sub(36), y, 30, btn_h);
            draw_option_button(
                canvas,
                card,
                minus_rect,
                "-",
                false,
                HitTarget::QuickSetting(QuickSettingControl::OuterGapDec),
                palette,
            )?;
            draw_option_button(
                canvas,
                card,
                plus_rect,
                "+",
                false,
                HitTarget::QuickSetting(QuickSettingControl::OuterGapInc),
                palette,
            )?;
        }
        y = y.saturating_add(btn_h as i32 + row_gap);

        // Row 5 & 6: Reduced Motion + Do Not Disturb
        let toggle_h = if compact { btn_h } else { 28 };
        draw_option_button(
            canvas,
            card,
            Rect::new(inner_x, y, inner_w, toggle_h),
            if self.state.reduced_motion {
                "Reduced Motion: ON"
            } else {
                "Reduced Motion: OFF"
            },
            self.state.reduced_motion,
            HitTarget::QuickSetting(QuickSettingControl::ToggleReducedMotion),
            palette,
        )?;
        y = y.saturating_add(toggle_h as i32 + row_gap);

        draw_option_button(
            canvas,
            card,
            Rect::new(inner_x, y, inner_w, toggle_h),
            if self.state.dnd {
                "Do Not Disturb: ON"
            } else {
                "Do Not Disturb: OFF"
            },
            self.state.dnd,
            HitTarget::QuickSetting(QuickSettingControl::ToggleDnd),
            palette,
        )?;

        Ok(())
    }
}

fn nearest_scale_preset(scale_120: u32) -> u32 {
    SCALE_PRESETS
        .into_iter()
        .min_by_key(|&preset| preset.abs_diff(scale_120))
        .unwrap_or(SCALE_100)
}

fn draw_option_button(
    canvas: &mut UiCanvas<'_>,
    clip_card: Rect,
    rect: Rect,
    label: &str,
    active: bool,
    target: HitTarget,
    palette: &ThemePalette,
) -> Result<()> {
    let Some(vis) = rect.intersect(clip_card) else {
        return Ok(());
    };
    if vis.height < 14 || vis.width < 12 {
        return Ok(());
    }
    let (fill, border, text_col) = if active {
        (palette.accent, palette.border_focus, palette.accent_text)
    } else {
        (
            palette.surface_elevated,
            palette.border,
            palette.text_primary,
        )
    };
    canvas.rounded_rect(vis, 5, fill, 1, border)?;
    canvas.text_box(vis, 2, label, text_col, true, 1)?;
    canvas.push_hit(vis, target);
    Ok(())
}

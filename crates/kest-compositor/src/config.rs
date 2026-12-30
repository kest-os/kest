//! Live `kest-state`-backed compositor configuration and WCAG-compliant chrome palettes.

use kest_gfx::Color;
use kest_state::{OwnedStateValue, StateChange, StateStore};

use crate::layout::{
    LayoutMode, LayoutParams, MAX_MASTER_RATIO_PERMILLE, MIN_MASTER_RATIO_PERMILLE,
};
use crate::output::{MAX_SCALE_120, MIN_SCALE_120, SCALE_100};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum ThemeMode {
    #[default]
    Dark,
    Light,
}

impl ThemeMode {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "dark" => Some(Self::Dark),
            "light" => Some(Self::Light),
            _ => None,
        }
    }
    pub const fn toggle(self) -> Self {
        match self {
            Self::Dark => Self::Light,
            Self::Light => Self::Dark,
        }
    }
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dark => "dark",
            Self::Light => "light",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChromePalette {
    pub background_top: Color,
    pub background_bottom: Color,
    pub window_bg: Color,
    pub titlebar_focused: Color,
    pub titlebar_unfocused: Color,
    pub title_text_focused: Color,
    pub title_text_unfocused: Color,
    pub border_focused: Color,
    pub border_unfocused: Color,
    pub shadow: Color,
    pub urgent_accent: Color,
}

impl ChromePalette {
    pub const fn for_theme(theme: ThemeMode) -> Self {
        use Color as C;
        match theme {
            ThemeMode::Dark => Self {
                background_top: C::from_hex(0x0E1420),
                background_bottom: C::from_hex(0x182234),
                window_bg: C::from_hex(0x141A24),
                titlebar_focused: C::from_hex(0x1F2A3C),
                titlebar_unfocused: C::from_hex(0x171E2B),
                title_text_focused: C::from_hex(0xF2F6FC),
                title_text_unfocused: C::from_hex(0x9BA9BE),
                border_focused: C::from_hex(0x4EA1FF),
                border_unfocused: C::from_hex(0x313D52),
                shadow: C::rgba(0, 0, 0, 110),
                urgent_accent: C::from_hex(0xFF6B57),
            },
            ThemeMode::Light => Self {
                background_top: C::from_hex(0xDCE6F2),
                background_bottom: C::from_hex(0xEEF3F9),
                window_bg: C::from_hex(0xFAFCFF),
                titlebar_focused: C::from_hex(0xE3ECF8),
                titlebar_unfocused: C::from_hex(0xEDF1F7),
                title_text_focused: C::from_hex(0x101828),
                title_text_unfocused: C::from_hex(0x475467),
                border_focused: C::from_hex(0x1A6CE8),
                border_unfocused: C::from_hex(0xC2CDD9),
                shadow: C::rgba(16, 24, 40, 52),
                urgent_accent: C::from_hex(0xD92D20),
            },
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompositorConfig {
    pub theme: ThemeMode,
    pub outer_gap: u16,
    pub inner_gap: u16,
    pub border_width: u16,
    pub border_radius: u16,
    pub titlebar_height: u16,
    pub layout: LayoutMode,
    pub scale_120: u32,
    pub animation_ms: u32,
    pub reduced_motion: bool,
    pub master_ratio_permille: u16,
    pub focus_follows_mouse: bool,
}

impl Default for CompositorConfig {
    fn default() -> Self {
        Self {
            theme: ThemeMode::Dark,
            outer_gap: 8,
            inner_gap: 8,
            border_width: 2,
            border_radius: 8,
            titlebar_height: 28,
            layout: LayoutMode::Bsp,
            scale_120: SCALE_100,
            animation_ms: 180,
            reduced_motion: false,
            master_ratio_permille: 550,
            focus_follows_mouse: false,
        }
    }
}

impl CompositorConfig {
    pub fn from_state_store(store: &StateStore) -> Self {
        let mut cfg = Self::default();
        if let Some(v) = store.get("theme.mode") {
            cfg.apply_kv("theme.mode", Some(v));
        }
        for (k, v) in store.list_prefix("compositor.") {
            cfg.apply_kv(k.as_str(), Some(v));
        }
        cfg
    }

    pub fn apply_change(&mut self, change: &StateChange) -> bool {
        self.apply_kv(change.key.as_str(), change.value.as_ref())
    }

    fn apply_kv(&mut self, key: &str, v: Option<&OwnedStateValue>) -> bool {
        let (before, d) = (*self, Self::default());
        let u16_ = |dst: &mut u16, lo, hi, def| set_u16(dst, v, lo, hi, def);
        match key {
            "theme.mode" => self.theme = parse_or(v, ThemeMode::parse, self.theme, d.theme),
            "compositor.layout" => {
                self.layout = parse_or(v, LayoutMode::parse, self.layout, d.layout)
            }
            "compositor.outer_gap" => u16_(&mut self.outer_gap, 0, 64, d.outer_gap),
            "compositor.inner_gap" => u16_(&mut self.inner_gap, 0, 64, d.inner_gap),
            "compositor.border_width" => u16_(&mut self.border_width, 0, 16, d.border_width),
            "compositor.border_radius" => u16_(&mut self.border_radius, 0, 32, d.border_radius),
            "compositor.titlebar_height" => {
                u16_(&mut self.titlebar_height, 0, 64, d.titlebar_height)
            }
            "compositor.master_ratio_permille" => u16_(
                &mut self.master_ratio_permille,
                MIN_MASTER_RATIO_PERMILLE,
                MAX_MASTER_RATIO_PERMILLE,
                d.master_ratio_permille,
            ),
            "compositor.scale_120" => set_u32(
                &mut self.scale_120,
                v,
                MIN_SCALE_120,
                MAX_SCALE_120,
                d.scale_120,
            ),
            "compositor.animation_ms" => {
                set_u32(&mut self.animation_ms, v, 0, 1_000, d.animation_ms)
            }
            "compositor.reduced_motion" => set_bool(&mut self.reduced_motion, v, d.reduced_motion),
            "compositor.focus_follows_mouse" => {
                set_bool(&mut self.focus_follows_mouse, v, d.focus_follows_mouse)
            }
            _ => return false,
        }
        *self != before
    }

    pub const fn layout_params(&self) -> LayoutParams {
        LayoutParams {
            outer_gap: self.outer_gap,
            inner_gap: self.inner_gap,
            master_ratio_permille: self.master_ratio_permille,
            split_ratio_permille: 500,
        }
    }

    pub const fn palette(&self) -> ChromePalette {
        ChromePalette::for_theme(self.theme)
    }

    pub const fn animation_duration_ns(&self) -> u64 {
        if self.reduced_motion {
            0
        } else {
            (self.animation_ms as u64) * 1_000_000
        }
    }
}

fn parse_or<T>(v: Option<&OwnedStateValue>, f: fn(&str) -> Option<T>, cur: T, def: T) -> T {
    match v {
        Some(OwnedStateValue::Text(s)) => f(s).unwrap_or(cur),
        None => def,
        _ => cur,
    }
}

fn set_bool(dst: &mut bool, v: Option<&OwnedStateValue>, def: bool) {
    match v {
        None => *dst = def,
        Some(OwnedStateValue::Bool(b)) => *dst = *b,
        _ => {}
    }
}

fn set_u16(dst: &mut u16, v: Option<&OwnedStateValue>, min: u16, max: u16, def: u16) {
    let mut tmp = u32::from(*dst);
    set_u32(&mut tmp, v, u32::from(min), u32::from(max), u32::from(def));
    *dst = tmp as u16;
}

fn set_u32(dst: &mut u32, v: Option<&OwnedStateValue>, min: u32, max: u32, def: u32) {
    match v {
        None => *dst = def,
        Some(OwnedStateValue::Uint(n)) => *dst = (*n).clamp(u64::from(min), u64::from(max)) as u32,
        Some(OwnedStateValue::Int(n)) => *dst = (*n).clamp(i64::from(min), i64::from(max)) as u32,
        _ => {}
    }
}

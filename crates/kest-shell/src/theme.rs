//! Built-in Light and Dark shell themes with automated WCAG 2.1 contrast enforcement.

use core::fmt;

use kest_compositor::{ChromePalette, ThemeMode};
use kest_gfx::Color;

/// Minimum WCAG 2.1 AA contrast ratio required for normal-size text pairs.
pub const MIN_TEXT_CONTRAST: f32 = 4.5;

/// Minimum WCAG 2.1 contrast ratio required for non-text UI controls and indicators.
pub const MIN_UI_CONTRAST: f32 = 3.0;

/// Single WCAG 2.1 contrast requirement violation detected by [`ThemePalette::validate_wcag`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ContrastViolation {
    pub pair: &'static str,
    pub ratio: f32,
    pub required: f32,
}

impl fmt::Display for ContrastViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}: contrast {:.2}:1 < required {:.1}:1",
            self.pair, self.ratio, self.required
        )
    }
}

/// Complete semantic color token palette for the Kest desktop shell.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThemePalette {
    pub mode: ThemeMode,
    pub wallpaper_top: Color,
    pub wallpaper_bottom: Color,
    pub surface_bg: Color,
    pub surface_elevated: Color,
    pub surface_hover: Color,
    pub panel_bg: Color,
    pub bar_bg: Color,
    pub text_primary: Color,
    pub text_secondary: Color,
    pub text_muted: Color,
    pub accent: Color,
    pub accent_text: Color,
    pub border: Color,
    pub border_focus: Color,
    pub status_ok: Color,
    pub status_warn: Color,
    pub status_danger: Color,
    pub scrim: Color,
    pub shadow: Color,
}

impl Default for ThemePalette {
    fn default() -> Self {
        Self::dark()
    }
}

impl ThemePalette {
    /// Refined dark theme palette verified against WCAG 2.1 AA text and UI thresholds.
    pub const fn dark() -> Self {
        use Color as C;
        Self {
            mode: ThemeMode::Dark,
            wallpaper_top: C::from_hex(0x0B101B),
            wallpaper_bottom: C::from_hex(0x162238),
            surface_bg: C::from_hex(0x121824),
            surface_elevated: C::from_hex(0x1E283B),
            surface_hover: C::from_hex(0x27354E),
            panel_bg: C::from_hex(0x161E2E),
            bar_bg: C::from_hex(0x0D131F),
            text_primary: C::from_hex(0xF3F6FC),
            text_secondary: C::from_hex(0xBAC6DA),
            text_muted: C::from_hex(0x95A5BE),
            accent: C::from_hex(0x58A9FF),
            accent_text: C::from_hex(0x08101C),
            border: C::from_hex(0x324057),
            border_focus: C::from_hex(0x63B3FF),
            status_ok: C::from_hex(0x3DDC84),
            status_warn: C::from_hex(0xF7B731),
            status_danger: C::from_hex(0xFF7B7B),
            scrim: C::rgba(7, 11, 18, 196),
            shadow: C::rgba(0, 0, 0, 128),
        }
    }

    /// Refined light theme palette verified against WCAG 2.1 AA text and UI thresholds.
    pub const fn light() -> Self {
        use Color as C;
        Self {
            mode: ThemeMode::Light,
            wallpaper_top: C::from_hex(0xD4E2F4),
            wallpaper_bottom: C::from_hex(0xEFF4FA),
            surface_bg: C::from_hex(0xF8FAFD),
            surface_elevated: C::from_hex(0xFFFFFF),
            surface_hover: C::from_hex(0xE1EAF6),
            panel_bg: C::from_hex(0xF2F6FB),
            bar_bg: C::from_hex(0xEDF2F8),
            text_primary: C::from_hex(0x0F172A),
            text_secondary: C::from_hex(0x334155),
            text_muted: C::from_hex(0x4B5A70),
            accent: C::from_hex(0x165ECC),
            accent_text: C::from_hex(0xFFFFFF),
            border: C::from_hex(0xC2CDD9),
            border_focus: C::from_hex(0x1457BF),
            status_ok: C::from_hex(0x0B6E3D),
            status_warn: C::from_hex(0x9A5B00),
            status_danger: C::from_hex(0xC81E1E),
            scrim: C::rgba(15, 23, 42, 168),
            shadow: C::rgba(15, 23, 42, 56),
        }
    }

    /// Construct the built-in palette matching `mode`.
    pub const fn for_mode(mode: ThemeMode) -> Self {
        match mode {
            ThemeMode::Dark => Self::dark(),
            ThemeMode::Light => Self::light(),
        }
    }

    /// Project this shell palette into a matching [`ChromePalette`] for `kest-compositor`.
    pub const fn to_chrome_palette(&self) -> ChromePalette {
        ChromePalette {
            background_top: self.wallpaper_top,
            background_bottom: self.wallpaper_bottom,
            window_bg: self.surface_bg,
            titlebar_focused: self.surface_elevated,
            titlebar_unfocused: self.panel_bg,
            title_text_focused: self.text_primary,
            title_text_unfocused: self.text_secondary,
            border_focused: self.border_focus,
            border_unfocused: self.border,
            shadow: self.shadow,
            urgent_accent: self.status_danger,
        }
    }

    /// Validate all rendered normal-text pairs (`>= 4.5:1`) and UI control pairs (`>= 3.0:1`),
    /// including status/accent text pairs and projected [`ChromePalette`] titlebar pairs.
    pub fn validate_wcag(&self) -> core::result::Result<(), Vec<ContrastViolation>> {
        let chrome = self.to_chrome_palette();
        let text_pairs: [(&'static str, Color, Color); 22] = [
            (
                "text_primary on surface_bg",
                self.text_primary,
                self.surface_bg,
            ),
            (
                "text_primary on surface_elevated",
                self.text_primary,
                self.surface_elevated,
            ),
            (
                "text_primary on surface_hover",
                self.text_primary,
                self.surface_hover,
            ),
            ("text_primary on panel_bg", self.text_primary, self.panel_bg),
            ("text_primary on bar_bg", self.text_primary, self.bar_bg),
            (
                "text_secondary on surface_bg",
                self.text_secondary,
                self.surface_bg,
            ),
            (
                "text_secondary on surface_elevated",
                self.text_secondary,
                self.surface_elevated,
            ),
            (
                "text_secondary on panel_bg",
                self.text_secondary,
                self.panel_bg,
            ),
            ("text_secondary on bar_bg", self.text_secondary, self.bar_bg),
            ("text_muted on surface_bg", self.text_muted, self.surface_bg),
            ("text_muted on panel_bg", self.text_muted, self.panel_bg),
            ("accent_text on accent", self.accent_text, self.accent),
            ("accent on panel_bg", self.accent, self.panel_bg),
            (
                "accent on surface_elevated",
                self.accent,
                self.surface_elevated,
            ),
            ("status_ok on surface_bg", self.status_ok, self.surface_bg),
            ("status_ok on panel_bg", self.status_ok, self.panel_bg),
            (
                "status_warn on surface_bg",
                self.status_warn,
                self.surface_bg,
            ),
            ("status_warn on panel_bg", self.status_warn, self.panel_bg),
            (
                "status_danger on surface_bg",
                self.status_danger,
                self.surface_bg,
            ),
            (
                "status_danger on panel_bg",
                self.status_danger,
                self.panel_bg,
            ),
            (
                "chrome title_text_focused on titlebar_focused",
                chrome.title_text_focused,
                chrome.titlebar_focused,
            ),
            (
                "chrome title_text_unfocused on titlebar_unfocused",
                chrome.title_text_unfocused,
                chrome.titlebar_unfocused,
            ),
        ];

        let ui_pairs: [(&'static str, Color, Color); 4] = [
            (
                "border_focus on surface_bg",
                self.border_focus,
                self.surface_bg,
            ),
            ("border_focus on panel_bg", self.border_focus, self.panel_bg),
            ("accent on surface_bg", self.accent, self.surface_bg),
            ("accent on bar_bg", self.accent, self.bar_bg),
        ];

        let mut violations = Vec::new();
        let opaque_tokens: [(&'static str, Color); 16] = [
            ("wallpaper_top opacity", self.wallpaper_top),
            ("wallpaper_bottom opacity", self.wallpaper_bottom),
            ("surface_bg opacity", self.surface_bg),
            ("surface_elevated opacity", self.surface_elevated),
            ("surface_hover opacity", self.surface_hover),
            ("panel_bg opacity", self.panel_bg),
            ("bar_bg opacity", self.bar_bg),
            ("text_primary opacity", self.text_primary),
            ("text_secondary opacity", self.text_secondary),
            ("text_muted opacity", self.text_muted),
            ("accent opacity", self.accent),
            ("accent_text opacity", self.accent_text),
            ("border_focus opacity", self.border_focus),
            ("status_ok opacity", self.status_ok),
            ("status_warn opacity", self.status_warn),
            ("status_danger opacity", self.status_danger),
        ];
        for (pair, col) in opaque_tokens {
            if col.a != 255 {
                violations.push(ContrastViolation {
                    pair,
                    ratio: 0.0,
                    required: MIN_TEXT_CONTRAST,
                });
            }
        }
        for (pair, fg, bg) in text_pairs {
            let ratio = if fg.a == 255 && bg.a == 255 {
                fg.contrast_ratio(bg) as f32
            } else {
                0.0
            };
            if ratio < MIN_TEXT_CONTRAST {
                violations.push(ContrastViolation {
                    pair,
                    ratio,
                    required: MIN_TEXT_CONTRAST,
                });
            }
        }
        for (pair, fg, bg) in ui_pairs {
            let ratio = if fg.a == 255 && bg.a == 255 {
                fg.contrast_ratio(bg) as f32
            } else {
                0.0
            };
            if ratio < MIN_UI_CONTRAST {
                violations.push(ContrastViolation {
                    pair,
                    ratio,
                    required: MIN_UI_CONTRAST,
                });
            }
        }
        if violations.is_empty() {
            Ok(())
        } else {
            Err(violations)
        }
    }
}

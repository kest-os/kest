//! Live-switchable terminal color themes, WCAG 2.1 contrast enforcement, and xterm-256 palette.

use kest_gfx::Color;
use kest_proto::{Error, Result};

use crate::grid::TermColor;

/// Minimum WCAG 2.1 AA contrast ratio required between default foreground and background.
pub const MIN_CONTRAST_RATIO: f64 = 4.5;

/// Complete terminal theme resolved dynamically at render time (no VT re-parsing on theme switch).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TermTheme {
    pub name: &'static str,
    pub fg: Color,
    pub bg: Color,
    pub cursor_bg: Color,
    pub cursor_fg: Color,
    pub selection_bg: Color,
    pub selection_fg: Color,
    pub chrome_bg: Color,
    pub chrome_fg: Color,
    pub chrome_border: Color,
    /// Standard 16-color ANSI palette (`0..8` normal, `8..16` bright).
    pub ansi: [Color; 16],
}

impl TermTheme {
    /// High-contrast Kest Dark theme (WCAG AAA default fg/bg > 15:1).
    pub const fn dark() -> Self {
        Self {
            name: "kest-dark",
            fg: Color::from_hex(0xE8EEF7),
            bg: Color::from_hex(0x0E121A),
            cursor_bg: Color::from_hex(0x7CC4FF),
            cursor_fg: Color::from_hex(0x0E121A),
            selection_bg: Color::from_hex(0x274060),
            selection_fg: Color::from_hex(0xF8FAFC),
            chrome_bg: Color::from_hex(0x161C27),
            chrome_fg: Color::from_hex(0xD8E2F0),
            chrome_border: Color::from_hex(0x2A3548),
            ansi: [
                Color::from_hex(0x1E2533), // 0: black
                Color::from_hex(0xF87171), // 1: red
                Color::from_hex(0x4ADE80), // 2: green
                Color::from_hex(0xFACC15), // 3: yellow
                Color::from_hex(0x60A5FA), // 4: blue
                Color::from_hex(0xC084FC), // 5: magenta
                Color::from_hex(0x22D3EE), // 6: cyan
                Color::from_hex(0xCBD5E1), // 7: white
                Color::from_hex(0x8294AD), // 8: bright black (legible on dark bg)
                Color::from_hex(0xFCA5A5), // 9: bright red
                Color::from_hex(0x86EFAC), // 10: bright green
                Color::from_hex(0xFDE047), // 11: bright yellow
                Color::from_hex(0x93C5FD), // 12: bright blue
                Color::from_hex(0xD8B4FE), // 13: bright magenta
                Color::from_hex(0x67E8F9), // 14: bright cyan
                Color::from_hex(0xF8FAFC), // 15: bright white
            ],
        }
    }

    /// High-contrast Kest Light theme (WCAG AAA default fg/bg > 15:1).
    pub const fn light() -> Self {
        Self {
            name: "kest-light",
            fg: Color::from_hex(0x141A24),
            bg: Color::from_hex(0xF8FAFC),
            cursor_bg: Color::from_hex(0x1D4ED8),
            cursor_fg: Color::from_hex(0xF8FAFC),
            selection_bg: Color::from_hex(0xBFDBFE),
            selection_fg: Color::from_hex(0x0F172A),
            chrome_bg: Color::from_hex(0xE9EEF5),
            chrome_fg: Color::from_hex(0x141A24),
            chrome_border: Color::from_hex(0xCBD5E1),
            ansi: [
                Color::from_hex(0x1E293B), // 0: black
                Color::from_hex(0xB91C1C), // 1: red
                Color::from_hex(0x166534), // 2: green
                Color::from_hex(0x854D0E), // 3: yellow
                Color::from_hex(0x1D4ED8), // 4: blue
                Color::from_hex(0x7E22CE), // 5: magenta
                Color::from_hex(0x155E75), // 6: cyan
                Color::from_hex(0x475569), // 7: white
                Color::from_hex(0x64748B), // 8: bright black
                Color::from_hex(0xDC2626), // 9: bright red
                Color::from_hex(0x15803D), // 10: bright green
                Color::from_hex(0xA16207), // 11: bright yellow
                Color::from_hex(0x2563EB), // 12: bright blue
                Color::from_hex(0x9333EA), // 13: bright magenta
                Color::from_hex(0x0E7490), // 14: bright cyan
                Color::from_hex(0x0F172A), // 15: bright white
            ],
        }
    }

    /// Compute WCAG 2.1 contrast ratio between default `fg` and `bg`.
    #[inline]
    pub fn fg_bg_contrast_ratio(&self) -> f64 {
        self.fg.contrast_ratio(self.bg)
    }

    /// Validate that default text, cursor, and chrome pairs meet WCAG 2.1 AA (`>= 4.5:1`).
    pub fn validate_contrast(&self) -> Result<()> {
        if self.fg.contrast_ratio(self.bg) < MIN_CONTRAST_RATIO {
            return Err(Error::InvalidInput);
        }
        if self.cursor_fg.contrast_ratio(self.cursor_bg) < MIN_CONTRAST_RATIO {
            return Err(Error::InvalidInput);
        }
        if self.chrome_fg.contrast_ratio(self.chrome_bg) < MIN_CONTRAST_RATIO {
            return Err(Error::InvalidInput);
        }
        Ok(())
    }
}

/// Standard xterm 6x6x6 color cube channel levels.
const XTERM_CUBE_LEVELS: [u8; 6] = [0, 95, 135, 175, 215, 255];

/// Resolve a symbolic or concrete [`TermColor`] to an sRGB [`Color`] under `theme`.
#[inline]
pub const fn resolve_color(color: TermColor, theme: &TermTheme) -> Color {
    match color {
        TermColor::DefaultFg => theme.fg,
        TermColor::DefaultBg => theme.bg,
        TermColor::Ansi(idx) => {
            let clamped = if idx > 15 { 15 } else { idx };
            theme.ansi[clamped as usize]
        }
        TermColor::Indexed(idx) => resolve_xterm_256(idx, theme),
        TermColor::Rgb(r, g, b) => Color::rgb(r, g, b),
    }
}

/// Resolve an xterm 256-color index (`0..16` ANSI, `16..=231` 6x6x6 cube, `232..=255` grayscale).
#[inline]
pub const fn resolve_xterm_256(idx: u8, theme: &TermTheme) -> Color {
    if idx < 16 {
        theme.ansi[idx as usize]
    } else if idx <= 231 {
        let n = idx - 16;
        let r = XTERM_CUBE_LEVELS[(n / 36) as usize];
        let g = XTERM_CUBE_LEVELS[((n / 6) % 6) as usize];
        let b = XTERM_CUBE_LEVELS[(n % 6) as usize];
        Color::rgb(r, g, b)
    } else {
        let gray = 8 + 10 * (idx - 232);
        Color::rgb(gray, gray, gray)
    }
}

/// Blend `fg` 40% toward `bg` (60% `fg` + 40% `bg`) using exact integer arithmetic for SGR `DIM`.
#[inline]
pub const fn dim_color(fg: Color, bg: Color) -> Color {
    const fn blend(f: u8, b: u8) -> u8 {
        ((f as u16 * 3 + b as u16 * 2 + 2) / 5) as u8
    }
    Color::rgba(
        blend(fg.r, bg.r),
        blend(fg.g, bg.g),
        blend(fg.b, bg.b),
        fg.a,
    )
}

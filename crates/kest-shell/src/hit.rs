//! HiDPI viewport transform, deterministic hit-testing map, Linux evdev keycodes, and UI canvas.

use kest_compositor::{OutputState, SCALE_100};
use kest_gfx::{Color, DrawList, GLYPH_HEIGHT, GLYPH_WIDTH, Rect};
use kest_proto::Result;

use crate::notifications::NotificationId;
use crate::overlays::PermissionDecision;
use crate::quick_settings::QuickSettingControl;

/// Standard Linux evdev keycodes handled by the Kest desktop shell.
pub mod keycodes {
    pub const KEY_ESC: u32 = 1;
    pub const KEY_1: u32 = 2;
    pub const KEY_2: u32 = 3;
    pub const KEY_3: u32 = 4;
    pub const KEY_4: u32 = 5;
    pub const KEY_5: u32 = 6;
    pub const KEY_6: u32 = 7;
    pub const KEY_7: u32 = 8;
    pub const KEY_8: u32 = 9;
    pub const KEY_9: u32 = 10;
    pub const KEY_0: u32 = 11;
    pub const KEY_MINUS: u32 = 12;
    pub const KEY_EQUAL: u32 = 13;
    pub const KEY_BACKSPACE: u32 = 14;
    pub const KEY_TAB: u32 = 15;
    pub const KEY_Q: u32 = 16;
    pub const KEY_W: u32 = 17;
    pub const KEY_E: u32 = 18;
    pub const KEY_R: u32 = 19;
    pub const KEY_T: u32 = 20;
    pub const KEY_Y: u32 = 21;
    pub const KEY_U: u32 = 22;
    pub const KEY_I: u32 = 23;
    pub const KEY_O: u32 = 24;
    pub const KEY_P: u32 = 25;
    pub const KEY_ENTER: u32 = 28;
    pub const KEY_A: u32 = 30;
    pub const KEY_S: u32 = 31;
    pub const KEY_D: u32 = 32;
    pub const KEY_F: u32 = 33;
    pub const KEY_G: u32 = 34;
    pub const KEY_H: u32 = 35;
    pub const KEY_J: u32 = 36;
    pub const KEY_K: u32 = 37;
    pub const KEY_L: u32 = 38;
    pub const KEY_Z: u32 = 44;
    pub const KEY_X: u32 = 45;
    pub const KEY_C: u32 = 46;
    pub const KEY_V: u32 = 47;
    pub const KEY_B: u32 = 48;
    pub const KEY_N: u32 = 49;
    pub const KEY_M: u32 = 50;
    pub const KEY_COMMA: u32 = 51;
    pub const KEY_DOT: u32 = 52;
    pub const KEY_SLASH: u32 = 53;
    pub const KEY_SPACE: u32 = 57;
    pub const KEY_UP: u32 = 103;
    pub const KEY_LEFT: u32 = 105;
    pub const KEY_RIGHT: u32 = 106;
    pub const KEY_DOWN: u32 = 108;
}

const KEY_CHAR_MAP: &[(u32, char, char)] = {
    use keycodes::*;
    &[
        (KEY_1, '1', '!'),
        (KEY_2, '2', '@'),
        (KEY_3, '3', '#'),
        (KEY_4, '4', '$'),
        (KEY_5, '5', '%'),
        (KEY_6, '6', '^'),
        (KEY_7, '7', '&'),
        (KEY_8, '8', '*'),
        (KEY_9, '9', '('),
        (KEY_0, '0', ')'),
        (KEY_MINUS, '-', '_'),
        (KEY_EQUAL, '=', '+'),
        (KEY_Q, 'q', 'Q'),
        (KEY_W, 'w', 'W'),
        (KEY_E, 'e', 'E'),
        (KEY_R, 'r', 'R'),
        (KEY_T, 't', 'T'),
        (KEY_Y, 'y', 'Y'),
        (KEY_U, 'u', 'U'),
        (KEY_I, 'i', 'I'),
        (KEY_O, 'o', 'O'),
        (KEY_P, 'p', 'P'),
        (KEY_A, 'a', 'A'),
        (KEY_S, 's', 'S'),
        (KEY_D, 'd', 'D'),
        (KEY_F, 'f', 'F'),
        (KEY_G, 'g', 'G'),
        (KEY_H, 'h', 'H'),
        (KEY_J, 'j', 'J'),
        (KEY_K, 'k', 'K'),
        (KEY_L, 'l', 'L'),
        (KEY_Z, 'z', 'Z'),
        (KEY_X, 'x', 'X'),
        (KEY_C, 'c', 'C'),
        (KEY_V, 'v', 'V'),
        (KEY_B, 'b', 'B'),
        (KEY_N, 'n', 'N'),
        (KEY_M, 'm', 'M'),
        (KEY_COMMA, ',', '<'),
        (KEY_DOT, '.', '>'),
        (KEY_SLASH, '/', '?'),
        (KEY_SPACE, ' ', ' '),
    ]
};

/// Convert a Linux evdev keycode + shift state into a printable US-QWERTY ASCII character.
pub const fn keycode_to_char(keycode: u32, shift: bool) -> Option<char> {
    let mut i = 0;
    while i < KEY_CHAR_MAP.len() {
        let (code, lo, hi) = KEY_CHAR_MAP[i];
        if code == keycode {
            return Some(if shift { hi } else { lo });
        }
        i += 1;
    }
    None
}

/// Return `true` iff `ch` can be typed on the Kest keyboard via [`keycode_to_char`].
pub const fn is_typable_char(ch: char) -> bool {
    let mut i = 0;
    while i < KEY_CHAR_MAP.len() {
        let (_, lo, hi) = KEY_CHAR_MAP[i];
        if ch == lo || ch == hi {
            return true;
        }
        i += 1;
    }
    false
}

/// Output coordinate mapping between output-local logical pixels, global logical hit-test space,
/// and physical framebuffer pixels (`scale_120`, where `120 == 1.0x`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutputViewport {
    pub origin_x: i32,
    pub origin_y: i32,
    pub logical_width: u32,
    pub logical_height: u32,
    pub physical_offset_x: i32,
    pub physical_offset_y: i32,
    pub physical_width: u32,
    pub physical_height: u32,
    pub scale_120: u32,
}

impl OutputViewport {
    /// Construct a viewport directly from a compositor [`OutputState`].
    pub fn from_output(output: &OutputState) -> Self {
        let (lw, lh) = output.logical_size();
        Self {
            origin_x: output.logical_x,
            origin_y: output.logical_y,
            logical_width: lw,
            logical_height: lh,
            physical_offset_x: 0,
            physical_offset_y: 0,
            physical_width: output.physical_width,
            physical_height: output.physical_height,
            scale_120: output.scale_120.max(1),
        }
    }

    /// Construct a viewport from an [`OutputState`] honoring explicit physical `bounds`.
    pub fn from_output_with_bounds(output: &OutputState, bounds: Rect) -> Self {
        if bounds == output.physical_bounds() {
            return Self::from_output(output);
        }
        let s = u64::from(output.scale_120.max(1));
        let half = s / 2;
        let lw = if bounds.width == 0 {
            0
        } else {
            ((u64::from(bounds.width) * 120 + half) / s).clamp(1, u64::from(u32::MAX)) as u32
        };
        let lh = if bounds.height == 0 {
            0
        } else {
            ((u64::from(bounds.height) * 120 + half) / s).clamp(1, u64::from(u32::MAX)) as u32
        };
        Self {
            origin_x: output.logical_x,
            origin_y: output.logical_y,
            logical_width: lw,
            logical_height: lh,
            physical_offset_x: bounds.x,
            physical_offset_y: bounds.y,
            physical_width: bounds.width,
            physical_height: bounds.height,
            scale_120: output.scale_120.max(1),
        }
    }

    /// Construct an unscaled (`1.0x`) viewport covering `bounds`.
    pub const fn from_bounds(bounds: Rect) -> Self {
        Self {
            origin_x: bounds.x,
            origin_y: bounds.y,
            logical_width: bounds.width,
            logical_height: bounds.height,
            physical_offset_x: bounds.x,
            physical_offset_y: bounds.y,
            physical_width: bounds.width,
            physical_height: bounds.height,
            scale_120: SCALE_100,
        }
    }

    #[inline]
    pub const fn local_bounds(self) -> Rect {
        Rect::new(0, 0, self.logical_width, self.logical_height)
    }

    #[inline]
    pub const fn physical_bounds(self) -> Rect {
        Rect::new(
            self.physical_offset_x,
            self.physical_offset_y,
            self.physical_width,
            self.physical_height,
        )
    }

    /// Integer glyph scale guaranteed not to exceed logical box scaling at fractional HiDPI.
    #[inline]
    pub const fn text_scale(self) -> u8 {
        let s = self.scale_120 / 120;
        if s < 1 {
            1
        } else if s > 4 {
            4
        } else {
            s as u8
        }
    }

    #[inline]
    pub fn scale_u16(self, logical_px: u16) -> u16 {
        let scaled = ((u64::from(logical_px) * u64::from(self.scale_120)) + 60) / 120;
        scaled.min(u64::from(u16::MAX)) as u16
    }

    #[inline]
    pub fn scale_i32(self, logical_px: i32) -> i32 {
        ((i128::from(logical_px) * i128::from(self.scale_120) + 60).div_euclid(120))
            .clamp(i128::from(i32::MIN), i128::from(i32::MAX)) as i32
    }

    /// Convert an output-local logical rectangle into global logical hit-test coordinates.
    #[inline]
    pub fn to_global_logical(self, local: Rect) -> Rect {
        if local.is_empty() {
            return Rect::ZERO;
        }
        Rect::new(
            self.origin_x.saturating_add(local.x),
            self.origin_y.saturating_add(local.y),
            local.width,
            local.height,
        )
    }

    /// Convert an output-local logical rectangle into physical framebuffer pixels (clipped).
    #[inline]
    pub fn to_physical(self, local: Rect) -> Rect {
        if local.is_empty() {
            return Rect::ZERO;
        }
        let scaled = local.scale_fractional(self.scale_120);
        let shifted = Rect::new(
            self.physical_offset_x.saturating_add(scaled.x),
            self.physical_offset_y.saturating_add(scaled.y),
            scaled.width,
            scaled.height,
        );
        shifted
            .intersect(self.physical_bounds())
            .unwrap_or(Rect::ZERO)
    }
}

/// Interactive UI element recorded during shell rendering.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum HitTarget {
    WorkspacePill(u8),
    LauncherButton,
    LayoutBadge,
    ThemeToggle,
    NotificationBell,
    QuickSettingsToggle,
    KeybindingGuideButton,
    LockButton,
    /// Bound strictly to the painted application's stable catalog ID (never a raw row index).
    LauncherItem(String),
    LauncherBackdrop,
    NotificationDismiss(NotificationId),
    NotificationClearAll,
    QuickSetting(QuickSettingControl),
    QuickSettingsBackdrop,
    KeybindingGuideClose,
    KeybindingGuideBackdrop,
    PermissionButton(PermissionDecision),
    PermissionBackdrop,
    LockScreenShield,
    LockScreenUnlockButton,
}

/// Exact painted rectangle (in global logical coordinates) paired with its [`HitTarget`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HitEntry {
    pub rect: Rect,
    pub target: HitTarget,
}

/// Paint-ordered hit-testing table stored in global logical coordinates for one output.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HitMap {
    entries: Vec<HitEntry>,
}

impl HitMap {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    pub fn push(&mut self, rect: Rect, target: HitTarget) {
        if !rect.is_empty() {
            self.entries.push(HitEntry { rect, target });
        }
    }

    /// Return the topmost painted target containing global logical point `(x, y)`.
    pub fn hit_test(&self, x: i32, y: i32) -> Option<HitTarget> {
        self.entries
            .iter()
            .rev()
            .find(|e| e.rect.contains(x, y))
            .map(|e| e.target.clone())
    }

    /// Return the topmost painted global logical rectangle matching `target`.
    pub fn rect_for(&self, target: &HitTarget) -> Option<Rect> {
        self.entries
            .iter()
            .rev()
            .find(|e| &e.target == target)
            .map(|e| e.rect)
    }

    pub fn entries(&self) -> &[HitEntry] {
        &self.entries
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// HiDPI-aware logical-to-physical drawing and global-logical hit-recording canvas.
pub(crate) struct UiCanvas<'a> {
    pub vp: OutputViewport,
    pub hits: &'a mut HitMap,
    pub list: &'a mut DrawList,
}

impl<'a> UiCanvas<'a> {
    pub fn new(vp: OutputViewport, hits: &'a mut HitMap, list: &'a mut DrawList) -> Self {
        Self { vp, hits, list }
    }

    #[inline]
    pub const fn local_bounds(&self) -> Rect {
        self.vp.local_bounds()
    }

    /// Record a hit rect clipped strictly to `local_bounds` and projected to global logical space.
    pub fn push_hit(&mut self, local_rect: Rect, target: HitTarget) {
        if let Some(clipped) = local_rect.intersect(self.local_bounds()) {
            self.hits.push(self.vp.to_global_logical(clipped), target);
        }
    }

    pub fn fill_rect(&mut self, local_rect: Rect, color: Color) -> Result<()> {
        let phys = self.vp.to_physical(local_rect);
        if !phys.is_empty() {
            self.list.fill_rect(phys, color)?;
        }
        Ok(())
    }

    pub fn linear_gradient(&mut self, local_rect: Rect, top: Color, bottom: Color) -> Result<()> {
        let phys = self.vp.to_physical(local_rect);
        if !phys.is_empty() {
            self.list.linear_gradient(phys, top, bottom)?;
        }
        Ok(())
    }

    pub fn rounded_rect(
        &mut self,
        local_rect: Rect,
        radius_px: u16,
        fill: Color,
        border_width: u16,
        border_color: Color,
    ) -> Result<()> {
        let phys = self.vp.to_physical(local_rect);
        if phys.is_empty() {
            return Ok(());
        }
        let rad = self.vp.scale_u16(radius_px);
        let bw = if border_width == 0 {
            0
        } else {
            self.vp.scale_u16(border_width).max(1)
        };
        self.list.rounded_rect(phys, rad, fill, bw, border_color)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn shadow(
        &mut self,
        local_rect: Rect,
        radius_px: u16,
        spread_px: u16,
        blur_px: u16,
        offset_x: i32,
        offset_y: i32,
        color: Color,
    ) -> Result<()> {
        let phys = self.vp.to_physical(local_rect);
        if phys.is_empty() {
            return Ok(());
        }
        self.list.shadow(
            phys,
            self.vp.scale_u16(radius_px),
            self.vp.scale_u16(spread_px),
            self.vp.scale_u16(blur_px),
            self.vp.scale_i32(offset_x),
            self.vp.scale_i32(offset_y),
            color,
        )
    }

    /// Paint single-line clipped text centered vertically (and optionally horizontally) in `local_rect`.
    pub fn text_box(
        &mut self,
        local_rect: Rect,
        pad_x_logical: u32,
        text: &str,
        color: Color,
        center_h: bool,
        scale_mul: u8,
    ) -> Result<()> {
        let phys = self.vp.to_physical(local_rect);
        if phys.is_empty() || text.is_empty() {
            return Ok(());
        }
        let ts = self.vp.text_scale().saturating_mul(scale_mul.max(1)).min(4);
        let pad_px = self
            .vp
            .scale_u16(pad_x_logical.min(u32::from(u16::MAX)) as u16) as u32;
        let avail_w = phys.width.saturating_sub(pad_px.saturating_mul(2));
        let fitted = truncate_to_width(text, avail_w, ts);
        if fitted.is_empty() {
            return Ok(());
        }
        let tx = if center_h {
            center_text_x(phys, &fitted, ts)
        } else {
            phys.x.saturating_add(pad_px as i32)
        };
        let ty = center_text_y(phys, ts);
        self.list.push_clip(phys)?;
        self.list.text(tx, ty, fitted, color, ts)?;
        self.list.pop_clip()?;
        Ok(())
    }
}

/// Truncate `text` cleanly to fit inside `max_width_px` using the 8x16 glyph grid.
pub(crate) fn truncate_to_width(text: &str, max_width_px: u32, scale: u8) -> String {
    let char_w = GLYPH_WIDTH.saturating_mul(u32::from(scale.max(1)));
    if char_w == 0 || max_width_px < char_w {
        return String::new();
    }
    let max_chars = (max_width_px / char_w) as usize;
    let count = text.chars().count();
    if count <= max_chars {
        return text.to_owned();
    }
    if max_chars <= 3 {
        return text.chars().take(max_chars).collect();
    }
    let mut out: String = text.chars().take(max_chars - 3).collect();
    out.push_str("...");
    out
}

#[inline]
pub(crate) fn center_text_y(rect: Rect, scale: u8) -> i32 {
    let text_h = GLYPH_HEIGHT.saturating_mul(u32::from(scale.max(1)));
    rect.y
        .saturating_add((rect.height.saturating_sub(text_h) / 2) as i32)
}

#[inline]
pub(crate) fn center_text_x(rect: Rect, text: &str, scale: u8) -> i32 {
    let text_w = (text.chars().count() as u32)
        .saturating_mul(GLYPH_WIDTH)
        .saturating_mul(u32::from(scale.max(1)));
    rect.x
        .saturating_add((rect.width.saturating_sub(text_w) / 2) as i32)
}

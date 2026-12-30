//! Core geometry, color (with WCAG 2.1 contrast math), and texture/DMA-BUF descriptor types.

use kest_proto::{Error, Result};

/// Compute a 32-bit DRM FourCC code from four ASCII bytes.
#[inline]
pub const fn fourcc_code(a: u8, b: u8, c: u8, d: u8) -> u32 {
    (a as u32) | ((b as u32) << 8) | ((c as u32) << 16) | ((d as u32) << 24)
}

/// Linux DRM FourCC for 32-bit opaque little-endian XRGB8888 (`[B, G, R, X]`).
pub const DRM_FORMAT_XRGB8888: u32 = fourcc_code(b'X', b'R', b'2', b'4');

/// Linux DRM FourCC for 32-bit alpha little-endian ARGB8888 (`[B, G, R, A]`).
pub const DRM_FORMAT_ARGB8888: u32 = fourcc_code(b'A', b'R', b'2', b'4');

/// Linear layout modifier (`DRM_FORMAT_MOD_LINEAR`).
pub const DRM_FORMAT_MOD_LINEAR: u64 = 0;

/// Invalid / unspecified modifier (`DRM_FORMAT_MOD_INVALID`).
pub const DRM_FORMAT_MOD_INVALID: u64 = 0x00ff_ffff_ffff_ffff;

/// Straight-alpha 8-bit-per-channel sRGB color.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Color {
    pub r: u8,
    pub g: u8,
    pub b: u8,
    pub a: u8,
}

impl Color {
    pub const TRANSPARENT: Self = Self::rgba(0, 0, 0, 0);
    pub const BLACK: Self = Self::rgb(0, 0, 0);
    pub const WHITE: Self = Self::rgb(255, 255, 255);

    /// Construct a color with explicit RGBA channels.
    #[inline]
    pub const fn rgba(r: u8, g: u8, b: u8, a: u8) -> Self {
        Self { r, g, b, a }
    }

    /// Construct an opaque color (`a = 255`).
    #[inline]
    pub const fn rgb(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b, a: 255 }
    }

    /// Construct an opaque color from a 24-bit `0xRRGGBB` hex integer.
    #[inline]
    pub const fn from_hex(rgb: u32) -> Self {
        Self {
            r: ((rgb >> 16) & 0xFF) as u8,
            g: ((rgb >> 8) & 0xFF) as u8,
            b: (rgb & 0xFF) as u8,
            a: 255,
        }
    }

    /// Construct a color from a 32-bit `0xRRGGBBAA` hex integer.
    #[inline]
    pub const fn from_hex_rgba(rgba: u32) -> Self {
        Self {
            r: ((rgba >> 24) & 0xFF) as u8,
            g: ((rgba >> 16) & 0xFF) as u8,
            b: ((rgba >> 8) & 0xFF) as u8,
            a: (rgba & 0xFF) as u8,
        }
    }

    /// Parse `#RRGGBB`, `RRGGBB`, `#RRGGBBAA`, or `RRGGBBAA` (strict ASCII hex digits only).
    pub fn parse_hex(s: &str) -> Result<Self> {
        let hex = s.strip_prefix('#').unwrap_or(s);
        if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::InvalidInput);
        }
        match hex.len() {
            6 => u32::from_str_radix(hex, 16)
                .map(Self::from_hex)
                .map_err(|_| Error::InvalidInput),
            8 => u32::from_str_radix(hex, 16)
                .map(Self::from_hex_rgba)
                .map_err(|_| Error::InvalidInput),
            _ => Err(Error::InvalidInput),
        }
    }

    /// Return a copy of this color with alpha replaced by `a`.
    #[inline]
    pub const fn with_alpha(self, a: u8) -> Self {
        Self { a, ..self }
    }

    /// Pack into little-endian `XRGB8888` (`0xFFRRGGBB`).
    #[inline]
    pub const fn to_xrgb8888(self) -> u32 {
        0xFF00_0000 | ((self.r as u32) << 16) | ((self.g as u32) << 8) | (self.b as u32)
    }

    /// Pack into little-endian `ARGB8888` (`0xAARRGGBB`).
    #[inline]
    pub const fn to_argb8888(self) -> u32 {
        ((self.a as u32) << 24) | ((self.r as u32) << 16) | ((self.g as u32) << 8) | (self.b as u32)
    }

    /// Unpack from little-endian `XRGB8888` (alpha set to 255).
    #[inline]
    pub const fn from_xrgb8888(px: u32) -> Self {
        Self {
            r: ((px >> 16) & 0xFF) as u8,
            g: ((px >> 8) & 0xFF) as u8,
            b: (px & 0xFF) as u8,
            a: 255,
        }
    }

    /// Unpack from little-endian `ARGB8888`.
    #[inline]
    pub const fn from_argb8888(px: u32) -> Self {
        Self {
            a: ((px >> 24) & 0xFF) as u8,
            r: ((px >> 16) & 0xFF) as u8,
            g: ((px >> 8) & 0xFF) as u8,
            b: (px & 0xFF) as u8,
        }
    }

    /// Compute WCAG 2.1 relative luminance in `[0.0, 1.0]`.
    pub fn relative_luminance(self) -> f64 {
        fn linearize(channel: u8) -> f64 {
            let s = f64::from(channel) / 255.0;
            if s <= 0.04045 {
                s / 12.92
            } else {
                ((s + 0.055) / 1.055).powf(2.4)
            }
        }
        0.2126 * linearize(self.r) + 0.7152 * linearize(self.g) + 0.0722 * linearize(self.b)
    }

    /// Compute WCAG 2.1 contrast ratio against `other` in `[1.0, 21.0]`.
    pub fn contrast_ratio(self, other: Self) -> f64 {
        let l1 = self.relative_luminance();
        let l2 = other.relative_luminance();
        let (lighter, darker) = if l1 >= l2 { (l1, l2) } else { (l2, l1) };
        (lighter + 0.05) / (darker + 0.05)
    }

    /// Return `true` if contrast ratio against `other` meets WCAG 2.1 AA normal text (`>= 4.5`).
    #[inline]
    pub fn meets_wcag_aa(self, other: Self) -> bool {
        self.contrast_ratio(other) >= 4.5
    }

    /// Return `true` if contrast ratio against `other` meets WCAG 2.1 AAA normal text (`>= 7.0`).
    #[inline]
    pub fn meets_wcag_aaa(self, other: Self) -> bool {
        self.contrast_ratio(other) >= 7.0
    }
}

/// Axis-aligned integer rectangle with signed origin and unsigned extents.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Rect {
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
}

impl Rect {
    pub const ZERO: Self = Self::new(0, 0, 0, 0);

    #[inline]
    pub const fn new(x: i32, y: i32, width: u32, height: u32) -> Self {
        Self {
            x,
            y,
            width,
            height,
        }
    }

    #[inline]
    pub const fn is_empty(self) -> bool {
        self.width == 0 || self.height == 0
    }

    /// Exclusive right edge in `i64` (never overflows `i32`).
    #[inline]
    pub const fn right(self) -> i64 {
        (self.x as i64) + (self.width as i64)
    }

    /// Exclusive bottom edge in `i64` (never overflows `i32`).
    #[inline]
    pub const fn bottom(self) -> i64 {
        (self.y as i64) + (self.height as i64)
    }

    /// Area in pixels (overflow-safe `u64`).
    #[inline]
    pub const fn area(self) -> u64 {
        (self.width as u64) * (self.height as u64)
    }

    /// Overflow-safe intersection of two rectangles.
    pub fn intersect(self, other: Self) -> Option<Self> {
        if self.is_empty() || other.is_empty() {
            return None;
        }
        let x0 = (self.x as i64).max(other.x as i64);
        let y0 = (self.y as i64).max(other.y as i64);
        let x1 = self.right().min(other.right());
        let y1 = self.bottom().min(other.bottom());
        if x1 <= x0 || y1 <= y0 {
            return None;
        }
        Some(Self {
            x: x0 as i32,
            y: y0 as i32,
            width: (x1 - x0) as u32,
            height: (y1 - y0) as u32,
        })
    }

    /// Overflow-safe bounding union of two rectangles (ignoring empty inputs).
    pub fn union(self, other: Self) -> Self {
        if self.is_empty() {
            return other;
        }
        if other.is_empty() {
            return self;
        }
        let x0 = (self.x as i64).min(other.x as i64);
        let y0 = (self.y as i64).min(other.y as i64);
        let x1 = self.right().max(other.right());
        let y1 = self.bottom().max(other.bottom());
        Self {
            x: x0.clamp(i32::MIN as i64, i32::MAX as i64) as i32,
            y: y0.clamp(i32::MIN as i64, i32::MAX as i64) as i32,
            width: (x1 - x0).clamp(0, u32::MAX as i64) as u32,
            height: (y1 - y0).clamp(0, u32::MAX as i64) as u32,
        }
    }

    /// Returns `true` if point `(px, py)` lies inside this rectangle.
    #[inline]
    pub const fn contains(self, px: i32, py: i32) -> bool {
        if self.is_empty() {
            return false;
        }
        let x = px as i64;
        let y = py as i64;
        x >= (self.x as i64) && x < self.right() && y >= (self.y as i64) && y < self.bottom()
    }

    /// Returns `true` if `self` completely contains `other`.
    #[inline]
    pub const fn contains_rect(self, other: Self) -> bool {
        if other.is_empty() {
            return true;
        }
        if self.is_empty() {
            return false;
        }
        (self.x as i64) <= (other.x as i64)
            && (self.y as i64) <= (other.y as i64)
            && self.right() >= other.right()
            && self.bottom() >= other.bottom()
    }

    /// Shrink (positive `dx`/`dy`) or expand (negative `dx`/`dy`) symmetrically without overflow.
    pub fn inset(self, dx: i32, dy: i32) -> Self {
        let nx0 = (self.x as i64).saturating_add(dx as i64);
        let ny0 = (self.y as i64).saturating_add(dy as i64);
        let nx1 = self.right().saturating_sub(dx as i64);
        let ny1 = self.bottom().saturating_sub(dy as i64);
        let x = nx0.clamp(i32::MIN as i64, i32::MAX as i64) as i32;
        let y = ny0.clamp(i32::MIN as i64, i32::MAX as i64) as i32;
        let width = nx1.saturating_sub(x as i64).clamp(0, u32::MAX as i64) as u32;
        let height = ny1.saturating_sub(y as i64).clamp(0, u32::MAX as i64) as u32;
        Self {
            x,
            y,
            width,
            height,
        }
    }

    /// Scale coordinates using Wayland `wp_fractional_scale_v1` units (`120 == 1.0x`).
    ///
    /// Edge-based rounding guarantees adjacent rectangles remain gap-free and non-overlapping.
    pub fn scale_fractional(self, scale_120: u32) -> Self {
        if scale_120 == 0 || self.is_empty() {
            return Self::ZERO;
        }
        let s = i128::from(scale_120);
        let scale_edge = |v: i64| -> i128 { (i128::from(v) * s + 60).div_euclid(120) };
        let x0 = scale_edge(self.x as i64);
        let y0 = scale_edge(self.y as i64);
        let x1 = scale_edge(self.right());
        let y1 = scale_edge(self.bottom());
        let x = x0.clamp(i128::from(i32::MIN), i128::from(i32::MAX)) as i32;
        let y = y0.clamp(i128::from(i32::MIN), i128::from(i32::MAX)) as i32;
        let width = (x1 - i128::from(x)).clamp(0, i128::from(u32::MAX)) as u32;
        let height = (y1 - i128::from(y)).clamp(0, i128::from(u32::MAX)) as u32;
        Self {
            x,
            y,
            width,
            height,
        }
    }

    /// Return `true` if `self` and `other` overlap or touch edge-to-edge.
    #[inline]
    pub const fn overlaps_or_touches(self, other: Self) -> bool {
        if self.is_empty() || other.is_empty() {
            return false;
        }
        (self.x as i64) <= other.right()
            && (other.x as i64) <= self.right()
            && (self.y as i64) <= other.bottom()
            && (other.y as i64) <= self.bottom()
    }
}

/// Stable identifier for an uploaded or registered client texture.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TextureId(pub u64);

/// Supported 32-bit little-endian pixel formats.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PixelFormat {
    /// Opaque `[B, G, R, X]` (matches `DRM_FORMAT_XRGB8888` / `WL_SHM_FORMAT_XRGB8888`).
    Xrgb8888,
    /// Premultiplied-alpha `[B, G, R, A]` (matches `DRM_FORMAT_ARGB8888` / `WL_SHM_FORMAT_ARGB8888`).
    Argb8888,
    /// Straight-alpha `[B, G, R, A]` for non-premultiplied CPU surfaces.
    Argb8888Straight,
}

impl PixelFormat {
    #[inline]
    pub const fn bytes_per_pixel(self) -> u32 {
        4
    }

    #[inline]
    pub const fn drm_fourcc(self) -> u32 {
        match self {
            Self::Xrgb8888 => DRM_FORMAT_XRGB8888,
            Self::Argb8888 | Self::Argb8888Straight => DRM_FORMAT_ARGB8888,
        }
    }
}

/// Borrowed view over a 2D CPU pixel buffer.
#[derive(Clone, Copy, Debug)]
pub struct TextureRef<'a> {
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub format: PixelFormat,
    pub pixels: &'a [u8],
}

impl<'a> TextureRef<'a> {
    /// Validate dimensions, stride, and backing slice length without overflow.
    pub fn validate(&self) -> Result<()> {
        if self.width == 0 || self.height == 0 {
            return Err(Error::InvalidInput);
        }
        let min_stride = self
            .width
            .checked_mul(self.format.bytes_per_pixel())
            .ok_or(Error::InvalidInput)?;
        if self.stride < min_stride {
            return Err(Error::InvalidInput);
        }
        let required = (self.height as usize)
            .checked_mul(self.stride as usize)
            .ok_or(Error::InvalidInput)?;
        if self.pixels.len() < required {
            return Err(Error::InvalidInput);
        }
        Ok(())
    }
}

/// Zero-copy Linux DMA-BUF import descriptor (from Wayland `zwp_linux_dmabuf_v1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DmabufDesc {
    /// File descriptor (or synthetic ID in Tier 1 simulation).
    pub fd: i32,
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub offset: u32,
    pub fourcc: u32,
    pub modifier: u64,
}

impl DmabufDesc {
    /// Basic descriptor validation before DRM PRIME / EGL / Vulkan import.
    pub fn validate(&self) -> Result<()> {
        if self.fd < 0 || self.width == 0 || self.height == 0 {
            return Err(Error::InvalidInput);
        }
        let min_stride = self.width.checked_mul(4).ok_or(Error::InvalidInput)?;
        if self.stride < min_stride {
            return Err(Error::InvalidInput);
        }
        if self.fourcc != DRM_FORMAT_XRGB8888 && self.fourcc != DRM_FORMAT_ARGB8888 {
            return Err(Error::InvalidInput);
        }
        Ok(())
    }
}

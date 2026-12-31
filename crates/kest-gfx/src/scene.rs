//! Bounded 2D compositor draw list and deterministic texture store.

use std::collections::BTreeMap;

use kest_proto::{Error, Result};

use crate::types::{Color, PixelFormat, Rect, TextureId, TextureRef};

/// Maximum number of commands permitted in a single frame [`DrawList`].
pub const MAX_DRAW_COMMANDS: usize = 8_192;

/// Maximum nested `ClipPush` depth permitted in a single frame [`DrawList`].
pub const MAX_CLIP_DEPTH: usize = 32;

/// Single 2D rendering primitive in a compositor frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DrawCmd {
    /// Fill the entire active clip/damage region with an opaque or blended color.
    Clear(Color),
    /// Axis-aligned solid or alpha-blended rectangle.
    Rect { rect: Rect, color: Color },
    /// Anti-aliased SDF rounded rectangle with optional crisp inner border.
    RoundedRect {
        rect: Rect,
        radius_px: u16,
        fill: Color,
        border_width: u16,
        border_color: Color,
    },
    /// Smooth vertical linear gradient from `top` to `bottom`.
    LinearGradient {
        rect: Rect,
        top: Color,
        bottom: Color,
    },
    /// Soft rounded drop shadow behind `rect`.
    Shadow {
        rect: Rect,
        radius_px: u16,
        spread_px: u16,
        blur_px: u16,
        offset_x: i32,
        offset_y: i32,
        color: Color,
    },
    /// Crisp bitmap glyph string rendered with integer scale (`>= 1`).
    Text {
        x: i32,
        y: i32,
        text: String,
        color: Color,
        scale: u8,
    },
    /// Client/surface texture blit with optional sub-rect crop (`src_width`/`src_height == 0`
    /// selects the full remaining texture extent), scaling, opacity, and rounded corner clip.
    TextureBlit {
        dst: Rect,
        src_x: u32,
        src_y: u32,
        src_width: u32,
        src_height: u32,
        texture_id: TextureId,
        opacity: u8,
        radius_px: u16,
    },
    /// Push a clip rectangle (intersected with the active clip).
    ClipPush(Rect),
    /// Pop the most recent clip rectangle.
    ClipPop,
}

impl DrawCmd {
    /// Conservative axis-aligned bounding rectangle of pixels modified by this command
    /// (clipped to `output_bounds`), or `None` for clip-stack markers and empty commands.
    pub fn bounds(&self, output_bounds: Rect) -> Option<Rect> {
        let raw = match self {
            Self::Clear(_) => output_bounds,
            Self::Rect { rect, .. }
            | Self::RoundedRect { rect, .. }
            | Self::LinearGradient { rect, .. } => *rect,
            Self::Shadow {
                rect,
                spread_px,
                blur_px,
                offset_x,
                offset_y,
                ..
            } => {
                if rect.is_empty() {
                    return None;
                }
                let shifted = Rect::new(
                    rect.x.saturating_add(*offset_x),
                    rect.y.saturating_add(*offset_y),
                    rect.width,
                    rect.height,
                );
                let sp = i32::from(*spread_px);
                let bl = i32::from(*blur_px);
                let base = shifted.inset(-sp, -sp);
                if base.is_empty() {
                    return None;
                }
                base.inset(-bl, -bl)
            }
            Self::Text {
                x, y, text, scale, ..
            } => {
                let (w, h) = crate::font::measure_text(text, *scale);
                Rect::new(*x, *y, w, h)
            }
            Self::TextureBlit { dst, .. } => *dst,
            Self::ClipPush(_) | Self::ClipPop => return None,
        };
        raw.intersect(output_bounds)
    }
}

/// Bounded sequence of [`DrawCmd`]s with enforced clip-stack balance.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DrawList {
    commands: Vec<DrawCmd>,
    clip_depth: usize,
}

impl DrawList {
    /// Construct an empty draw list.
    pub fn new() -> Self {
        Self::default()
    }

    /// Construct an empty draw list with pre-allocated capacity (capped at [`MAX_DRAW_COMMANDS`]).
    pub fn with_capacity(cap: usize) -> Self {
        Self {
            commands: Vec::with_capacity(cap.min(MAX_DRAW_COMMANDS)),
            clip_depth: 0,
        }
    }

    /// Append a command, enforcing [`MAX_DRAW_COMMANDS`] and clip-stack invariants.
    pub fn push(&mut self, cmd: DrawCmd) -> Result<()> {
        if self.commands.len() >= MAX_DRAW_COMMANDS {
            return Err(Error::InvalidInput);
        }
        match &cmd {
            DrawCmd::ClipPush(_) => {
                if self.clip_depth >= MAX_CLIP_DEPTH {
                    return Err(Error::InvalidInput);
                }
                self.clip_depth += 1;
            }
            DrawCmd::ClipPop => {
                if self.clip_depth == 0 {
                    return Err(Error::InvalidInput);
                }
                self.clip_depth -= 1;
            }
            _ => {}
        }
        self.commands.push(cmd);
        Ok(())
    }

    pub fn clear(&mut self, color: Color) -> Result<()> {
        self.push(DrawCmd::Clear(color))
    }

    pub fn fill_rect(&mut self, rect: Rect, color: Color) -> Result<()> {
        self.push(DrawCmd::Rect { rect, color })
    }

    pub fn rounded_rect(
        &mut self,
        rect: Rect,
        radius_px: u16,
        fill: Color,
        border_width: u16,
        border_color: Color,
    ) -> Result<()> {
        self.push(DrawCmd::RoundedRect {
            rect,
            radius_px,
            fill,
            border_width,
            border_color,
        })
    }

    pub fn linear_gradient(&mut self, rect: Rect, top: Color, bottom: Color) -> Result<()> {
        self.push(DrawCmd::LinearGradient { rect, top, bottom })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn shadow(
        &mut self,
        rect: Rect,
        radius_px: u16,
        spread_px: u16,
        blur_px: u16,
        offset_x: i32,
        offset_y: i32,
        color: Color,
    ) -> Result<()> {
        self.push(DrawCmd::Shadow {
            rect,
            radius_px,
            spread_px,
            blur_px,
            offset_x,
            offset_y,
            color,
        })
    }

    pub fn text(
        &mut self,
        x: i32,
        y: i32,
        text: impl Into<String>,
        color: Color,
        scale: u8,
    ) -> Result<()> {
        self.push(DrawCmd::Text {
            x,
            y,
            text: text.into(),
            color,
            scale: scale.max(1),
        })
    }

    pub fn texture_blit(
        &mut self,
        dst: Rect,
        src_x: u32,
        src_y: u32,
        texture_id: TextureId,
        opacity: u8,
        radius_px: u16,
    ) -> Result<()> {
        self.push(DrawCmd::TextureBlit {
            dst,
            src_x,
            src_y,
            src_width: 0,
            src_height: 0,
            texture_id,
            opacity,
            radius_px,
        })
    }

    /// Append a cropped sub-rectangle texture blit (`src_width`/`src_height` in source texels).
    #[allow(clippy::too_many_arguments)]
    pub fn texture_blit_subrect(
        &mut self,
        dst: Rect,
        src_x: u32,
        src_y: u32,
        src_width: u32,
        src_height: u32,
        texture_id: TextureId,
        opacity: u8,
        radius_px: u16,
    ) -> Result<()> {
        self.push(DrawCmd::TextureBlit {
            dst,
            src_x,
            src_y,
            src_width,
            src_height,
            texture_id,
            opacity,
            radius_px,
        })
    }

    pub fn push_clip(&mut self, rect: Rect) -> Result<()> {
        self.push(DrawCmd::ClipPush(rect))
    }

    pub fn pop_clip(&mut self) -> Result<()> {
        self.push(DrawCmd::ClipPop)
    }

    /// Validate command count and balanced `ClipPush`/`ClipPop` nesting.
    pub fn validate(&self) -> Result<()> {
        if self.commands.len() > MAX_DRAW_COMMANDS {
            return Err(Error::InvalidInput);
        }
        let mut depth: usize = 0;
        for cmd in &self.commands {
            match cmd {
                DrawCmd::ClipPush(_) => {
                    if depth >= MAX_CLIP_DEPTH {
                        return Err(Error::InvalidInput);
                    }
                    depth += 1;
                }
                DrawCmd::ClipPop => {
                    if depth == 0 {
                        return Err(Error::InvalidInput);
                    }
                    depth -= 1;
                }
                _ => {}
            }
        }
        if depth != 0 {
            return Err(Error::InvalidInput);
        }
        Ok(())
    }

    #[inline]
    pub fn commands(&self) -> &[DrawCmd] {
        &self.commands
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.commands.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.commands.is_empty()
    }

    #[inline]
    pub fn clip_depth(&self) -> usize {
        self.clip_depth
    }

    /// Remove all commands and reset clip depth.
    pub fn reset(&mut self) {
        self.commands.clear();
        self.clip_depth = 0;
    }
}

/// Owned 2D CPU pixel buffer stored in a [`TextureStore`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnedTexture {
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub format: PixelFormat,
    pub pixels: Vec<u8>,
}

impl OwnedTexture {
    pub fn new(
        width: u32,
        height: u32,
        stride: u32,
        format: PixelFormat,
        pixels: Vec<u8>,
    ) -> Result<Self> {
        let view = TextureRef {
            width,
            height,
            stride,
            format,
            pixels: &pixels,
        };
        view.validate()?;
        Ok(Self {
            width,
            height,
            stride,
            format,
            pixels,
        })
    }

    #[inline]
    pub fn as_ref(&self) -> TextureRef<'_> {
        TextureRef {
            width: self.width,
            height: self.height,
            stride: self.stride,
            format: self.format,
            pixels: &self.pixels,
        }
    }
}

/// Deterministic texture registry (`BTreeMap`-backed) used during frame rasterization.
#[derive(Clone, Debug, Default)]
pub struct TextureStore {
    textures: BTreeMap<TextureId, (OwnedTexture, u64)>,
    next_gen: u64,
}

impl TextureStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Validate and register (or replace) a texture under `id`, bumping its generation.
    pub fn insert(
        &mut self,
        id: TextureId,
        width: u32,
        height: u32,
        stride: u32,
        format: PixelFormat,
        pixels: Vec<u8>,
    ) -> Result<()> {
        let tex = OwnedTexture::new(width, height, stride, format, pixels)?;
        self.next_gen = self.next_gen.wrapping_add(1).max(1);
        self.textures.insert(id, (tex, self.next_gen));
        Ok(())
    }

    /// Borrow a texture by ID.
    #[inline]
    pub fn get(&self, id: TextureId) -> Option<TextureRef<'_>> {
        self.textures.get(&id).map(|(t, _)| t.as_ref())
    }

    /// Return the monotonic mutation generation for `id`, if present.
    #[inline]
    pub fn generation(&self, id: TextureId) -> Option<u64> {
        self.textures.get(&id).map(|(_, g)| *g)
    }

    /// Remove and return a texture by ID.
    pub fn remove(&mut self, id: TextureId) -> Option<OwnedTexture> {
        self.textures.remove(&id).map(|(t, _)| t)
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.textures.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.textures.is_empty()
    }
}

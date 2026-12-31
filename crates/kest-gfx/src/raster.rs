//! Deterministic pure-safe integer `XRGB8888` rasterizer and framebuffer.
//!
//! Uses exclusively exact integer arithmetic (zero floating-point operations) so rendered
//! frames are bit-exact across platforms and damage-clipped rendering produces zero
//! differing pixels compared to full-frame rendering.

use kest_proto::{Error, Result};

use crate::damage::DamageTracker;
use crate::font::{GLYPH_HEIGHT, GLYPH_WIDTH, glyph_pixel, lookup_glyph};
use crate::scene::{DrawCmd, DrawList, MAX_CLIP_DEPTH, TextureStore};
use crate::types::{Color, PixelFormat, Rect, TextureRef};

/// Maximum permitted framebuffer dimension in pixels (prevents runaway allocations).
pub const MAX_FB_DIMENSION: u32 = 16_384;

/// Owned little-endian `XRGB8888` (`[B, G, R, 0xFF]`) pixel framebuffer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Framebuffer {
    width: u32,
    height: u32,
    pixels: Vec<u8>,
}

impl Framebuffer {
    /// Allocate an opaque-black `XRGB8888` framebuffer of `(width, height)`.
    pub fn new(width: u32, height: u32) -> Result<Self> {
        if width == 0 || height == 0 || width > MAX_FB_DIMENSION || height > MAX_FB_DIMENSION {
            return Err(Error::InvalidInput);
        }
        let byte_len = (width as usize)
            .checked_mul(height as usize)
            .and_then(|n| n.checked_mul(4))
            .ok_or(Error::InvalidInput)?;
        let mut pixels = vec![0u8; byte_len];
        for px in pixels.as_chunks_mut::<4>().0 {
            px[3] = 0xFF;
        }
        Ok(Self {
            width,
            height,
            pixels,
        })
    }

    #[inline]
    pub const fn width(&self) -> u32 {
        self.width
    }

    #[inline]
    pub const fn height(&self) -> u32 {
        self.height
    }

    #[inline]
    pub const fn stride(&self) -> u32 {
        self.width * 4
    }

    #[inline]
    pub const fn bounds(&self) -> Rect {
        Rect::new(0, 0, self.width, self.height)
    }

    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        &self.pixels
    }

    #[inline]
    pub fn as_bytes_mut(&mut self) -> &mut [u8] {
        &mut self.pixels
    }

    #[inline]
    pub fn into_bytes(self) -> Vec<u8> {
        self.pixels
    }

    /// Inspect pixel `(x, y)` as `(r, g, b)`.
    pub fn get_pixel_rgb(&self, x: u32, y: u32) -> Option<(u8, u8, u8)> {
        if x >= self.width || y >= self.height {
            return None;
        }
        let off = ((y as usize) * (self.width as usize) + (x as usize)) * 4;
        Some((self.pixels[off + 2], self.pixels[off + 1], self.pixels[off]))
    }

    /// Inspect pixel `(x, y)` as little-endian `XRGB8888` (`0xFFRRGGBB`).
    pub fn get_pixel_u32(&self, x: u32, y: u32) -> Option<u32> {
        let (r, g, b) = self.get_pixel_rgb(x, y)?;
        Some(0xFF00_0000 | (u32::from(r) << 16) | (u32::from(g) << 8) | u32::from(b))
    }

    /// Convert framebuffer contents to tightly packed `RGB24` (`[R, G, B, ...]`) for screenshots.
    pub fn to_rgb24(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity((self.width as usize) * (self.height as usize) * 3);
        for px in self.pixels.as_chunks::<4>().0 {
            out.push(px[2]);
            out.push(px[1]);
            out.push(px[0]);
        }
        out
    }

    /// Deterministic CRC-32 digest of the raw `XRGB8888` pixel buffer.
    #[inline]
    pub fn crc32(&self) -> u32 {
        kest_proto::crc32(&self.pixels)
    }

    /// Count pixels that differ between `self` and `other` (or `None` on dimension mismatch).
    pub fn diff_pixels(&self, other: &Self) -> Option<usize> {
        if self.width != other.width || self.height != other.height {
            return None;
        }
        let mut diffs = 0usize;
        for (a, b) in self
            .pixels
            .as_chunks::<4>()
            .0
            .iter()
            .zip(other.pixels.as_chunks::<4>().0.iter())
        {
            if a != b {
                diffs += 1;
            }
        }
        Some(diffs)
    }
}

/// Render an entire [`DrawList`] across the full framebuffer bounds.
pub fn render_full(fb: &mut Framebuffer, list: &DrawList, textures: &TextureStore) -> Result<()> {
    let bounds = fb.bounds();
    render_damaged(fb, list, textures, &[bounds])
}

/// Minimum opaque area (pixels) to track as an occlusion-culling blocker.
const MIN_OCCLUDER_AREA: u64 = 16_384;
/// Maximum sub-rectangles produced when splitting a clipped region against opaque occluders.
const MAX_VISIBLE_PIECES: usize = 16;

fn opaque_inner_rect(rect: Rect, radius_px: u16) -> Rect {
    if radius_px == 0 {
        rect
    } else {
        let r = u32::from(radius_px)
            .min(rect.width / 2)
            .min(rect.height / 2) as i32;
        rect.inset(r, 1)
    }
}

fn resolve_tex_crop(tex: TextureRef<'_>, src_crop: (u32, u32, u32, u32)) -> Option<(u32, u32)> {
    let (src_x, src_y, req_w, req_h) = src_crop;
    let (aw, ah) = (
        tex.width.saturating_sub(src_x),
        tex.height.saturating_sub(src_y),
    );
    let sw = if req_w == 0 { aw } else { req_w.min(aw) };
    let sh = if req_h == 0 { ah } else { req_h.min(ah) };
    (sw > 0 && sh > 0).then_some((sw, sh))
}

fn opaque_occluder_rect(cmd: &DrawCmd, clip: Rect, textures: &TextureStore) -> Option<Rect> {
    let raw = match cmd {
        DrawCmd::Clear(c) if c.a == 255 => clip,
        DrawCmd::Rect { rect, color } if color.a == 255 => *rect,
        DrawCmd::LinearGradient { rect, top, bottom } if top.a == 255 && bottom.a == 255 => *rect,
        DrawCmd::RoundedRect {
            rect,
            radius_px,
            fill,
            border_width,
            border_color,
        } if fill.a == 255 && (*border_width == 0 || border_color.a == 255) => {
            opaque_inner_rect(*rect, *radius_px)
        }
        DrawCmd::TextureBlit {
            dst,
            src_x,
            src_y,
            src_width,
            src_height,
            texture_id,
            opacity: 255,
            radius_px,
        } => {
            let tex = textures.get(*texture_id)?;
            if tex.format != PixelFormat::Xrgb8888 || tex.validate().is_err() {
                return None;
            }
            resolve_tex_crop(tex, (*src_x, *src_y, *src_width, *src_height))?;
            opaque_inner_rect(*dst, *radius_px)
        }
        _ => return None,
    };
    raw.intersect(clip)
        .filter(|r| r.area() >= MIN_OCCLUDER_AREA)
}

fn subtract_rect(r: Rect, occ: Rect, out: &mut Vec<Rect>) {
    let Some(c) = r.intersect(occ) else {
        out.push(r);
        return;
    };
    if c == r {
        return;
    }
    let candidates = [
        (
            c.y > r.y,
            Rect::new(r.x, r.y, r.width, (c.y - r.y).max(0) as u32),
        ),
        (
            r.bottom() > c.bottom(),
            Rect::new(
                r.x,
                c.bottom() as i32,
                r.width,
                (r.bottom() - c.bottom()).max(0) as u32,
            ),
        ),
        (
            c.x > r.x,
            Rect::new(r.x, c.y, (c.x - r.x).max(0) as u32, c.height),
        ),
        (
            r.right() > c.right(),
            Rect::new(
                c.right() as i32,
                c.y,
                (r.right() - c.right()).max(0) as u32,
                c.height,
            ),
        ),
    ];
    for (keep, sub) in candidates {
        if keep {
            out.push(sub);
        }
    }
}

fn step_clip(stack: &mut Vec<Option<Rect>>, cmd: &DrawCmd) -> bool {
    match cmd {
        DrawCmd::ClipPush(rect) => {
            let next = stack
                .last()
                .copied()
                .flatten()
                .and_then(|cur| cur.intersect(*rect));
            stack.push(next);
            true
        }
        DrawCmd::ClipPop => {
            if stack.len() > 1 {
                stack.pop();
            }
            true
        }
        _ => false,
    }
}

fn cull_visible(
    initial: Rect,
    occluders: &[(usize, Rect)],
    min_idx: usize,
    vis: &mut Vec<Rect>,
    next_vis: &mut Vec<Rect>,
) {
    vis.clear();
    vis.push(initial);
    for &(occ_idx, occ) in occluders {
        if occ_idx < min_idx {
            continue;
        }
        next_vis.clear();
        for &r in vis.iter() {
            subtract_rect(r, occ, next_vis);
        }
        if next_vis.len() > MAX_VISIBLE_PIECES {
            break;
        }
        std::mem::swap(vis, next_vis);
        if vis.is_empty() {
            break;
        }
    }
}

/// Render a [`DrawList`] restricted strictly to the provided `damage` rectangles.
///
/// Invariant: overlapping input damage rectangles are normalized into pairwise-disjoint clips
/// and pre-cleared to opaque black whenever `list` does not begin with an opaque full `Clear`,
/// guaranteeing bit-for-bit identical output vs [`render_full`] on a fresh framebuffer.
pub fn render_damaged(
    fb: &mut Framebuffer,
    list: &DrawList,
    textures: &TextureStore,
    damage: &[Rect],
) -> Result<()> {
    list.validate()?;
    if damage.is_empty() {
        return Ok(());
    }
    let normalized = DamageTracker::normalize_disjoint(fb.bounds(), damage);
    if normalized.is_empty() {
        return Ok(());
    }
    let starts_with_opaque_clear =
        matches!(list.commands().first(), Some(DrawCmd::Clear(c)) if c.a == 255);
    let mut clip_stack: Vec<Option<Rect>> = Vec::with_capacity(MAX_CLIP_DEPTH + 1);
    let mut occluders: Vec<(usize, Rect)> = Vec::new();
    let mut vis: Vec<Rect> = Vec::with_capacity(MAX_VISIBLE_PIECES);
    let mut next_vis: Vec<Rect> = Vec::with_capacity(MAX_VISIBLE_PIECES);
    let cmds = list.commands();

    for dmg in normalized {
        occluders.clear();
        clip_stack.clear();
        clip_stack.push(Some(dmg));
        for (idx, cmd) in cmds.iter().enumerate() {
            if !step_clip(&mut clip_stack, cmd)
                && let Some(clip) = clip_stack.last().copied().flatten()
                && let Some(occ) = opaque_occluder_rect(cmd, clip, textures)
            {
                occluders.push((idx, occ));
            }
        }
        if !starts_with_opaque_clear {
            cull_visible(dmg, &occluders, 0, &mut vis, &mut next_vis);
            for &r in &vis {
                draw_rect(fb, r, Color::BLACK, r);
            }
        }
        clip_stack.clear();
        clip_stack.push(Some(dmg));
        for (idx, cmd) in cmds.iter().enumerate() {
            if step_clip(&mut clip_stack, cmd) {
                continue;
            }
            let Some(clip) = clip_stack.last().copied().flatten() else {
                continue;
            };
            let Some(cmd_box) = cmd.bounds(clip) else {
                continue;
            };
            if occluders.is_empty() || cmd_box.area() < 4_096 {
                exec_cmd(fb, cmd, clip, textures);
                continue;
            }
            cull_visible(cmd_box, &occluders, idx + 1, &mut vis, &mut next_vis);
            for &sub in &vis {
                exec_cmd(fb, cmd, sub, textures);
            }
        }
    }
    Ok(())
}

fn exec_cmd(fb: &mut Framebuffer, cmd: &DrawCmd, clip: Rect, textures: &TextureStore) {
    match cmd {
        DrawCmd::Clear(color) => draw_rect(fb, clip, *color, clip),
        DrawCmd::Rect { rect, color } => draw_rect(fb, *rect, *color, clip),
        DrawCmd::RoundedRect {
            rect,
            radius_px,
            fill,
            border_width,
            border_color,
        } => draw_rounded_rect(
            fb,
            *rect,
            *radius_px,
            *fill,
            *border_width,
            *border_color,
            clip,
        ),
        DrawCmd::LinearGradient { rect, top, bottom } => {
            draw_linear_gradient(fb, *rect, *top, *bottom, clip);
        }
        DrawCmd::Shadow {
            rect,
            radius_px,
            spread_px,
            blur_px,
            offset_x,
            offset_y,
            color,
        } => draw_shadow(
            fb, *rect, *radius_px, *spread_px, *blur_px, *offset_x, *offset_y, *color, clip,
        ),
        DrawCmd::Text {
            x,
            y,
            text,
            color,
            scale,
        } => draw_text(fb, *x, *y, text, *color, *scale, clip),
        DrawCmd::TextureBlit {
            dst,
            src_x,
            src_y,
            src_width,
            src_height,
            texture_id,
            opacity,
            radius_px,
        } => {
            if let Some(tex) = textures.get(*texture_id) {
                draw_texture_blit(
                    fb,
                    *dst,
                    (*src_x, *src_y, *src_width, *src_height),
                    tex,
                    *opacity,
                    *radius_px,
                    clip,
                );
            }
        }
        DrawCmd::ClipPush(_) | DrawCmd::ClipPop => {}
    }
}

#[inline]
const fn scale_alpha(a: u8, b: u8) -> u8 {
    ((a as u32 * b as u32 + 127) / 255) as u8
}

#[inline]
const fn blend_chan(src: u8, dst: u8, alpha: u8) -> u8 {
    let a = alpha as u32;
    ((src as u32 * a + dst as u32 * (255 - a) + 127) / 255) as u8
}

#[inline]
fn blend_pixel(dst: &mut [u8], r: u8, g: u8, b: u8, a: u8) {
    if a == 0 {
        return;
    }
    if a == 255 {
        dst[0] = b;
        dst[1] = g;
        dst[2] = r;
        dst[3] = 0xFF;
        return;
    }
    dst[0] = blend_chan(b, dst[0], a);
    dst[1] = blend_chan(g, dst[1], a);
    dst[2] = blend_chan(r, dst[2], a);
    dst[3] = 0xFF;
}

#[inline]
fn blend_premultiplied_over(dst: &mut [u8], sr: u8, sg: u8, sb: u8, sa: u8) {
    if sa == 0 && sr == 0 && sg == 0 && sb == 0 {
        return;
    }
    let inv = 255 - u32::from(sa);
    let b = ((u32::from(sb) * 255 + u32::from(dst[0]) * inv + 127) / 255).min(255) as u8;
    let g = ((u32::from(sg) * 255 + u32::from(dst[1]) * inv + 127) / 255).min(255) as u8;
    let r = ((u32::from(sr) * 255 + u32::from(dst[2]) * inv + 127) / 255).min(255) as u8;
    dst[0] = b;
    dst[1] = g;
    dst[2] = r;
    dst[3] = 0xFF;
}

#[inline]
fn blend_premultiplied(dst: &mut [u8], pr: u32, pg: u32, pb: u32, total_a: u8) {
    if total_a == 0 {
        return;
    }
    let inv = 255 - u32::from(total_a);
    let b = ((pb + u32::from(dst[0]) * inv + 127) / 255).min(255) as u8;
    let g = ((pg + u32::from(dst[1]) * inv + 127) / 255).min(255) as u8;
    let r = ((pr + u32::from(dst[2]) * inv + 127) / 255).min(255) as u8;
    dst[0] = b;
    dst[1] = g;
    dst[2] = r;
    dst[3] = 0xFF;
}

/// Exact integer signed distance (256 subpixel units per pixel) for a rounded rectangle.
///
/// Negative inside, zero on boundary, positive outside; strictly symmetric in X and Y.
#[inline]
fn rounded_rect_sdf_fp(px: i32, py: i32, rect: Rect, radius: u32) -> i64 {
    let r = i64::from(radius.min(rect.width / 2).min(rect.height / 2));
    let w = i64::from(rect.width);
    let h = i64::from(rect.height);
    let cx2 = 2 * i64::from(rect.x) + w;
    let cy2 = 2 * i64::from(rect.y) + h;
    let dx2 = (2 * i64::from(px) + 1 - cx2).abs();
    let dy2 = (2 * i64::from(py) + 1 - cy2).abs();
    let r_fp = r * 256;
    let qx = dx2 * 128 - (w * 128 - r_fp);
    let qy = dy2 * 128 - (h * 128 - r_fp);
    if qx > 0 && qy > 0 {
        let dist_sq = (qx as u128) * (qx as u128) + (qy as u128) * (qy as u128);
        let s = dist_sq.isqrt();
        let rounded = if dist_sq - s * s > s { s + 1 } else { s };
        (rounded as i64) - r_fp
    } else {
        qx.max(qy) - r_fp
    }
}

/// Convert fixed-point signed distance (1px = 256 units) to `[0, 255]` analytic AA coverage.
#[inline]
const fn sdf_coverage(sd_fp: i64) -> u8 {
    if sd_fp <= -128 {
        255
    } else if sd_fp >= 128 {
        0
    } else {
        (((128 - sd_fp) * 255 + 128) / 256) as u8
    }
}

#[inline]
fn fill_span_color(row: &mut [u8], color: Color) {
    if color.a == 0 {
        return;
    }
    if color.a == 255 {
        let px_bytes = [color.b, color.g, color.r, 0xFF];
        for chunk in row.as_chunks_mut::<4>().0 {
            *chunk = px_bytes;
        }
    } else {
        for chunk in row.as_chunks_mut::<4>().0 {
            blend_pixel(chunk, color.r, color.g, color.b, color.a);
        }
    }
}

fn draw_rect(fb: &mut Framebuffer, rect: Rect, color: Color, clip: Rect) {
    if color.a == 0 {
        return;
    }
    let Some(area) = rect.intersect(clip) else {
        return;
    };
    let stride = fb.stride() as usize;
    let x0 = area.x as usize;
    let x1 = x0 + area.width as usize;
    let y0 = area.y as usize;
    let y1 = y0 + area.height as usize;

    for y in y0..y1 {
        let row = &mut fb.pixels[y * stride + x0 * 4..y * stride + x1 * 4];
        fill_span_color(row, color);
    }
}

/// Compute the horizontal interior span `[fast_x0, fast_x1)` within `[area_x0, area_x1)` where
/// `rounded_rect_sdf_fp(px, py, rect, r) <= -(margin * 256 + 128)` is mathematically guaranteed.
#[inline]
fn interior_span_x(
    py: i32,
    rect: Rect,
    r: i32,
    margin: i32,
    area_x0: i32,
    area_x1: i32,
) -> Option<(i32, i32)> {
    let ry0 = i64::from(rect.y);
    let ry1 = ry0 + i64::from(rect.height);
    let py64 = i64::from(py);
    let m64 = i64::from(margin);
    if py64 < ry0 + m64 || py64 >= ry1 - m64 {
        return None;
    }
    let r64 = i64::from(r);
    let in_mid_y = py64 >= ry0 + r64 && py64 < ry1 - r64;
    let mx = if in_mid_y { m64 } else { r64.max(m64) };
    let rx0 = i64::from(rect.x);
    let rx1 = rx0 + i64::from(rect.width);
    let fx0 = i64::from(area_x0).max(rx0 + mx);
    let fx1 = i64::from(area_x1).min(rx1 - mx);
    (fx0 < fx1).then_some((fx0 as i32, fx1 as i32))
}

#[inline]
#[allow(clippy::too_many_arguments)]
fn shade_rounded_pixel(
    dst: &mut [u8],
    px: i32,
    py: i32,
    rect: Rect,
    rad: u32,
    fill: Color,
    border_width: u16,
    bw_fp: i64,
    border_color: Color,
) {
    let sd_outer = rounded_rect_sdf_fp(px, py, rect, rad);
    let cov_outer = sdf_coverage(sd_outer);
    if cov_outer == 0 {
        return;
    }
    if border_width == 0 {
        let a = scale_alpha(fill.a, cov_outer);
        blend_pixel(dst, fill.r, fill.g, fill.b, a);
        return;
    }
    let cov_fill = sdf_coverage(sd_outer + bw_fp);
    let cov_border = cov_outer.saturating_sub(cov_fill);
    let fa = scale_alpha(fill.a, cov_fill);
    let ba = scale_alpha(border_color.a, cov_border);
    match (fa, ba) {
        (0, 0) => {}
        (_, 0) => blend_pixel(dst, fill.r, fill.g, fill.b, fa),
        (0, _) => blend_pixel(dst, border_color.r, border_color.g, border_color.b, ba),
        _ => {
            let total_a = fa.saturating_add(ba);
            let pr = u32::from(fill.r) * u32::from(fa) + u32::from(border_color.r) * u32::from(ba);
            let pg = u32::from(fill.g) * u32::from(fa) + u32::from(border_color.g) * u32::from(ba);
            let pb = u32::from(fill.b) * u32::from(fa) + u32::from(border_color.b) * u32::from(ba);
            blend_premultiplied(dst, pr, pg, pb, total_a);
        }
    }
}

#[inline]
fn shade_row_with_span(
    pixels: &mut [u8],
    row_off: usize,
    x0: i32,
    x1: i32,
    span: Option<(i32, i32)>,
    mut edge: impl FnMut(&mut [u8], i32),
    mut mid: impl FnMut(&mut [u8], i32, i32),
) {
    if let Some((fx0, fx1)) = span {
        for px in x0..fx0 {
            let off = row_off + (px as usize) * 4;
            edge(&mut pixels[off..off + 4], px);
        }
        let s0 = row_off + (fx0 as usize) * 4;
        let s1 = row_off + (fx1 as usize) * 4;
        mid(&mut pixels[s0..s1], fx0, fx1);
        for px in fx1..x1 {
            let off = row_off + (px as usize) * 4;
            edge(&mut pixels[off..off + 4], px);
        }
    } else {
        for px in x0..x1 {
            let off = row_off + (px as usize) * 4;
            edge(&mut pixels[off..off + 4], px);
        }
    }
}

fn draw_rounded_rect(
    fb: &mut Framebuffer,
    rect: Rect,
    radius_px: u16,
    fill: Color,
    border_width: u16,
    border_color: Color,
    clip: Rect,
) {
    if radius_px == 0 && border_width == 0 {
        draw_rect(fb, rect, fill, clip);
        return;
    }
    if fill.a == 0 && (border_width == 0 || border_color.a == 0) {
        return;
    }
    let Some(area) = rect.intersect(clip) else {
        return;
    };
    let stride = fb.stride() as usize;
    let rad = u32::from(radius_px);
    let r_clamped = rad.min(rect.width / 2).min(rect.height / 2) as i32;
    let bw_fp = i64::from(border_width) * 256;
    let margin = i32::from(border_width).saturating_add(1);
    let area_x1 = area.x.saturating_add(area.width as i32);

    for py in area.y..area.y + area.height as i32 {
        let span = interior_span_x(py, rect, r_clamped, margin, area.x, area_x1);
        shade_row_with_span(
            &mut fb.pixels,
            (py as usize) * stride,
            area.x,
            area_x1,
            span,
            |dst, px| {
                shade_rounded_pixel(
                    dst,
                    px,
                    py,
                    rect,
                    rad,
                    fill,
                    border_width,
                    bw_fp,
                    border_color,
                );
            },
            |row, _, _| fill_span_color(row, fill),
        );
    }
}

fn draw_linear_gradient(fb: &mut Framebuffer, rect: Rect, top: Color, bottom: Color, clip: Rect) {
    if top.a == 0 && bottom.a == 0 {
        return;
    }
    let Some(area) = rect.intersect(clip) else {
        return;
    };
    let stride = fb.stride() as usize;
    let denom = u64::from(rect.height.saturating_sub(1).max(1));
    let half = denom / 2;
    let x0 = area.x as usize;
    let x1 = x0 + area.width as usize;

    for py in area.y..area.y + area.height as i32 {
        let dy = u64::try_from(i64::from(py) - i64::from(rect.y)).unwrap_or(0);
        let inv = denom.saturating_sub(dy);
        let lerp = |a: u8, b: u8| -> u8 {
            ((u64::from(a) * inv + u64::from(b) * dy + half) / denom) as u8
        };
        let r = lerp(top.r, bottom.r);
        let g = lerp(top.g, bottom.g);
        let b = lerp(top.b, bottom.b);
        let a = lerp(top.a, bottom.a);
        if a == 0 {
            continue;
        }
        let row = &mut fb.pixels[(py as usize) * stride + x0 * 4..(py as usize) * stride + x1 * 4];
        fill_span_color(row, Color::rgba(r, g, b, a));
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_shadow(
    fb: &mut Framebuffer,
    rect: Rect,
    radius_px: u16,
    spread_px: u16,
    blur_px: u16,
    offset_x: i32,
    offset_y: i32,
    color: Color,
    clip: Rect,
) {
    if color.a == 0 || rect.is_empty() {
        return;
    }
    let shifted = Rect::new(
        rect.x.saturating_add(offset_x),
        rect.y.saturating_add(offset_y),
        rect.width,
        rect.height,
    );
    let spread = i32::from(spread_px);
    let base = shifted.inset(-spread, -spread);
    if base.is_empty() {
        return;
    }
    let blur = i32::from(blur_px);
    let outer = base.inset(-blur, -blur);
    let Some(area) = outer.intersect(clip) else {
        return;
    };

    let rad = (u32::from(radius_px) + u32::from(spread_px))
        .min(base.width / 2)
        .min(base.height / 2);
    let blur_fp = i64::from(blur_px) * 256;
    let margin = i32::from(blur_px).saturating_add(1);
    let stride = fb.stride() as usize;
    let area_x1 = area.x.saturating_add(area.width as i32);

    let shadow_cov = |sd_fp: i64| -> u8 {
        if blur_fp == 0 {
            sdf_coverage(sd_fp)
        } else if sd_fp >= blur_fp {
            0
        } else if sd_fp <= -blur_fp {
            255
        } else {
            let t = ((blur_fp - sd_fp) * 256) / (2 * blur_fp);
            let smooth = (t * t * (768 - 2 * t) * 255 + (1 << 23)) >> 24;
            smooth.clamp(0, 255) as u8
        }
    };
    let shade_shadow_px = |dst: &mut [u8], px: i32, py: i32| {
        let cov = shadow_cov(rounded_rect_sdf_fp(px, py, base, rad));
        if cov == 0 {
            return;
        }
        let a = scale_alpha(color.a, cov);
        blend_pixel(dst, color.r, color.g, color.b, a);
    };
    let edge_mx = i64::from((rad as i32).max(margin));
    let edge_fx0 = i64::from(area.x).max(i64::from(base.x) + edge_mx);
    let edge_fx1 = i64::from(area_x1).min(i64::from(base.x) + i64::from(base.width) - edge_mx);

    let edge_span = (edge_fx0 < edge_fx1).then_some((edge_fx0 as i32, edge_fx1 as i32));
    for py in area.y..area.y + area.height as i32 {
        let (span, span_color) =
            if let Some(sp) = interior_span_x(py, base, rad as i32, margin, area.x, area_x1) {
                (Some(sp), color)
            } else if let Some((fx0, fx1)) = edge_span {
                let cov = shadow_cov(rounded_rect_sdf_fp(fx0, py, base, rad));
                (
                    Some((fx0, fx1)),
                    Color::rgba(color.r, color.g, color.b, scale_alpha(color.a, cov)),
                )
            } else {
                (None, color)
            };
        shade_row_with_span(
            &mut fb.pixels,
            (py as usize) * stride,
            area.x,
            area_x1,
            span,
            |dst, px| shade_shadow_px(dst, px, py),
            |row, _, _| fill_span_color(row, span_color),
        );
    }
}

fn draw_text(
    fb: &mut Framebuffer,
    x: i32,
    y: i32,
    text: &str,
    color: Color,
    scale: u8,
    clip: Rect,
) {
    if color.a == 0 || text.is_empty() {
        return;
    }
    let s = u32::from(scale.max(1));
    let gw = GLYPH_WIDTH.saturating_mul(s);
    let gh = GLYPH_HEIGHT.saturating_mul(s);
    let stride = fb.stride() as usize;

    let mut cursor_x = i64::from(x);
    let mut cursor_y = i64::from(y);

    for ch in text.chars() {
        if ch == '\n' {
            cursor_x = i64::from(x);
            cursor_y = cursor_y.saturating_add(i64::from(gh));
            continue;
        }
        if cursor_x >= i64::from(i32::MIN)
            && cursor_x <= i64::from(i32::MAX)
            && cursor_y >= i64::from(i32::MIN)
            && cursor_y <= i64::from(i32::MAX)
        {
            let glyph_rect = Rect::new(cursor_x as i32, cursor_y as i32, gw, gh);
            if let Some(area) = glyph_rect.intersect(clip) {
                let bitmap = lookup_glyph(ch);
                let s_i64 = i64::from(s);
                for py in area.y..area.y + area.height as i32 {
                    let gy = ((i64::from(py) - i64::from(glyph_rect.y)) / s_i64) as u32;
                    let row_off = (py as usize) * stride;
                    for px in area.x..area.x + area.width as i32 {
                        let gx = ((i64::from(px) - i64::from(glyph_rect.x)) / s_i64) as u32;
                        if glyph_pixel(bitmap, gx, gy) {
                            let off = row_off + (px as usize) * 4;
                            blend_pixel(
                                &mut fb.pixels[off..off + 4],
                                color.r,
                                color.g,
                                color.b,
                                color.a,
                            );
                        }
                    }
                }
            }
        }
        cursor_x = cursor_x.saturating_add(i64::from(gw));
    }
}

#[inline]
fn fetch_texel(tex: TextureRef<'_>, tx: u32, ty: u32) -> (u8, u8, u8, u8) {
    let off = (ty as usize) * (tex.stride as usize) + (tx as usize) * 4;
    let b = tex.pixels[off];
    let g = tex.pixels[off + 1];
    let r = tex.pixels[off + 2];
    let a = match tex.format {
        PixelFormat::Xrgb8888 => 255,
        PixelFormat::Argb8888 | PixelFormat::Argb8888Straight => tex.pixels[off + 3],
    };
    (r, g, b, a)
}

#[inline]
fn sample_bilinear(
    tex: TextureRef<'_>,
    src_origin: (u32, u32),
    src_size: (u32, u32),
    dst_pos: (u32, u32),
    dst_size: (u32, u32),
) -> (u8, u8, u8, u8) {
    let (src_x, src_y) = src_origin;
    let (src_w, src_h) = src_size;
    let (dx, dy) = dst_pos;
    let (dst_w, dst_h) = dst_size;
    if src_w == dst_w && src_h == dst_h {
        return fetch_texel(tex, src_x + dx, src_y + dy);
    }
    let u_fp = if dst_w <= 1 || src_w <= 1 {
        0u128
    } else {
        (u128::from(dx) * u128::from(src_w - 1) * 256) / u128::from(dst_w - 1)
    };
    let v_fp = if dst_h <= 1 || src_h <= 1 {
        0u128
    } else {
        (u128::from(dy) * u128::from(src_h - 1) * 256) / u128::from(dst_h - 1)
    };
    let x0 = src_x + (u_fp >> 8) as u32;
    let y0 = src_y + (v_fp >> 8) as u32;
    let x1 = (x0 + 1).min(src_x + src_w - 1);
    let y1 = (y0 + 1).min(src_y + src_h - 1);
    let fx = (u_fp & 0xFF) as u32;
    let fy = (v_fp & 0xFF) as u32;
    let inv_x = 256 - fx;
    let inv_y = 256 - fy;

    let w00 = inv_x * inv_y;
    let w10 = fx * inv_y;
    let w01 = inv_x * fy;
    let w11 = fx * fy;

    let p00 = fetch_texel(tex, x0, y0);
    let p10 = fetch_texel(tex, x1, y0);
    let p01 = fetch_texel(tex, x0, y1);
    let p11 = fetch_texel(tex, x1, y1);

    let mix = |c00: u8, c10: u8, c01: u8, c11: u8| -> u8 {
        ((u32::from(c00) * w00
            + u32::from(c10) * w10
            + u32::from(c01) * w01
            + u32::from(c11) * w11
            + 32_768)
            >> 16) as u8
    };
    (
        mix(p00.0, p10.0, p01.0, p11.0),
        mix(p00.1, p10.1, p01.1, p11.1),
        mix(p00.2, p10.2, p01.2, p11.2),
        mix(p00.3, p10.3, p01.3, p11.3),
    )
}

fn draw_texture_blit(
    fb: &mut Framebuffer,
    dst: Rect,
    src_crop: (u32, u32, u32, u32),
    tex: TextureRef<'_>,
    opacity: u8,
    radius_px: u16,
    clip: Rect,
) {
    if opacity == 0 || dst.is_empty() || tex.validate().is_err() {
        return;
    }
    let (src_x, src_y, _, _) = src_crop;
    let Some((src_w, src_h)) = resolve_tex_crop(tex, src_crop) else {
        return;
    };
    let Some(area) = dst.intersect(clip) else {
        return;
    };
    let stride = fb.stride() as usize;
    let rad = u32::from(radius_px);
    let r_clamped = rad.min(dst.width / 2).min(dst.height / 2) as i32;
    let premul = tex.format == PixelFormat::Argb8888;
    let fast_xrgb_1to1 = src_w == dst.width
        && src_h == dst.height
        && opacity == 255
        && tex.format == PixelFormat::Xrgb8888;
    let area_x1 = area.x.saturating_add(area.width as i32);

    let blit_pixel = |dst_px: &mut [u8], px: i32, py: i32, dy: u32, check_sdf: bool| {
        let cov = if check_sdf && rad > 0 {
            let c = sdf_coverage(rounded_rect_sdf_fp(px, py, dst, rad));
            if c == 0 {
                return;
            }
            c
        } else {
            255
        };
        let Ok(dx) = u32::try_from(i64::from(px) - i64::from(dst.x)) else {
            return;
        };
        let (r, g, b, a) = sample_bilinear(
            tex,
            (src_x, src_y),
            (src_w, src_h),
            (dx, dy),
            (dst.width, dst.height),
        );
        if premul {
            let factor = scale_alpha(opacity, cov);
            blend_premultiplied_over(
                dst_px,
                scale_alpha(r, factor),
                scale_alpha(g, factor),
                scale_alpha(b, factor),
                scale_alpha(a, factor),
            );
        } else {
            let eff_a = scale_alpha(scale_alpha(a, opacity), cov);
            blend_pixel(dst_px, r, g, b, eff_a);
        }
    };

    for py in area.y..area.y + area.height as i32 {
        let Ok(dy) = u32::try_from(i64::from(py) - i64::from(dst.y)) else {
            continue;
        };
        let span = if rad == 0 {
            Some((area.x, area_x1))
        } else {
            interior_span_x(py, dst, r_clamped, 1, area.x, area_x1)
        };
        shade_row_with_span(
            &mut fb.pixels,
            (py as usize) * stride,
            area.x,
            area_x1,
            span,
            |dst_px, px| blit_pixel(dst_px, px, py, dy, true),
            |dst_slice, fx0, fx1| {
                if fast_xrgb_1to1 {
                    let dx0 = (i64::from(fx0) - i64::from(dst.x)) as usize;
                    let src_off = ((src_y + dy) as usize) * (tex.stride as usize)
                        + (src_x as usize + dx0) * 4;
                    let src_slice = &tex.pixels[src_off..src_off + dst_slice.len()];
                    for (d, s) in dst_slice
                        .as_chunks_mut::<4>()
                        .0
                        .iter_mut()
                        .zip(src_slice.as_chunks::<4>().0.iter())
                    {
                        *d = [s[0], s[1], s[2], 0xFF];
                    }
                } else {
                    for (i, dst_px) in dst_slice.as_chunks_mut::<4>().0.iter_mut().enumerate() {
                        blit_pixel(dst_px, fx0 + i as i32, py, dy, false);
                    }
                }
                let _ = fx1;
            },
        );
    }
}

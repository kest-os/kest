//! Compositor scene graph construction and damaged-region rendering via `kest-gfx`.

use kest_gfx::{
    DrawList, Framebuffer, GLYPH_HEIGHT, Rect, TextureStore, measure_text, render_damaged,
};
use kest_proto::Result;

use crate::config::{ChromePalette, CompositorConfig};
use crate::layout::{WindowId, WindowMode, WindowState};
use crate::output::OutputState;

/// Compute client content rectangle (in global logical coordinates) for an explicit `rect` and `mode`.
pub fn content_rect_for_rect(rect: Rect, mode: WindowMode, cfg: &CompositorConfig) -> Rect {
    if rect.is_empty() {
        return Rect::ZERO;
    }
    if matches!(mode, WindowMode::Fullscreen) {
        return rect;
    }
    let (bw, tb) = (u32::from(cfg.border_width), u32::from(cfg.titlebar_height));
    let w = rect.width.saturating_sub(bw * 2);
    let h = rect.height.saturating_sub(bw * 2 + tb);
    if w == 0 || h == 0 {
        return Rect::ZERO;
    }
    Rect::new(
        rect.x.saturating_add(bw as i32),
        rect.y.saturating_add((bw + tb) as i32),
        w,
        h,
    )
}

/// Compute client content rectangle for `win`'s current `animated_rect`.
pub fn content_rect_for_window(win: &WindowState, cfg: &CompositorConfig) -> Rect {
    content_rect_for_rect(win.animated_rect, win.mode, cfg)
}

fn shift_x(r: Rect, dx: i32) -> Rect {
    Rect::new(r.x.saturating_add(dx), r.y, r.width, r.height)
}

/// Build a bounded, clip-balanced [`DrawList`] for `output` in physical pixel coordinates.
pub fn build_output_draw_list(
    output: &OutputState,
    ordered_windows: &[&WindowState],
    focused: Option<WindowId>,
    slide_dx: i32,
    cfg: &CompositorConfig,
    pal: &ChromePalette,
    textures: &TextureStore,
) -> Result<DrawList> {
    let mut list = DrawList::with_capacity(ordered_windows.len() * 8 + 4);
    let phys_bounds = output.physical_bounds();
    list.clear(pal.background_top)?;
    list.linear_gradient(phys_bounds, pal.background_top, pal.background_bottom)?;

    let rad = output.scale_u16(cfg.border_radius);
    let border = output.scale_u16(cfg.border_width);
    let title_h = output.scale_u16(cfg.titlebar_height);
    let s_blur = output.scale_u16(10);
    let s_spread = output.scale_u16(1);
    let s_off_y = i32::from(output.scale_u16(4));
    let pad_shadow = i32::from(s_blur + s_spread + 4);
    let text_scale = ((output.scale_120 + 60) / 120).clamp(1, 4) as u8;
    let slide_phys = ((i128::from(slide_dx) * i128::from(output.scale_120) + 60).div_euclid(120))
        .clamp(i128::from(i32::MIN), i128::from(i32::MAX)) as i32;

    for &win in ordered_windows {
        if win.parked || win.animated_rect.is_empty() || win.opacity == 0 {
            continue;
        }
        let is_foc = focused == Some(win.id);
        if matches!(win.mode, WindowMode::Fullscreen) {
            let fs = Rect::new(slide_phys, 0, output.physical_width, output.physical_height);
            if fs.intersect(phys_bounds).is_none() {
                continue;
            }
            list.fill_rect(fs, pal.window_bg)?;
            if let Some(tid) = win.texture_id
                && textures.get(tid).is_some()
            {
                list.texture_blit(fs, 0, 0, tid, win.opacity, 0)?;
            }
            continue;
        }

        let phys = output.logical_to_physical_unclipped(shift_x(win.animated_rect, slide_dx));
        if phys.is_empty()
            || phys
                .inset(-pad_shadow, -pad_shadow)
                .intersect(phys_bounds)
                .is_none()
        {
            continue;
        }
        list.shadow(phys, rad, s_spread, s_blur, 0, s_off_y, pal.shadow)?;
        let bcol = if win.urgent && !is_foc {
            pal.urgent_accent
        } else if is_foc {
            pal.border_focused
        } else {
            pal.border_unfocused
        };
        list.rounded_rect(
            phys,
            rad,
            pal.window_bg.with_alpha(win.opacity),
            border,
            bcol,
        )?;

        let (bw, tb) = (u32::from(border), u32::from(title_h));
        if tb > 0 && phys.width > bw * 2 && phys.height > bw * 2 {
            let tb_h = tb.min(phys.height - bw * 2);
            let tb_r = Rect::new(
                phys.x.saturating_add(bw as i32),
                phys.y.saturating_add(bw as i32),
                phys.width - bw * 2,
                tb_h,
            );
            let (tb_col, txt_col) = if is_foc {
                (pal.titlebar_focused, pal.title_text_focused)
            } else {
                (pal.titlebar_unfocused, pal.title_text_unfocused)
            };
            let tbr = rad.saturating_sub(border).min((tb_h / 2) as u16);
            let fill = tb_col.with_alpha(win.opacity);
            list.rounded_rect(tb_r, tbr, fill, 0, fill)?;

            if !win.title.is_empty() && tb_r.width > 12 {
                let pad_x = i32::from(output.scale_u16(8)).max(4);
                let text_h = GLYPH_HEIGHT * u32::from(text_scale);
                let ty = tb_r
                    .y
                    .saturating_add((tb_r.height.saturating_sub(text_h) / 2) as i32);
                let _ = measure_text(&win.title, text_scale);
                list.push_clip(tb_r)?;
                list.text(
                    tb_r.x.saturating_add(pad_x),
                    ty,
                    win.title.clone(),
                    txt_col,
                    text_scale,
                )?;
                list.pop_clip()?;
            }
        }

        let content = content_rect_for_window(win, cfg);
        if !content.is_empty()
            && let Some(tid) = win.texture_id
            && textures.get(tid).is_some()
        {
            let cp = output.logical_to_physical_unclipped(shift_x(content, slide_dx));
            if !cp.is_empty() {
                list.push_clip(cp)?;
                list.texture_blit(cp, 0, 0, tid, win.opacity, rad.saturating_sub(border))?;
                list.pop_clip()?;
            }
        }
    }

    list.validate()?;
    Ok(list)
}

/// Rasterize `list` into `fb` across accumulated damage rectangles on `output`, then clear damage.
pub fn render_output_frame(
    output: &mut OutputState,
    fb: &mut Framebuffer,
    list: &DrawList,
    textures: &TextureStore,
) -> Result<Vec<Rect>> {
    let dirty = output.damage.damage_rects();
    if dirty.is_empty() {
        return Ok(dirty);
    }
    render_damaged(fb, list, textures, &dirty)?;
    output.damage.clear();
    Ok(dirty)
}

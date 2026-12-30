//! Live-themed GPU/2D [`DrawList`] terminal renderer backed by `kest-gfx`.

use kest_gfx::{
    Color, DrawCmd, DrawList, GLYPH_HEIGHT, GLYPH_WIDTH, MAX_CLIP_DEPTH, MAX_DRAW_COMMANDS, Rect,
};
use kest_proto::{Error, Result};

use crate::grid::{Cell, CellFlags, clamp_dimensions};
use crate::terminal::{CursorStyle, Terminal};
use crate::theme::{TermTheme, dim_color, resolve_color};

/// Compute `(cols, rows)` that fit cleanly inside `bounds` at integer `scale` (`>= 1`).
pub fn grid_size_for_bounds(bounds: Rect, scale: u32) -> (usize, usize) {
    let s = scale.clamp(1, u32::from(u8::MAX));
    let cell_w = GLYPH_WIDTH.saturating_mul(s).max(1);
    let cell_h = GLYPH_HEIGHT.saturating_mul(s).max(1);
    let cols = (bounds.width / cell_w) as usize;
    let rows = (bounds.height / cell_h) as usize;
    clamp_dimensions(cols, rows)
}

#[inline]
fn effective_colors(cell: &Cell, theme: &TermTheme) -> (Color, Color) {
    let mut fg = resolve_color(cell.fg, theme);
    let mut bg = resolve_color(cell.bg, theme);
    if cell.flags.contains(CellFlags::INVERSE) {
        core::mem::swap(&mut fg, &mut bg);
    }
    if cell.flags.contains(CellFlags::DIM) {
        fg = dim_color(fg, bg);
    }
    if cell.flags.contains(CellFlags::HIDDEN) {
        fg = bg;
    }
    (fg, bg)
}

#[inline]
fn sanitize_glyph(ch: char) -> char {
    if ch.is_control() { ' ' } else { ch }
}

/// Staging buffer enforcing exact `MAX_DRAW_COMMANDS` capacity before mutating caller's `DrawList`.
struct StagingBuffer {
    cmds: Vec<DrawCmd>,
    budget: usize,
}

impl StagingBuffer {
    fn new(budget: usize) -> Self {
        Self {
            cmds: Vec::new(),
            budget,
        }
    }

    #[inline]
    fn push(&mut self, cmd: DrawCmd) -> Result<()> {
        if self.cmds.len() >= self.budget {
            return Err(Error::InvalidInput);
        }
        self.cmds.push(cmd);
        Ok(())
    }

    #[inline]
    fn fill_rect(&mut self, rect: Rect, color: Color) -> Result<()> {
        self.push(DrawCmd::Rect { rect, color })
    }

    #[inline]
    fn text(&mut self, x: i32, y: i32, text: &str, color: Color, scale: u8) -> Result<()> {
        self.push(DrawCmd::Text {
            x,
            y,
            text: text.to_owned(),
            color,
            scale: scale.max(1),
        })
    }
}

/// Transactionally emit `kest-gfx` draw commands for `term` using `theme` into `draw_list`.
///
/// Stages the complete command sequence (including balanced `ClipPush`/`ClipPop`) before
/// committing to `draw_list`. If `MAX_DRAW_COMMANDS` or `MAX_CLIP_DEPTH` would be exceeded,
/// returns `Err(Error::InvalidInput)` leaving `draw_list` completely untouched and valid.
pub fn render_terminal(
    term: &Terminal,
    theme: &TermTheme,
    bounds: Rect,
    scale: u32,
    draw_list: &mut DrawList,
) -> Result<()> {
    if bounds.is_empty() {
        return Ok(());
    }

    let scale_u8 = scale.clamp(1, u32::from(u8::MAX)) as u8;
    let s = u32::from(scale_u8);
    let cell_w = GLYPH_WIDTH.saturating_mul(s);
    let cell_h = GLYPH_HEIGHT.saturating_mul(s);
    if cell_w == 0 || cell_h == 0 {
        return Ok(());
    }

    if draw_list.clip_depth() >= MAX_CLIP_DEPTH {
        return Err(Error::InvalidInput);
    }
    let remaining = MAX_DRAW_COMMANDS.saturating_sub(draw_list.len());
    if remaining < 3 {
        // Minimum required: ClipPush + background Rect + ClipPop.
        return Err(Error::InvalidInput);
    }

    let mut staged = StagingBuffer::new(remaining);
    staged.push(DrawCmd::ClipPush(bounds))?;
    stage_inner(term, theme, bounds, scale_u8, cell_w, cell_h, &mut staged)?;
    staged.push(DrawCmd::ClipPop)?;

    for cmd in staged.cmds {
        draw_list.push(cmd)?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn stage_inner(
    term: &Terminal,
    theme: &TermTheme,
    bounds: Rect,
    scale_u8: u8,
    cell_w: u32,
    cell_h: u32,
    out: &mut StagingBuffer,
) -> Result<()> {
    out.fill_rect(bounds, theme.bg)?;

    let max_vis_cols = bounds.width.div_ceil(cell_w) as usize;
    let max_vis_rows = bounds.height.div_ceil(cell_h) as usize;
    let vis_rows = term.rows().min(max_vis_rows);
    let cursor = term.cursor();
    let show_cursor = term.scroll_offset() == 0 && cursor.visible;
    let block_cursor_pos = if show_cursor && cursor.style == CursorStyle::Block {
        Some((cursor.col, cursor.row))
    } else {
        None
    };

    let mut text_buf = String::new();
    let s = u32::from(scale_u8);

    for r in 0..vis_rows {
        let Some(row_cells) = term.viewport_row(r) else {
            continue;
        };
        let vis_cols = row_cells.len().min(max_vis_cols);
        if vis_cols == 0 {
            continue;
        }
        let row_y = bounds.y.saturating_add((r as u32 * cell_h) as i32);

        // Pass 1: Coalesce contiguous non-default cell background runs.
        let mut c = 0;
        while c < vis_cols {
            let (_, bg) = effective_colors(&row_cells[c], theme);
            if bg == theme.bg {
                c += 1;
                continue;
            }
            let start = c;
            c += 1;
            while c < vis_cols && effective_colors(&row_cells[c], theme).1 == bg {
                c += 1;
            }
            let rx = bounds.x.saturating_add((start as u32 * cell_w) as i32);
            let rw = ((c - start) as u32).saturating_mul(cell_w);
            out.fill_rect(Rect::new(rx, row_y, rw, cell_h), bg)?;
        }

        // Pass 2: Coalesce contiguous same-foreground visible glyph runs.
        let mut c = 0;
        while c < vis_cols {
            let cell = &row_cells[c];
            let ch = sanitize_glyph(cell.ch);
            let is_block_cursor = block_cursor_pos == Some((c, r));
            if ch == ' ' || cell.flags.contains(CellFlags::HIDDEN) || is_block_cursor {
                c += 1;
                continue;
            }
            let (fg, _) = effective_colors(cell, theme);
            let run_start = c;
            text_buf.clear();
            text_buf.push(ch);
            c += 1;

            let mut last_non_space_len = text_buf.len();
            while c < vis_cols {
                if block_cursor_pos == Some((c, r)) {
                    break;
                }
                let next = &row_cells[c];
                let nch = sanitize_glyph(next.ch);
                if nch == ' ' || next.flags.contains(CellFlags::HIDDEN) {
                    text_buf.push(' ');
                    c += 1;
                    continue;
                }
                let (nfg, _) = effective_colors(next, theme);
                if nfg != fg {
                    break;
                }
                text_buf.push(nch);
                last_non_space_len = text_buf.len();
                c += 1;
            }
            text_buf.truncate(last_non_space_len);
            let tx = bounds.x.saturating_add((run_start as u32 * cell_w) as i32);
            out.text(tx, row_y, text_buf.as_str(), fg, scale_u8)?;
        }

        // Pass 3: Coalesce underline and strikethrough spans.
        emit_decoration_runs(
            row_cells,
            vis_cols,
            CellFlags::UNDERLINE,
            theme,
            bounds.x,
            row_y.saturating_add(cell_h.saturating_sub(s * 2) as i32),
            cell_w,
            s,
            out,
        )?;
        emit_decoration_runs(
            row_cells,
            vis_cols,
            CellFlags::STRIKE,
            theme,
            bounds.x,
            row_y.saturating_add((cell_h / 2) as i32),
            cell_w,
            s,
            out,
        )?;
    }

    // Pass 4: Cursor overlay (only on live viewport `scroll_offset == 0`).
    if show_cursor && cursor.row < vis_rows && cursor.col < term.cols().min(max_vis_cols) {
        let cx = bounds.x.saturating_add((cursor.col as u32 * cell_w) as i32);
        let cy = bounds.y.saturating_add((cursor.row as u32 * cell_h) as i32);
        match cursor.style {
            CursorStyle::Block => {
                out.fill_rect(Rect::new(cx, cy, cell_w, cell_h), theme.cursor_bg)?;
                if let Some(cell) = term
                    .viewport_row(cursor.row)
                    .and_then(|r| r.get(cursor.col))
                {
                    let ch = sanitize_glyph(cell.ch);
                    if ch != ' ' && !cell.flags.contains(CellFlags::HIDDEN) {
                        let mut one = [0u8; 4];
                        out.text(cx, cy, ch.encode_utf8(&mut one), theme.cursor_fg, scale_u8)?;
                    }
                }
            }
            CursorStyle::Bar => {
                let w = (2 * s).min(cell_w).max(1);
                out.fill_rect(Rect::new(cx, cy, w, cell_h), theme.cursor_bg)?;
            }
            CursorStyle::Underline => {
                let h = (2 * s).min(cell_h).max(1);
                let uy = cy.saturating_add(cell_h.saturating_sub(h) as i32);
                out.fill_rect(Rect::new(cx, uy, cell_w, h), theme.cursor_bg)?;
            }
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn emit_decoration_runs(
    row_cells: &[Cell],
    vis_cols: usize,
    flag: CellFlags,
    theme: &TermTheme,
    origin_x: i32,
    line_y: i32,
    cell_w: u32,
    thickness: u32,
    out: &mut StagingBuffer,
) -> Result<()> {
    let mut c = 0;
    while c < vis_cols {
        let cell = &row_cells[c];
        if !cell.flags.contains(flag) || cell.flags.contains(CellFlags::HIDDEN) {
            c += 1;
            continue;
        }
        let (fg, _) = effective_colors(cell, theme);
        let start = c;
        c += 1;
        while c < vis_cols {
            let next = &row_cells[c];
            if !next.flags.contains(flag) || next.flags.contains(CellFlags::HIDDEN) {
                break;
            }
            if effective_colors(next, theme).0 != fg {
                break;
            }
            c += 1;
        }
        let rx = origin_x.saturating_add((start as u32 * cell_w) as i32);
        let rw = ((c - start) as u32).saturating_mul(cell_w);
        out.fill_rect(Rect::new(rx, line_y, rw, thickness.max(1)), fg)?;
    }
    Ok(())
}

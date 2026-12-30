//! Symbolic-color terminal cell grid, bounded scrollback ring, and dirty-row tracking.

use std::collections::VecDeque;
use std::ops::{BitAnd, BitOr};

/// Minimum permitted grid column count.
pub const MIN_COLS: usize = 1;

/// Maximum permitted grid column count.
pub const MAX_COLS: usize = 512;

/// Minimum permitted grid row count.
pub const MIN_ROWS: usize = 1;

/// Maximum permitted grid row count.
pub const MAX_ROWS: usize = 256;

/// Default bounded scrollback line limit.
pub const DEFAULT_MAX_SCROLLBACK: usize = 2000;

/// Symbolic or concrete terminal cell color.
///
/// Keeping default and 16-color ANSI references symbolic ensures Dark <-> Light theme
/// switching re-colors the entire screen and scrollback on the very next frame without
/// re-parsing any VT stream.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum TermColor {
    #[default]
    DefaultFg,
    DefaultBg,
    /// Standard 16-color ANSI palette index (`0..16`).
    Ansi(u8),
    /// Xterm 256-color palette index (`0..=255`).
    Indexed(u8),
    /// 24-bit truecolor sRGB triple.
    Rgb(u8, u8, u8),
}

/// Text attribute bitflags for a terminal cell.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CellFlags(u8);

impl CellFlags {
    pub const EMPTY: Self = Self(0);
    pub const BOLD: Self = Self(1 << 0);
    pub const DIM: Self = Self(1 << 1);
    pub const ITALIC: Self = Self(1 << 2);
    pub const UNDERLINE: Self = Self(1 << 3);
    pub const INVERSE: Self = Self(1 << 4);
    pub const HIDDEN: Self = Self(1 << 5);
    pub const STRIKE: Self = Self(1 << 6);

    #[inline]
    pub const fn bits(self) -> u8 {
        self.0
    }

    #[inline]
    pub const fn from_bits_truncate(bits: u8) -> Self {
        Self(bits & 0x7F)
    }

    #[inline]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    #[inline]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    #[inline]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[inline]
    pub fn insert(&mut self, other: Self) {
        self.0 |= other.0;
    }

    #[inline]
    pub fn remove(&mut self, other: Self) {
        self.0 &= !other.0;
    }
}

impl BitOr for CellFlags {
    type Output = Self;

    #[inline]
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

impl BitAnd for CellFlags {
    type Output = Self;

    #[inline]
    fn bitand(self, rhs: Self) -> Self {
        Self(self.0 & rhs.0)
    }
}

/// Active SGR drawing style applied to newly written or erased cells.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CellStyle {
    pub fg: TermColor,
    pub bg: TermColor,
    pub flags: CellFlags,
}

impl Default for CellStyle {
    fn default() -> Self {
        Self {
            fg: TermColor::DefaultFg,
            bg: TermColor::DefaultBg,
            flags: CellFlags::EMPTY,
        }
    }
}

/// Single character cell on the terminal grid.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Cell {
    pub ch: char,
    pub fg: TermColor,
    pub bg: TermColor,
    pub flags: CellFlags,
}

impl Default for Cell {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl Cell {
    pub const DEFAULT: Self = Self {
        ch: ' ',
        fg: TermColor::DefaultFg,
        bg: TermColor::DefaultBg,
        flags: CellFlags::EMPTY,
    };

    /// Construct a cell containing `ch` with `style`.
    #[inline]
    pub const fn with_style(ch: char, style: CellStyle) -> Self {
        Self {
            ch,
            fg: style.fg,
            bg: style.bg,
            flags: style.flags,
        }
    }

    /// Construct a blank space cell carrying the erase background color (VT BCE semantics).
    #[inline]
    pub const fn blank_with_bg(bg: TermColor) -> Self {
        Self {
            ch: ' ',
            fg: TermColor::DefaultFg,
            bg,
            flags: CellFlags::EMPTY,
        }
    }
}

/// Clamp requested `(cols, rows)` into safe bounds `[1..=512] x [1..=256]`.
#[inline]
pub const fn clamp_dimensions(cols: usize, rows: usize) -> (usize, usize) {
    let c = if cols < MIN_COLS {
        MIN_COLS
    } else if cols > MAX_COLS {
        MAX_COLS
    } else {
        cols
    };
    let r = if rows < MIN_ROWS {
        MIN_ROWS
    } else if rows > MAX_ROWS {
        MAX_ROWS
    } else {
        rows
    };
    (c, r)
}

/// 2D character grid with bounded scrollback ring and per-row dirty tracking.
#[derive(Clone, Debug)]
pub struct Grid {
    cols: usize,
    rows: usize,
    cells: Vec<Vec<Cell>>,
    scrollback: VecDeque<Vec<Cell>>,
    max_scrollback: usize,
    dirty_rows: Vec<bool>,
}

impl Grid {
    /// Allocate a clean blank grid clamped to `[1..=512] x [1..=256]`.
    pub fn new(cols: usize, rows: usize, max_scrollback: usize) -> Self {
        let (cols, rows) = clamp_dimensions(cols, rows);
        let cells = (0..rows).map(|_| vec![Cell::DEFAULT; cols]).collect();
        Self {
            cols,
            rows,
            cells,
            scrollback: VecDeque::new(),
            max_scrollback,
            dirty_rows: vec![true; rows],
        }
    }

    #[inline]
    pub const fn cols(&self) -> usize {
        self.cols
    }

    #[inline]
    pub const fn rows(&self) -> usize {
        self.rows
    }

    #[inline]
    pub const fn max_scrollback(&self) -> usize {
        self.max_scrollback
    }

    #[inline]
    pub fn scrollback_len(&self) -> usize {
        self.scrollback.len()
    }

    /// Inspect a live screen cell at `(col, row)`.
    #[inline]
    pub fn cell(&self, col: usize, row: usize) -> Option<&Cell> {
        self.cells.get(row)?.get(col)
    }

    /// Inspect a live screen row slice.
    #[inline]
    pub fn row(&self, row: usize) -> Option<&[Cell]> {
        self.cells.get(row).map(Vec::as_slice)
    }

    /// Inspect a scrollback row (`0` = oldest retained line).
    #[inline]
    pub fn scrollback_row(&self, idx: usize) -> Option<&[Cell]> {
        self.scrollback.get(idx).map(Vec::as_slice)
    }

    /// Resolve a row in the current viewport where `scroll_offset == 0` shows the live screen
    /// and `scroll_offset > 0` scrolls upward into history.
    pub fn viewport_row(&self, scroll_offset: usize, screen_row: usize) -> Option<&[Cell]> {
        if screen_row >= self.rows {
            return None;
        }
        let clamped_off = scroll_offset.min(self.scrollback.len());
        if clamped_off == 0 {
            return self.row(screen_row);
        }
        let sb_len = self.scrollback.len();
        let combined_idx = (sb_len - clamped_off) + screen_row;
        if combined_idx < sb_len {
            self.scrollback
                .get(combined_idx)
                .map(|r| &r[..r.len().min(self.cols)])
        } else {
            self.cells.get(combined_idx - sb_len).map(Vec::as_slice)
        }
    }

    /// Write a single cell and mark its row dirty.
    pub fn set_cell(&mut self, col: usize, row: usize, cell: Cell) {
        if let Some(line) = self.cells.get_mut(row)
            && let Some(slot) = line.get_mut(col)
        {
            *slot = cell;
            self.dirty_rows[row] = true;
        }
    }

    /// Per-row dirty flags since the last [`Grid::clear_dirty`].
    #[inline]
    pub fn dirty_rows(&self) -> &[bool] {
        &self.dirty_rows
    }

    pub fn clear_dirty(&mut self) {
        self.dirty_rows.fill(false);
    }

    pub fn mark_all_dirty(&mut self) {
        self.dirty_rows.fill(true);
    }

    pub fn clear_scrollback(&mut self) {
        self.scrollback.clear();
    }

    /// Clear `start_col..end_col` in `row` using `bg`.
    pub fn clear_range(&mut self, row: usize, start_col: usize, end_col: usize, bg: TermColor) {
        if row >= self.rows {
            return;
        }
        let s = start_col.min(self.cols);
        let e = end_col.min(self.cols);
        if s >= e {
            return;
        }
        let blank = Cell::blank_with_bg(bg);
        self.cells[row][s..e].fill(blank);
        self.dirty_rows[row] = true;
    }

    pub fn clear_row(&mut self, row: usize, bg: TermColor) {
        self.clear_range(row, 0, self.cols, bg);
    }

    pub fn clear_all(&mut self, bg: TermColor) {
        let blank = Cell::blank_with_bg(bg);
        for row in &mut self.cells {
            row.fill(blank);
        }
        self.dirty_rows.fill(true);
    }

    fn push_scrollback_row(&mut self, line: Vec<Cell>) {
        if self.max_scrollback == 0 {
            return;
        }
        if self.scrollback.len() >= self.max_scrollback {
            self.scrollback.pop_front();
        }
        self.scrollback.push_back(line);
    }

    /// Scroll inclusive row range `top..=bottom` upward by `count` lines, filling vacated bottom
    /// lines with blanks. Pushes evicted top lines into scrollback iff `record_scrollback` is
    /// true and the region covers the full screen (`top == 0 && bottom == rows - 1`).
    pub fn scroll_up_region(
        &mut self,
        top: usize,
        bottom: usize,
        count: usize,
        bg: TermColor,
        record_scrollback: bool,
    ) {
        if self.rows == 0 || top > bottom || bottom >= self.rows || count == 0 {
            return;
        }
        let region_len = bottom - top + 1;
        let shift = count.min(region_len);
        let full_screen = top == 0 && bottom == self.rows - 1;
        let blank = Cell::blank_with_bg(bg);

        for _ in 0..shift {
            let mut evicted = self.cells.remove(top);
            if record_scrollback && full_screen && self.max_scrollback > 0 {
                self.push_scrollback_row(evicted);
                self.cells.insert(bottom, vec![blank; self.cols]);
            } else {
                evicted.fill(blank);
                self.cells.insert(bottom, evicted);
            }
        }
        for flag in &mut self.dirty_rows[top..=bottom] {
            *flag = true;
        }
    }

    /// Scroll inclusive row range `top..=bottom` downward by `count` lines, inserting blanks at `top`.
    pub fn scroll_down_region(&mut self, top: usize, bottom: usize, count: usize, bg: TermColor) {
        if self.rows == 0 || top > bottom || bottom >= self.rows || count == 0 {
            return;
        }
        let region_len = bottom - top + 1;
        let shift = count.min(region_len);
        let blank = Cell::blank_with_bg(bg);

        for _ in 0..shift {
            let mut evicted = self.cells.remove(bottom);
            evicted.fill(blank);
            self.cells.insert(top, evicted);
        }
        for flag in &mut self.dirty_rows[top..=bottom] {
            *flag = true;
        }
    }

    /// Insert `count` blank cells at `(col, row)`, shifting existing cells right (`ICH`).
    pub fn insert_chars(&mut self, row: usize, col: usize, count: usize, bg: TermColor) {
        if row >= self.rows || col >= self.cols || count == 0 {
            return;
        }
        let n = count.min(self.cols - col);
        let line = &mut self.cells[row];
        line.copy_within(col..self.cols - n, col + n);
        line[col..col + n].fill(Cell::blank_with_bg(bg));
        self.dirty_rows[row] = true;
    }

    /// Delete `count` cells at `(col, row)`, shifting trailing cells left and blanking the tail (`DCH`).
    pub fn delete_chars(&mut self, row: usize, col: usize, count: usize, bg: TermColor) {
        if row >= self.rows || col >= self.cols || count == 0 {
            return;
        }
        let n = count.min(self.cols - col);
        let line = &mut self.cells[row];
        line.copy_within(col + n..self.cols, col);
        line[self.cols - n..self.cols].fill(Cell::blank_with_bg(bg));
        self.dirty_rows[row] = true;
    }

    /// Erase `count` cells starting at `(col, row)` in place (`ECH`).
    pub fn erase_chars(&mut self, row: usize, col: usize, count: usize, bg: TermColor) {
        if row >= self.rows || col >= self.cols || count == 0 {
            return;
        }
        let end = col.saturating_add(count).min(self.cols);
        self.clear_range(row, col, end, bg);
    }

    /// Resize grid safely into `[1..=512] x [1..=256]`, preserving existing visible content.
    pub fn resize(&mut self, new_cols: usize, new_rows: usize) {
        let (new_cols, new_rows) = clamp_dimensions(new_cols, new_rows);
        if new_cols == self.cols && new_rows == self.rows {
            return;
        }

        for row in &mut self.cells {
            row.resize(new_cols, Cell::DEFAULT);
        }

        if new_rows < self.rows {
            let excess = self.rows - new_rows;
            for _ in 0..excess {
                let evicted = self.cells.remove(0);
                self.push_scrollback_row(evicted);
            }
        } else if new_rows > self.rows {
            let add = new_rows - self.rows;
            for _ in 0..add {
                self.cells.push(vec![Cell::DEFAULT; new_cols]);
            }
        }

        self.cols = new_cols;
        self.rows = new_rows;
        self.dirty_rows = vec![true; new_rows];
    }
}

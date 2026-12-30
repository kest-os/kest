//! VT100/ANSI terminal state machine combining [`VtParser`] with primary/alternate [`Grid`]s.

use crate::grid::{
    Cell, CellFlags, CellStyle, DEFAULT_MAX_SCROLLBACK, Grid, TermColor, clamp_dimensions,
};
use crate::parser::{CsiParam, CsiParams, MAX_OSC_BYTES, VtAction, VtParser};

/// Maximum queued terminal response bytes (e.g. DSR replies) to prevent unbounded growth.
pub const MAX_RESPONSE_BYTES: usize = 4096;

/// Visual cursor presentation style.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum CursorStyle {
    #[default]
    Block,
    Bar,
    Underline,
}

/// Active cursor coordinates and rendering state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cursor {
    pub col: usize,
    pub row: usize,
    pub visible: bool,
    pub style: CursorStyle,
    pub pending_wrap: bool,
}

impl Default for Cursor {
    fn default() -> Self {
        Self {
            col: 0,
            row: 0,
            visible: true,
            style: CursorStyle::Block,
            pending_wrap: false,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SavedCursor {
    col: usize,
    row: usize,
    pending_wrap: bool,
    style: CellStyle,
    autowrap: bool,
    origin_mode: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AltScreenMode {
    /// `?47`: switch without clearing alt buffer and without saving/restoring cursor.
    Plain,
    /// `?1047`: switch without saving/restoring cursor; clear alt buffer on leave (`?1047l`).
    ClearOnLeave,
    /// `?1049`: save cursor/attrs/pending_wrap + clear alt on enter; restore on leave.
    SaveAndClearOnEnter,
}

#[derive(Clone, Debug)]
struct TermState {
    primary: Grid,
    alt: Grid,
    use_alt: bool,
    cursor: Cursor,
    saved_primary: Option<SavedCursor>,
    saved_alt: Option<SavedCursor>,
    saved_for_alt_switch: Option<SavedCursor>,
    style: CellStyle,
    scroll_top: usize,
    scroll_bottom: usize,
    autowrap: bool,
    bracketed_paste: bool,
    origin_mode: bool,
    auto_scroll_on_output: bool,
    scroll_offset: usize,
    title: String,
    bell_count: u64,
    responses: Vec<u8>,
}

impl TermState {
    fn new(cols: usize, rows: usize, max_scrollback: usize) -> Self {
        let (cols, rows) = clamp_dimensions(cols, rows);
        Self {
            primary: Grid::new(cols, rows, max_scrollback),
            alt: Grid::new(cols, rows, 0),
            use_alt: false,
            cursor: Cursor::default(),
            saved_primary: None,
            saved_alt: None,
            saved_for_alt_switch: None,
            style: CellStyle::default(),
            scroll_top: 0,
            scroll_bottom: rows - 1,
            autowrap: true,
            bracketed_paste: false,
            origin_mode: false,
            auto_scroll_on_output: true,
            scroll_offset: 0,
            title: String::new(),
            bell_count: 0,
            responses: Vec::new(),
        }
    }

    #[inline]
    fn grid(&self) -> &Grid {
        if self.use_alt {
            &self.alt
        } else {
            &self.primary
        }
    }

    #[inline]
    fn grid_mut(&mut self) -> &mut Grid {
        if self.use_alt {
            &mut self.alt
        } else {
            &mut self.primary
        }
    }

    fn clamp_cursor(&mut self) {
        let max_c = self.grid().cols().saturating_sub(1);
        let max_r = self.grid().rows().saturating_sub(1);
        if self.cursor.col > max_c {
            self.cursor.col = max_c;
            self.cursor.pending_wrap = false;
        }
        if self.cursor.row > max_r {
            self.cursor.row = max_r;
            self.cursor.pending_wrap = false;
        }
    }

    fn clamp_scroll_offset(&mut self) {
        self.scroll_offset = if self.use_alt {
            0
        } else {
            self.scroll_offset.min(self.primary.scrollback_len())
        };
    }

    fn queue_response(&mut self, bytes: &[u8]) {
        if self.responses.len().saturating_add(bytes.len()) <= MAX_RESPONSE_BYTES {
            self.responses.extend_from_slice(bytes);
        }
    }

    fn apply(&mut self, action: VtAction<'_>) {
        if self.auto_scroll_on_output && self.scroll_offset > 0 {
            self.scroll_offset = 0;
            self.grid_mut().mark_all_dirty();
        }
        match action {
            VtAction::Print(ch) => self.put_char(ch),
            VtAction::Execute(byte) => self.execute(byte),
            VtAction::EscDispatch {
                intermediate_len: 0,
                final_byte,
                ..
            } => self.esc_dispatch(final_byte),
            VtAction::EscDispatch { .. } => {}
            VtAction::CsiDispatch {
                params,
                private,
                intermediates,
                intermediate_len,
                final_byte,
            } => self.csi_dispatch(
                params,
                private,
                &intermediates[..intermediate_len as usize],
                final_byte,
            ),
            VtAction::OscDispatch(payload) => self.osc_dispatch(payload),
        }
    }

    fn put_char(&mut self, ch: char) {
        if self.cursor.pending_wrap {
            self.cursor.pending_wrap = false;
            if self.autowrap {
                self.cursor.col = 0;
                self.line_feed();
            }
        }
        let (col, row) = (self.cursor.col, self.cursor.row);
        let cell = Cell::with_style(ch, self.style);
        let cols = self.grid().cols();
        self.grid_mut().set_cell(col, row, cell);
        if col + 1 < cols {
            self.cursor.col = col + 1;
        } else if self.autowrap {
            self.cursor.pending_wrap = true;
        }
    }

    fn execute(&mut self, byte: u8) {
        match byte {
            0x07 => self.bell_count = self.bell_count.saturating_add(1),
            0x08 => {
                self.cursor.pending_wrap = false;
                self.cursor.col = self.cursor.col.saturating_sub(1);
            }
            0x09 => {
                self.cursor.pending_wrap = false;
                let max_col = self.grid().cols().saturating_sub(1);
                self.cursor.col = (((self.cursor.col / 8) + 1) * 8).min(max_col);
            }
            0x0A..=0x0C => self.line_feed(),
            0x0D => {
                self.cursor.pending_wrap = false;
                self.cursor.col = 0;
            }
            _ => {}
        }
    }

    fn line_feed(&mut self) {
        self.cursor.pending_wrap = false;
        let rows = self.grid().rows();
        if self.cursor.row == self.scroll_bottom {
            let (top, bottom, bg, record) = (
                self.scroll_top,
                self.scroll_bottom,
                self.style.bg,
                !self.use_alt,
            );
            self.grid_mut().scroll_up_region(top, bottom, 1, bg, record);
        } else if self.cursor.row + 1 < rows {
            self.cursor.row += 1;
        }
    }

    fn reverse_index(&mut self) {
        self.cursor.pending_wrap = false;
        if self.cursor.row == self.scroll_top {
            let (top, bottom, bg) = (self.scroll_top, self.scroll_bottom, self.style.bg);
            self.grid_mut().scroll_down_region(top, bottom, 1, bg);
        } else if self.cursor.row > 0 {
            self.cursor.row -= 1;
        }
    }

    fn snapshot_cursor(&self) -> SavedCursor {
        SavedCursor {
            col: self.cursor.col,
            row: self.cursor.row,
            pending_wrap: self.cursor.pending_wrap,
            style: self.style,
            autowrap: self.autowrap,
            origin_mode: self.origin_mode,
        }
    }

    fn save_cursor(&mut self) {
        let snap = self.snapshot_cursor();
        if self.use_alt {
            self.saved_alt = Some(snap);
        } else {
            self.saved_primary = Some(snap);
        }
    }

    fn restore_cursor_from(&mut self, snap: SavedCursor) {
        self.cursor.col = snap.col;
        self.cursor.row = snap.row;
        self.cursor.pending_wrap = snap.pending_wrap;
        self.style = snap.style;
        self.autowrap = snap.autowrap;
        self.origin_mode = snap.origin_mode;
        self.clamp_cursor();
    }

    fn restore_cursor(&mut self) {
        let snap = if self.use_alt {
            self.saved_alt
        } else {
            self.saved_primary
        };
        if let Some(s) = snap {
            self.restore_cursor_from(s);
        }
    }

    fn esc_dispatch(&mut self, final_byte: u8) {
        match final_byte {
            b'7' => self.save_cursor(),
            b'8' => self.restore_cursor(),
            b'D' => self.line_feed(),
            b'E' => {
                self.cursor.col = 0;
                self.line_feed();
            }
            b'M' => self.reverse_index(),
            b'c' => {
                let (cols, rows, max_sb, auto_scroll) = (
                    self.primary.cols(),
                    self.primary.rows(),
                    self.primary.max_scrollback(),
                    self.auto_scroll_on_output,
                );
                *self = Self::new(cols, rows, max_sb);
                self.auto_scroll_on_output = auto_scroll;
            }
            _ => {}
        }
    }

    fn csi_dispatch(
        &mut self,
        params: &CsiParams,
        private: Option<u8>,
        intermediates: &[u8],
        final_byte: u8,
    ) {
        if !intermediates.is_empty() {
            if private.is_none() && intermediates == b" " && final_byte == b'q' {
                self.cursor.style = match params.param_or(0, 0) {
                    3 | 4 => CursorStyle::Underline,
                    5 | 6 => CursorStyle::Bar,
                    _ => CursorStyle::Block,
                };
            }
            return;
        }
        if let Some(marker) = private {
            if marker == b'?' && matches!(final_byte, b'h' | b'l') {
                self.dec_set_mode(params, final_byte == b'h');
            }
            return;
        }

        let (cols, rows, bg) = (self.grid().cols(), self.grid().rows(), self.style.bg);
        let n1 = usize::from(params.param_nonzero_or(0, 1));
        let (c, r) = (self.cursor.col, self.cursor.row);
        let top_lim = if r >= self.scroll_top {
            self.scroll_top
        } else {
            0
        };
        let bot_lim = if r <= self.scroll_bottom {
            self.scroll_bottom
        } else {
            rows - 1
        };

        match final_byte {
            b'A' | b'F' => {
                self.cursor.row = r.saturating_sub(n1).max(top_lim);
                if final_byte == b'F' {
                    self.cursor.col = 0;
                }
                self.cursor.pending_wrap = false;
            }
            b'B' | b'E' => {
                self.cursor.row = r.saturating_add(n1).min(bot_lim);
                if final_byte == b'E' {
                    self.cursor.col = 0;
                }
                self.cursor.pending_wrap = false;
            }
            b'C' => {
                self.cursor.col = c.saturating_add(n1).min(cols - 1);
                self.cursor.pending_wrap = false;
            }
            b'D' => {
                self.cursor.col = c.saturating_sub(n1);
                self.cursor.pending_wrap = false;
            }
            b'G' | b'`' => {
                self.cursor.col = (n1 - 1).min(cols - 1);
                self.cursor.pending_wrap = false;
            }
            b'H' | b'f' => {
                let raw_row = n1 - 1;
                let raw_col = usize::from(params.param_nonzero_or(1, 1)) - 1;
                self.cursor.row = if self.origin_mode {
                    self.scroll_top
                        .saturating_add(raw_row)
                        .min(self.scroll_bottom)
                } else {
                    raw_row.min(rows - 1)
                };
                self.cursor.col = raw_col.min(cols - 1);
                self.cursor.pending_wrap = false;
            }
            b'd' => {
                self.cursor.row = if self.origin_mode {
                    self.scroll_top
                        .saturating_add(n1 - 1)
                        .min(self.scroll_bottom)
                } else {
                    (n1 - 1).min(rows - 1)
                };
                self.cursor.pending_wrap = false;
            }
            b'J' => {
                self.cursor.pending_wrap = false;
                match params.param_or(0, 0) {
                    0 => {
                        self.grid_mut().clear_range(r, c, cols, bg);
                        for row in (r + 1)..rows {
                            self.grid_mut().clear_row(row, bg);
                        }
                    }
                    1 => {
                        for row in 0..r {
                            self.grid_mut().clear_row(row, bg);
                        }
                        self.grid_mut().clear_range(r, 0, c + 1, bg);
                    }
                    2 => self.grid_mut().clear_all(bg),
                    3 => {
                        let had_offset = self.scroll_offset > 0;
                        self.grid_mut().clear_scrollback();
                        self.clamp_scroll_offset();
                        if had_offset {
                            self.grid_mut().mark_all_dirty();
                        }
                    }
                    _ => {}
                }
            }
            b'K' => {
                self.cursor.pending_wrap = false;
                match params.param_or(0, 0) {
                    0 => self.grid_mut().clear_range(r, c, cols, bg),
                    1 => self.grid_mut().clear_range(r, 0, c + 1, bg),
                    2 => self.grid_mut().clear_row(r, bg),
                    _ => {}
                }
            }
            b'X' => {
                self.cursor.pending_wrap = false;
                self.grid_mut().erase_chars(r, c, n1, bg);
            }
            b'@' => {
                self.cursor.pending_wrap = false;
                self.grid_mut().insert_chars(r, c, n1, bg);
            }
            b'P' => {
                self.cursor.pending_wrap = false;
                self.grid_mut().delete_chars(r, c, n1, bg);
            }
            b'L' | b'M' => {
                self.cursor.pending_wrap = false;
                if r >= self.scroll_top && r <= self.scroll_bottom {
                    let bottom = self.scroll_bottom;
                    if final_byte == b'L' {
                        self.grid_mut().scroll_down_region(r, bottom, n1, bg);
                    } else {
                        self.grid_mut().scroll_up_region(r, bottom, n1, bg, false);
                    }
                    self.cursor.col = 0;
                }
            }
            b'S' => {
                let (top, bottom, rec) = (self.scroll_top, self.scroll_bottom, !self.use_alt);
                self.grid_mut().scroll_up_region(top, bottom, n1, bg, rec);
            }
            b'T' => {
                let (top, bottom) = (self.scroll_top, self.scroll_bottom);
                self.grid_mut().scroll_down_region(top, bottom, n1, bg);
            }
            b'r' => {
                let top = n1 - 1;
                let raw_bot = params.param_or(1, 0);
                let bottom = if raw_bot == 0 {
                    rows - 1
                } else {
                    (usize::from(raw_bot) - 1).min(rows - 1)
                };
                if top < bottom {
                    self.scroll_top = top;
                    self.scroll_bottom = bottom;
                    self.cursor.col = 0;
                    self.cursor.row = if self.origin_mode { top } else { 0 };
                    self.cursor.pending_wrap = false;
                }
            }
            b's' => self.save_cursor(),
            b'u' => self.restore_cursor(),
            b'n' => match params.param_or(0, 0) {
                5 => self.queue_response(b"\x1b[0n"),
                6 => {
                    let report_row = if self.origin_mode {
                        r.saturating_sub(self.scroll_top) + 1
                    } else {
                        r + 1
                    };
                    self.queue_response(format!("\x1b[{};{}R", report_row, c + 1).as_bytes());
                }
                _ => {}
            },
            b'm' => self.apply_sgr(params),
            _ => {}
        }
    }

    fn dec_set_mode(&mut self, params: &CsiParams, enable: bool) {
        for p in params.as_slice() {
            if !p.present {
                continue;
            }
            match p.value {
                6 => {
                    self.origin_mode = enable;
                    self.cursor.col = 0;
                    self.cursor.row = if enable { self.scroll_top } else { 0 };
                    self.cursor.pending_wrap = false;
                }
                7 => self.autowrap = enable,
                25 => self.cursor.visible = enable,
                47 => self.switch_alt_screen(enable, AltScreenMode::Plain),
                1047 => self.switch_alt_screen(enable, AltScreenMode::ClearOnLeave),
                1049 => self.switch_alt_screen(enable, AltScreenMode::SaveAndClearOnEnter),
                2004 => self.bracketed_paste = enable,
                _ => {}
            }
        }
    }

    fn switch_alt_screen(&mut self, enable: bool, mode: AltScreenMode) {
        let rows = self.grid().rows();
        if enable && !self.use_alt {
            if mode == AltScreenMode::SaveAndClearOnEnter {
                self.saved_for_alt_switch = Some(self.snapshot_cursor());
                self.alt.clear_all(TermColor::DefaultBg);
                self.cursor.col = 0;
                self.cursor.row = 0;
                self.cursor.pending_wrap = false;
            }
            self.use_alt = true;
            self.scroll_top = 0;
            self.scroll_bottom = rows - 1;
            self.scroll_offset = 0;
            self.clamp_cursor();
            self.alt.mark_all_dirty();
        } else if !enable && self.use_alt {
            if mode == AltScreenMode::ClearOnLeave {
                self.alt.clear_all(TermColor::DefaultBg);
            }
            self.use_alt = false;
            self.scroll_top = 0;
            self.scroll_bottom = rows - 1;
            if mode == AltScreenMode::SaveAndClearOnEnter
                && let Some(snap) = self.saved_for_alt_switch.take()
            {
                self.restore_cursor_from(snap);
            } else {
                self.clamp_cursor();
            }
            self.primary.mark_all_dirty();
        }
    }

    fn apply_sgr(&mut self, params: &CsiParams) {
        if params.is_empty() {
            self.style = CellStyle::default();
            return;
        }
        let slice = params.as_slice();
        let mut i = 0;
        while i < slice.len() {
            let p = slice[i];
            match p.value_or(0) {
                0 => self.style = CellStyle::default(),
                1 => self.style.flags.insert(CellFlags::BOLD),
                2 => self.style.flags.insert(CellFlags::DIM),
                3 => self.style.flags.insert(CellFlags::ITALIC),
                4 => self.style.flags.insert(CellFlags::UNDERLINE),
                7 => self.style.flags.insert(CellFlags::INVERSE),
                8 => self.style.flags.insert(CellFlags::HIDDEN),
                9 => self.style.flags.insert(CellFlags::STRIKE),
                22 => self.style.flags.remove(CellFlags::BOLD | CellFlags::DIM),
                23 => self.style.flags.remove(CellFlags::ITALIC),
                24 => self.style.flags.remove(CellFlags::UNDERLINE),
                27 => self.style.flags.remove(CellFlags::INVERSE),
                28 => self.style.flags.remove(CellFlags::HIDDEN),
                29 => self.style.flags.remove(CellFlags::STRIKE),
                c @ 30..=37 => self.style.fg = TermColor::Ansi((c - 30) as u8),
                38 => {
                    if let Some((col, used)) = parse_extended_color(p, &slice[i + 1..]) {
                        self.style.fg = col;
                        i += used;
                    }
                }
                39 => self.style.fg = TermColor::DefaultFg,
                c @ 40..=47 => self.style.bg = TermColor::Ansi((c - 40) as u8),
                48 => {
                    if let Some((col, used)) = parse_extended_color(p, &slice[i + 1..]) {
                        self.style.bg = col;
                        i += used;
                    }
                }
                49 => self.style.bg = TermColor::DefaultBg,
                c @ 90..=97 => self.style.fg = TermColor::Ansi((8 + c - 90) as u8),
                c @ 100..=107 => self.style.bg = TermColor::Ansi((8 + c - 100) as u8),
                _ => {}
            }
            i += 1;
        }
    }

    fn osc_dispatch(&mut self, payload: &[u8]) {
        let Some(sep) = payload.iter().position(|&b| b == b';') else {
            return;
        };
        let Ok(cmd_str) = core::str::from_utf8(&payload[..sep]) else {
            return;
        };
        if let Ok(0..=2) = cmd_str.parse::<u16>() {
            self.title = String::from_utf8_lossy(&payload[sep + 1..])
                .chars()
                .filter(|c| !c.is_control())
                .take(MAX_OSC_BYTES)
                .collect();
        }
    }

    fn resize(&mut self, cols: usize, rows: usize) {
        let (cols, rows) = clamp_dimensions(cols, rows);
        let old_cols = self.grid().cols();
        let old_rows = self.grid().rows();
        self.primary.resize(cols, rows);
        self.alt.resize(cols, rows);
        let evicted = old_rows.saturating_sub(rows);
        if evicted > 0 {
            self.cursor.row = self.cursor.row.saturating_sub(evicted);
        }
        if self.cursor.pending_wrap && cols > old_cols {
            self.cursor.col = self.cursor.col.saturating_add(1).min(cols - 1);
        }
        let adjust_saved = |slot: &mut Option<SavedCursor>, shift: usize| {
            if let Some(snap) = slot.as_mut() {
                snap.row = snap.row.saturating_sub(shift).min(rows - 1);
                if snap.pending_wrap && cols > old_cols {
                    snap.col = snap.col.saturating_add(1).min(cols - 1);
                    snap.pending_wrap = false;
                } else if snap.col >= cols {
                    snap.col = cols - 1;
                    snap.pending_wrap = false;
                }
            }
        };
        adjust_saved(&mut self.saved_primary, evicted);
        adjust_saved(&mut self.saved_for_alt_switch, evicted);
        adjust_saved(&mut self.saved_alt, evicted);
        self.scroll_top = 0;
        self.scroll_bottom = rows - 1;
        self.clamp_cursor();
        self.clamp_scroll_offset();
        self.cursor.pending_wrap = false;
    }
}

fn parse_extended_color(p: CsiParam, rest: &[CsiParam]) -> Option<(TermColor, usize)> {
    let clamp_u8 = |v: u16| v.min(255) as u8;
    if p.sub_len > 0 {
        return match p.sub_or(0, 0) {
            5 if p.sub_len >= 2 => Some((TermColor::Indexed(clamp_u8(p.sub_or(1, 0))), 0)),
            2 if p.sub_len >= 5 => Some((
                TermColor::Rgb(
                    clamp_u8(p.sub_or(2, 0)),
                    clamp_u8(p.sub_or(3, 0)),
                    clamp_u8(p.sub_or(4, 0)),
                ),
                0,
            )),
            2 if p.sub_len == 4 => Some((
                TermColor::Rgb(
                    clamp_u8(p.sub_or(1, 0)),
                    clamp_u8(p.sub_or(2, 0)),
                    clamp_u8(p.sub_or(3, 0)),
                ),
                0,
            )),
            _ => None,
        };
    }
    match rest.first()?.value_or(0) {
        5 if rest.len() >= 2 => Some((TermColor::Indexed(clamp_u8(rest[1].value_or(0))), 2)),
        2 if rest.len() >= 4 => Some((
            TermColor::Rgb(
                clamp_u8(rest[1].value_or(0)),
                clamp_u8(rest[2].value_or(0)),
                clamp_u8(rest[3].value_or(0)),
            ),
            4,
        )),
        _ => None,
    }
}

/// Complete VT100/ANSI terminal emulator with primary/alternate screen and bounded scrollback.
#[derive(Clone, Debug)]
pub struct Terminal {
    core: TermState,
    parser: VtParser,
}

impl Terminal {
    pub fn new(cols: usize, rows: usize) -> Self {
        Self::with_scrollback(cols, rows, DEFAULT_MAX_SCROLLBACK)
    }

    pub fn with_scrollback(cols: usize, rows: usize, max_scrollback: usize) -> Self {
        Self {
            core: TermState::new(cols, rows, max_scrollback),
            parser: VtParser::new(),
        }
    }

    pub fn feed(&mut self, bytes: &[u8]) {
        let core = &mut self.core;
        self.parser.feed(bytes, |action| core.apply(action));
    }

    pub fn resize(&mut self, cols: usize, rows: usize) {
        self.core.resize(cols, rows);
    }

    pub fn cols(&self) -> usize {
        self.core.grid().cols()
    }
    pub fn rows(&self) -> usize {
        self.core.grid().rows()
    }
    pub fn cursor(&self) -> Cursor {
        self.core.cursor
    }
    pub fn style(&self) -> CellStyle {
        self.core.style
    }
    pub fn title(&self) -> &str {
        &self.core.title
    }
    pub fn bell_count(&self) -> u64 {
        self.core.bell_count
    }
    pub fn is_alt_screen(&self) -> bool {
        self.core.use_alt
    }
    pub fn autowrap(&self) -> bool {
        self.core.autowrap
    }
    pub fn bracketed_paste(&self) -> bool {
        self.core.bracketed_paste
    }
    pub fn scroll_region(&self) -> (usize, usize) {
        (self.core.scroll_top, self.core.scroll_bottom)
    }
    pub fn scroll_offset(&self) -> usize {
        self.core.scroll_offset
    }
    pub fn scrollback_len(&self) -> usize {
        self.core.primary.scrollback_len()
    }
    pub fn max_scrollback(&self) -> usize {
        self.core.primary.max_scrollback()
    }
    pub fn set_auto_scroll_on_output(&mut self, enabled: bool) {
        self.core.auto_scroll_on_output = enabled;
    }

    pub fn scroll_up(&mut self, lines: usize) {
        if self.core.use_alt {
            return;
        }
        let next = self
            .core
            .scroll_offset
            .saturating_add(lines)
            .min(self.core.primary.scrollback_len());
        if next != self.core.scroll_offset {
            self.core.scroll_offset = next;
            self.core.primary.mark_all_dirty();
        }
    }

    pub fn scroll_down(&mut self, lines: usize) {
        let next = self.core.scroll_offset.saturating_sub(lines);
        if next != self.core.scroll_offset {
            self.core.scroll_offset = next;
            self.core.grid_mut().mark_all_dirty();
        }
    }

    pub fn scroll_to_bottom(&mut self) {
        if self.core.scroll_offset != 0 {
            self.core.scroll_offset = 0;
            self.core.grid_mut().mark_all_dirty();
        }
    }

    /// Drain queued terminal responses (e.g. `CSI 6 n` DSR replies) for PTY write-back.
    pub fn take_responses(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.core.responses)
    }

    pub fn cell(&self, col: usize, row: usize) -> Option<&Cell> {
        self.core.grid().cell(col, row)
    }

    pub fn viewport_row(&self, screen_row: usize) -> Option<&[Cell]> {
        self.core
            .grid()
            .viewport_row(self.core.scroll_offset, screen_row)
    }

    pub fn dirty_rows(&self) -> &[bool] {
        self.core.grid().dirty_rows()
    }

    pub fn clear_dirty(&mut self) {
        self.core.grid_mut().clear_dirty();
    }

    pub fn mark_all_dirty(&mut self) {
        self.core.grid_mut().mark_all_dirty();
    }

    pub fn row_text(&self, row: usize) -> String {
        let Some(cells) = self.viewport_row(row) else {
            return String::new();
        };
        let mut s: String = cells.iter().map(|c| c.ch).collect();
        while s.ends_with(' ') {
            s.pop();
        }
        s
    }

    pub fn visible_text(&self) -> String {
        (0..self.rows())
            .map(|r| self.row_text(r))
            .collect::<Vec<_>>()
            .join("\n")
    }
}

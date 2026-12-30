//! Deterministic Unicode-safe fuzzy app launcher with viewport scrolling and stable ID hits.

use kest_compositor::KeyEvent;
use kest_gfx::{DrawList, Rect};
use kest_proto::Result;

use crate::bar::BAR_HEIGHT;
use crate::hit::{HitMap, HitTarget, OutputViewport, UiCanvas, keycode_to_char, keycodes};
use crate::theme::ThemePalette;

/// Maximum permitted length of the launcher search query in characters.
pub const MAX_QUERY_LEN: usize = 64;

/// Maximum number of matching application rows rendered simultaneously.
pub const MAX_VISIBLE_RESULTS: usize = 8;

const ROW_HEIGHT: u32 = 38;
const ROW_GAP: u32 = 4;
const HEADER_HEIGHT: u32 = 52;

/// Static catalog entry for an application launchable from the desktop shell.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppEntry {
    pub id: String,
    pub name: String,
    pub description: String,
    pub exec: String,
    pub category: String,
    pub keywords: Vec<String>,
}

impl AppEntry {
    pub fn new(
        id: impl Into<String>,
        name: impl Into<String>,
        description: impl Into<String>,
        exec: impl Into<String>,
        category: impl Into<String>,
        keywords: &[&str],
    ) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            description: description.into(),
            exec: exec.into(),
            category: category.into(),
            keywords: keywords.iter().map(|s| (*s).to_owned()).collect(),
        }
    }
}

/// Built-in default Kest application catalog.
pub fn default_app_catalog() -> Vec<AppEntry> {
    vec![
        AppEntry::new(
            "kest.terminal",
            "Terminal",
            "Native VT100 terminal emulator",
            "/system/bin/kest-term",
            "System",
            &["shell", "tty", "console", "sh"],
        ),
        AppEntry::new(
            "kest.files",
            "Files",
            "Browse local files and directories",
            "/system/bin/kest-files",
            "Utilities",
            &["explorer", "folder", "fs", "manager"],
        ),
        AppEntry::new(
            "kest.settings",
            "Settings",
            "Theme, display scale, and system preferences",
            "/system/bin/kest-settings",
            "System",
            &["config", "theme", "preferences", "display"],
        ),
        AppEntry::new(
            "kest.monitor",
            "System Monitor",
            "Inspect services, processes, and memory",
            "/system/bin/kest-monitor",
            "System",
            &["top", "cpu", "perf", "tasks"],
        ),
        AppEntry::new(
            "kest.notes",
            "Notes",
            "Fast plain-text scratchpad and memos",
            "/system/bin/kest-notes",
            "Productivity",
            &["editor", "text", "memo", "write"],
        ),
        AppEntry::new(
            "kest.lock",
            "Lock Screen",
            "Lock the active desktop session immediately",
            "shell:lock",
            "Session",
            &["security", "screen", "pin", "sleep"],
        ),
    ]
}

/// Deterministic Unicode scalar (`char`) fuzzy subsequence + prefix relevance scorer.
///
/// Uses `str::to_lowercase()` and iterates Unicode scalar values (never raw UTF-8 bytes) so
/// accented characters like `"é"` never falsely match mojibake byte sequences like `"Ã©"`.
pub fn fuzzy_score(query: &str, entry: &AppEntry) -> Option<i32> {
    let q_str = query.trim().to_lowercase();
    let q_chars: Vec<char> = q_str.chars().collect();
    if q_chars.is_empty() {
        return Some(0);
    }
    let mut best: Option<i32> = None;
    let mut consider = |field: &str, weight: i32| {
        if let Some(s) = score_field(&q_chars, field) {
            let weighted = s.saturating_add(weight);
            best = Some(best.map_or(weighted, |cur| cur.max(weighted)));
        }
    };
    consider(&entry.name, 400);
    consider(&entry.id, 200);
    consider(&entry.category, 120);
    for kw in &entry.keywords {
        consider(kw, 160);
    }
    consider(&entry.description, 40);
    best
}

fn score_field(q_chars: &[char], candidate: &str) -> Option<i32> {
    let c_chars: Vec<char> = candidate.to_lowercase().chars().collect();
    if c_chars == q_chars {
        return Some(1_200);
    }
    if c_chars.starts_with(q_chars) {
        let len_penalty = (c_chars.len().saturating_sub(q_chars.len()) as i32).min(100);
        return Some(900 - len_penalty);
    }
    if let Some(pos) = find_subslice(&c_chars, q_chars) {
        let boundary_bonus = if pos == 0 || is_word_sep(c_chars[pos - 1]) {
            120
        } else {
            0
        };
        return Some(550 + boundary_bonus - (pos as i32).min(150));
    }

    let mut qi = 0usize;
    let mut score: i32 = 120;
    let mut prev_match: Option<usize> = None;
    for (ci, &ch) in c_chars.iter().enumerate() {
        if qi < q_chars.len() && ch == q_chars[qi] {
            if ci == 0 || is_word_sep(c_chars[ci - 1]) {
                score += 35;
            }
            if let Some(pm) = prev_match {
                let gap = ci - pm - 1;
                if gap == 0 {
                    score += 45;
                } else {
                    score -= (gap as i32 * 4).min(40);
                }
            }
            prev_match = Some(ci);
            qi += 1;
            if qi == q_chars.len() {
                break;
            }
        }
    }
    if qi == q_chars.len() {
        Some(score.max(1))
    } else {
        None
    }
}

fn find_subslice(haystack: &[char], needle: &[char]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

#[inline]
const fn is_word_sep(ch: char) -> bool {
    matches!(ch, ' ' | '-' | '_' | '.' | '/')
}

/// Outcome returned by [`AppLauncher::handle_key`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LauncherAction {
    None,
    Launch(AppEntry),
    Close,
}

/// Interactive fuzzy app launcher state with viewport scroll tracking.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppLauncher {
    open: bool,
    query: String,
    catalog: Vec<AppEntry>,
    filtered: Vec<usize>,
    selected: usize,
    scroll_offset: usize,
    visible_rows: usize,
}

impl Default for AppLauncher {
    fn default() -> Self {
        Self::new()
    }
}

impl AppLauncher {
    pub fn new() -> Self {
        Self::with_catalog(default_app_catalog())
    }

    pub fn with_catalog(catalog: Vec<AppEntry>) -> Self {
        let mut unique = Vec::with_capacity(catalog.len());
        for entry in catalog {
            if !unique
                .iter()
                .any(|existing: &AppEntry| existing.id == entry.id)
            {
                unique.push(entry);
            }
        }
        let mut this = Self {
            open: false,
            query: String::new(),
            catalog: unique,
            filtered: Vec::new(),
            selected: 0,
            scroll_offset: 0,
            visible_rows: MAX_VISIBLE_RESULTS,
        };
        this.refilter();
        this
    }

    pub const fn is_open(&self) -> bool {
        self.open
    }

    pub fn open(&mut self) {
        self.open = true;
        self.query.clear();
        self.scroll_offset = 0;
        self.refilter();
    }

    pub fn close(&mut self) {
        self.open = false;
        self.query.clear();
        self.scroll_offset = 0;
        self.refilter();
    }

    pub fn toggle(&mut self) {
        if self.open {
            self.close();
        } else {
            self.open();
        }
    }

    pub fn query(&self) -> &str {
        &self.query
    }

    pub fn catalog(&self) -> &[AppEntry] {
        &self.catalog
    }

    pub const fn selected_index(&self) -> usize {
        self.selected
    }

    pub const fn scroll_offset(&self) -> usize {
        self.scroll_offset
    }

    pub const fn visible_rows_capacity(&self) -> usize {
        self.visible_rows
    }

    /// Compute how many result rows fit inside the launcher card for logical `bounds`.
    pub fn visible_rows_for_bounds(bounds: Rect) -> usize {
        let compact = bounds.height < 160;
        let tiny = bounds.height < 110;
        let max_card_h = bounds.height.saturating_sub(if tiny {
            4
        } else {
            BAR_HEIGHT + if compact { 8 } else { 24 }
        });
        let hdr_h = if compact { 24 } else { HEADER_HEIGHT };
        let row_h = if compact { 22 } else { ROW_HEIGHT };
        let gap = if compact { 2 } else { ROW_GAP };
        let avail_list = max_card_h.saturating_sub(hdr_h + if compact { 4 } else { 12 });
        let stride = row_h + gap;
        ((avail_list / stride) as usize).clamp(1, MAX_VISIBLE_RESULTS)
    }

    pub fn set_query(&mut self, query: &str) {
        self.query = query.chars().take(MAX_QUERY_LEN).collect();
        self.refilter();
    }

    pub fn push_char(&mut self, ch: char) -> bool {
        if !ch.is_ascii() || ch.is_control() || self.query.chars().count() >= MAX_QUERY_LEN {
            return false;
        }
        self.query.push(ch);
        self.refilter();
        true
    }

    pub fn backspace(&mut self) -> bool {
        if self.query.pop().is_some() {
            self.refilter();
            true
        } else {
            false
        }
    }

    pub fn move_selection(&mut self, delta: isize) {
        if self.filtered.is_empty() {
            self.selected = 0;
            self.scroll_offset = 0;
            return;
        }
        let len = self.filtered.len() as isize;
        self.selected = (self.selected as isize + delta).rem_euclid(len) as usize;
        self.ensure_selected_visible();
    }

    pub fn results(&self) -> Vec<&AppEntry> {
        self.filtered
            .iter()
            .filter_map(|&idx| self.catalog.get(idx))
            .collect()
    }

    pub fn selected_entry(&self) -> Option<&AppEntry> {
        self.filtered
            .get(self.selected)
            .and_then(|&idx| self.catalog.get(idx))
    }

    /// Launch the `row_idx`-th entry from the current filtered list and close the launcher.
    pub fn activate_index(&mut self, row_idx: usize) -> Option<AppEntry> {
        let entry = self
            .filtered
            .get(row_idx)
            .and_then(|&idx| self.catalog.get(idx))
            .cloned()?;
        self.close();
        Some(entry)
    }

    /// Launch a matching application strictly by its stable `app_id` (only if open and matched).
    pub fn activate_id(&mut self, app_id: &str) -> Option<AppEntry> {
        if !self.open {
            return None;
        }
        let entry = self
            .filtered
            .iter()
            .filter_map(|&idx| self.catalog.get(idx))
            .find(|e| e.id == app_id)
            .cloned()?;
        self.close();
        Some(entry)
    }

    /// Process a key event while the launcher is open.
    pub fn handle_key(&mut self, ev: KeyEvent) -> LauncherAction {
        if !self.open || !ev.pressed {
            return LauncherAction::None;
        }
        match ev.keycode {
            keycodes::KEY_ESC => {
                self.close();
                LauncherAction::Close
            }
            keycodes::KEY_UP => {
                self.move_selection(-1);
                LauncherAction::None
            }
            keycodes::KEY_DOWN => {
                self.move_selection(1);
                LauncherAction::None
            }
            keycodes::KEY_ENTER => match self.activate_index(self.selected) {
                Some(entry) => LauncherAction::Launch(entry),
                None => LauncherAction::None,
            },
            keycodes::KEY_BACKSPACE => {
                self.backspace();
                LauncherAction::None
            }
            code if !ev.mods.ctrl && !ev.mods.alt && !ev.mods.super_key => {
                if let Some(ch) = keycode_to_char(code, ev.mods.shift) {
                    self.push_char(ch);
                }
                LauncherAction::None
            }
            _ => LauncherAction::None,
        }
    }

    fn ensure_selected_visible(&mut self) {
        let vis = self.visible_rows.max(1);
        if self.filtered.len() <= vis {
            self.scroll_offset = 0;
            return;
        }
        if self.selected < self.scroll_offset {
            self.scroll_offset = self.selected;
        } else if self.selected >= self.scroll_offset + vis {
            self.scroll_offset = self.selected + 1 - vis;
        }
        let max_off = self.filtered.len().saturating_sub(vis);
        if self.scroll_offset > max_off {
            self.scroll_offset = max_off;
        }
    }

    fn refilter(&mut self) {
        let mut scored: Vec<(usize, i32)> = self
            .catalog
            .iter()
            .enumerate()
            .filter_map(|(i, entry)| fuzzy_score(&self.query, entry).map(|s| (i, s)))
            .collect();
        if !self.query.trim().is_empty() {
            scored.sort_by(|&(ia, sa), &(ib, sb)| {
                sb.cmp(&sa)
                    .then_with(|| self.catalog[ia].name.cmp(&self.catalog[ib].name))
                    .then_with(|| self.catalog[ia].id.cmp(&self.catalog[ib].id))
            });
        }
        self.filtered = scored.into_iter().map(|(i, _)| i).collect();
        if self.filtered.is_empty() || self.selected >= self.filtered.len() {
            self.selected = 0;
        }
        self.ensure_selected_visible();
    }

    /// Render the launcher overlay card (1.0x convenience wrapper).
    pub fn render(
        &mut self,
        bounds: Rect,
        palette: &ThemePalette,
        hits: &mut HitMap,
        list: &mut DrawList,
    ) -> Result<()> {
        let mut canvas = UiCanvas::new(OutputViewport::from_bounds(bounds), hits, list);
        let (off, vis) = self.render_canvas(&mut canvas, palette)?;
        self.commit_viewport(off, vis);
        Ok(())
    }

    pub(crate) fn commit_viewport(&mut self, scroll_offset: usize, visible_rows: usize) {
        self.scroll_offset = scroll_offset;
        self.visible_rows = visible_rows.max(1);
    }

    fn compute_viewport_for_bounds(&self, bounds: Rect) -> (usize, usize) {
        let vis = Self::visible_rows_for_bounds(bounds).max(1);
        if self.filtered.len() <= vis {
            return (0, vis);
        }
        let mut off = self.scroll_offset;
        if self.selected < off {
            off = self.selected;
        } else if self.selected >= off + vis {
            off = self.selected + 1 - vis;
        }
        let max_off = self.filtered.len().saturating_sub(vis);
        (off.min(max_off), vis)
    }

    /// Stage the launcher overlay card without mutating `self`; returns `(scroll_offset, visible_rows)`
    /// to commit once transactional overlay validation succeeds.
    pub(crate) fn render_canvas(
        &self,
        canvas: &mut UiCanvas<'_>,
        palette: &ThemePalette,
    ) -> Result<(usize, usize)> {
        let bounds = canvas.local_bounds();
        if !self.open || bounds.width < 120 || bounds.height < 80 {
            return Ok((self.scroll_offset, self.visible_rows));
        }

        canvas.fill_rect(bounds, palette.scrim)?;
        canvas.push_hit(bounds, HitTarget::LauncherBackdrop);

        let compact = bounds.height < 160;
        let tiny = bounds.height < 110;
        let (scroll_offset, vis_cap) = self.compute_viewport_for_bounds(bounds);
        let hdr_h: u32 = if compact { 24 } else { HEADER_HEIGHT };
        let input_h: u32 = if compact { 20 } else { 32 };
        let row_h: u32 = if compact { 22 } else { ROW_HEIGHT };
        let gap: u32 = if compact { 2 } else { ROW_GAP };
        let pad_x: u32 = if compact { 6 } else { 14 };
        let stride = row_h + gap;

        let visible_count = self
            .filtered
            .len()
            .saturating_sub(scroll_offset)
            .min(vis_cap);
        let card_w = 520u32.min(bounds.width.saturating_sub(if compact { 8 } else { 24 }));
        let list_h = (visible_count.max(1) as u32).saturating_mul(stride);
        let max_card_h = bounds.height.saturating_sub(if tiny {
            4
        } else {
            BAR_HEIGHT + if compact { 6 } else { 16 }
        });
        let card_h = (hdr_h + list_h + if compact { 4 } else { 14 }).min(max_card_h);
        let card_x = (bounds.width.saturating_sub(card_w) / 2) as i32;
        let min_y = if tiny {
            2
        } else {
            (BAR_HEIGHT + if compact { 3 } else { 8 }) as i32
        };
        let card_y = ((bounds.height.saturating_sub(card_h) / 3) as i32)
            .max(min_y)
            .min(bounds.height.saturating_sub(card_h) as i32);
        let card = Rect::new(card_x, card_y, card_w, card_h);

        canvas.shadow(card, 10, 2, 14, 0, 6, palette.shadow)?;
        canvas.rounded_rect(card, 10, palette.panel_bg, 2, palette.border_focus)?;

        // Search input box
        let input_rect = Rect::new(
            card.x.saturating_add(pad_x as i32),
            card.y.saturating_add(if compact { 3 } else { 12 }),
            card.width.saturating_sub(pad_x * 2),
            input_h,
        );
        canvas.rounded_rect(input_rect, 6, palette.surface_bg, 1, palette.border_focus)?;
        let prompt_text = if self.query.is_empty() {
            String::from(if compact {
                "Search..."
            } else {
                "Search applications..."
            })
        } else {
            format!("{}|", self.query)
        };
        let prompt_col = if self.query.is_empty() {
            palette.text_muted
        } else {
            palette.text_primary
        };
        canvas.text_box(
            input_rect,
            if compact { 4 } else { 8 },
            &prompt_text,
            prompt_col,
            false,
            1,
        )?;

        let mut row_y = card.y.saturating_add(hdr_h as i32);
        if visible_count == 0 {
            let empty_rect = Rect::new(
                card.x.saturating_add(pad_x as i32),
                row_y,
                card.width.saturating_sub(pad_x * 2),
                row_h,
            );
            canvas.text_box(
                empty_rect,
                if compact { 4 } else { 8 },
                "No matching applications",
                palette.text_muted,
                false,
                1,
            )?;
            return Ok((scroll_offset, vis_cap));
        }

        let end = (scroll_offset + visible_count).min(self.filtered.len());
        for item_idx in scroll_offset..end {
            let entry = &self.catalog[self.filtered[item_idx]];
            let row_rect = Rect::new(
                card.x.saturating_add(pad_x as i32),
                row_y,
                card.width.saturating_sub(pad_x * 2),
                row_h,
            );
            if row_rect.bottom() > card.bottom().saturating_sub(if compact { 2 } else { 6 }) {
                break;
            }
            let is_selected = item_idx == self.selected;
            let (fill, border_col, title_col, desc_col) = if is_selected {
                (
                    palette.accent,
                    palette.border_focus,
                    palette.accent_text,
                    palette.accent_text,
                )
            } else {
                (
                    palette.surface_elevated,
                    palette.border,
                    palette.text_primary,
                    palette.text_secondary,
                )
            };
            canvas.rounded_rect(row_rect, 6, fill, 1, border_col)?;
            canvas.push_hit(row_rect, HitTarget::LauncherItem(entry.id.clone()));

            if compact {
                canvas.text_box(row_rect, 4, &entry.name, title_col, false, 1)?;
            } else {
                let title_r =
                    Rect::new(row_rect.x, row_rect.y.saturating_add(2), row_rect.width, 18);
                let desc_r = Rect::new(
                    row_rect.x,
                    row_rect.y.saturating_add(19),
                    row_rect.width,
                    18,
                );
                canvas.text_box(title_r, 10, &entry.name, title_col, false, 1)?;
                canvas.text_box(desc_r, 10, &entry.description, desc_col, false, 1)?;
            }

            row_y = row_y.saturating_add(stride as i32);
        }

        Ok((scroll_offset, vis_cap))
    }
}

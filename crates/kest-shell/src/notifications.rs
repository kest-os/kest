//! Bounded desktop notification center with `Clock`-driven expiry, DND mode, and toast rendering.

use kest_gfx::{DrawList, Rect};
use kest_pal::Clock;
use kest_proto::Result;

use crate::bar::BAR_HEIGHT;
use crate::hit::{HitMap, HitTarget, OutputViewport, UiCanvas};
use crate::theme::ThemePalette;

/// Maximum number of notifications retained simultaneously in [`NotificationCenter`].
pub const MAX_NOTIFICATIONS: usize = 32;

/// Maximum number of toast cards painted on screen at once.
pub const MAX_VISIBLE_TOASTS: usize = 4;

/// Default non-critical toast lifetime (`5` seconds in monotonic nanoseconds).
pub const DEFAULT_TOAST_TTL_NS: u64 = 5_000_000_000;

/// Monotonic identifier for a shell notification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NotificationId(pub u64);

/// Visual and expiry priority of a notification.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Urgency {
    Low,
    #[default]
    Normal,
    Critical,
}

/// Single notification record managed by [`NotificationCenter`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Notification {
    pub id: NotificationId,
    pub app_name: String,
    pub summary: String,
    pub body: String,
    pub urgency: Urgency,
    pub created_ns: u64,
    pub expires_ns: Option<u64>,
    pub read: bool,
}

/// Bounded notification queue, DND toggle, and toast stack renderer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotificationCenter {
    next_id: u64,
    items: Vec<Notification>,
    dnd: bool,
    center_open: bool,
    default_ttl_ns: u64,
}

impl Default for NotificationCenter {
    fn default() -> Self {
        Self::new()
    }
}

impl NotificationCenter {
    pub fn new() -> Self {
        Self {
            next_id: 1,
            items: Vec::new(),
            dnd: false,
            center_open: false,
            default_ttl_ns: DEFAULT_TOAST_TTL_NS,
        }
    }

    pub const fn default_ttl_ns(&self) -> u64 {
        self.default_ttl_ns
    }

    pub fn set_default_ttl_ns(&mut self, ttl_ns: u64) {
        self.default_ttl_ns = ttl_ns;
    }

    pub const fn is_dnd(&self) -> bool {
        self.dnd
    }

    pub fn set_dnd(&mut self, dnd: bool) -> bool {
        let changed = self.dnd != dnd;
        self.dnd = dnd;
        changed
    }

    pub fn toggle_dnd(&mut self) -> bool {
        self.dnd = !self.dnd;
        self.dnd
    }

    pub const fn is_center_open(&self) -> bool {
        self.center_open
    }

    pub fn set_center_open(&mut self, open: bool) {
        self.center_open = open;
        if open {
            self.mark_all_read();
        }
    }

    pub fn toggle_center(&mut self) {
        let next = !self.center_open;
        self.set_center_open(next);
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub fn unread_count(&self) -> usize {
        self.items.iter().filter(|n| !n.read).count()
    }

    pub fn notifications(&self) -> &[Notification] {
        &self.items
    }

    pub fn get(&self, id: NotificationId) -> Option<&Notification> {
        self.items.iter().find(|n| n.id == id)
    }

    /// Push a notification using the default expiry policy.
    ///
    /// Returns `None` if all [`MAX_NOTIFICATIONS`] slots hold `Urgency::Critical` alerts and the
    /// incoming notification is non-critical (`Low`/`Normal`), preserving critical alerts intact.
    pub fn push(
        &mut self,
        app_name: impl Into<String>,
        summary: impl Into<String>,
        body: impl Into<String>,
        urgency: Urgency,
        clock: &dyn Clock,
    ) -> Option<NotificationId> {
        let ttl = if urgency == Urgency::Critical {
            None
        } else {
            Some(self.default_ttl_ns)
        };
        self.push_with_ttl(app_name, summary, body, urgency, ttl, clock)
    }

    /// Push a notification with an explicit optional relative TTL in nanoseconds.
    ///
    /// Never evicts an `Urgency::Critical` notification to admit a `Low`/`Normal` notification.
    pub fn push_with_ttl(
        &mut self,
        app_name: impl Into<String>,
        summary: impl Into<String>,
        body: impl Into<String>,
        urgency: Urgency,
        ttl_ns: Option<u64>,
        clock: &dyn Clock,
    ) -> Option<NotificationId> {
        if self.items.len() >= MAX_NOTIFICATIONS {
            if let Some(pos) = self
                .items
                .iter()
                .position(|n| n.urgency != Urgency::Critical)
            {
                self.items.remove(pos);
            } else if urgency == Urgency::Critical {
                self.items.remove(0);
            } else {
                // Saturated exclusively with Critical alerts: drop non-critical overflow.
                return None;
            }
        }

        let now_ns = clock.now_monotonic_ns();
        let id = NotificationId(self.next_id);
        self.next_id = self.next_id.saturating_add(1);

        let expires_ns = match (urgency, ttl_ns) {
            (Urgency::Critical, _) => None,
            (_, Some(ttl)) => Some(now_ns.saturating_add(ttl)),
            (_, None) => None,
        };

        self.items.push(Notification {
            id,
            app_name: app_name.into(),
            summary: summary.into(),
            body: body.into(),
            urgency,
            created_ns: now_ns,
            expires_ns,
            read: self.center_open,
        });
        Some(id)
    }

    /// Expire non-critical notifications whose `expires_ns <= now_ns`. Returns count dismissed.
    pub fn tick(&mut self, now_ns: u64) -> usize {
        let before = self.items.len();
        self.items.retain(|n| {
            n.urgency == Urgency::Critical || n.expires_ns.is_none_or(|exp| now_ns < exp)
        });
        before - self.items.len()
    }

    /// Dismiss a single notification by [`NotificationId`].
    pub fn dismiss(&mut self, id: NotificationId) -> bool {
        let before = self.items.len();
        self.items.retain(|n| n.id != id);
        self.items.len() != before
    }

    /// Dismiss all stored notifications and return the number cleared.
    pub fn clear_all(&mut self) -> usize {
        let n = self.items.len();
        self.items.clear();
        n
    }

    pub fn mark_all_read(&mut self) {
        for n in &mut self.items {
            n.read = true;
        }
    }

    /// Return currently visible toast notifications (newest first, capped at [`MAX_VISIBLE_TOASTS`]).
    pub fn visible_toasts(&self) -> Vec<&Notification> {
        self.items
            .iter()
            .rev()
            .filter(|n| self.center_open || !self.dnd || n.urgency == Urgency::Critical)
            .take(MAX_VISIBLE_TOASTS)
            .collect()
    }

    /// Render active notification toasts (1.0x unscaled convenience wrapper).
    pub fn render(
        &self,
        bounds: Rect,
        palette: &ThemePalette,
        hits: &mut HitMap,
        list: &mut DrawList,
    ) -> Result<()> {
        let mut canvas = UiCanvas::new(OutputViewport::from_bounds(bounds), hits, list);
        self.render_canvas(&mut canvas, palette)
    }

    /// Render active notification toasts in output-local logical coordinates via `canvas`.
    pub(crate) fn render_canvas(
        &self,
        canvas: &mut UiCanvas<'_>,
        palette: &ThemePalette,
    ) -> Result<()> {
        let bounds = canvas.local_bounds();
        let toasts = self.visible_toasts();
        if toasts.is_empty() && !self.center_open {
            return Ok(());
        }
        if bounds.width < 120 || bounds.height <= BAR_HEIGHT + 24 {
            return Ok(());
        }

        let toast_w = 340u32.min(bounds.width.saturating_sub(24));
        let toast_x = (bounds.width as i32).saturating_sub(toast_w as i32 + 12);
        let mut cursor_y = (BAR_HEIGHT + 10) as i32;

        if self.center_open {
            let hdr_rect = Rect::new(toast_x, cursor_y, toast_w, 34);
            canvas.shadow(hdr_rect, 8, 1, 8, 0, 3, palette.shadow)?;
            canvas.rounded_rect(hdr_rect, 8, palette.panel_bg, 1, palette.border)?;
            let title_r = Rect::new(
                hdr_rect.x,
                hdr_rect.y,
                hdr_rect.width.saturating_sub(72),
                34,
            );
            canvas.text_box(
                title_r,
                10,
                &format!("Notifications ({})", self.items.len()),
                palette.text_primary,
                false,
                1,
            )?;
            let clear_rect = Rect::new(
                hdr_rect
                    .x
                    .saturating_add(hdr_rect.width as i32)
                    .saturating_sub(68),
                hdr_rect.y.saturating_add(5),
                60,
                24,
            );
            canvas.rounded_rect(clear_rect, 4, palette.surface_elevated, 1, palette.border)?;
            canvas.text_box(clear_rect, 2, "Clear", palette.text_primary, true, 1)?;
            canvas.push_hit(clear_rect, HitTarget::NotificationClearAll);
            cursor_y = cursor_y.saturating_add(42);
        }

        if toasts.is_empty() && self.center_open {
            let empty_rect = Rect::new(toast_x, cursor_y, toast_w, 40);
            if empty_rect.bottom() <= bounds.bottom() {
                canvas.rounded_rect(empty_rect, 8, palette.panel_bg, 1, palette.border)?;
                canvas.text_box(
                    empty_rect,
                    10,
                    "No notifications",
                    palette.text_muted,
                    false,
                    1,
                )?;
            }
            return Ok(());
        }

        let card_h = 72u32;
        for notif in toasts {
            let card = Rect::new(toast_x, cursor_y, toast_w, card_h);
            if card.bottom() > bounds.bottom().saturating_sub(6) {
                break;
            }
            let accent_col = match notif.urgency {
                Urgency::Critical => palette.status_danger,
                Urgency::Normal => palette.accent,
                Urgency::Low => palette.text_muted,
            };
            let border_col = if notif.urgency == Urgency::Critical {
                palette.status_danger
            } else {
                palette.border
            };

            canvas.shadow(card, 8, 1, 10, 0, 4, palette.shadow)?;
            canvas.rounded_rect(card, 8, palette.panel_bg, 1, border_col)?;

            let stripe = Rect::new(
                card.x.saturating_add(2),
                card.y.saturating_add(8),
                4,
                card.height.saturating_sub(16),
            );
            canvas.fill_rect(stripe, accent_col)?;

            let dismiss_rect = Rect::new(
                card.x.saturating_add(card.width as i32).saturating_sub(30),
                card.y.saturating_add(8),
                22,
                22,
            );
            canvas.rounded_rect(dismiss_rect, 4, palette.surface_elevated, 1, palette.border)?;
            canvas.text_box(dismiss_rect, 1, "×", palette.text_primary, true, 1)?;
            canvas.push_hit(dismiss_rect, HitTarget::NotificationDismiss(notif.id));

            let head_r = Rect::new(
                card.x.saturating_add(12),
                card.y.saturating_add(4),
                card.width.saturating_sub(48),
                18,
            );
            let sum_r = Rect::new(
                card.x.saturating_add(12),
                card.y.saturating_add(24),
                card.width.saturating_sub(48),
                20,
            );
            let body_r = Rect::new(
                card.x.saturating_add(12),
                card.y.saturating_add(46),
                card.width.saturating_sub(24),
                20,
            );
            canvas.text_box(head_r, 2, &notif.app_name, palette.text_muted, false, 1)?;
            canvas.text_box(sum_r, 2, &notif.summary, palette.text_primary, false, 1)?;
            canvas.text_box(body_r, 2, &notif.body, palette.text_secondary, false, 1)?;

            cursor_y = cursor_y.saturating_add((card_h + 8) as i32);
        }

        Ok(())
    }
}

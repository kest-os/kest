//! Modal security and help overlays: Keybinding Guide, Lock Screen, and `kest-cap` Permission Prompt.

use core::fmt;
use core::hint::black_box;
use std::collections::VecDeque;

use kest_cap::AppId;
use kest_compositor::KeyEvent;
use kest_gfx::{DrawList, Rect};
use kest_pal::{Clock, OwnedCapabilityGrant};
use kest_proto::{CapabilityKind, Error, Result};

use crate::bar::SystemStatus;
use crate::hit::{
    HitMap, HitTarget, OutputViewport, UiCanvas, is_typable_char, keycode_to_char, keycodes,
};
use crate::theme::ThemePalette;

/// Single keyboard shortcut entry displayed in [`KeybindingGuide`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShortcutEntry {
    pub keys: &'static str,
    pub description: &'static str,
}

/// Canonical Kest desktop shortcuts shown in [`KeybindingGuide`].
pub const DEFAULT_SHORTCUTS: &[ShortcutEntry] = &[
    ShortcutEntry {
        keys: "Super+Enter",
        description: "Launch Terminal",
    },
    ShortcutEntry {
        keys: "Super+Space",
        description: "Open App Launcher",
    },
    ShortcutEntry {
        keys: "Super+Q",
        description: "Close Focused Window",
    },
    ShortcutEntry {
        keys: "Super+F",
        description: "Toggle Fullscreen",
    },
    ShortcutEntry {
        keys: "Super+V",
        description: "Toggle Floating Mode",
    },
    ShortcutEntry {
        keys: "Super+1..9",
        description: "Switch Workspace 1..9",
    },
    ShortcutEntry {
        keys: "Super+T",
        description: "Toggle Dark / Light Theme",
    },
    ShortcutEntry {
        keys: "Super+L",
        description: "Lock Screen",
    },
    ShortcutEntry {
        keys: "Super+?",
        description: "Toggle Keybinding Guide",
    },
];

/// Modal cheatsheet displaying Kest's primary keyboard shortcuts.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeybindingGuide {
    open: bool,
}

impl KeybindingGuide {
    pub const fn new() -> Self {
        Self { open: false }
    }

    pub const fn is_open(&self) -> bool {
        self.open
    }

    pub fn open(&mut self) {
        self.open = true;
    }

    pub fn close(&mut self) {
        self.open = false;
    }

    pub fn toggle(&mut self) {
        self.open = !self.open;
    }

    pub const fn shortcuts(&self) -> &'static [ShortcutEntry] {
        DEFAULT_SHORTCUTS
    }

    /// Render the Keybinding Guide modal overlay (1.0x unscaled convenience wrapper).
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

    pub(crate) fn render_canvas(
        &self,
        canvas: &mut UiCanvas<'_>,
        palette: &ThemePalette,
    ) -> Result<()> {
        let bounds = canvas.local_bounds();
        if !self.open || bounds.width < 160 || bounds.height < 140 {
            return Ok(());
        }

        canvas.fill_rect(bounds, palette.scrim)?;
        canvas.push_hit(bounds, HitTarget::KeybindingGuideBackdrop);

        let card_w = 480u32.min(bounds.width.saturating_sub(24));
        let card_h = (52u32 + (DEFAULT_SHORTCUTS.len() as u32) * 28 + 16)
            .min(bounds.height.saturating_sub(24));
        let card_x = (bounds.width.saturating_sub(card_w) / 2) as i32;
        let card_y = (bounds.height.saturating_sub(card_h) / 2) as i32;
        let card = Rect::new(card_x, card_y, card_w, card_h);

        canvas.shadow(card, 10, 2, 14, 0, 6, palette.shadow)?;
        canvas.rounded_rect(card, 10, palette.panel_bg, 2, palette.border_focus)?;

        let header_r = Rect::new(
            card.x.saturating_add(16),
            card.y.saturating_add(10),
            card.width.saturating_sub(56),
            24,
        );
        canvas.text_box(
            header_r,
            0,
            "Kest Keybindings",
            palette.text_primary,
            false,
            1,
        )?;

        let close_rect = Rect::new(
            card.x.saturating_add(card.width as i32).saturating_sub(38),
            card.y.saturating_add(10),
            24,
            24,
        );
        canvas.rounded_rect(close_rect, 4, palette.surface_elevated, 1, palette.border)?;
        canvas.text_box(close_rect, 1, "×", palette.text_primary, true, 1)?;
        canvas.push_hit(close_rect, HitTarget::KeybindingGuideClose);

        let mut y = card.y.saturating_add(44);
        let key_col_w = 128u32.min(card.width / 3);
        let desc_x = card.x.saturating_add(16 + key_col_w as i32 + 10);
        let desc_w = card.width.saturating_sub(16 + key_col_w + 10 + 16);

        for entry in DEFAULT_SHORTCUTS {
            if i64::from(y) + 24 > card.bottom().saturating_sub(6) {
                break;
            }
            let badge = Rect::new(card.x.saturating_add(16), y, key_col_w, 22);
            canvas.rounded_rect(badge, 4, palette.surface_elevated, 1, palette.border)?;
            canvas.text_box(badge, 2, entry.keys, palette.accent, true, 1)?;
            let desc_r = Rect::new(desc_x, y, desc_w, 22);
            canvas.text_box(desc_r, 0, entry.description, palette.text_primary, false, 1)?;
            y = y.saturating_add(28);
        }

        Ok(())
    }
}

/// Maximum PIN/passphrase length in bytes accepted by [`LockScreen`].
pub const MAX_PIN_LEN: usize = 64;

/// Number of consecutive failed unlock attempts before a clock-driven lockout begins.
pub const MAX_FAILED_ATTEMPTS: u32 = 5;

/// Lockout duration after reaching [`MAX_FAILED_ATTEMPTS`] (`30` seconds in monotonic nanoseconds).
pub const LOCKOUT_DURATION_NS: u64 = 30_000_000_000;

/// Outcome of a lock-screen PIN submission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockAttemptResult {
    Unlocked,
    InvalidPin { attempts_remaining: u32 },
    LockedOut { remaining_ns: u64 },
}

/// Full-screen lock shield with masked PIN entry, best-effort fixed-length comparison in safe
/// Rust, redacted `Debug`, and `Clock`-driven failure lockout.
#[derive(Clone, PartialEq, Eq)]
pub struct LockScreen {
    locked: bool,
    pin_bytes: Vec<u8>,
    input_buf: String,
    failed_attempts: u32,
    lockout_until_ns: Option<u64>,
    status_message: String,
}

impl fmt::Debug for LockScreen {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LockScreen")
            .field("locked", &self.locked)
            .field("pin", &"<REDACTED>")
            .field("input", &"<REDACTED>")
            .field("failed_attempts", &self.failed_attempts)
            .field("lockout_until_ns", &self.lockout_until_ns)
            .finish()
    }
}

impl LockScreen {
    /// Construct an unlocked [`LockScreen`] configured with a validated typable non-empty `pin`.
    pub fn new(pin: impl AsRef<str>) -> Result<Self> {
        let bytes = validate_pin(pin.as_ref())?;
        Ok(Self {
            locked: false,
            pin_bytes: bytes,
            input_buf: String::new(),
            failed_attempts: 0,
            lockout_until_ns: None,
            status_message: String::new(),
        })
    }

    /// Replace the configured PIN/passphrase after validating typable keyboard bounds.
    ///
    /// Rejects empty strings, lengths `> MAX_PIN_LEN`, and any character not producible by
    /// [`keycode_to_char`] so users cannot lock themselves out.
    pub fn set_pin(&mut self, pin: impl AsRef<str>) -> Result<()> {
        self.pin_bytes = validate_pin(pin.as_ref())?;
        self.input_buf.clear();
        Ok(())
    }

    pub const fn is_locked(&self) -> bool {
        self.locked
    }

    pub const fn failed_attempts(&self) -> u32 {
        self.failed_attempts
    }

    pub fn is_locked_out(&self, now_ns: u64) -> bool {
        self.lockout_until_ns.is_some_and(|until| now_ns < until)
    }

    pub fn lockout_remaining_ns(&self, now_ns: u64) -> u64 {
        self.lockout_until_ns
            .map_or(0, |until| until.saturating_sub(now_ns))
    }

    /// Engage the lock screen and clear any stale input buffer.
    pub fn lock(&mut self) {
        self.locked = true;
        self.input_buf.clear();
        self.status_message.clear();
    }

    /// Masked bullet representation (`●`) of the currently typed secret.
    pub fn masked_input(&self) -> String {
        "●".repeat(self.input_buf.chars().count())
    }

    pub fn input_len(&self) -> usize {
        self.input_buf.chars().count()
    }

    pub fn push_char(&mut self, ch: char, now_ns: u64) -> bool {
        if !self.locked || self.is_locked_out(now_ns) {
            return false;
        }
        if !is_typable_char(ch) || self.input_buf.len() >= MAX_PIN_LEN {
            return false;
        }
        self.input_buf.push(ch);
        true
    }

    pub fn backspace(&mut self, now_ns: u64) -> bool {
        if !self.locked || self.is_locked_out(now_ns) {
            return false;
        }
        self.input_buf.pop().is_some()
    }

    pub fn clear_input(&mut self) {
        self.input_buf.clear();
    }

    /// Verify the entered PIN using best-effort fixed-length comparison in safe Rust.
    pub fn submit(&mut self, now_ns: u64) -> LockAttemptResult {
        if !self.locked {
            self.input_buf.clear();
            return LockAttemptResult::Unlocked;
        }
        if let Some(until) = self.lockout_until_ns {
            if now_ns < until {
                let remaining_ns = until - now_ns;
                self.input_buf.clear();
                self.status_message = format!(
                    "Locked out ({}s remaining)",
                    remaining_ns.div_ceil(1_000_000_000)
                );
                return LockAttemptResult::LockedOut { remaining_ns };
            }
            self.lockout_until_ns = None;
            self.failed_attempts = 0;
        }

        let matched = fixed_len_pin_eq(self.input_buf.as_bytes(), &self.pin_bytes);
        self.input_buf.clear();

        if matched {
            self.locked = false;
            self.failed_attempts = 0;
            self.lockout_until_ns = None;
            self.status_message.clear();
            return LockAttemptResult::Unlocked;
        }

        self.failed_attempts = self.failed_attempts.saturating_add(1);
        if self.failed_attempts >= MAX_FAILED_ATTEMPTS {
            let until = now_ns.saturating_add(LOCKOUT_DURATION_NS);
            self.lockout_until_ns = Some(until);
            self.status_message = String::from("Too many attempts: locked out for 30s");
            LockAttemptResult::LockedOut {
                remaining_ns: LOCKOUT_DURATION_NS,
            }
        } else {
            let rem = MAX_FAILED_ATTEMPTS - self.failed_attempts;
            self.status_message = format!("Incorrect PIN ({rem} attempts left)");
            LockAttemptResult::InvalidPin {
                attempts_remaining: rem,
            }
        }
    }

    /// Process a key event while locked. Always consumes input when locked.
    pub fn handle_key(&mut self, ev: KeyEvent, now_ns: u64) -> Option<LockAttemptResult> {
        if !self.locked || !ev.pressed {
            return None;
        }
        match ev.keycode {
            keycodes::KEY_ENTER => Some(self.submit(now_ns)),
            keycodes::KEY_BACKSPACE => {
                self.backspace(now_ns);
                None
            }
            keycodes::KEY_ESC => {
                self.clear_input();
                None
            }
            code if !ev.mods.ctrl && !ev.mods.alt && !ev.mods.super_key => {
                if let Some(ch) = keycode_to_char(code, ev.mods.shift) {
                    self.push_char(ch, now_ns);
                }
                None
            }
            _ => None,
        }
    }

    /// Render the opaque full-screen lock shield (1.0x unscaled convenience wrapper).
    pub fn render(
        &self,
        bounds: Rect,
        status: &SystemStatus,
        clock: &dyn Clock,
        palette: &ThemePalette,
        hits: &mut HitMap,
        list: &mut DrawList,
    ) -> Result<()> {
        let mut canvas = UiCanvas::new(OutputViewport::from_bounds(bounds), hits, list);
        self.render_canvas(&mut canvas, status, clock, palette)
    }

    pub(crate) fn render_canvas(
        &self,
        canvas: &mut UiCanvas<'_>,
        status: &SystemStatus,
        clock: &dyn Clock,
        palette: &ThemePalette,
    ) -> Result<()> {
        let bounds = canvas.local_bounds();
        if !self.locked || bounds.is_empty() {
            return Ok(());
        }

        // Unconditionally opaque full-screen base + wallpaper + scrim shield blocks all desktop content.
        canvas.fill_rect(bounds, palette.surface_bg.with_alpha(255))?;
        canvas.linear_gradient(
            bounds,
            palette.wallpaper_top.with_alpha(255),
            palette.wallpaper_bottom.with_alpha(255),
        )?;
        canvas.fill_rect(bounds, palette.scrim)?;
        canvas.push_hit(bounds, HitTarget::LockScreenShield);

        let card_w = 380u32.min(bounds.width.saturating_sub(24));
        let card_h = 224u32.min(bounds.height.saturating_sub(24));
        let card_x = (bounds.width.saturating_sub(card_w) / 2) as i32;
        let card_y = (bounds.height.saturating_sub(card_h) / 2) as i32;
        let card = Rect::new(card_x, card_y, card_w, card_h);

        canvas.shadow(card, 12, 2, 16, 0, 8, palette.shadow)?;
        canvas.rounded_rect(card, 12, palette.panel_bg, 2, palette.border_focus)?;

        let clock_str = status.resolved_clock(clock);
        let clock_scale = if card.height >= 200 { 2 } else { 1 };
        canvas.text_box(
            Rect::new(card.x, card.y.saturating_add(12), card.width, 36),
            8,
            &clock_str,
            palette.text_primary,
            true,
            clock_scale,
        )?;
        canvas.text_box(
            Rect::new(card.x, card.y.saturating_add(50), card.width, 20),
            8,
            "Session Locked",
            palette.text_secondary,
            true,
            1,
        )?;

        let field = Rect::new(
            card.x.saturating_add(20),
            card.y.saturating_add(78),
            card.width.saturating_sub(40),
            34,
        );
        let now_ns = clock.now_monotonic_ns();
        let locked_out = self.is_locked_out(now_ns);
        let field_border = if locked_out {
            palette.status_danger
        } else {
            palette.border_focus
        };
        canvas.rounded_rect(field, 6, palette.surface_bg, 1, field_border)?;

        let masked = self.masked_input();
        let (display, display_col) = if masked.is_empty() {
            (String::from("Enter PIN..."), palette.text_muted)
        } else {
            (masked, palette.text_primary)
        };
        canvas.text_box(field, 6, &display, display_col, true, 1)?;

        let btn = Rect::new(
            card.x.saturating_add(20),
            card.y.saturating_add(124),
            card.width.saturating_sub(40),
            32,
        );
        if btn.bottom() <= card.bottom().saturating_sub(8) {
            canvas.rounded_rect(btn, 6, palette.accent, 1, palette.border_focus)?;
            canvas.text_box(btn, 4, "Unlock", palette.accent_text, true, 1)?;
            canvas.push_hit(btn, HitTarget::LockScreenUnlockButton);
        }

        let feedback = if locked_out {
            let secs = self.lockout_remaining_ns(now_ns).div_ceil(1_000_000_000);
            format!("Locked out: retry in {secs}s")
        } else if self.lockout_until_ns.is_some_and(|until| now_ns >= until) {
            String::new()
        } else {
            self.status_message.clone()
        };
        if !feedback.is_empty() {
            let fb_r = Rect::new(
                card.x.saturating_add(12),
                card.y.saturating_add(168),
                card.width.saturating_sub(24),
                24,
            );
            if fb_r.bottom() <= card.bottom().saturating_sub(4) {
                let col = if locked_out || self.failed_attempts > 0 {
                    palette.status_danger
                } else {
                    palette.text_secondary
                };
                canvas.text_box(fb_r, 4, &feedback, col, true, 1)?;
            }
        }

        Ok(())
    }

    /// Clear expired lockout state and stale feedback message once `now_ns >= lockout_until_ns`.
    pub fn clear_expired_lockout(&mut self, now_ns: u64) -> bool {
        if self.lockout_until_ns.is_some_and(|until| now_ns >= until) {
            self.lockout_until_ns = None;
            self.failed_attempts = 0;
            self.status_message.clear();
            true
        } else {
            false
        }
    }
}

fn validate_pin(pin: &str) -> Result<Vec<u8>> {
    if pin.is_empty() || pin.len() > MAX_PIN_LEN || !pin.chars().all(is_typable_char) {
        return Err(Error::InvalidInput);
    }
    Ok(pin.as_bytes().to_vec())
}

/// Best-effort fixed-length padded byte comparison in safe Rust (`MAX_PIN_LEN` iterations).
fn fixed_len_pin_eq(input: &[u8], secret: &[u8]) -> bool {
    let mut a = [0u8; MAX_PIN_LEN];
    let mut b = [0u8; MAX_PIN_LEN];
    let alen = input.len().min(MAX_PIN_LEN);
    let blen = secret.len().min(MAX_PIN_LEN);
    a[..alen].copy_from_slice(&input[..alen]);
    b[..blen].copy_from_slice(&secret[..blen]);

    let mut diff: u8 = u8::from(input.len() != secret.len());
    for i in 0..MAX_PIN_LEN {
        diff |= black_box(a[i] ^ b[i]);
    }
    black_box(diff) == 0
}

/// Maximum pending `kest-cap` permission requests buffered simultaneously.
pub const MAX_PENDING_PROMPTS: usize = 16;

/// Monotonic identifier for a queued [`PermissionRequest`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PermissionPromptId(pub u64);

/// Explicit user decision for a `kest-cap` capability request.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum PermissionDecision {
    /// Fail-closed default: deny the requested capability.
    #[default]
    Deny,
    AllowOnce,
    AllowAlways,
}

impl PermissionDecision {
    pub const fn next(self) -> Self {
        match self {
            Self::Deny => Self::AllowOnce,
            Self::AllowOnce => Self::AllowAlways,
            Self::AllowAlways => Self::Deny,
        }
    }

    pub const fn prev(self) -> Self {
        match self {
            Self::Deny => Self::AllowAlways,
            Self::AllowOnce => Self::Deny,
            Self::AllowAlways => Self::AllowOnce,
        }
    }
}

/// Single capability elevation request presented to the user.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PermissionRequest {
    pub id: PermissionPromptId,
    pub app_id: AppId,
    pub capability: OwnedCapabilityGrant,
    pub reason: String,
}

/// Completed user decision paired with the originating [`PermissionRequest`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PermissionResolution {
    pub request: PermissionRequest,
    pub decision: PermissionDecision,
}

/// Human-readable summary of a `kest-cap` / `kest-pal` capability grant.
pub fn format_capability(grant: &OwnedCapabilityGrant) -> String {
    let kind = match grant.kind {
        CapabilityKind::ReadPath => "Read Path",
        CapabilityKind::WritePath => "Write Path",
        CapabilityKind::NetClient => "Network Client",
        CapabilityKind::NetBind => "Network Bind",
        CapabilityKind::Display => "Display",
        CapabilityKind::Input => "Input",
        CapabilityKind::Audio => "Audio",
        CapabilityKind::Power => "Power",
        CapabilityKind::IpcConnect => "IPC Connect",
        CapabilityKind::ProcessSpawn => "Process Spawn",
    };
    if grant.read_only {
        format!("{kind} (RO): {}", grant.scope)
    } else {
        format!("{kind}: {}", grant.scope)
    }
}

/// Bounded fail-closed queue of pending `kest-cap` permission prompts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PermissionPromptQueue {
    next_id: u64,
    queue: VecDeque<PermissionRequest>,
    selected_button: PermissionDecision,
}

impl Default for PermissionPromptQueue {
    fn default() -> Self {
        Self::new()
    }
}

impl PermissionPromptQueue {
    pub fn new() -> Self {
        Self {
            next_id: 1,
            queue: VecDeque::new(),
            selected_button: PermissionDecision::Deny,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    pub fn pending_count(&self) -> usize {
        self.queue.len()
    }

    pub fn active(&self) -> Option<&PermissionRequest> {
        self.queue.front()
    }

    pub const fn selected_button(&self) -> PermissionDecision {
        self.selected_button
    }

    /// Enqueue a new permission request, enforcing [`MAX_PENDING_PROMPTS`].
    ///
    /// **Fail-closed admission:** when the queue is full (`pending_count() >= MAX_PENDING_PROMPTS`),
    /// returns `Err(Error::WouldBlock)`. Callers MUST treat `Err(Error::WouldBlock)` (or any error)
    /// as an immediate [`PermissionDecision::Deny`] and never grant the requested capability.
    pub fn enqueue(
        &mut self,
        app_id: AppId,
        capability: OwnedCapabilityGrant,
        reason: impl Into<String>,
    ) -> Result<PermissionPromptId> {
        if self.queue.len() >= MAX_PENDING_PROMPTS {
            return Err(Error::WouldBlock);
        }
        let reason = reason.into();
        if reason.trim().is_empty() {
            return Err(Error::InvalidInput);
        }
        let id = PermissionPromptId(self.next_id);
        self.next_id = self.next_id.saturating_add(1);
        self.queue.push_back(PermissionRequest {
            id,
            app_id,
            capability,
            reason,
        });
        if self.queue.len() == 1 {
            self.selected_button = PermissionDecision::Deny;
        }
        Ok(id)
    }

    /// Convenience fail-closed wrapper around [`Self::enqueue`] that maps any admission failure
    /// (including queue-full [`Error::WouldBlock`]) directly to [`PermissionDecision::Deny`].
    pub fn enqueue_or_deny(
        &mut self,
        app_id: AppId,
        capability: OwnedCapabilityGrant,
        reason: impl Into<String>,
    ) -> core::result::Result<PermissionPromptId, PermissionDecision> {
        self.enqueue(app_id, capability, reason)
            .map_err(|_| PermissionDecision::Deny)
    }

    pub fn select_next(&mut self) {
        self.selected_button = self.selected_button.next();
    }

    pub fn select_prev(&mut self) {
        self.selected_button = self.selected_button.prev();
    }

    /// Resolve the active prompt with an explicit [`PermissionDecision`].
    pub fn resolve_active(&mut self, decision: PermissionDecision) -> Option<PermissionResolution> {
        let request = self.queue.pop_front()?;
        self.selected_button = PermissionDecision::Deny;
        Some(PermissionResolution { request, decision })
    }

    /// Fail-closed dismissal: ALWAYS resolves as [`PermissionDecision::Deny`].
    pub fn dismiss_fail_closed(&mut self) -> Option<PermissionResolution> {
        self.resolve_active(PermissionDecision::Deny)
    }

    /// Process keyboard navigation (`Left`/`Right`/`Tab`/`Enter`/`Escape`) for the active prompt.
    pub fn handle_key(&mut self, ev: KeyEvent) -> Option<PermissionResolution> {
        if self.queue.is_empty() || !ev.pressed {
            return None;
        }
        match ev.keycode {
            keycodes::KEY_ESC => self.dismiss_fail_closed(),
            keycodes::KEY_LEFT => {
                self.select_prev();
                None
            }
            keycodes::KEY_RIGHT | keycodes::KEY_TAB => {
                if ev.mods.shift {
                    self.select_prev();
                } else {
                    self.select_next();
                }
                None
            }
            keycodes::KEY_ENTER => self.resolve_active(self.selected_button),
            _ => None,
        }
    }

    /// Render the active `kest-cap` permission dialog (1.0x unscaled convenience wrapper).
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

    pub(crate) fn render_canvas(
        &self,
        canvas: &mut UiCanvas<'_>,
        palette: &ThemePalette,
    ) -> Result<()> {
        let Some(req) = self.queue.front() else {
            return Ok(());
        };
        let bounds = canvas.local_bounds();
        if bounds.width < 120 || bounds.height < 80 {
            return Ok(());
        }

        canvas.fill_rect(bounds, palette.scrim)?;
        canvas.push_hit(bounds, HitTarget::PermissionBackdrop);

        let (compact, tiny) = (
            bounds.width < 240 || bounds.height < 160,
            bounds.height < 110,
        );
        let pad_x: u32 = if compact { 6 } else { 16 };
        let margin_h = if tiny {
            4
        } else if compact {
            6
        } else {
            24
        };
        let card_w = 480u32.min(bounds.width.saturating_sub(if compact { 8 } else { 24 }));
        let card_h = (if tiny {
            bounds.height
        } else if compact {
            112
        } else {
            216
        })
        .min(bounds.height.saturating_sub(margin_h));
        let card = Rect::new(
            (bounds.width.saturating_sub(card_w) / 2) as i32,
            (bounds.height.saturating_sub(card_h) / 2) as i32,
            card_w,
            card_h,
        );

        canvas.shadow(card, 10, 2, 16, 0, 6, palette.shadow)?;
        canvas.rounded_rect(card, 10, palette.panel_bg, 2, palette.status_warn)?;

        let (inner_x, inner_w) = (
            card.x.saturating_add(pad_x as i32),
            card.width.saturating_sub(pad_x * 2),
        );
        let (btn_h, btn_pad): (u32, i32) = if tiny {
            (20, 4)
        } else if compact {
            (24, 6)
        } else {
            (30, 16)
        };
        let btn_y = card
            .y
            .saturating_add(card.height as i32)
            .saturating_sub(btn_h as i32 + btn_pad);
        let (row_h, row_step): (u32, i32) = if compact { (16, 18) } else { (22, 28) };
        let mut y = card.y.saturating_add(if tiny {
            4
        } else if compact {
            6
        } else {
            12
        });

        let cap_line = format!("Cap: {}", format_capability(&req.capability));
        let header = if tiny {
            format!("Perm: {}", req.app_id.as_str())
        } else if self.queue.len() > 1 {
            format!("Permission ({})", self.queue.len())
        } else if compact {
            String::from("Permission")
        } else {
            String::from("Permission Request")
        };
        canvas.text_box(
            Rect::new(inner_x, y, inner_w, row_h),
            0,
            &header,
            palette.status_warn,
            false,
            1,
        )?;
        y = y.saturating_add(row_step);
        if !tiny {
            canvas.text_box(
                Rect::new(inner_x, y, inner_w, row_h),
                0,
                &format!("App: {}", req.app_id.as_str()),
                palette.text_primary,
                false,
                1,
            )?;
            y = y.saturating_add(row_step);
        }
        canvas.text_box(
            Rect::new(inner_x, y, inner_w, row_h),
            0,
            &cap_line,
            palette.accent,
            false,
            1,
        )?;
        y = y.saturating_add(row_step);
        if !compact && y + row_h as i32 <= btn_y {
            canvas.text_box(
                Rect::new(inner_x, y, inner_w, row_h),
                0,
                &format!("Reason: {}", req.reason),
                palette.text_secondary,
                false,
                1,
            )?;
        }

        let btn_gap: u32 = if compact { 4 } else { 6 };
        let btn_w = inner_w.saturating_sub(btn_gap * 2) / 3;
        let buttons = if btn_w >= 104 {
            [
                ("Deny", PermissionDecision::Deny),
                ("Allow Once", PermissionDecision::AllowOnce),
                ("Allow Always", PermissionDecision::AllowAlways),
            ]
        } else if btn_w >= 54 {
            [
                ("Deny", PermissionDecision::Deny),
                ("Once", PermissionDecision::AllowOnce),
                ("Always", PermissionDecision::AllowAlways),
            ]
        } else {
            [
                ("No", PermissionDecision::Deny),
                ("1x", PermissionDecision::AllowOnce),
                ("All", PermissionDecision::AllowAlways),
            ]
        };
        for (i, (label, decision)) in buttons.into_iter().enumerate() {
            let bx = inner_x.saturating_add((i as u32 * (btn_w + btn_gap)) as i32);
            let rect = Rect::new(bx, btn_y, btn_w, btn_h);
            let selected = self.selected_button == decision;
            let (fill, border_w, border_col, text_col) = if selected {
                (palette.accent, 2, palette.border_focus, palette.accent_text)
            } else if decision == PermissionDecision::Deny {
                (
                    palette.surface_elevated,
                    1,
                    palette.status_danger,
                    palette.text_primary,
                )
            } else {
                (
                    palette.surface_elevated,
                    1,
                    palette.border,
                    palette.text_primary,
                )
            };
            canvas.rounded_rect(rect, 6, fill, border_w, border_col)?;
            canvas.text_box(rect, 2, label, text_col, true, 1)?;
            canvas.push_hit(rect, HitTarget::PermissionButton(decision));
        }

        Ok(())
    }
}

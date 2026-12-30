//! Unified desktop shell coordinator: per-output HiDPI hit routing, modal precedence,
//! transactional rendering, pointer button ownership, and live `kest-state` sync.

use std::collections::BTreeMap;

use kest_compositor::{
    ChromePalette, Compositor, Insets, KeyEvent, OutputId, PointerButton, PointerEvent, ThemeMode,
};
use kest_gfx::{DrawCmd, DrawList, Framebuffer, MAX_DRAW_COMMANDS, Rect, render_full};
use kest_pal::{Clock, Storage};
use kest_proto::{Error, Result};
use kest_state::{StateChange, StateStore};

use crate::bar::{BAR_HEIGHT, BarRenderState, SystemStatus, render_status_bar_canvas};
use crate::hit::{HitMap, HitTarget, OutputViewport, UiCanvas, keycodes};
use crate::launcher::{AppEntry, AppLauncher, LauncherAction};
use crate::notifications::{NotificationCenter, NotificationId};
use crate::overlays::{
    KeybindingGuide, LockAttemptResult, LockScreen, PermissionPromptQueue, PermissionResolution,
};
use crate::quick_settings::{
    QuickSettingControl, QuickSettingsPanel, normalize_compositor_delta, parse_dnd_value,
    parse_theme_value,
};
use crate::theme::ThemePalette;

/// Semantic result returned by [`DesktopShell`] input handlers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ShellAction {
    /// Event was consumed internally by the shell (no compositor forwarding).
    Consumed,
    /// Event did not hit any shell modal or control; forward to [`Compositor`].
    PassThrough,
    /// User chose an application to launch.
    LaunchApp(AppEntry),
    /// User clicked a workspace pill (`1..=9`).
    SwitchWorkspace(u8),
    /// User clicked the layout mode badge.
    CycleLayout,
    /// User requested toggling Dark <-> Light theme.
    ToggleTheme,
    /// User activated a Quick Settings control.
    ApplyQuickSetting(QuickSettingControl),
    /// Lock screen state transitioned (`true` = locked, `false` = unlocked).
    LockChanged(bool),
    /// User resolved the active `kest-cap` permission prompt.
    PermissionResolved(PermissionResolution),
    /// User dismissed a single notification toast.
    NotificationDismissed(NotificationId),
    /// User cleared all notifications.
    NotificationsCleared(usize),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PointerOwner {
    Shell,
    Compositor,
}

/// Unified desktop shell coordinator combining bar, launcher, notifications, quick settings,
/// keybinding guide, lock screen, and `kest-cap` permission prompts across multiple outputs.
#[derive(Debug)]
pub struct DesktopShell {
    theme: ThemePalette,
    launcher: AppLauncher,
    notifications: NotificationCenter,
    quick_settings: QuickSettingsPanel,
    keybinding_guide: KeybindingGuide,
    lock_screen: LockScreen,
    permissions: PermissionPromptQueue,
    hit_maps: BTreeMap<OutputId, HitMap>,
    pressed_buttons: Vec<PointerButton>,
    pending_compositor_releases: Vec<PointerButton>,
    pointer_owner: Option<PointerOwner>,
    last_clock_sec: Option<u64>,
    last_lockout_rem_sec: Option<u64>,
    dirty: bool,
}

impl DesktopShell {
    /// Construct a new [`DesktopShell`] in Dark mode with the given validated typable lock PIN.
    pub fn new(pin: impl AsRef<str>) -> Result<Self> {
        Self::with_theme(ThemeMode::Dark, pin)
    }

    /// Construct a new [`DesktopShell`] with an explicit initial [`ThemeMode`] and lock PIN.
    pub fn with_theme(mode: ThemeMode, pin: impl AsRef<str>) -> Result<Self> {
        let mut quick_settings = QuickSettingsPanel::new();
        quick_settings.set_theme_local(mode);
        Ok(Self {
            theme: ThemePalette::for_mode(mode),
            launcher: AppLauncher::new(),
            notifications: NotificationCenter::new(),
            quick_settings,
            keybinding_guide: KeybindingGuide::new(),
            lock_screen: LockScreen::new(pin)?,
            permissions: PermissionPromptQueue::new(),
            hit_maps: BTreeMap::new(),
            pressed_buttons: Vec::new(),
            pending_compositor_releases: Vec::new(),
            pointer_owner: None,
            last_clock_sec: None,
            last_lockout_rem_sec: None,
            dirty: true,
        })
    }

    #[inline]
    pub const fn theme(&self) -> &ThemePalette {
        &self.theme
    }

    #[inline]
    pub const fn theme_mode(&self) -> ThemeMode {
        self.theme.mode
    }

    #[inline]
    pub const fn chrome_palette(&self) -> ChromePalette {
        self.theme.to_chrome_palette()
    }

    /// Validate and install a custom [`ThemePalette`], rejecting any WCAG 2.1 violation with
    /// [`Error::InvalidInput`] without mutating the active palette.
    pub fn set_custom_palette(&mut self, palette: ThemePalette) -> Result<()> {
        palette.validate_wcag().map_err(|_| Error::InvalidInput)?;
        self.theme = palette;
        self.quick_settings.set_theme_local(palette.mode);
        self.invalidate_hit_maps();
        self.dirty = true;
        Ok(())
    }

    #[inline]
    pub const fn launcher(&self) -> &AppLauncher {
        &self.launcher
    }

    #[inline]
    pub fn launcher_mut(&mut self) -> &mut AppLauncher {
        self.invalidate_hit_maps();
        self.dirty = true;
        &mut self.launcher
    }

    #[inline]
    pub const fn notifications(&self) -> &NotificationCenter {
        &self.notifications
    }

    #[inline]
    pub fn notifications_mut(&mut self) -> &mut NotificationCenter {
        self.invalidate_hit_maps();
        self.dirty = true;
        &mut self.notifications
    }

    #[inline]
    pub const fn quick_settings(&self) -> &QuickSettingsPanel {
        &self.quick_settings
    }

    #[inline]
    pub fn quick_settings_mut(&mut self) -> &mut QuickSettingsPanel {
        self.invalidate_hit_maps();
        self.dirty = true;
        &mut self.quick_settings
    }

    #[inline]
    pub const fn keybinding_guide(&self) -> &KeybindingGuide {
        &self.keybinding_guide
    }

    #[inline]
    pub fn keybinding_guide_mut(&mut self) -> &mut KeybindingGuide {
        self.invalidate_hit_maps();
        self.dirty = true;
        &mut self.keybinding_guide
    }

    #[inline]
    pub const fn lock_screen(&self) -> &LockScreen {
        &self.lock_screen
    }

    #[inline]
    pub fn lock_screen_mut(&mut self) -> &mut LockScreen {
        self.invalidate_hit_maps();
        self.dirty = true;
        &mut self.lock_screen
    }

    #[inline]
    pub const fn permissions(&self) -> &PermissionPromptQueue {
        &self.permissions
    }

    #[inline]
    pub fn permissions_mut(&mut self) -> &mut PermissionPromptQueue {
        self.invalidate_hit_maps();
        self.dirty = true;
        &mut self.permissions
    }

    /// Borrow the global-logical [`HitMap`] recorded for `output_id` on its latest render.
    #[inline]
    pub fn hit_map_for(&self, output_id: OutputId) -> Option<&HitMap> {
        self.hit_maps.get(&output_id)
    }

    /// Borrow all per-output hit maps.
    #[inline]
    pub const fn hit_maps(&self) -> &BTreeMap<OutputId, HitMap> {
        &self.hit_maps
    }

    #[inline]
    pub const fn is_dirty(&self) -> bool {
        self.dirty
    }

    pub fn mark_dirty(&mut self) {
        self.dirty = true;
    }

    pub fn clear_dirty(&mut self) {
        self.dirty = false;
    }

    /// Clear cached hit maps across all outputs whenever interactive UI geometry changes.
    pub fn invalidate_hit_maps(&mut self) {
        self.hit_maps.clear();
    }

    /// Switch the active built-in theme immediately, marking the shell dirty if it changed.
    pub fn set_theme(&mut self, mode: ThemeMode) -> bool {
        if self.theme.mode == mode {
            return false;
        }
        self.theme = ThemePalette::for_mode(mode);
        self.quick_settings.set_theme_local(mode);
        self.invalidate_hit_maps();
        self.dirty = true;
        true
    }

    /// Toggle between Dark and Light modes and return the new [`ThemeMode`].
    pub fn toggle_theme(&mut self) -> ThemeMode {
        let next = self.theme.mode.toggle();
        let _ = self.set_theme(next);
        next
    }

    /// Engage the lock screen, close popovers, reset pointer button ownership, and clear hit maps.
    ///
    /// Note: if locking while a compositor drag may be active, prefer [`Self::lock_with_compositor`]
    /// (or subsequent [`Self::handle_pointer`] calls will also cancel any interrupted grab).
    pub fn lock(&mut self) {
        if self.pointer_owner == Some(PointerOwner::Compositor) {
            for &b in &self.pressed_buttons {
                if !self.pending_compositor_releases.contains(&b) {
                    self.pending_compositor_releases.push(b);
                }
            }
        }
        self.close_popovers();
        self.lock_screen.lock();
        self.pressed_buttons.clear();
        self.pointer_owner = None;
        self.invalidate_hit_maps();
        self.dirty = true;
    }

    /// Engage the lock screen and immediately cancel any active compositor drag/button state.
    pub fn lock_with_compositor(&mut self, compositor: &mut Compositor, clock: &dyn Clock) {
        self.lock();
        self.cancel_compositor_grab_on_lock(compositor, clock);
    }

    fn cancel_compositor_grab_on_lock(&mut self, compositor: &mut Compositor, clock: &dyn Clock) {
        let (px, py) = compositor.pointer_pos();
        let ts = clock.now_monotonic_ns();
        for button in self.pending_compositor_releases.drain(..) {
            compositor.handle_pointer(
                PointerEvent::Button {
                    button,
                    pressed: false,
                    x: px,
                    y: py,
                    mods: kest_compositor::KeyMods::NONE,
                    timestamp_ns: ts,
                },
                clock,
            );
        }
        compositor.end_interactive_grab();
    }

    fn close_popovers(&mut self) {
        self.launcher.close();
        self.quick_settings.close();
        self.keybinding_guide.close();
        self.notifications.set_center_open(false);
        self.invalidate_hit_maps();
    }

    /// Reserve [`BAR_HEIGHT`] logical top insets on every output registered in `compositor`.
    pub fn sync_compositor_insets(&self, compositor: &mut Compositor, clock: &dyn Clock) {
        let ids: Vec<OutputId> = compositor.outputs().keys().copied().collect();
        let insets = Insets::new(BAR_HEIGHT, 0, 0, 0);
        for oid in ids {
            let _ = compositor.set_output_insets(oid, insets, clock);
        }
    }

    /// Synchronize theme, DND, and quick settings from `store` with `CompositorConfig` parity.
    pub fn apply_state_store(&mut self, store: &StateStore) -> bool {
        let mut changed = false;
        let mode = parse_theme_value(store.get("theme.mode"));
        changed |= self.set_theme(mode);

        let dnd = parse_dnd_value(store.get("shell.dnd"));
        changed |= self.notifications.set_dnd(dnd);
        changed |= self.quick_settings.sync_from_store(store);

        if changed {
            self.invalidate_hit_maps();
            self.dirty = true;
        }
        changed
    }

    /// Apply committed [`StateChange`] deltas to the shell with identical invalid-value handling
    /// as [`Self::apply_state_store`].
    pub fn apply_state_changes(&mut self, changes: &[StateChange]) -> bool {
        let mut changed = false;
        for ch in changes {
            match ch.key.as_str() {
                "theme.mode" => {
                    let mode = parse_theme_value(ch.value.as_ref());
                    changed |= self.set_theme(mode);
                }
                "shell.dnd" => {
                    let dnd = parse_dnd_value(ch.value.as_ref());
                    changed |= self.notifications.set_dnd(dnd);
                }
                _ => {}
            }
        }
        changed |= self.quick_settings.apply_state_changes(changes);
        if changed {
            self.invalidate_hit_maps();
            self.dirty = true;
        }
        changed
    }

    /// Apply committed [`StateChange`] deltas consistently to BOTH `self` and `compositor`,
    /// normalizing invalid delta values identically to full store hydration.
    pub fn apply_state_changes_to_compositor(
        &mut self,
        changes: &[StateChange],
        compositor: &mut Compositor,
        clock: &dyn Clock,
    ) -> bool {
        let normalized: Vec<StateChange> = changes.iter().map(normalize_compositor_delta).collect();
        let shell_changed = self.apply_state_changes(&normalized);
        let comp_changed = compositor.apply_state_changes(&normalized, clock);
        shell_changed || comp_changed
    }

    /// Persist a Quick Settings control via `StateStore::commit` and apply the committed changes
    /// live to BOTH `self` and `compositor` for immediate next-frame redraw without restarts.
    ///
    /// On any commit failure (including pre- or post-rename `SimFault::FsyncError`), reconciles
    /// `store`, `self`, and `compositor` to the readable store snapshot before returning `Err(err)`.
    pub fn apply_quick_setting<P: Storage + Clock>(
        &mut self,
        control: QuickSettingControl,
        store: &mut StateStore,
        compositor: &mut Compositor,
        pal: &mut P,
    ) -> Result<Vec<StateChange>> {
        match self.quick_settings.apply_control(control, store, pal) {
            Ok(changes) => {
                let _ = self.apply_state_changes_to_compositor(&changes, compositor, pal);
                if matches!(control, QuickSettingControl::SetScale(_)) {
                    let target = self.quick_settings.state().scale_120;
                    self.reconcile_output_scales(compositor, target, pal);
                }
                self.invalidate_hit_maps();
                self.dirty = true;
                Ok(changes)
            }
            Err(err) => {
                if store.needs_reload() {
                    let _ = store.reload(pal);
                }
                let _ = self.apply_state_store(store);
                let _ = compositor.apply_state_store(store, pal);
                if store.get("compositor.scale_120").is_some() {
                    let target = self.quick_settings.state().scale_120;
                    self.reconcile_output_scales(compositor, target, pal);
                }
                self.invalidate_hit_maps();
                self.dirty = true;
                Err(err)
            }
        }
    }

    fn reconcile_output_scales(
        &self,
        compositor: &mut Compositor,
        target_scale_120: u32,
        clock: &dyn Clock,
    ) {
        let mismatched: Vec<OutputId> = compositor
            .outputs()
            .values()
            .filter(|o| o.scale_120 != target_scale_120)
            .map(|o| o.id)
            .collect();
        for oid in mismatched {
            let _ = compositor.set_output_scale(oid, target_scale_120, clock);
        }
    }

    /// Advance clock-driven shell timers (toast expiry, status-bar clock seconds, and lock-screen
    /// backoff countdown). Returns `true` and marks shell dirty whenever visible state changes.
    pub fn tick(&mut self, clock: &dyn Clock) -> bool {
        let now_ns = clock.now_monotonic_ns();
        let expired = self.notifications.tick(now_ns) > 0;
        if expired {
            self.invalidate_hit_maps();
        }

        let sec = now_ns / 1_000_000_000;
        let clock_changed = self.last_clock_sec != Some(sec);
        self.last_clock_sec = Some(sec);

        let lockout_cleared = self.lock_screen.clear_expired_lockout(now_ns);
        let lockout_sec = if self.lock_screen.is_locked() {
            let rem = self.lock_screen.lockout_remaining_ns(now_ns);
            if rem > 0 {
                Some(rem.div_ceil(1_000_000_000))
            } else {
                Some(0)
            }
        } else {
            None
        };
        let lockout_changed = lockout_cleared || self.last_lockout_rem_sec != lockout_sec;
        self.last_lockout_rem_sec = lockout_sec;

        if expired || clock_changed || lockout_changed {
            self.dirty = true;
            true
        } else {
            false
        }
    }

    /// Route keyboard input using strict modal precedence:
    /// `LockScreen` > `PermissionPrompt` > `Launcher` > `KeybindingGuide` > `QuickSettings` >
    /// shell shortcuts > `PassThrough`.
    pub fn handle_key(&mut self, ev: KeyEvent, clock: &dyn Clock) -> ShellAction {
        let now_ns = clock.now_monotonic_ns();

        // 1. Lock screen strictly intercepts ALL keyboard events.
        if self.lock_screen.is_locked() {
            if let Some(res) = self.lock_screen.handle_key(ev, now_ns) {
                self.invalidate_hit_maps();
                self.dirty = true;
                if res == LockAttemptResult::Unlocked {
                    return ShellAction::LockChanged(false);
                }
            } else if ev.pressed {
                self.dirty = true;
            }
            return ShellAction::Consumed;
        }

        // 2. Permission prompt strictly intercepts ALL keyboard events (Escape fails closed!).
        if !self.permissions.is_empty() {
            if let Some(res) = self.permissions.handle_key(ev) {
                self.invalidate_hit_maps();
                self.dirty = true;
                return ShellAction::PermissionResolved(res);
            }
            if ev.pressed {
                self.dirty = true;
            }
            return ShellAction::Consumed;
        }

        // 3. App Launcher modal
        if self.launcher.is_open() {
            return match self.launcher.handle_key(ev) {
                LauncherAction::Launch(entry) => {
                    self.invalidate_hit_maps();
                    self.dirty = true;
                    ShellAction::LaunchApp(entry)
                }
                LauncherAction::Close => {
                    self.invalidate_hit_maps();
                    self.dirty = true;
                    ShellAction::Consumed
                }
                LauncherAction::None => {
                    if ev.pressed {
                        self.invalidate_hit_maps();
                        self.dirty = true;
                    }
                    ShellAction::Consumed
                }
            };
        }

        // 4. Keybinding Guide modal
        if self.keybinding_guide.is_open() {
            if ev.pressed
                && (ev.keycode == keycodes::KEY_ESC
                    || (ev.mods.super_key && ev.mods.shift && ev.keycode == keycodes::KEY_SLASH))
            {
                self.keybinding_guide.close();
                self.invalidate_hit_maps();
                self.dirty = true;
            }
            return ShellAction::Consumed;
        }

        // 5. Quick Settings popover
        if self.quick_settings.is_open() && ev.pressed && ev.keycode == keycodes::KEY_ESC {
            self.quick_settings.close();
            self.invalidate_hit_maps();
            self.dirty = true;
            return ShellAction::Consumed;
        }

        // 6. Global shell shortcuts (pressed only)
        if !ev.pressed {
            return ShellAction::PassThrough;
        }
        if ev.mods.super_key {
            match (ev.keycode, ev.mods.shift) {
                (keycodes::KEY_SPACE, false) => {
                    self.quick_settings.close();
                    self.keybinding_guide.close();
                    self.notifications.set_center_open(false);
                    self.launcher.toggle();
                    self.invalidate_hit_maps();
                    self.dirty = true;
                    return ShellAction::Consumed;
                }
                (keycodes::KEY_L, false) => {
                    self.lock();
                    return ShellAction::LockChanged(true);
                }
                (keycodes::KEY_T, false) => {
                    let _ = self.toggle_theme();
                    return ShellAction::ToggleTheme;
                }
                (keycodes::KEY_SLASH, true) => {
                    self.launcher.close();
                    self.quick_settings.close();
                    self.keybinding_guide.toggle();
                    self.invalidate_hit_maps();
                    self.dirty = true;
                    return ShellAction::Consumed;
                }
                (keycodes::KEY_ENTER, false) => {
                    if let Some(term) = self.launcher.catalog().first().cloned() {
                        return ShellAction::LaunchApp(term);
                    }
                }
                _ => {}
            }
        }

        ShellAction::PassThrough
    }

    fn has_blocking_modal(&self) -> bool {
        self.lock_screen.is_locked()
            || !self.permissions.is_empty()
            || self.launcher.is_open()
            || self.keybinding_guide.is_open()
    }

    fn hit_test_global(&self, x: i32, y: i32, compositor: &Compositor) -> Option<HitTarget> {
        let target_oid = compositor.output_at(x, y).or_else(|| {
            if self.has_blocking_modal() || self.quick_settings.is_open() {
                compositor
                    .focused_output()
                    .or_else(|| compositor.primary_output())
            } else {
                None
            }
        })?;
        self.hit_maps.get(&target_oid)?.hit_test(x, y)
    }

    /// Route a global-logical [`PointerEvent`] through pointer button ownership and per-output
    /// hit-testing.
    ///
    /// Preserves button gesture ownership across press -> motion -> release: if the initial button
    /// press returned [`ShellAction::PassThrough`] (owned by `Compositor`), all subsequent motion
    /// and release events while buttons remain held return [`ShellAction::PassThrough`] even over
    /// status bar controls, unless the lock screen engages.
    pub fn handle_pointer(
        &mut self,
        ev: PointerEvent,
        compositor: &mut Compositor,
        clock: &dyn Clock,
    ) -> ShellAction {
        // Lock screen strictly intercepts all pointer events and cancels any interrupted grab.
        if self.lock_screen.is_locked() {
            self.cancel_compositor_grab_on_lock(compositor, clock);
            self.pressed_buttons.clear();
            self.pointer_owner = None;
            return match ev {
                PointerEvent::Button {
                    button,
                    pressed: true,
                    x,
                    y,
                    ..
                } => self.handle_pointer_click(x, y, button, compositor, clock),
                _ => ShellAction::Consumed,
            };
        }

        match ev {
            PointerEvent::Button {
                button,
                pressed: true,
                x,
                y,
                ..
            } => {
                let had_pressed = !self.pressed_buttons.is_empty();
                if !self.pressed_buttons.contains(&button) && self.pressed_buttons.len() < 16 {
                    self.pressed_buttons.push(button);
                }
                if had_pressed {
                    return match self.pointer_owner {
                        Some(PointerOwner::Compositor) => ShellAction::PassThrough,
                        _ => ShellAction::Consumed,
                    };
                }
                let action = self.handle_pointer_click(x, y, button, compositor, clock);
                if self.lock_screen.is_locked() {
                    self.cancel_compositor_grab_on_lock(compositor, clock);
                    self.pressed_buttons.clear();
                    self.pointer_owner = None;
                } else {
                    self.pointer_owner = Some(if action == ShellAction::PassThrough {
                        PointerOwner::Compositor
                    } else {
                        PointerOwner::Shell
                    });
                }
                action
            }
            PointerEvent::Button {
                button,
                pressed: false,
                ..
            } => {
                let owner = self.pointer_owner;
                self.pressed_buttons.retain(|&b| b != button);
                if self.pressed_buttons.is_empty() {
                    self.pointer_owner = None;
                }
                match owner {
                    Some(PointerOwner::Compositor) => ShellAction::PassThrough,
                    Some(PointerOwner::Shell) => ShellAction::Consumed,
                    None => {
                        if self.has_blocking_modal() {
                            ShellAction::Consumed
                        } else {
                            ShellAction::PassThrough
                        }
                    }
                }
            }
            PointerEvent::Motion { x, y, .. } => match self.pointer_owner {
                Some(PointerOwner::Compositor) => ShellAction::PassThrough,
                Some(PointerOwner::Shell) => ShellAction::Consumed,
                None => {
                    if self.has_blocking_modal() || self.hit_test_global(x, y, compositor).is_some()
                    {
                        ShellAction::Consumed
                    } else {
                        ShellAction::PassThrough
                    }
                }
            },
            PointerEvent::Axis { .. } => match self.pointer_owner {
                Some(PointerOwner::Compositor) => ShellAction::PassThrough,
                Some(PointerOwner::Shell) => ShellAction::Consumed,
                None => {
                    if self.has_blocking_modal() {
                        ShellAction::Consumed
                    } else {
                        ShellAction::PassThrough
                    }
                }
            },
        }
    }

    /// Route a pointer button click at global logical `(x, y)` against the target output's
    /// [`HitMap`], rejecting targets belonging to any currently inactive overlay.
    pub fn handle_pointer_click(
        &mut self,
        x: i32,
        y: i32,
        button: PointerButton,
        compositor: &Compositor,
        clock: &dyn Clock,
    ) -> ShellAction {
        let now_ns = clock.now_monotonic_ns();
        let hit = self.hit_test_global(x, y, compositor);

        // 1. Lock screen strictly blocks all background targets.
        if self.lock_screen.is_locked() {
            if button == PointerButton::Left && hit == Some(HitTarget::LockScreenUnlockButton) {
                self.invalidate_hit_maps();
                self.dirty = true;
                if self.lock_screen.submit(now_ns) == LockAttemptResult::Unlocked {
                    return ShellAction::LockChanged(false);
                }
            }
            return ShellAction::Consumed;
        }

        // 2. Permission prompt strictly blocks all background targets (never grants on backdrop).
        if !self.permissions.is_empty() {
            if button == PointerButton::Left
                && let Some(HitTarget::PermissionButton(decision)) = hit
                && let Some(res) = self.permissions.resolve_active(decision)
            {
                self.invalidate_hit_maps();
                self.dirty = true;
                return ShellAction::PermissionResolved(res);
            }
            return ShellAction::Consumed;
        }

        if button != PointerButton::Left {
            return if self.launcher.is_open() || self.keybinding_guide.is_open() {
                ShellAction::Consumed
            } else {
                ShellAction::PassThrough
            };
        }

        // Reject any stale hit target whose owning overlay is not currently active.
        let active_hit = hit.filter(|t| self.is_target_currently_active(t));

        match active_hit {
            Some(HitTarget::LauncherItem(app_id)) => {
                if let Some(entry) = self.launcher.activate_id(&app_id) {
                    self.invalidate_hit_maps();
                    self.dirty = true;
                    ShellAction::LaunchApp(entry)
                } else {
                    ShellAction::Consumed
                }
            }
            Some(HitTarget::LauncherBackdrop) => {
                self.launcher.close();
                self.invalidate_hit_maps();
                self.dirty = true;
                ShellAction::Consumed
            }
            Some(HitTarget::QuickSetting(ctrl)) => {
                self.dirty = true;
                ShellAction::ApplyQuickSetting(ctrl)
            }
            Some(HitTarget::QuickSettingsBackdrop) => {
                self.quick_settings.close();
                self.invalidate_hit_maps();
                self.dirty = true;
                ShellAction::Consumed
            }
            Some(HitTarget::KeybindingGuideClose | HitTarget::KeybindingGuideBackdrop) => {
                self.keybinding_guide.close();
                self.invalidate_hit_maps();
                self.dirty = true;
                ShellAction::Consumed
            }
            Some(HitTarget::NotificationDismiss(id)) => {
                if self.notifications.dismiss(id) {
                    self.invalidate_hit_maps();
                    self.dirty = true;
                    ShellAction::NotificationDismissed(id)
                } else {
                    ShellAction::Consumed
                }
            }
            Some(HitTarget::NotificationClearAll) => {
                let n = self.notifications.clear_all();
                self.invalidate_hit_maps();
                self.dirty = true;
                ShellAction::NotificationsCleared(n)
            }
            Some(HitTarget::WorkspacePill(ws)) => {
                self.quick_settings.close();
                self.invalidate_hit_maps();
                self.dirty = true;
                ShellAction::SwitchWorkspace(ws)
            }
            Some(HitTarget::LauncherButton) => {
                self.quick_settings.close();
                self.keybinding_guide.close();
                self.notifications.set_center_open(false);
                self.launcher.toggle();
                self.invalidate_hit_maps();
                self.dirty = true;
                ShellAction::Consumed
            }
            Some(HitTarget::LayoutBadge) => {
                self.dirty = true;
                ShellAction::CycleLayout
            }
            Some(HitTarget::ThemeToggle) => {
                let _ = self.toggle_theme();
                ShellAction::ToggleTheme
            }
            Some(HitTarget::NotificationBell) => {
                self.launcher.close();
                self.quick_settings.close();
                self.keybinding_guide.close();
                self.notifications.toggle_center();
                self.invalidate_hit_maps();
                self.dirty = true;
                ShellAction::Consumed
            }
            Some(HitTarget::QuickSettingsToggle) => {
                self.launcher.close();
                self.keybinding_guide.close();
                self.notifications.set_center_open(false);
                self.quick_settings.toggle();
                self.invalidate_hit_maps();
                self.dirty = true;
                ShellAction::Consumed
            }
            Some(HitTarget::KeybindingGuideButton) => {
                self.launcher.close();
                self.quick_settings.close();
                self.notifications.set_center_open(false);
                self.keybinding_guide.toggle();
                self.invalidate_hit_maps();
                self.dirty = true;
                ShellAction::Consumed
            }
            Some(HitTarget::LockButton) => {
                self.lock();
                ShellAction::LockChanged(true)
            }
            Some(
                HitTarget::PermissionButton(_)
                | HitTarget::PermissionBackdrop
                | HitTarget::LockScreenShield
                | HitTarget::LockScreenUnlockButton,
            ) => ShellAction::Consumed,
            None => {
                if self.launcher.is_open()
                    || self.quick_settings.is_open()
                    || self.keybinding_guide.is_open()
                {
                    self.close_popovers();
                    self.dirty = true;
                    ShellAction::Consumed
                } else {
                    ShellAction::PassThrough
                }
            }
        }
    }

    fn is_target_currently_active(&self, target: &HitTarget) -> bool {
        match target {
            HitTarget::LauncherItem(_) | HitTarget::LauncherBackdrop => self.launcher.is_open(),
            HitTarget::QuickSetting(_) | HitTarget::QuickSettingsBackdrop => {
                self.quick_settings.is_open()
            }
            HitTarget::KeybindingGuideClose | HitTarget::KeybindingGuideBackdrop => {
                self.keybinding_guide.is_open()
            }
            HitTarget::NotificationClearAll => self.notifications.is_center_open(),
            HitTarget::NotificationDismiss(id) => self.notifications.get(*id).is_some(),
            HitTarget::PermissionButton(_) | HitTarget::PermissionBackdrop => {
                !self.permissions.is_empty()
            }
            HitTarget::LockScreenShield | HitTarget::LockScreenUnlockButton => {
                self.lock_screen.is_locked()
            }
            HitTarget::WorkspacePill(_)
            | HitTarget::LauncherButton
            | HitTarget::LayoutBadge
            | HitTarget::ThemeToggle
            | HitTarget::NotificationBell
            | HitTarget::QuickSettingsToggle
            | HitTarget::KeybindingGuideButton
            | HitTarget::LockButton => !self.lock_screen.is_locked() && self.permissions.is_empty(),
        }
    }

    /// Paint the shell's themed wallpaper gradient across physical `bounds`.
    pub fn render_wallpaper(&self, bounds: Rect, list: &mut DrawList) -> Result<()> {
        list.clear(self.theme.wallpaper_top)?;
        list.linear_gradient(
            bounds,
            self.theme.wallpaper_top,
            self.theme.wallpaper_bottom,
        )?;
        Ok(())
    }

    /// Transactionally paint all active shell chrome and overlays for `output_id` into `list` and
    /// update `self.hit_maps[output_id]`.
    ///
    /// Stages commands into a temporary `DrawList` and `HitMap` first, verifying clip balance and
    /// `list.len() + staged.len() <= MAX_DRAW_COMMANDS` before committing. On capacity failure,
    /// leaves BOTH caller's `list` and `self.hit_maps` completely untouched.
    pub fn render_shell_overlays(
        &mut self,
        bounds: Rect,
        compositor: &Compositor,
        output_id: OutputId,
        status: &SystemStatus,
        clock: &dyn Clock,
        list: &mut DrawList,
    ) -> Result<()> {
        let vp = match compositor.output(output_id) {
            Some(out) => OutputViewport::from_output_with_bounds(out, bounds),
            None => OutputViewport::from_bounds(bounds),
        };

        let mut staged_list = DrawList::with_capacity(256);
        let mut staged_hits = HitMap::new();
        let mut canvas = UiCanvas::new(vp, &mut staged_hits, &mut staged_list);

        let mut staged_launcher_vp: Option<(usize, usize)> = None;
        if self.lock_screen.is_locked() {
            self.lock_screen
                .render_canvas(&mut canvas, status, clock, &self.theme)?;
        } else {
            let bar_state = BarRenderState::from_compositor(
                compositor,
                output_id,
                self.theme.mode,
                self.notifications.unread_count(),
                self.notifications.is_dnd(),
                self.launcher.is_open(),
                self.quick_settings.is_open(),
                self.keybinding_guide.is_open(),
            );
            render_status_bar_canvas(&mut canvas, &bar_state, status, clock, &self.theme)?;
            self.notifications.render_canvas(&mut canvas, &self.theme)?;

            if self.quick_settings.is_open() {
                self.quick_settings
                    .render_canvas(&mut canvas, &self.theme)?;
            }
            if self.launcher.is_open() {
                staged_launcher_vp = Some(self.launcher.render_canvas(&mut canvas, &self.theme)?);
            }
            if self.keybinding_guide.is_open() {
                self.keybinding_guide
                    .render_canvas(&mut canvas, &self.theme)?;
            }
            if !self.permissions.is_empty() {
                self.permissions.render_canvas(&mut canvas, &self.theme)?;
            }
        }

        staged_list.validate()?;
        let total = list
            .len()
            .checked_add(staged_list.len())
            .ok_or(Error::InvalidInput)?;
        if total > MAX_DRAW_COMMANDS || list.clip_depth() != 0 {
            return Err(Error::InvalidInput);
        }

        for cmd in staged_list.commands() {
            list.push(cmd.clone())?;
        }
        list.validate()?;
        if let Some((off, vis)) = staged_launcher_vp {
            self.launcher.commit_viewport(off, vis);
        }
        self.hit_maps.insert(output_id, staged_hits);
        self.dirty = false;
        Ok(())
    }

    /// Compose a complete validated desktop frame (wallpaper + compositor windows + shell overlays).
    pub fn render_desktop_frame(
        &mut self,
        compositor: &Compositor,
        output_id: OutputId,
        status: &SystemStatus,
        clock: &dyn Clock,
    ) -> Result<DrawList> {
        let output = compositor.output(output_id).ok_or(Error::NotFound)?;
        let bounds = output.physical_bounds();
        let chrome = self.chrome_palette();
        let comp_list = compositor.build_draw_list(output_id, &chrome)?;

        let mut list = DrawList::with_capacity(comp_list.len() + 128);
        self.render_wallpaper(bounds, &mut list)?;

        let cmds = comp_list.commands();
        let skip = if cmds.len() >= 2
            && matches!(cmds[0], DrawCmd::Clear(_))
            && matches!(cmds[1], DrawCmd::LinearGradient { .. })
        {
            2
        } else {
            0
        };
        for cmd in &cmds[skip..] {
            list.push(cmd.clone())?;
        }

        self.render_shell_overlays(bounds, compositor, output_id, status, clock, &mut list)?;
        list.validate()?;
        Ok(list)
    }

    /// Build and rasterize a complete desktop frame into `fb` using `compositor`'s texture store.
    pub fn rasterize_desktop_frame(
        &mut self,
        compositor: &Compositor,
        output_id: OutputId,
        status: &SystemStatus,
        clock: &dyn Clock,
        fb: &mut Framebuffer,
    ) -> Result<DrawList> {
        let list = self.render_desktop_frame(compositor, output_id, status, clock)?;
        render_full(fb, &list, compositor.textures())?;
        Ok(list)
    }
}

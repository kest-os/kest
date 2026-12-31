//! Integrated desktop session coordinating `StateStore`, `CapBroker`, `WaylandServer`,
//! `Compositor`, `DesktopShell`, and live embedded `kest-term` terminal windows.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

use kest_apps::AppManager;
use kest_cap::{AppId, CapBroker, ProfileSpec, app_data_profile};
use kest_cli::{CliContext, run_argv};
use kest_compositor::{
    Compositor, CompositorAction, CompositorConfig, KeyEvent, KeyMods, OutputId, OutputState,
    PointerButton, PointerEvent, ThemeMode, WindowId, WindowMode, WorkspaceId,
    content_rect_for_window,
};
use kest_gfx::{
    Color, DrawCmd, DrawList, Framebuffer, GpuProbeReport, PixelFormat, Rect, Renderer, TextureId,
    TextureStore, collect_texture_generations, diff_draw_lists, probe_gpu_capabilities,
    render_full,
};
use kest_pal::{BatteryState, Clock, Power, Process, Storage};
use kest_proto::{Error, Result};
use kest_shell::{
    DesktopShell, QuickSettingControl, ShellAction, SystemStatus, ThemePalette, Urgency,
    keycode_to_char, keycodes,
};
use kest_state::{OwnedStateValue, StateStore};
use kest_store::DataStore;
use kest_term::{
    CursorStyle, KeyMods as TermKeyMods, PtyBackend, TermKey, TermTheme, Terminal, encode_key,
};
use kest_wayland::WaylandServer;

/// Default Kest OS Phase 2 desktop terminal welcome banner.
pub const PRIMARY_BANNER: &str = "Kest OS 0.1 - Desktop (DRM/KMS)\r\nLocal VT100 Terminal (F1: launcher, F2: theme)\r\nkest@kest:~$ ";

/// Secondary tiled inspector terminal content used in multi-window verification scenes.
pub const INSPECTOR_BANNER: &str = "Kest Inspector\r\n\
     Backend: virtio-gpu\r\n\
     Layout:  MasterStack\r\n\
     WCAG:    AA verified\r\n\
     Restarts: 0\r\n";

/// Linux evdev function & laptop media keys mapped to interactive shell shortcuts.
pub const KEY_F1: u16 = 59;
pub const KEY_F2: u16 = 60;
pub const KEY_MUTE: u16 = 113;
pub const KEY_VOLUMEDOWN: u16 = 114;
pub const KEY_VOLUMEUP: u16 = 115;
pub const KEY_SLEEP: u16 = 142;
pub const KEY_BRIGHTNESSDOWN: u16 = 224;
pub const KEY_BRIGHTNESSUP: u16 = 225;

const DEFAULT_LOCK_PIN: &str = "1234";
const TERM_TEXTURE_BASE: u64 = 0x1000_0000;
const BUG_MARKER_COLOR: Color = Color::from_hex(0xFF00FF);
const BUG_MARKER_RECT: Rect = Rect::new(320, 240, 48, 48);
const BUG_MARKER_ALT_RECT: Rect = Rect::new(320, 240, 72, 72);
const SETTLE_ADVANCE_NS: u64 = 10_000_000_000;
const NS_PER_MINUTE: u64 = 60_000_000_000;

static NEXT_SESSION_ID: AtomicU64 = AtomicU64::new(1);

/// Deterministic verification scenes supported by [`DesktopSession::setup_scene`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SceneKind {
    /// Dark theme, single tiled `Kest Terminal`, welcome toast, deterministic status.
    DarkShell,
    /// Starts in `DarkShell`, armed for evdev key `t` (20) to live-toggle theme to Light.
    LiveThemeSwitch,
    /// Dark theme, 2 tiled terminals (`Kest Terminal` + `Kest Inspector`), armed for `space` (57).
    LauncherAndTiling,
    /// Planted pixel-bug variant of `DarkShell`.
    BugDark,
    /// Planted pixel-bug variant of `LiveThemeSwitch` (magenta patch + refuses theme flip).
    BugTheme,
    /// Planted pixel-bug variant of `LauncherAndTiling`.
    BugLauncher,
}

impl SceneKind {
    /// Parse a wire scene mode string into [`SceneKind`].
    pub fn parse(mode: &str) -> Option<Self> {
        match mode {
            "desktop_dark_shell" => Some(Self::DarkShell),
            "desktop_live_theme_switch" => Some(Self::LiveThemeSwitch),
            "desktop_launcher_and_tiling" => Some(Self::LauncherAndTiling),
            "desktop_bug_dark" => Some(Self::BugDark),
            "desktop_bug_theme" => Some(Self::BugTheme),
            "desktop_bug_launcher" => Some(Self::BugLauncher),
            _ => None,
        }
    }

    /// Return the canonical wire mode name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DarkShell => "desktop_dark_shell",
            Self::LiveThemeSwitch => "desktop_live_theme_switch",
            Self::LauncherAndTiling => "desktop_launcher_and_tiling",
            Self::BugDark => "desktop_bug_dark",
            Self::BugTheme => "desktop_bug_theme",
            Self::BugLauncher => "desktop_bug_launcher",
        }
    }

    /// Returns `true` when this scene injects a planted visual/behavioral bug.
    pub const fn is_bug(self) -> bool {
        matches!(self, Self::BugDark | Self::BugTheme | Self::BugLauncher)
    }
}

/// Canonical lowercase label for [`ThemeMode`].
pub const fn theme_label(mode: ThemeMode) -> &'static str {
    match mode {
        ThemeMode::Dark => "dark",
        ThemeMode::Light => "light",
    }
}

/// Fixed deterministic [`SystemStatus`] used during verification scenes so screenshots are
/// bit-for-bit reproducible across boots.
pub fn deterministic_status() -> SystemStatus {
    SystemStatus {
        clock_label: Some(String::from("12:00")),
        battery_pct: Some(98),
        battery_charging: false,
        network_label: String::from("eth0"),
        volume_pct: 75,
        sched_label: None,
        ram_used_mb: None,
    }
}

struct FixedClock(u64);

impl Clock for FixedClock {
    fn now_monotonic_ns(&self) -> u64 {
        self.0
    }
    fn now_wall_ns(&self) -> u64 {
        self.0
    }
    fn sleep_ns(&mut self, duration_ns: u64) {
        self.0 = self.0.saturating_add(duration_ns);
    }
}

fn ensure_parent_dirs<P: Storage>(pal: &mut P, path: &str) {
    let trimmed = path.trim_end_matches('/');
    let Some(slash_idx) = trimmed.rfind('/') else {
        return;
    };
    let parent = &trimmed[..slash_idx];
    if parent.is_empty() {
        return;
    }
    let mut cur = String::new();
    for part in parent.split('/').filter(|p| !p.is_empty()) {
        cur.push('/');
        cur.push_str(part);
        let _ = pal.create_dir(&cur);
    }
}

fn term_theme_for(mode: ThemeMode) -> TermTheme {
    match mode {
        ThemeMode::Dark => TermTheme::dark(),
        ThemeMode::Light => TermTheme::light(),
    }
}

fn sched_badge_from_state(state: &str) -> Option<String> {
    if state.starts_with("enabled:") {
        Some(String::from("SCX"))
    } else if state == "disabled" {
        Some(String::from("EEVDF"))
    } else {
        None
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct TermTexKey {
    tw: u32,
    th: u32,
    scale: u32,
    theme: ThemeMode,
    cursor_col: usize,
    cursor_row: usize,
    cursor_visible: bool,
    cursor_style: CursorStyle,
    scroll_offset: usize,
    alt_screen: bool,
}

struct PresentedFrame {
    list: DrawList,
    tex_gens: Vec<(TextureId, Option<u64>)>,
    dims: (u32, u32),
    renderer_tag: u64,
}

/// Complete integrated Kest OS desktop session.
pub struct DesktopSession {
    session_id: u64,
    store: StateStore,
    broker: CapBroker,
    wayland: WaylandServer,
    compositor: Compositor,
    shell: DesktopShell,
    terminals: BTreeMap<WindowId, Terminal>,
    term_tex_cache: BTreeMap<WindowId, TermTexKey>,
    last_presented: Option<PresentedFrame>,
    line_buffers: BTreeMap<WindowId, String>,
    apps: Option<AppManager>,
    cursor_x: i32,
    cursor_y: i32,
    battery_pct: Option<u8>,
    battery_charging: bool,
    sched_label: Option<String>,
    ram_used_mb: Option<u32>,
    frame_count: u64,
    restarts: u64,
    width: u32,
    height: u32,
    output_id: OutputId,
    active_scene: Option<SceneKind>,
    scene_key_triggered: bool,
    deterministic_mode: bool,
    last_clock_minute: Option<u64>,
    next_term_seq: u32,
}

impl DesktopSession {
    /// Boot an integrated desktop session on `pal`, hydrating persisted state from `state_path`,
    /// validating WCAG 2.1 contrast invariants, registering the primary output, opening the
    /// initial tiled `Kest Terminal`, and posting the welcome toast.
    pub fn boot<P: Storage + Clock>(
        pal: &mut P,
        state_path: &str,
        width: u32,
        height: u32,
    ) -> Result<Self> {
        ensure_parent_dirs(pal, state_path);
        let store = StateStore::open(pal, state_path)?;

        let mut compositor = Compositor::new(CompositorConfig::default());
        let mut shell = DesktopShell::new(DEFAULT_LOCK_PIN)?;
        compositor.apply_state_store(&store, pal);
        shell.apply_state_store(&store);

        // Enforce WCAG 2.1 AA contrast across active & built-in shell and terminal palettes.
        Self::validate_wcag_for_palette(shell.theme())?;

        let output_id = OutputId(1);
        let scale_120 = compositor.config().scale_120;
        let output = OutputState::new(
            output_id,
            "virtio-gpu-0",
            (0, 0),
            (width, height),
            scale_120,
            60,
        )?;
        compositor.add_output(output)?;
        shell.sync_compositor_insets(&mut compositor, pal);

        let mut wayland = WaylandServer::new();
        wayland.set_output_size(width as i32, height as i32);

        let mut broker = CapBroker::new();
        if let Ok(app_id) = AppId::new("kest.terminal")
            && let Ok(profile) = app_data_profile(app_id, "/data/home", None)
        {
            let _ = broker.register_profile(pal, profile);
        }

        let apps = DataStore::open_default(pal)
            .ok()
            .and_then(|ds| AppManager::open(pal, ds).ok());

        let session_id = NEXT_SESSION_ID.fetch_add(1, Ordering::Relaxed);
        let mut session = Self {
            session_id,
            store,
            broker,
            wayland,
            compositor,
            shell,
            terminals: BTreeMap::new(),
            term_tex_cache: BTreeMap::new(),
            last_presented: None,
            line_buffers: BTreeMap::new(),
            apps,
            cursor_x: (width / 2) as i32,
            cursor_y: (height / 2) as i32,
            battery_pct: None,
            battery_charging: false,
            sched_label: None,
            ram_used_mb: None,
            frame_count: 0,
            restarts: 0,
            width,
            height,
            output_id,
            active_scene: None,
            scene_key_triggered: false,
            deterministic_mode: true,
            last_clock_minute: Some(pal.now_wall_ns() / NS_PER_MINUTE),
            next_term_seq: 1,
        };

        session.open_terminal_window("Kest Terminal", "kest.terminal", PRIMARY_BANNER, pal)?;
        session.post_welcome_notification(pal);
        session.settle_animations(pal);
        Ok(session)
    }

    /// Validate WCAG 2.1 contrast invariants for `active_palette` plus built-in Dark/Light shell
    /// and terminal themes.
    pub fn validate_wcag_for_palette(active_palette: &ThemePalette) -> Result<()> {
        active_palette
            .validate_wcag()
            .map_err(|_| Error::InvalidInput)?;
        ThemePalette::dark()
            .validate_wcag()
            .map_err(|_| Error::InvalidInput)?;
        ThemePalette::light()
            .validate_wcag()
            .map_err(|_| Error::InvalidInput)?;
        TermTheme::dark().validate_contrast()?;
        TermTheme::light().validate_contrast()?;
        Ok(())
    }

    /// Re-validate all active and built-in shell & terminal themes against WCAG 2.1 AA.
    pub fn validate_wcag_all(&self) -> Result<()> {
        Self::validate_wcag_for_palette(self.shell.theme())
    }

    /// Register an additional application capability profile in the session broker.
    pub fn register_app_profile<C: Clock>(&mut self, clock: &C, spec: ProfileSpec) -> Result<()> {
        self.broker.register_profile(clock, spec)
    }

    pub const fn session_id(&self) -> u64 {
        self.session_id
    }
    pub const fn frame_count(&self) -> u64 {
        self.frame_count
    }
    pub const fn restarts(&self) -> u64 {
        self.restarts
    }
    pub const fn width(&self) -> u32 {
        self.width
    }
    pub const fn height(&self) -> u32 {
        self.height
    }
    pub const fn output_id(&self) -> OutputId {
        self.output_id
    }
    pub const fn theme_mode(&self) -> ThemeMode {
        self.shell.theme_mode()
    }
    pub const fn active_scene(&self) -> Option<SceneKind> {
        self.active_scene
    }
    pub fn window_count(&self) -> usize {
        self.compositor.windows().len()
    }
    pub const fn compositor(&self) -> &Compositor {
        &self.compositor
    }
    pub fn compositor_mut(&mut self) -> &mut Compositor {
        &mut self.compositor
    }
    pub const fn shell(&self) -> &DesktopShell {
        &self.shell
    }
    pub fn shell_mut(&mut self) -> &mut DesktopShell {
        &mut self.shell
    }
    pub const fn store(&self) -> &StateStore {
        &self.store
    }
    pub fn store_mut(&mut self) -> &mut StateStore {
        &mut self.store
    }
    pub const fn wayland(&self) -> &WaylandServer {
        &self.wayland
    }
    pub fn wayland_mut(&mut self) -> &mut WaylandServer {
        &mut self.wayland
    }
    pub const fn broker(&self) -> &CapBroker {
        &self.broker
    }
    pub fn broker_mut(&mut self) -> &mut CapBroker {
        &mut self.broker
    }

    /// Borrow the currently focused embedded [`Terminal`], if focus is on a terminal window.
    pub fn focused_terminal(&self) -> Option<&Terminal> {
        let fid = self.compositor.focused_window()?;
        self.terminals.get(&fid)
    }

    /// Borrow a mutable reference to the currently focused embedded [`Terminal`].
    pub fn focused_terminal_mut(&mut self) -> Option<&mut Terminal> {
        let fid = self.compositor.focused_window()?;
        self.terminals.get_mut(&fid)
    }

    /// Return the focused terminal's visible text normalized to a single printable line.
    pub fn focused_terminal_text_line(&self) -> String {
        let Some(term) = self.focused_terminal() else {
            return String::new();
        };
        term.visible_text()
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect::<Vec<_>>()
            .join(" | ")
    }

    /// Advance compositor animations, expire notification toasts, and detect wall-clock
    /// minute rollovers. Returns `true` if the desktop should re-render.
    pub fn tick_idle(&mut self, clock: &dyn Clock) -> bool {
        let anim_changed = self.compositor.tick(clock);
        let expired = self.shell.tick(clock);
        let minute = clock.now_wall_ns() / NS_PER_MINUTE;
        let minute_changed = !self.deterministic_mode
            && self.active_scene.is_none()
            && self.last_clock_minute != Some(minute);
        self.last_clock_minute = Some(minute);
        anim_changed || expired || minute_changed
    }

    /// Configure whether status bar telemetry uses deterministic fixed values or live clock.
    pub fn set_deterministic_mode(&mut self, deterministic: bool) {
        self.deterministic_mode = deterministic;
    }

    /// Synchronize pending Wayland server events with the compositor.
    pub fn sync_wayland(&mut self, clock: &dyn Clock) -> Result<()> {
        let _ = self.compositor.sync_wayland(&mut self.wayland, clock)?;
        Ok(())
    }

    /// Open a new tiled embedded terminal window and populate it with `initial_text`.
    pub fn open_terminal_window(
        &mut self,
        title: impl Into<String>,
        app_id: impl Into<String>,
        initial_text: &str,
        clock: &dyn Clock,
    ) -> Result<WindowId> {
        let wid = self
            .compositor
            .open_window(title, app_id, WindowMode::Tiled, None, clock)?;
        let mut term = Terminal::new(80, 24);
        if !initial_text.is_empty() {
            term.feed(initial_text.as_bytes());
        }
        self.terminals.insert(wid, term);
        self.settle_animations(clock);
        Ok(wid)
    }

    fn post_welcome_notification(&mut self, clock: &dyn Clock) {
        self.shell.notifications_mut().clear_all();
        let _ = self.shell.notifications_mut().push_with_ttl(
            "Kest Desktop",
            "DRM/KMS desktop ready",
            "F1: launcher  F2: theme  Super+Space: apps",
            Urgency::Normal,
            Some(5_000_000_000),
            clock,
        );
    }

    fn settle_animations(&mut self, clock: &dyn Clock) {
        let settle = FixedClock(clock.now_monotonic_ns().saturating_add(SETTLE_ADVANCE_NS));
        let _ = self.compositor.tick(&settle);
    }

    fn prune_closed_terminals(&mut self) {
        let comp = &self.compositor;
        self.terminals.retain(|wid, _| comp.window(*wid).is_some());
        self.term_tex_cache
            .retain(|wid, _| comp.window(*wid).is_some());
        self.line_buffers
            .retain(|wid, _| comp.window(*wid).is_some());
    }

    fn current_status(&self) -> SystemStatus {
        if self.deterministic_mode || self.active_scene.is_some() {
            deterministic_status()
        } else {
            let network_label = match self.store.get("net.default_iface") {
                Some(OwnedStateValue::Text(s)) if !s.is_empty() => s.clone(),
                _ => match self.store.get("net.status") {
                    Some(OwnedStateValue::Text(s)) if !s.is_empty() => s.clone(),
                    _ => String::from("offline"),
                },
            };
            let muted = matches!(
                self.store.get("audio.muted"),
                Some(OwnedStateValue::Bool(true))
            );
            let volume_pct = if muted {
                0
            } else {
                match self.store.get("audio.volume") {
                    Some(OwnedStateValue::Int(v)) => (*v).clamp(0, 100) as u8,
                    _ => 75,
                }
            };
            SystemStatus {
                clock_label: None,
                battery_pct: self.battery_pct,
                battery_charging: self.battery_charging,
                network_label,
                volume_pct,
                sched_label: self.sched_label.clone(),
                ram_used_mb: self.ram_used_mb,
            }
        }
    }

    /// Refresh cached laptop battery telemetry from `kest_pal::Power::battery_status()`.
    pub fn update_battery_status<P: Power>(&mut self, pal: &P) {
        if let Ok(st) = pal.battery_status() {
            self.battery_pct = Some(st.percent.min(100));
            self.battery_charging = matches!(st.state, BatteryState::Charging | BatteryState::Full);
        }
    }

    /// Apply persisted `sched.mode` (`"scx"` default, or `"eevdf"`) to the live kernel scheduler.
    /// Falls back safely to EEVDF if the kernel or sandbox does not permit `sched_ext`.
    pub fn sync_scheduler_policy<P: Power>(&mut self, pal: &mut P) -> String {
        let mode = match self.store.get("sched.mode") {
            Some(OwnedStateValue::Text(s)) => s.as_str(),
            _ => "scx",
        };
        if mode == "eevdf" {
            let _ = pal.detach_sched_ext();
        } else {
            let _ = pal.attach_sched_ext();
        }
        let raw = pal
            .sched_ext_state()
            .unwrap_or_else(|_| String::from("unavailable"));
        let state = raw.split_whitespace().collect::<Vec<_>>().join("_");
        let state = if state.is_empty() {
            String::from("unavailable")
        } else {
            state
        };
        self.sched_label = sched_badge_from_state(&state);
        state
    }

    /// Refresh live battery, RAM, and `sched_ext` top-bar telemetry; returns `true` if changed.
    pub fn update_system_telemetry<P: Power>(&mut self, pal: &P) -> bool {
        let prev = (
            self.battery_pct,
            self.battery_charging,
            self.ram_used_mb,
            self.sched_label.clone(),
        );
        self.update_battery_status(pal);
        if let Ok(mem) = pal.memory_stats() {
            self.ram_used_mb = Some((mem.used_kb() / 1024).min(u64::from(u32::MAX)) as u32);
        }
        if let Ok(st) = pal.sched_ext_state() {
            self.sched_label = sched_badge_from_state(&st);
        }
        prev != (
            self.battery_pct,
            self.battery_charging,
            self.ram_used_mb,
            self.sched_label.clone(),
        )
    }

    fn commit_media_key<P: Storage + Clock>(
        &mut self,
        keycode: u16,
        pal: &mut P,
    ) -> Result<Option<String>> {
        match keycode {
            KEY_MUTE => {
                let muted = !matches!(
                    self.store.get("audio.muted"),
                    Some(OwnedStateValue::Bool(true))
                );
                let mut tx = self.store.begin();
                tx.set("audio.muted", OwnedStateValue::Bool(muted))?;
                let _ = self.store.commit(pal, tx)?;
                Ok(Some(format!("KEST_AUDIO_MUTE muted={muted}")))
            }
            KEY_VOLUMEDOWN | KEY_VOLUMEUP => {
                let cur = match self.store.get("audio.volume") {
                    Some(OwnedStateValue::Int(v)) => (*v).clamp(0, 100),
                    _ => 75,
                };
                let delta = if keycode == KEY_VOLUMEUP { 5 } else { -5 };
                let next = (cur + delta).clamp(0, 100);
                let mut tx = self.store.begin();
                tx.set("audio.volume", OwnedStateValue::Int(next))?;
                let _ = self.store.commit(pal, tx)?;
                Ok(Some(format!("KEST_AUDIO_VOLUME volume={next}")))
            }
            KEY_BRIGHTNESSDOWN | KEY_BRIGHTNESSUP => {
                let cur = match self.store.get("display.brightness") {
                    Some(OwnedStateValue::Int(v)) => (*v).clamp(5, 100),
                    _ => 80,
                };
                let delta = if keycode == KEY_BRIGHTNESSUP { 10 } else { -10 };
                let next = (cur + delta).clamp(5, 100);
                let mut tx = self.store.begin();
                tx.set("display.brightness", OwnedStateValue::Int(next))?;
                let _ = self.store.commit(pal, tx)?;
                Ok(Some(format!("KEST_BRIGHTNESS brightness={next}")))
            }
            KEY_SLEEP => Ok(Some(String::from("KEST_SUSPEND_REQUESTED"))),
            _ => Ok(None),
        }
    }

    /// Return the current logical pointer cursor position `(x, y)`.
    pub const fn cursor_pos(&self) -> (i32, i32) {
        (self.cursor_x, self.cursor_y)
    }

    /// Probe runtime GPU/DRM/GBM/Vulkan capabilities for diagnostics.
    pub fn gpu_probe_summary(&self) -> GpuProbeReport {
        probe_gpu_capabilities()
    }

    /// Route relative pointer motion `(dx, dy)` through shell and compositor.
    pub fn handle_pointer_motion<P: Storage + Clock>(
        &mut self,
        dx: i32,
        dy: i32,
        pal: &mut P,
    ) -> Result<Option<String>> {
        let max_x = self.width.saturating_sub(1) as i32;
        let max_y = self.height.saturating_sub(1) as i32;
        self.cursor_x = self.cursor_x.saturating_add(dx).clamp(0, max_x);
        self.cursor_y = self.cursor_y.saturating_add(dy).clamp(0, max_y);
        let ev = PointerEvent::Motion {
            x: self.cursor_x,
            y: self.cursor_y,
            timestamp_ns: pal.now_monotonic_ns(),
        };
        let action = self.shell.handle_pointer(ev, &mut self.compositor, pal);
        if matches!(action, ShellAction::PassThrough) {
            let _ = self.compositor.handle_pointer(ev, pal);
            return Ok(None);
        }
        self.apply_shell_action(action, pal)
    }

    /// Route a pointer button press/release at the current cursor position.
    pub fn handle_pointer_button<P: Storage + Clock>(
        &mut self,
        button: PointerButton,
        pressed: bool,
        pal: &mut P,
    ) -> Result<Option<String>> {
        let ev = PointerEvent::Button {
            x: self.cursor_x,
            y: self.cursor_y,
            button,
            pressed,
            mods: KeyMods::NONE,
            timestamp_ns: pal.now_monotonic_ns(),
        };
        let action = self.shell.handle_pointer(ev, &mut self.compositor, pal);
        if matches!(action, ShellAction::PassThrough) {
            let _ = self.compositor.handle_pointer(ev, pal);
            return Ok(None);
        }
        self.apply_shell_action(action, pal)
    }

    fn apply_shell_action<P: Storage + Clock>(
        &mut self,
        action: ShellAction,
        pal: &mut P,
    ) -> Result<Option<String>> {
        match action {
            ShellAction::ToggleTheme => {
                let target = self.shell.theme_mode();
                let _ = self.set_theme_live(target, pal)?;
                Ok(Some(self.theme_switched_marker(target)))
            }
            ShellAction::LaunchApp(entry) => {
                self.next_term_seq = self.next_term_seq.saturating_add(1);
                let title = if entry.id == "kest.terminal" {
                    format!("Kest Terminal #{}", self.next_term_seq)
                } else {
                    entry.name.clone()
                };
                let banner = format!("{}\r\nkest@kest:~$ ", entry.description);
                self.open_terminal_window(title, entry.id, &banner, pal)?;
                Ok(None)
            }
            ShellAction::SwitchWorkspace(ws) => {
                if let Ok(ws_id) = WorkspaceId::new(ws) {
                    let _ = self.compositor.switch_workspace(ws_id, pal);
                    self.settle_animations(pal);
                }
                Ok(None)
            }
            ShellAction::CycleLayout => {
                let _ = self.compositor.cycle_layout(pal);
                self.settle_animations(pal);
                Ok(None)
            }
            ShellAction::ApplyQuickSetting(ctrl) => {
                let _ = self.shell.apply_quick_setting(
                    ctrl,
                    &mut self.store,
                    &mut self.compositor,
                    pal,
                )?;
                self.settle_animations(pal);
                Ok(None)
            }
            _ => Ok(None),
        }
    }

    /// Drain pending output from a [`PtyBackend`] into terminal window `wid`.
    pub fn pump_pty_output<B: PtyBackend>(&mut self, wid: WindowId, pty: &mut B) -> Result<usize> {
        let term = self.terminals.get_mut(&wid).ok_or(Error::NotFound)?;
        let mut buf = [0u8; 1024];
        let mut total = 0usize;
        for _ in 0..8 {
            match pty.read(&mut buf) {
                Ok(0) | Err(Error::WouldBlock) => break,
                Ok(n) => {
                    term.feed(&buf[..n]);
                    total = total.saturating_add(n);
                }
                Err(err) => return Err(err),
            }
        }
        Ok(total)
    }

    /// Execute an interactive command line inside the focused terminal via `kest-cli`,
    /// printing output directly to the VT100 grid and applying live `StateStore` changes.
    pub fn exec_terminal_line<P: Storage + Clock + Process + Power>(
        &mut self,
        line: &str,
        pal: &mut P,
    ) -> Result<()> {
        let prev_rev = self.store.revision();
        let prev_sched = self.store.get("sched.mode").cloned();
        let trimmed = line.trim();
        let mut sched_cmd = false;
        let output = if trimmed.is_empty() {
            String::new()
        } else if trimmed == "clear" {
            String::from("\x1b[2J\x1b[H")
        } else if trimmed == "gpu" {
            let r = self.gpu_probe_summary();
            format!(
                "gbm_gles={} vulkan={}\r\n",
                r.gbm_gles.is_some(),
                r.vulkan.is_some()
            )
        } else {
            let parts: Vec<&str> = trimmed.split_whitespace().collect();
            let argv = if parts.first() == Some(&"kest") {
                &parts[1..]
            } else {
                &parts[..]
            };
            sched_cmd = argv.first() == Some(&"sched");
            if self.apps.is_none() {
                self.apps = DataStore::open_default(pal)
                    .ok()
                    .and_then(|ds| AppManager::open(pal, ds).ok());
            }
            if let Some(apps) = self.apps.as_mut() {
                let mut ctx = CliContext {
                    pal,
                    store: &mut self.store,
                    apps,
                    broker: &mut self.broker,
                    ab: None,
                };
                let res = run_argv(&mut ctx, argv);
                let mut text = res.stdout;
                if !res.stderr.is_empty() {
                    text.push_str(&res.stderr);
                }
                text.replace('\n', "\r\n")
            } else {
                String::from("error: /data store unavailable\r\n")
            }
        };

        // Immediately sync any live StateStore changes (theme, layout, audio, scheduler) with 0 restarts.
        self.compositor.apply_state_store(&self.store, pal);
        self.shell.apply_state_store(&self.store);
        if self.store.revision() != prev_rev
            && (sched_cmd || self.store.get("sched.mode") != prev_sched.as_ref())
        {
            let _ = self.sync_scheduler_policy(pal);
        }

        if let Some(term) = self.focused_terminal_mut() {
            if !output.is_empty() {
                term.feed(output.as_bytes());
            }
            term.feed(b"kest@kest:~$ ");
        }
        Ok(())
    }

    /// Rasterize every live embedded terminal into an `XRGB8888` [`Framebuffer`] sized to its
    /// window content rectangle and upload it into [`Compositor::textures_mut`].
    fn upload_terminal_textures(&mut self) -> Result<()> {
        self.prune_closed_terminals();
        let Some(output) = self.compositor.output(self.output_id).cloned() else {
            return Err(Error::NotFound);
        };
        let cfg = *self.compositor.config();
        let scale = ((output.scale_120 + 60) / 120).clamp(1, 4);
        let term_theme = term_theme_for(self.shell.theme_mode());
        let empty_textures = TextureStore::new();

        let wids: Vec<WindowId> = self.terminals.keys().copied().collect();
        for wid in wids {
            let Some(win) = self.compositor.window(wid) else {
                continue;
            };
            if win.parked || win.output != self.output_id {
                continue;
            }
            let tid = TextureId(TERM_TEXTURE_BASE.saturating_add(wid.0));
            let win_has_tid = win.texture_id == Some(tid);
            let (tw, th) = if matches!(win.mode, WindowMode::Fullscreen) {
                (output.physical_width, output.physical_height)
            } else {
                let logical_content = content_rect_for_window(win, &cfg);
                let phys_content = output.logical_to_physical_unclipped(logical_content);
                (phys_content.width, phys_content.height)
            };
            if tw == 0 || th == 0 {
                continue;
            }

            let bounds = Rect::new(0, 0, tw, th);
            let (cols, rows) = kest_term::grid_size_for_bounds(bounds, scale);
            let Some(term) = self.terminals.get_mut(&wid) else {
                continue;
            };
            if term.cols() != cols || term.rows() != rows {
                term.resize(cols, rows);
            }

            let cur = term.cursor();
            let key = TermTexKey {
                tw,
                th,
                scale,
                theme: self.shell.theme_mode(),
                cursor_col: cur.col,
                cursor_row: cur.row,
                cursor_visible: cur.visible,
                cursor_style: cur.style,
                scroll_offset: term.scroll_offset(),
                alt_screen: term.is_alt_screen(),
            };
            let dirty = term.dirty_rows().iter().any(|&d| d);
            if !dirty
                && win_has_tid
                && self.term_tex_cache.get(&wid) == Some(&key)
                && self.compositor.textures().get(tid).is_some()
            {
                continue;
            }

            let mut tlist = DrawList::with_capacity(512);
            kest_term::render_terminal(term, &term_theme, bounds, scale, &mut tlist)?;
            let mut tfb = Framebuffer::new(tw, th)?;
            render_full(&mut tfb, &tlist, &empty_textures)?;

            let stride = tfb.stride();
            self.compositor.textures_mut().insert(
                tid,
                tw,
                th,
                stride,
                PixelFormat::Xrgb8888,
                tfb.into_bytes(),
            )?;
            self.compositor.set_window_texture(wid, Some(tid))?;
            if let Some(term) = self.terminals.get_mut(&wid) {
                term.clear_dirty();
            }
            self.term_tex_cache.insert(wid, key);
        }
        Ok(())
    }

    fn bug_overlay_rect(&self) -> Option<Rect> {
        match self.active_scene {
            Some(SceneKind::BugDark | SceneKind::BugLauncher) => Some(BUG_MARKER_RECT),
            Some(SceneKind::BugTheme) => Some(if self.scene_key_triggered {
                BUG_MARKER_ALT_RECT
            } else {
                BUG_MARKER_RECT
            }),
            _ => None,
        }
    }

    fn compose_frame_draw_list(&mut self, clock: &dyn Clock) -> Result<DrawList> {
        self.upload_terminal_textures()?;
        let status = self.current_status();
        let mut list =
            self.shell
                .render_desktop_frame(&self.compositor, self.output_id, &status, clock)?;
        if let Some(rect) = self.bug_overlay_rect() {
            list.push(DrawCmd::Rect {
                rect,
                color: BUG_MARKER_COLOR,
            })?;
            list.validate()?;
        }
        Ok(list)
    }

    /// Render the complete desktop (wallpaper, tiled/floating windows, live themed terminals,
    /// status bar, notifications, and shell overlays) into `fb`.
    pub fn render_to_framebuffer(
        &mut self,
        fb: &mut Framebuffer,
        clock: &dyn Clock,
    ) -> Result<DrawList> {
        let list = if self.bug_overlay_rect().is_some() {
            let list = self.compose_frame_draw_list(clock)?;
            render_full(fb, &list, self.compositor.textures())?;
            list
        } else {
            self.upload_terminal_textures()?;
            let status = self.current_status();
            self.shell.rasterize_desktop_frame(
                &self.compositor,
                self.output_id,
                &status,
                clock,
                fb,
            )?
        };
        self.frame_count = self.frame_count.saturating_add(1);
        Ok(list)
    }

    /// Render and present the complete desktop frame through a `kest-gfx` [`Renderer`]
    /// (DRM/KMS dumb scanout, `/dev/fb0`, or headless framebuffer), using conservative
    /// `DrawList` + texture-generation damage diffing to skip unchanged regions.
    pub fn render_to_renderer(
        &mut self,
        renderer: &mut Renderer,
        clock: &dyn Clock,
    ) -> Result<DrawList> {
        let list = self.compose_frame_draw_list(clock)?;
        let bounds = renderer.framebuffer().bounds();
        let dims = (bounds.width, bounds.height);
        let rtag = renderer.state_tag();
        if !renderer.damage_mut().is_full() {
            match &self.last_presented {
                Some(prev) if prev.dims == dims && prev.renderer_tag == rtag => {
                    let dirty = diff_draw_lists(
                        bounds,
                        &prev.list,
                        &prev.tex_gens,
                        &list,
                        self.compositor.textures(),
                    );
                    renderer.damage_mut().add_rects(&dirty);
                }
                _ => renderer.damage_mut().invalidate_all(),
            }
        }
        let _ = renderer.render_and_present(&list, self.compositor.textures())?;
        let tex_gens = collect_texture_generations(&list, self.compositor.textures());
        self.last_presented = Some(PresentedFrame {
            list: list.clone(),
            tex_gens,
            dims,
            renderer_tag: renderer.state_tag(),
        });
        self.frame_count = self.frame_count.saturating_add(1);
        Ok(list)
    }

    fn apply_theme_control<P: Storage + Clock>(
        &mut self,
        control: QuickSettingControl,
        pal: &mut P,
    ) -> Result<ThemeMode> {
        let target_mode = match control {
            QuickSettingControl::ToggleTheme => self.shell.theme_mode().toggle(),
            QuickSettingControl::SetTheme(mode) => mode,
            _ => self.shell.theme_mode(),
        };
        let target_palette = match target_mode {
            ThemeMode::Dark => ThemePalette::dark(),
            ThemeMode::Light => ThemePalette::light(),
        };
        // Validate WCAG 2.1 AA contrast BEFORE committing to StateStore.
        Self::validate_wcag_for_palette(&target_palette)?;
        let _ =
            self.shell
                .apply_quick_setting(control, &mut self.store, &mut self.compositor, pal)?;
        debug_assert_eq!(self.restarts, 0);
        self.validate_wcag_all()?;
        Ok(self.shell.theme_mode())
    }

    fn theme_switched_marker(&self, mode: ThemeMode) -> String {
        format!(
            "KEST_THEME_SWITCHED mode={} restarts={} session_id={}",
            theme_label(mode),
            self.restarts,
            self.session_id,
        )
    }

    /// Live-toggle Dark <-> Light theme via transactional `StateStore` commit with `0` restarts.
    pub fn toggle_theme_live<P: Storage + Clock>(&mut self, pal: &mut P) -> Result<ThemeMode> {
        self.apply_theme_control(QuickSettingControl::ToggleTheme, pal)
    }

    /// Live-set an explicit [`ThemeMode`] via transactional `StateStore` commit with `0` restarts.
    pub fn set_theme_live<P: Storage + Clock>(
        &mut self,
        mode: ThemeMode,
        pal: &mut P,
    ) -> Result<ThemeMode> {
        self.apply_theme_control(QuickSettingControl::SetTheme(mode), pal)
    }

    /// Configure a deterministic desktop verification scene (or planted pixel-bug variant).
    pub fn setup_scene<P: Storage + Clock>(&mut self, mode: &str, pal: &mut P) -> Result<()> {
        let kind = SceneKind::parse(mode).ok_or(Error::InvalidInput)?;
        self.active_scene = Some(kind);
        self.scene_key_triggered = false;
        self.deterministic_mode = true;

        // Reset shell overlays and close all existing windows for deterministic window IDs/layout.
        self.shell.launcher_mut().close();
        self.shell.quick_settings_mut().close();
        self.shell.keybinding_guide_mut().close();
        self.shell.notifications_mut().set_center_open(false);

        let existing: Vec<WindowId> = self.compositor.windows().keys().copied().collect();
        for wid in existing {
            let _ = self.compositor.close_window(wid, pal);
        }
        self.terminals.clear();
        self.term_tex_cache.clear();

        // Force workspace 1 and Dark theme via StateStore (zero restarts).
        let _ = self.compositor.switch_workspace(WorkspaceId::ONE, pal);
        let _ = self.set_theme_live(ThemeMode::Dark, pal)?;

        // Primary tiled terminal.
        self.open_terminal_window("Kest Terminal", "kest.terminal", PRIMARY_BANNER, pal)?;
        self.post_welcome_notification(pal);

        // Multi-window tiling scenes add the secondary inspector terminal.
        if matches!(kind, SceneKind::LauncherAndTiling | SceneKind::BugLauncher) {
            self.open_terminal_window("Kest Inspector", "kest.inspector", INSPECTOR_BANNER, pal)?;
            // Focus primary terminal cleanly so window chrome is consistent.
            if let Some(&first_wid) = self.terminals.keys().next() {
                let _ = self.compositor.set_focus(first_wid, pal);
            }
        }

        self.settle_animations(pal);
        Ok(())
    }

    /// Route a fresh pressed Linux evdev keycode + modifiers across scene triggers,
    /// [`DesktopShell`], [`Compositor`], and the focused embedded [`Terminal`].
    pub fn handle_evdev_key<P: Storage + Clock>(
        &mut self,
        keycode: u16,
        mods: KeyMods,
        pal: &mut P,
    ) -> Result<Option<String>> {
        self.handle_evdev_key_event(keycode, mods, false, pal)
    }

    /// Route a Linux evdev key press (`is_repeat == false`) or auto-repeat (`is_repeat == true`).
    ///
    /// Auto-repeats never re-trigger global shortcuts (theme toggle, launcher toggle, window
    /// launch/close, etc.); they only repeat typing/navigation in the active text surface.
    pub fn handle_evdev_key_event<P: Storage + Clock>(
        &mut self,
        keycode: u16,
        mods: KeyMods,
        is_repeat: bool,
        pal: &mut P,
    ) -> Result<Option<String>> {
        if is_repeat {
            if !mods.super_key && !mods.alt {
                if self.shell.launcher().is_open() {
                    let ev = KeyEvent {
                        keycode: u32::from(keycode),
                        pressed: true,
                        mods,
                        timestamp_ns: pal.now_monotonic_ns(),
                    };
                    if matches!(
                        u32::from(keycode),
                        keycodes::KEY_BACKSPACE
                            | keycodes::KEY_UP
                            | keycodes::KEY_DOWN
                            | keycodes::KEY_LEFT
                            | keycodes::KEY_RIGHT
                    ) || keycode_to_char(u32::from(keycode), mods.shift).is_some()
                    {
                        let _ = self.shell.handle_key(ev, pal);
                    }
                } else {
                    self.feed_key_to_focused_terminal(u32::from(keycode), mods);
                }
            }
            return Ok(None);
        }

        // 1. Deterministic scene key triggers (unmodified `t` or `space` during `./kest look`).
        if !mods.super_key && !mods.ctrl && !mods.alt {
            match (self.active_scene, u32::from(keycode)) {
                (Some(SceneKind::LiveThemeSwitch), keycodes::KEY_T) => {
                    let next = self.toggle_theme_live(pal)?;
                    self.scene_key_triggered = true;
                    return Ok(Some(self.theme_switched_marker(next)));
                }
                (Some(SceneKind::BugTheme), keycodes::KEY_T) => {
                    self.scene_key_triggered = true;
                    return Ok(None);
                }
                (
                    Some(SceneKind::LauncherAndTiling | SceneKind::BugLauncher),
                    keycodes::KEY_SPACE,
                ) => {
                    self.shell.launcher_mut().open();
                    self.scene_key_triggered = true;
                    return Ok(Some(String::from("KEST_LAUNCHER_OPENED")));
                }
                _ => {}
            }
        }

        // 2. Shell modal and global Super+* shortcuts.
        let ev = KeyEvent {
            keycode: u32::from(keycode),
            pressed: true,
            mods,
            timestamp_ns: pal.now_monotonic_ns(),
        };
        match self.shell.handle_key(ev, pal) {
            ShellAction::ToggleTheme => {
                let target = self.shell.theme_mode();
                let _ = self.set_theme_live(target, pal)?;
                return Ok(Some(self.theme_switched_marker(target)));
            }
            ShellAction::LaunchApp(entry) => {
                self.next_term_seq = self.next_term_seq.saturating_add(1);
                let title = if entry.id == "kest.terminal" {
                    format!("Kest Terminal #{}", self.next_term_seq)
                } else {
                    entry.name.clone()
                };
                let banner = format!("{}\r\nkest@kest:~$ ", entry.description);
                self.open_terminal_window(title, entry.id, &banner, pal)?;
                return Ok(None);
            }
            ShellAction::SwitchWorkspace(ws) => {
                if let Ok(ws_id) = WorkspaceId::new(ws) {
                    let _ = self.compositor.switch_workspace(ws_id, pal);
                    self.settle_animations(pal);
                }
                return Ok(None);
            }
            ShellAction::CycleLayout => {
                let _ = self.compositor.cycle_layout(pal);
                self.settle_animations(pal);
                return Ok(None);
            }
            ShellAction::ApplyQuickSetting(ctrl) => {
                let _ = self.shell.apply_quick_setting(
                    ctrl,
                    &mut self.store,
                    &mut self.compositor,
                    pal,
                )?;
                self.settle_animations(pal);
                return Ok(None);
            }
            ShellAction::Consumed
            | ShellAction::LockChanged(_)
            | ShellAction::PermissionResolved(_)
            | ShellAction::NotificationDismissed(_)
            | ShellAction::NotificationsCleared(_) => return Ok(None),
            ShellAction::PassThrough => {}
        }

        // 3. Function-key & laptop media-key interactive shortcuts.
        if !mods.super_key && !mods.ctrl && !mods.alt {
            if keycode == KEY_F1 {
                self.shell.launcher_mut().toggle();
                return Ok(None);
            }
            if keycode == KEY_F2 {
                let next = self.toggle_theme_live(pal)?;
                return Ok(Some(self.theme_switched_marker(next)));
            }
            if matches!(
                keycode,
                KEY_MUTE
                    | KEY_VOLUMEDOWN
                    | KEY_VOLUMEUP
                    | KEY_BRIGHTNESSDOWN
                    | KEY_BRIGHTNESSUP
                    | KEY_SLEEP
            ) {
                return self.commit_media_key(keycode, pal);
            }
        }

        // 4. Compositor tiling/workspace/close bindings.
        if let Some(action) = self.compositor.handle_key(ev, pal) {
            match action {
                CompositorAction::CloseFocused => self.prune_closed_terminals(),
                CompositorAction::ToggleTheme => {
                    let next = self.toggle_theme_live(pal)?;
                    return Ok(Some(self.theme_switched_marker(next)));
                }
                CompositorAction::ToggleLauncher => self.shell.launcher_mut().toggle(),
                _ => {}
            }
            self.settle_animations(pal);
            return Ok(None);
        }

        // 5. Regular typing routed into the focused embedded `Terminal`.
        self.feed_key_to_focused_terminal(u32::from(keycode), mods);
        Ok(None)
    }

    fn feed_key_to_focused_terminal(&mut self, keycode: u32, mods: KeyMods) {
        let Some(term) = self.focused_terminal_mut() else {
            return;
        };
        let tmods = TermKeyMods {
            shift: mods.shift,
            alt: mods.alt,
            ctrl: mods.ctrl,
        };
        match keycode {
            keycodes::KEY_ENTER => {
                let bytes = encode_key(TermKey::Enter, tmods);
                term.feed(&bytes);
                term.feed(b"\nkest@kest:~$ ");
            }
            keycodes::KEY_BACKSPACE => {
                term.feed(b"\x08 \x08");
            }
            keycodes::KEY_TAB => term.feed(&encode_key(TermKey::Tab, tmods)),
            keycodes::KEY_ESC => term.feed(&encode_key(TermKey::Escape, tmods)),
            keycodes::KEY_UP => term.feed(&encode_key(TermKey::Up, tmods)),
            keycodes::KEY_DOWN => term.feed(&encode_key(TermKey::Down, tmods)),
            keycodes::KEY_LEFT => term.feed(&encode_key(TermKey::Left, tmods)),
            keycodes::KEY_RIGHT => term.feed(&encode_key(TermKey::Right, tmods)),
            other => {
                if let Some(ch) = keycode_to_char(other, mods.shift) {
                    let bytes = encode_key(TermKey::Char(ch), tmods);
                    term.feed(&bytes);
                }
            }
        }
    }
}

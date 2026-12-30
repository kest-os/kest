//! Core compositor coordinator: window lifecycle, input routing, Wayland bridge,
//! live `kest-state` configuration, animations, rendering, and screenshots.

use std::collections::{BTreeMap, BTreeSet};

use kest_gfx::{Framebuffer, PixelFormat, Rect, TextureId, TextureStore};
use kest_pal::Clock;
use kest_proto::{Error, Result};
use kest_state::{StateChange, StateStore};
use kest_wayland::protocol::xdg_toplevel::state as xdg_st;
use kest_wayland::{
    ButtonState, ClientId, PointerAxis, ServerEvent, WaylandServer, WireFd, WlFixed,
};

use crate::anim::SlideAnim;
use crate::clipboard::{ClipboardEntryId, ClipboardHistory};
use crate::config::{ChromePalette, CompositorConfig};
use crate::layout::{
    Direction, LayoutMode, MAX_MASTER_RATIO_PERMILLE, MIN_MASTER_RATIO_PERMILLE, ResizeEdges,
    TiledEntry, WaylandBinding, WindowId, WindowMode, WindowState, WorkspaceId,
    clamp_floating_rect, default_floating_rect, resize_floating_rect, solve_tiled_layout,
};
use crate::output::{Insets, OutputId, OutputState, SCALE_100};
use crate::render::{
    build_output_draw_list, content_rect_for_rect, content_rect_for_window, render_output_frame,
};
use crate::screenshot::{CapturedImage, ScreenshotRegion, capture_framebuffer_region};

const SHADOW_DAMAGE_PAD: i32 = 18;

pub mod keycodes {
    pub const KEY_1: u32 = 2;
    pub const KEY_9: u32 = 10;
    pub const KEY_MINUS: u32 = 12;
    pub const KEY_EQUAL: u32 = 13;
    pub const KEY_TAB: u32 = 15;
    pub const KEY_Q: u32 = 16;
    pub const KEY_E: u32 = 18;
    pub const KEY_T: u32 = 20;
    pub const KEY_P: u32 = 25;
    pub const KEY_D: u32 = 32;
    pub const KEY_F: u32 = 33;
    pub const KEY_J: u32 = 36;
    pub const KEY_K: u32 = 37;
    pub const KEY_L: u32 = 38;
    pub const KEY_V: u32 = 47;
    pub const KEY_SPACE: u32 = 57;
    pub const KEY_PRINT: u32 = 99;
    pub const KEY_UP: u32 = 103;
    pub const KEY_LEFT: u32 = 105;
    pub const KEY_RIGHT: u32 = 106;
    pub const KEY_DOWN: u32 = 108;
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct KeyMods {
    pub shift: bool,
    pub ctrl: bool,
    pub alt: bool,
    pub super_key: bool,
}

impl KeyMods {
    const fn of(shift: bool, super_key: bool) -> Self {
        Self {
            shift,
            ctrl: false,
            alt: false,
            super_key,
        }
    }
    pub const NONE: Self = Self::of(false, false);
    pub const SUPER: Self = Self::of(false, true);
    pub const SUPER_SHIFT: Self = Self::of(true, true);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyEvent {
    pub keycode: u32,
    pub pressed: bool,
    pub mods: KeyMods,
    pub timestamp_ns: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PointerButton {
    Left,
    Right,
    Middle,
    Other(u32),
}

impl PointerButton {
    const fn bit(self) -> u32 {
        match self {
            Self::Left => 1,
            Self::Right => 2,
            Self::Middle => 4,
            Self::Other(b) => 1u32 << (3 + (b % 28)),
        }
    }
    const fn evdev_code(self) -> u32 {
        match self {
            Self::Left => 0x110,
            Self::Right => 0x111,
            Self::Middle => 0x112,
            Self::Other(b) => b,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PointerEvent {
    Motion {
        x: i32,
        y: i32,
        timestamp_ns: u64,
    },
    Button {
        button: PointerButton,
        pressed: bool,
        x: i32,
        y: i32,
        mods: KeyMods,
        timestamp_ns: u64,
    },
    Axis {
        vertical: i32,
        horizontal: i32,
        timestamp_ns: u64,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CompositorAction {
    FocusNext,
    FocusPrev,
    FocusDirection(Direction),
    CloseFocused,
    ToggleFloat,
    ToggleFullscreen,
    SwitchWorkspace(u8),
    MoveToWorkspace(u8),
    CycleLayout,
    AdjustMasterRatio(i32),
    ToggleLauncher,
    ToggleTheme,
    CaptureScreenshot,
    Quit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InteractiveGrab {
    Move {
        window_id: WindowId,
        start_pointer: (i32, i32),
        start_rect: Rect,
    },
    Resize {
        window_id: WindowId,
        edges: ResizeEdges,
        start_pointer: (i32, i32),
        start_rect: Rect,
    },
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WaylandSyncReport {
    pub events_processed: usize,
    pub windows_mapped: usize,
    pub windows_closed: usize,
    pub textures_uploaded: usize,
    pub configures_sent: usize,
    pub scales_sent: usize,
    pub clipboard_updates: usize,
}

#[derive(Clone, Copy)]
struct FloatMeta {
    oid: OutputId,
    rect: Rect,
    anim_rect: Rect,
    min_s: (u32, u32),
    max_s: (u32, u32),
}

type WlSurf = Option<(ClientId, u32)>;

#[derive(Clone, Copy)]
enum QueuedPointer {
    Motion(WlSurf, i32, i32, u32),
    Button(WlSurf, i32, i32, PointerButton, bool, u32),
    Axis(WlSurf, i32, i32, i32, i32, u32),
}

/// Deterministic multi-monitor tiling + floating Wayland compositor.
#[derive(Default)]
pub struct Compositor {
    outputs: BTreeMap<OutputId, OutputState>,
    primary_output: Option<OutputId>,
    focused_output: Option<OutputId>,
    windows: BTreeMap<WindowId, WindowState>,
    tiled_order: BTreeMap<(OutputId, WorkspaceId), Vec<WindowId>>,
    floating_stack: Vec<WindowId>,
    workspace_layout_overrides: BTreeMap<(OutputId, WorkspaceId), LayoutMode>,
    last_focused_tiled: BTreeMap<(OutputId, WorkspaceId), WindowId>,
    workspace_slides: BTreeMap<OutputId, SlideAnim>,
    focused_window: Option<WindowId>,
    pointer_pos: (i32, i32),
    pointer_focus: Option<WindowId>,
    implicit_pointer_grab: Option<WindowId>,
    pressed_pointer_buttons: u32,
    last_pointer_button_serial: Option<(ClientId, u32)>,
    queued_pointer: Vec<QueuedPointer>,
    active_grab: Option<InteractiveGrab>,
    config: CompositorConfig,
    has_config_scale: bool,
    textures: TextureStore,
    clipboard: ClipboardHistory,
    pending_actions: Vec<CompositorAction>,
    pending_close_requests: Vec<(ClientId, u32)>,
    pending_frame_callbacks: BTreeSet<(ClientId, u32)>,
    rendered_frame_surfaces: BTreeSet<(ClientId, u32)>,
    wayland_toplevels: BTreeMap<(ClientId, u32), WindowId>,
    wayland_surfaces: BTreeMap<(ClientId, u32), WindowId>,
    next_window_id: u64,
    next_texture_id: u64,
    last_now_ns: u64,
}

macro_rules! comp_getters {
    (val { $($name:ident -> $ty:ty : $field:ident),* $(,)? }
     ref { $($rname:ident -> $rty:ty : $rfield:ident),* $(,)? }
     mut { $($mname:ident -> $mty:ty : $mfield:ident),* $(,)? }
     map { $($kget:ident / $kmut:ident ($kty:ty) -> $vty:ty : $mfield2:ident),* $(,)? }) => {
        $( pub const fn $name(&self) -> $ty { self.$field } )*
        $( pub const fn $rname(&self) -> &$rty { &self.$rfield } )*
        $( pub fn $mname(&mut self) -> &mut $mty { &mut self.$mfield } )*
        $(
            pub fn $kget(&self, id: $kty) -> Option<&$vty> { self.$mfield2.get(&id) }
            pub fn $kmut(&mut self, id: $kty) -> Option<&mut $vty> { self.$mfield2.get_mut(&id) }
        )*
    };
}

impl Compositor {
    pub fn new(config: CompositorConfig) -> Self {
        Self {
            has_config_scale: config.scale_120 != SCALE_100,
            config,
            clipboard: ClipboardHistory::new(),
            ..Self::default()
        }
    }

    comp_getters! {
        val {
            primary_output -> Option<OutputId> : primary_output,
            focused_output -> Option<OutputId> : focused_output,
            focused_window -> Option<WindowId> : focused_window,
            active_grab -> Option<InteractiveGrab> : active_grab,
            pointer_pos -> (i32, i32) : pointer_pos,
            pointer_focus -> Option<WindowId> : pointer_focus,
        }
        ref {
            outputs -> BTreeMap<OutputId, OutputState> : outputs,
            windows -> BTreeMap<WindowId, WindowState> : windows,
            config -> CompositorConfig : config,
            textures -> TextureStore : textures,
            clipboard -> ClipboardHistory : clipboard,
        }
        mut {
            textures_mut -> TextureStore : textures,
            clipboard_mut -> ClipboardHistory : clipboard,
        }
        map {
            output / output_mut (OutputId) -> OutputState : outputs,
            window / window_mut (WindowId) -> WindowState : windows,
        }
    }

    pub fn add_output(&mut self, mut output: OutputState) -> Result<()> {
        let id = output.id;
        if self.outputs.contains_key(&id) {
            return Err(Error::AlreadyExists);
        }
        if self.has_config_scale {
            output.set_scale_120(self.config.scale_120)?;
        }
        let (wa, active_ws) = (output.work_area(), output.active_workspace);
        self.outputs.insert(id, output);
        self.workspace_slides.insert(id, SlideAnim::snapped(0));
        self.primary_output.get_or_insert(id);
        self.focused_output.get_or_insert(id);
        self.unpark_windows_onto(id, wa, active_ws);
        Ok(())
    }

    fn unpark_windows_onto(&mut self, id: OutputId, wa: Rect, active_ws: WorkspaceId) {
        let parked: Vec<_> = self
            .windows
            .values()
            .filter(|w| w.parked)
            .map(|w| w.id)
            .collect();
        if parked.is_empty() {
            return;
        }
        let fcount = self.floating_stack.len();
        for wid in parked {
            let (ws, mode) = {
                let w = self.windows.get_mut(&wid).expect("parked window");
                (w.parked, w.output) = (false, id);
                if let WindowMode::Floating(r) = w.mode {
                    let c = if r.is_empty() {
                        default_floating_rect(wa, w.min_size, w.max_size, fcount)
                    } else {
                        clamp_floating_rect(r, wa, w.min_size, w.max_size)
                    };
                    (w.mode, w.saved_floating_rect) = (WindowMode::Floating(c), Some(c));
                }
                w.configure_dirty = w.wayland.is_some();
                (w.workspace, w.mode)
            };
            self.attach_container(wid, id, ws, mode);
        }
        self.relayout_output(id, self.last_now_ns);
        if self.focused_window.is_none() {
            self.select_fallback_focus(id, active_ws);
        }
        self.invalidate_output(id);
    }

    pub fn remove_output(&mut self, oid: OutputId, clock: &dyn Clock) -> Result<()> {
        self.outputs.remove(&oid).ok_or(Error::NotFound)?;
        self.workspace_slides.remove(&oid);
        if self.primary_output == Some(oid) {
            self.primary_output = self.outputs.keys().next().copied();
        }
        if self.focused_output == Some(oid) {
            self.focused_output = self.primary_output;
        }
        let ids: Vec<_> = self
            .windows
            .values()
            .filter(|w| !w.parked && w.output == oid)
            .map(|w| w.id)
            .collect();
        for wid in ids {
            match self.primary_output {
                Some(fb) => drop(self.move_window_to_output(wid, fb, clock)),
                None => {
                    self.clear_ptr_refs(wid);
                    if self.focused_window == Some(wid) {
                        self.set_focus_internal(None);
                    }
                    self.floating_stack.retain(|&id| id != wid);
                    if let Some(w) = self.windows.get_mut(&wid) {
                        (w.parked, w.target_rect, w.animated_rect) = (true, Rect::ZERO, Rect::ZERO);
                        w.rect_anim.snap_to(Rect::ZERO);
                    }
                }
            }
        }
        self.tiled_order.retain(|&(o, _), _| o != oid);
        self.workspace_layout_overrides
            .retain(|&(o, _), _| o != oid);
        self.last_focused_tiled.retain(|&(o, _), _| o != oid);
        self.refresh_pointer_focus();
        self.ensure_focus_invariant();
        Ok(())
    }

    pub fn set_focused_output(&mut self, oid: OutputId) -> Result<()> {
        if !self.outputs.contains_key(&oid) {
            return Err(Error::NotFound);
        }
        self.focused_output = Some(oid);
        Ok(())
    }

    pub fn output_at(&self, x: i32, y: i32) -> Option<OutputId> {
        self.outputs
            .values()
            .find(|o| o.logical_bounds().contains(x, y))
            .map(|o| o.id)
    }

    pub fn set_output_scale(&mut self, oid: OutputId, s: u32, clk: &dyn Clock) -> Result<()> {
        self.out_mut(oid)?.set_scale_120(s)?;
        self.relayout_output(oid, clk.now_monotonic_ns());
        Ok(())
    }

    pub fn set_output_insets(&mut self, oid: OutputId, i: Insets, clk: &dyn Clock) -> Result<()> {
        self.out_mut(oid)?.set_insets(i);
        self.relayout_output(oid, clk.now_monotonic_ns());
        Ok(())
    }

    pub fn open_window(
        &mut self,
        title: impl Into<String>,
        app_id: impl Into<String>,
        mode: WindowMode,
        wl: Option<WaylandBinding>,
        clock: &dyn Clock,
    ) -> Result<WindowId> {
        if let Some(oid) = self.active_output_id() {
            return self.open_window_on(oid, None, title, app_id, mode, wl, clock);
        }
        self.next_window_id += 1;
        let id = WindowId(self.next_window_id);
        self.register_wl(id, wl);
        let mut w = WindowState::new(
            id,
            wl,
            title,
            app_id,
            WorkspaceId::ONE,
            OutputId(0),
            mode,
            Rect::ZERO,
        );
        w.parked = true;
        self.windows.insert(id, w);
        Ok(id)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn open_window_on(
        &mut self,
        oid: OutputId,
        workspace: Option<WorkspaceId>,
        title: impl Into<String>,
        app_id: impl Into<String>,
        mode: WindowMode,
        wl: Option<WaylandBinding>,
        clock: &dyn Clock,
    ) -> Result<WindowId> {
        let out = self.out(oid)?;
        let (ws, wa, full) = (
            workspace.unwrap_or(out.active_workspace),
            out.work_area(),
            out.logical_bounds(),
        );
        self.next_window_id += 1;
        let id = WindowId(self.next_window_id);
        let fc = self.floating_stack.len();
        let mode = match mode {
            WindowMode::Floating(r) if r.is_empty() => {
                WindowMode::Floating(default_floating_rect(wa, (0, 0), (0, 0), fc))
            }
            WindowMode::Floating(r) => {
                WindowMode::Floating(clamp_floating_rect(r, wa, (0, 0), (0, 0)))
            }
            other => other,
        };
        let rect = match mode {
            WindowMode::Tiled => wa,
            WindowMode::Floating(r) => r,
            WindowMode::Fullscreen => full,
        };
        let has_fs = self.fullscreen_on(oid, ws).is_some();
        self.register_wl(id, wl);
        self.windows.insert(
            id,
            WindowState::new(id, wl, title, app_id, ws, oid, mode, rect),
        );
        self.attach_container(id, oid, ws, mode);
        let active = self.is_active_ws(oid, ws);
        if active && (!has_fs || matches!(mode, WindowMode::Fullscreen)) {
            self.set_focus_internal(Some(id));
        }
        let now = clock.now_monotonic_ns();
        self.last_now_ns = now;
        self.relayout_workspace(oid, ws, now, true);
        if active {
            self.damage_window_rect(id);
        }
        self.ensure_focus_invariant();
        Ok(id)
    }

    pub fn request_close_window(&mut self, id: WindowId, clock: &dyn Clock) -> Result<()> {
        if let Some(wb) = self.win(id)?.wayland {
            let key = (wb.client_id, wb.toplevel_id);
            if !self.pending_close_requests.contains(&key) {
                self.pending_close_requests.push(key);
            }
            Ok(())
        } else {
            self.close_window(id, clock)
        }
    }

    pub fn close_window(&mut self, id: WindowId, clock: &dyn Clock) -> Result<()> {
        let win = self.windows.remove(&id).ok_or(Error::NotFound)?;
        if let Some(tex) = win.texture_id {
            self.textures.remove(tex);
        }
        if let Some(b) = win.wayland {
            let (c, s) = (b.client_id, b.surface_id);
            self.wayland_toplevels.remove(&(c, b.toplevel_id));
            self.wayland_surfaces.remove(&(c, s));
            self.pending_frame_callbacks.remove(&(c, s));
            self.rendered_frame_surfaces.remove(&(c, s));
        }
        self.detach_containers(id, win.output, win.workspace);
        if self.last_focused_tiled.get(&(win.output, win.workspace)) == Some(&id) {
            self.last_focused_tiled.remove(&(win.output, win.workspace));
        }
        self.clear_ptr_refs(id);
        let was_foc = self.focused_window.take_if(|f| *f == id).is_some();
        if !win.parked {
            if self.is_active_ws(win.output, win.workspace) {
                if matches!(win.mode, WindowMode::Fullscreen) {
                    self.invalidate_output(win.output);
                } else {
                    self.damage_logical_rect(win.output, win.animated_rect);
                }
                if was_foc {
                    self.select_fallback_focus(win.output, win.workspace);
                }
            }
            self.relayout_workspace(win.output, win.workspace, clock.now_monotonic_ns(), false);
        }
        self.refresh_pointer_focus();
        self.ensure_focus_invariant();
        Ok(())
    }

    pub fn set_window_min_max_size(
        &mut self,
        id: WindowId,
        mn: (u32, u32),
        mx: (u32, u32),
        clk: &dyn Clock,
    ) -> Result<()> {
        let w = self.win_mut(id)?;
        (w.min_size, w.max_size) = (mn, mx);
        let (oid, ws, parked) = (w.output, w.workspace, w.parked);
        if !parked {
            self.relayout_workspace(oid, ws, clk.now_monotonic_ns(), false);
        }
        Ok(())
    }

    pub fn set_window_texture(&mut self, id: WindowId, tex: Option<TextureId>) -> Result<()> {
        self.win_mut(id)?.texture_id = tex;
        self.damage_window_rect(id);
        Ok(())
    }

    pub fn set_focus(&mut self, id: WindowId, clock: &dyn Clock) -> Result<()> {
        let w = self.win(id)?;
        if w.parked {
            return Err(Error::InvalidInput);
        }
        let (oid, ws, fl) = (
            w.output,
            w.workspace,
            matches!(w.mode, WindowMode::Floating(_)),
        );
        if !self.is_active_ws(oid, ws) {
            self.switch_workspace_on(oid, ws, clock)?;
        }
        if fl {
            self.raise_floating(id);
        }
        self.set_focus_internal(Some(id));
        if let Some(w) = self.windows.get_mut(&id) {
            w.urgent = false;
        }
        if self.layout_mode_for(oid, ws) == LayoutMode::Monocle {
            self.relayout_workspace(oid, ws, clock.now_monotonic_ns(), false);
        }
        self.ensure_focus_invariant();
        self.refresh_pointer_focus();
        Ok(())
    }

    pub fn focus_next(&mut self, clock: &dyn Clock) -> Option<WindowId> {
        self.cycle_focus(1, clock)
    }
    pub fn focus_prev(&mut self, clock: &dyn Clock) -> Option<WindowId> {
        self.cycle_focus(-1, clock)
    }

    fn cycle_focus(&mut self, step: isize, clock: &dyn Clock) -> Option<WindowId> {
        let oid = self.active_output_id()?;
        let ws = self.outputs.get(&oid)?.active_workspace;
        if let Some(fid) = self.fullscreen_on(oid, ws) {
            let _ = self.set_focus(fid, clock);
            return Some(fid);
        }
        let list = self.workspace_cycle_order(oid, ws);
        if list.is_empty() {
            return None;
        }
        let pos = self
            .focused_window
            .and_then(|f| list.iter().position(|&w| w == f));
        let idx = pos.map_or(0, |i| {
            (i as isize + step).rem_euclid(list.len() as isize) as usize
        });
        let next = list[idx];
        let _ = self.set_focus(next, clock);
        Some(next)
    }

    pub fn focus_direction(&mut self, dir: Direction, clock: &dyn Clock) -> Option<WindowId> {
        let fid = self.focused_window?;
        let f = self.windows.get(&fid)?;
        if f.parked || f.target_rect.is_empty() {
            return None;
        }
        let (oid, ws, (sx, sy)) = (f.output, f.workspace, rect_center(f.target_rect));
        if let Some(fs) = self.fullscreen_on(oid, ws) {
            let _ = self.set_focus(fs, clock);
            return Some(fs);
        }
        let mut best: Option<(WindowId, u128)> = None;
        for w in self.windows.values() {
            if w.id == fid || !is_on(w, oid, ws) || w.target_rect.is_empty() {
                continue;
            }
            let (cx, cy) = rect_center(w.target_rect);
            let (dx, dy) = (cx - sx, cy - sy);
            let (ok, pri, sec) = match dir {
                Direction::Left => (dx < 0, dx.unsigned_abs(), dy.unsigned_abs()),
                Direction::Right => (dx > 0, dx.unsigned_abs(), dy.unsigned_abs()),
                Direction::Up => (dy < 0, dy.unsigned_abs(), dx.unsigned_abs()),
                Direction::Down => (dy > 0, dy.unsigned_abs(), dx.unsigned_abs()),
            };
            if ok {
                let score = u128::from(pri).pow(2) + u128::from(sec).pow(2) * 4;
                if best.is_none_or(|(_, bs)| score < bs) {
                    best = Some((w.id, score));
                }
            }
        }
        let target = best?.0;
        let _ = self.set_focus(target, clock);
        Some(target)
    }

    pub fn swap_windows(&mut self, a: WindowId, b: WindowId, clock: &dyn Clock) -> Result<()> {
        if a == b {
            return Ok(());
        }
        let (wa, wb) = (self.win(a)?, self.win(b)?);
        let tiled = matches!((wa.mode, wb.mode), (WindowMode::Tiled, WindowMode::Tiled));
        if wa.parked
            || wb.parked
            || wa.output != wb.output
            || wa.workspace != wb.workspace
            || !tiled
        {
            return Err(Error::InvalidInput);
        }
        let (oid, ws) = (wa.output, wa.workspace);
        let order = self
            .tiled_order
            .get_mut(&(oid, ws))
            .ok_or(Error::NotFound)?;
        let pa = order.iter().position(|&w| w == a).ok_or(Error::NotFound)?;
        let pb = order.iter().position(|&w| w == b).ok_or(Error::NotFound)?;
        order.swap(pa, pb);
        self.relayout_workspace(oid, ws, clock.now_monotonic_ns(), false);
        Ok(())
    }

    pub fn toggle_floating(&mut self, id: WindowId, clock: &dyn Clock) -> Result<()> {
        let w = self.win(id)?;
        if w.parked {
            return Err(Error::InvalidInput);
        }
        let (oid, ws, mode, mn, mx) = (w.output, w.workspace, w.mode, w.min_size, w.max_size);
        let (saved, old_r, wa) = (
            w.saved_floating_rect,
            w.animated_rect,
            self.out(oid)?.work_area(),
        );
        let (save, next) = match mode {
            WindowMode::Floating(r) => (r, WindowMode::Tiled),
            _ => {
                let fc = self.floating_stack.len();
                let r = saved.filter(|s| !s.is_empty()).map_or_else(
                    || default_floating_rect(wa, mn, mx, fc),
                    |s| clamp_floating_rect(s, wa, mn, mx),
                );
                (r, WindowMode::Floating(r))
            }
        };
        if let Some(w) = self.windows.get_mut(&id) {
            w.saved_floating_rect = Some(save);
        }
        self.finish_mode_change(id, (oid, ws), old_r, mode, next, None, clock)
    }

    pub fn toggle_fullscreen(&mut self, id: WindowId, clock: &dyn Clock) -> Result<()> {
        let w = self.win(id)?;
        if w.parked {
            return Err(Error::InvalidInput);
        }
        let (oid, ws, mode, prev, old_r) = (
            w.output,
            w.workspace,
            w.mode,
            w.pre_fullscreen_mode,
            w.animated_rect,
        );
        let (next, pre_fs) = match mode {
            WindowMode::Fullscreen => (prev.unwrap_or(WindowMode::Tiled), None),
            other => {
                if let WindowMode::Floating(r) = other
                    && let Some(w) = self.windows.get_mut(&id)
                {
                    w.saved_floating_rect = Some(r);
                }
                (WindowMode::Fullscreen, Some(other))
            }
        };
        self.finish_mode_change(id, (oid, ws), old_r, mode, next, pre_fs, clock)
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_mode_change(
        &mut self,
        id: WindowId,
        (oid, ws): (OutputId, WorkspaceId),
        old_r: Rect,
        old_mode: WindowMode,
        next: WindowMode,
        pre_fs: Option<WindowMode>,
        clock: &dyn Clock,
    ) -> Result<()> {
        self.detach_containers(id, oid, ws);
        self.cancel_grab_for(id);
        if let Some(w) = self.windows.get_mut(&id) {
            (w.mode, w.pre_fullscreen_mode) = (next, pre_fs);
            w.configure_dirty = w.wayland.is_some();
        }
        self.attach_container(id, oid, ws, next);
        let active = self.is_active_ws(oid, ws);
        if matches!(next, WindowMode::Fullscreen) && active {
            self.set_focus_internal(Some(id));
        }
        if self.focused_window == Some(id) && matches!(next, WindowMode::Tiled) {
            self.last_focused_tiled.insert((oid, ws), id);
        }
        if matches!(old_mode, WindowMode::Fullscreen) && active {
            self.invalidate_output(oid);
        } else {
            self.damage_logical_rect(oid, old_r);
        }
        self.relayout_workspace(oid, ws, clock.now_monotonic_ns(), false);
        self.damage_window_rect(id);
        self.refresh_pointer_focus();
        Ok(())
    }

    pub fn move_window_to_workspace(
        &mut self,
        id: WindowId,
        ws: WorkspaceId,
        clk: &dyn Clock,
    ) -> Result<()> {
        self.move_window_to(id, self.win(id)?.output, ws, clk)
    }

    pub fn move_window_to_output(
        &mut self,
        id: WindowId,
        oid: OutputId,
        clk: &dyn Clock,
    ) -> Result<()> {
        self.move_window_to(id, oid, self.out(oid)?.active_workspace, clk)
    }

    fn move_window_to(
        &mut self,
        id: WindowId,
        to_o: OutputId,
        to_w: WorkspaceId,
        clk: &dyn Clock,
    ) -> Result<()> {
        let wa = self.out(to_o)?.work_area();
        let w = self.win(id)?;
        if w.parked {
            return Err(Error::InvalidInput);
        }
        let (oo, ow, mode, old_r) = (w.output, w.workspace, w.mode, w.animated_rect);
        let (mn, mx) = (w.min_size, w.max_size);
        if oo == to_o && ow == to_w {
            return Ok(());
        }
        self.cancel_grab_for(id);
        self.detach_containers(id, oo, ow);
        let next = match mode {
            WindowMode::Floating(r) if oo != to_o => {
                let s = Rect::new(
                    wa.x.saturating_add(24),
                    wa.y.saturating_add(24),
                    r.width,
                    r.height,
                );
                WindowMode::Floating(clamp_floating_rect(s, wa, mn, mx))
            }
            other => other,
        };
        if let Some(w) = self.windows.get_mut(&id) {
            (w.output, w.workspace, w.mode) = (to_o, to_w, next);
            if let WindowMode::Floating(r) = next {
                w.saved_floating_rect = Some(r);
            }
            w.configure_dirty |= oo != to_o && w.wayland.is_some();
        }
        self.attach_container(id, to_o, to_w, next);
        if self.focused_window == Some(id) {
            if oo != to_o {
                if let Some(fs) = self.fullscreen_on(to_o, to_w)
                    && fs != id
                {
                    self.set_focus_internal(Some(fs));
                } else {
                    self.focused_output = Some(to_o);
                }
            } else if self.is_active_ws(oo, ow) {
                self.set_focus_internal(None);
                self.select_fallback_focus(oo, ow);
            }
        }
        if self.is_active_ws(oo, ow) {
            if matches!(mode, WindowMode::Fullscreen) {
                self.invalidate_output(oo);
            } else {
                self.damage_logical_rect(oo, old_r);
            }
        }
        let now = clk.now_monotonic_ns();
        self.relayout_workspace(oo, ow, now, false);
        self.relayout_workspace(to_o, to_w, now, false);
        if self.is_active_ws(to_o, to_w) {
            self.damage_window_rect(id);
        }
        self.refresh_pointer_focus();
        self.ensure_focus_invariant();
        Ok(())
    }

    pub fn switch_workspace(&mut self, ws: WorkspaceId, clk: &dyn Clock) -> Result<()> {
        let oid = self.active_output_id().ok_or(Error::NotFound)?;
        self.switch_workspace_on(oid, ws, clk)
    }

    pub fn switch_workspace_on(
        &mut self,
        oid: OutputId,
        ws: WorkspaceId,
        clk: &dyn Clock,
    ) -> Result<()> {
        let o = self.outputs.get_mut(&oid).ok_or(Error::NotFound)?;
        self.focused_output = Some(oid);
        if o.active_workspace == ws {
            return Ok(());
        }
        let (prev, lw) = (o.active_workspace, o.logical_size().0);
        o.active_workspace = ws;
        o.invalidate_all();
        if self
            .grabbed_window()
            .and_then(|g| self.windows.get(&g))
            .is_some_and(|w| w.output == oid)
        {
            self.end_interactive_grab();
        }
        let from = (lw / 4).max(1) as i32 * if ws.get() > prev.get() { 1 } else { -1 };
        let (dur, now) = (self.config.animation_duration_ns(), clk.now_monotonic_ns());
        self.last_now_ns = now;
        self.workspace_slides.insert(
            oid,
            SlideAnim::start(from, 0, now, dur, self.config.reduced_motion),
        );
        self.select_fallback_focus(oid, ws);
        self.relayout_workspace(oid, ws, now, false);
        self.refresh_pointer_focus();
        self.ensure_focus_invariant();
        Ok(())
    }

    pub fn layout_mode_for(&self, oid: OutputId, ws: WorkspaceId) -> LayoutMode {
        self.workspace_layout_overrides
            .get(&(oid, ws))
            .copied()
            .unwrap_or(self.config.layout)
    }

    pub fn set_layout(&mut self, mode: LayoutMode, clock: &dyn Clock) -> Result<()> {
        let oid = self.active_output_id().ok_or(Error::NotFound)?;
        let ws = self.outputs[&oid].active_workspace;
        self.workspace_layout_overrides.insert((oid, ws), mode);
        self.invalidate_output(oid);
        self.relayout_workspace(oid, ws, clock.now_monotonic_ns(), false);
        Ok(())
    }

    pub fn cycle_layout(&mut self, clock: &dyn Clock) -> Result<LayoutMode> {
        let oid = self.active_output_id().ok_or(Error::NotFound)?;
        let next = self
            .layout_mode_for(oid, self.outputs[&oid].active_workspace)
            .next();
        self.set_layout(next, clock)?;
        Ok(next)
    }

    pub fn adjust_master_ratio(&mut self, delta: i32, clock: &dyn Clock) {
        let (lo, hi) = (
            i32::from(MIN_MASTER_RATIO_PERMILLE),
            i32::from(MAX_MASTER_RATIO_PERMILLE),
        );
        let cur = i32::from(self.config.master_ratio_permille);
        let next = cur.saturating_add(delta).clamp(lo, hi) as u16;
        if next != self.config.master_ratio_permille {
            self.config.master_ratio_permille = next;
            self.relayout_all_outputs(clock.now_monotonic_ns());
        }
    }

    pub fn raise_floating(&mut self, id: WindowId) {
        let fl = self
            .windows
            .get(&id)
            .is_some_and(|w| !w.parked && matches!(w.mode, WindowMode::Floating(_)));
        if fl {
            self.floating_stack.retain(|&w| w != id);
            self.floating_stack.push(id);
            self.damage_window_rect(id);
            self.refresh_pointer_focus();
        }
    }

    fn update_floating(
        &mut self,
        id: WindowId,
        f: impl FnOnce(FloatMeta, Rect) -> Rect,
    ) -> Result<Rect> {
        let m = self.float_meta(id)?;
        let next = f(m, self.out(m.oid)?.work_area());
        self.apply_floating_immediate(id, m.oid, m.anim_rect, next);
        Ok(next)
    }

    pub fn move_floating_by(&mut self, id: WindowId, dx: i32, dy: i32) -> Result<Rect> {
        self.update_floating(id, |m, wa| {
            let r = Rect::new(
                m.rect.x.saturating_add(dx),
                m.rect.y.saturating_add(dy),
                m.rect.width,
                m.rect.height,
            );
            clamp_floating_rect(r, wa, m.min_s, m.max_s)
        })
    }

    pub fn resize_floating_by(
        &mut self,
        id: WindowId,
        edges: ResizeEdges,
        dx: i32,
        dy: i32,
    ) -> Result<Rect> {
        self.update_floating(id, |m, wa| {
            resize_floating_rect(m.rect, edges, dx, dy, wa, m.min_s, m.max_s)
        })
    }

    pub fn begin_interactive_move(&mut self, id: WindowId) -> Result<()> {
        self.start_grab(id, None)
    }

    pub fn begin_interactive_resize(&mut self, id: WindowId, edges: ResizeEdges) -> Result<()> {
        if edges.is_empty() {
            return Err(Error::InvalidInput);
        }
        self.start_grab(id, Some(edges))
    }

    fn start_grab(&mut self, id: WindowId, edges: Option<ResizeEdges>) -> Result<()> {
        let f = self.float_meta(id)?;
        self.raise_floating(id);
        self.implicit_pointer_grab = None;
        let sp = self.pointer_pos;
        self.active_grab = Some(match edges {
            None => InteractiveGrab::Move {
                window_id: id,
                start_pointer: sp,
                start_rect: f.rect,
            },
            Some(edges) => {
                if let Some(w) = self.windows.get_mut(&id) {
                    w.configure_dirty = w.wayland.is_some();
                }
                InteractiveGrab::Resize {
                    window_id: id,
                    edges,
                    start_pointer: sp,
                    start_rect: f.rect,
                }
            }
        });
        Ok(())
    }

    pub fn end_interactive_grab(&mut self) {
        if let Some(InteractiveGrab::Resize { window_id, .. }) = self.active_grab.take()
            && let Some(w) = self.windows.get_mut(&window_id)
        {
            w.configure_dirty = w.wayland.is_some();
        }
    }

    pub fn window_at(&self, x: i32, y: i32) -> Option<WindowId> {
        let oid = self.output_at(x, y)?;
        let ws = self.outputs.get(&oid)?.active_workspace;
        if let Some(fid) = self.fullscreen_on(oid, ws) {
            return Some(fid);
        }
        self.paint_order(oid, ws)
            .into_iter()
            .rev()
            .find(|w| w.animated_rect.contains(x, y))
            .map(|w| w.id)
    }

    pub fn handle_key(&mut self, ev: KeyEvent, clock: &dyn Clock) -> Option<CompositorAction> {
        if !ev.pressed {
            return None;
        }
        let action = match_keybinding(ev.keycode, ev.mods)?;
        let _ = self.dispatch_action(action, clock);
        Some(action)
    }

    pub fn dispatch_action(&mut self, action: CompositorAction, clock: &dyn Clock) -> Result<()> {
        use CompositorAction as A;
        let foc = self.focused_window;
        match action {
            A::FocusNext => drop(self.focus_next(clock)),
            A::FocusPrev => drop(self.focus_prev(clock)),
            A::FocusDirection(d) => drop(self.focus_direction(d, clock)),
            A::CloseFocused => {
                if let Some(f) = foc {
                    self.request_close_window(f, clock)?;
                }
            }
            A::ToggleFloat => {
                if let Some(f) = foc {
                    self.toggle_floating(f, clock)?;
                }
            }
            A::ToggleFullscreen => {
                if let Some(f) = foc {
                    self.toggle_fullscreen(f, clock)?;
                }
            }
            A::SwitchWorkspace(n) => self.switch_workspace(WorkspaceId::new(n)?, clock)?,
            A::MoveToWorkspace(n) => {
                let ws = WorkspaceId::new(n)?;
                if let Some(f) = foc {
                    self.move_window_to_workspace(f, ws, clock)?;
                }
            }
            A::CycleLayout => drop(self.cycle_layout(clock)?),
            A::AdjustMasterRatio(d) => self.adjust_master_ratio(d, clock),
            A::ToggleTheme => {
                self.config.theme = self.config.theme.toggle();
                self.invalidate_all_outputs();
            }
            A::ToggleLauncher | A::CaptureScreenshot | A::Quit => self.pending_actions.push(action),
        }
        Ok(())
    }

    pub fn drain_pending_actions(&mut self) -> Vec<CompositorAction> {
        core::mem::take(&mut self.pending_actions)
    }

    fn wl_hit(&self, wid: WindowId, x: i32, y: i32, require_content: bool) -> (WlSurf, i32, i32) {
        let Some(w) = self.windows.get(&wid).filter(|w| !w.parked) else {
            return (None, 0, 0);
        };
        let c = content_rect_for_window(w, &self.config);
        if require_content && !c.contains(x, y) {
            return (None, 0, 0);
        }
        (
            w.wayland.map(|b| (b.client_id, b.surface_id)),
            x.saturating_sub(c.x),
            y.saturating_sub(c.y),
        )
    }

    fn is_window_visible(&self, wid: WindowId) -> bool {
        let Some(w) = self.windows.get(&wid).filter(|w| !w.parked) else {
            return false;
        };
        if !self.is_active_ws(w.output, w.workspace) || w.animated_rect.is_empty() {
            return false;
        }
        matches!(w.mode, WindowMode::Fullscreen)
            || self.fullscreen_on(w.output, w.workspace).is_none()
    }

    fn active_implicit_grab(&self) -> Option<WindowId> {
        self.implicit_pointer_grab
            .filter(|&g| self.is_window_visible(g))
    }

    fn q_btn(
        &mut self,
        w: WindowId,
        (x, y): (i32, i32),
        req_c: bool,
        btn: PointerButton,
        pressed: bool,
        ms: u32,
    ) -> bool {
        let (t, sx, sy) = self.wl_hit(w, x, y, req_c);
        if t.is_some() || !req_c {
            self.queued_pointer
                .push(QueuedPointer::Button(t, sx, sy, btn, pressed, ms));
        }
        t.is_some()
    }

    pub fn handle_pointer(&mut self, ev: PointerEvent, clock: &dyn Clock) -> Option<WindowId> {
        match ev {
            PointerEvent::Motion { x, y, timestamp_ns } => {
                self.pointer_pos = (x, y);
                if let Some(wid) = self.update_active_grab(x, y) {
                    return Some(wid);
                }
                let ms = (timestamp_ns / 1_000_000) as u32;
                if let Some(g) = self.active_implicit_grab() {
                    self.pointer_focus = Some(g);
                    let (t, sx, sy) = self.wl_hit(g, x, y, false);
                    self.queued_pointer
                        .push(QueuedPointer::Motion(t, sx, sy, ms));
                    return Some(g);
                }
                self.implicit_pointer_grab = None;
                let hit = self.window_at(x, y);
                self.pointer_focus = hit;
                let (t, sx, sy) = hit.map_or((None, 0, 0), |id| self.wl_hit(id, x, y, true));
                self.queued_pointer
                    .push(QueuedPointer::Motion(t, sx, sy, ms));
                if self.config.focus_follows_mouse
                    && let Some(w) = hit
                    && self.focused_window != Some(w)
                {
                    let _ = self.set_focus(w, clock);
                }
                hit
            }
            PointerEvent::Button {
                button: btn,
                pressed,
                x,
                y,
                mods,
                timestamp_ns,
            } => {
                self.pointer_pos = (x, y);
                let ms = (timestamp_ns / 1_000_000) as u32;
                if !pressed {
                    self.pressed_pointer_buttons &= !btn.bit();
                    if self.active_grab.is_some() {
                        self.end_interactive_grab();
                    } else if let Some(g) = self.implicit_pointer_grab {
                        self.q_btn(g, (x, y), false, btn, false, ms);
                    }
                    if self.pressed_pointer_buttons == 0 {
                        self.implicit_pointer_grab = None;
                        self.refresh_pointer_focus();
                    }
                    return self.pointer_focus;
                }
                let had = self.pressed_pointer_buttons != 0;
                self.pressed_pointer_buttons |= btn.bit();
                if had && let Some(g) = self.active_implicit_grab() {
                    self.q_btn(g, (x, y), false, btn, true, ms);
                    return Some(g);
                }
                if let Some(oid) = self.output_at(x, y) {
                    self.focused_output = Some(oid);
                }
                let hit = self.window_at(x, y);
                self.pointer_focus = hit;
                if let Some(wid) = hit {
                    let _ = self.set_focus(wid, clock);
                    if let Some(WindowMode::Floating(r)) = self.windows.get(&wid).map(|w| w.mode) {
                        let tb = i32::from(self.config.titlebar_height + self.config.border_width);
                        let mv = btn == PointerButton::Left
                            && (mods.super_key || y < r.y.saturating_add(tb));
                        let rs = btn == PointerButton::Right && mods.super_key;
                        if (mv && self.begin_interactive_move(wid).is_ok())
                            || (rs
                                && self
                                    .begin_interactive_resize(wid, quadrant_edges(r, x, y))
                                    .is_ok())
                        {
                            return Some(wid);
                        }
                    }
                    if self.q_btn(wid, (x, y), true, btn, true, ms) {
                        self.implicit_pointer_grab = Some(wid);
                    }
                }
                hit
            }
            PointerEvent::Axis {
                vertical: v,
                horizontal: h,
                timestamp_ns,
            } => {
                let (ms, (px, py), g) = (
                    (timestamp_ns / 1_000_000) as u32,
                    self.pointer_pos,
                    self.active_implicit_grab(),
                );
                if let Some(id) = g.or(self.pointer_focus) {
                    let (t, sx, sy) = self.wl_hit(id, px, py, g.is_none());
                    if t.is_some() {
                        self.queued_pointer
                            .push(QueuedPointer::Axis(t, sx, sy, v, h, ms));
                    }
                }
                self.pointer_focus
            }
        }
    }

    pub fn tick(&mut self, clock: &dyn Clock) -> bool {
        let now = clock.now_monotonic_ns();
        self.last_now_ns = now;
        let (mut changed, mut active, mut dmg) = (false, false, Vec::new());
        for w in self.windows.values_mut().filter(|w| !w.parked) {
            let prev = w.animated_rect;
            if w.tick_animations(now) {
                changed = true;
                let act = self
                    .outputs
                    .get(&w.output)
                    .is_some_and(|o| o.active_workspace == w.workspace);
                if act {
                    dmg.extend_from_slice(&[(w.output, prev), (w.output, w.animated_rect)]);
                }
            }
            active |= w.is_animating();
        }
        for (oid, r) in dmg {
            self.damage_logical_rect(oid, r);
        }
        for (&oid, s) in &mut self.workspace_slides {
            if s.tick(now) {
                changed = true;
                if let Some(o) = self.outputs.get_mut(&oid) {
                    o.invalidate_all();
                }
            }
            active |= s.is_active();
        }
        if changed {
            self.refresh_pointer_focus();
        }
        changed || active
    }

    pub fn has_active_animations(&self) -> bool {
        self.windows.values().any(|w| !w.parked && w.is_animating())
            || self.workspace_slides.values().any(SlideAnim::is_active)
    }

    pub fn set_config(&mut self, config: CompositorConfig, clock: &dyn Clock) -> bool {
        self.apply_new_config(config, clock)
    }

    pub fn set_titlebar_height(&mut self, height: u16, clock: &dyn Clock) -> bool {
        let next = CompositorConfig {
            titlebar_height: height.min(64),
            ..self.config
        };
        self.apply_new_config(next, clock)
    }

    pub fn apply_state_store(&mut self, store: &StateStore, clock: &dyn Clock) -> bool {
        self.has_config_scale |= store.get("compositor.scale_120").is_some();
        self.apply_new_config(CompositorConfig::from_state_store(store), clock)
    }

    pub fn apply_state_changes(&mut self, changes: &[StateChange], clock: &dyn Clock) -> bool {
        let (mut next, mut changed) = (self.config, false);
        for ch in changes {
            if ch.key.as_str() == "compositor.scale_120" {
                self.has_config_scale = ch.value.is_some();
            }
            changed |= next.apply_change(ch);
        }
        changed && self.apply_new_config(next, clock)
    }

    fn apply_new_config(&mut self, next: CompositorConfig, clock: &dyn Clock) -> bool {
        if next == self.config {
            return false;
        }
        let prev = self.config;
        self.config = next;
        if next.scale_120 != prev.scale_120 {
            self.has_config_scale = true;
            for o in self.outputs.values_mut() {
                let _ = o.set_scale_120(next.scale_120);
            }
        }
        if next.layout != prev.layout {
            self.workspace_layout_overrides.clear();
        }
        if next.titlebar_height != prev.titlebar_height || next.border_width != prev.border_width {
            for w in self.windows.values_mut().filter(|w| w.wayland.is_some()) {
                w.configure_dirty = true;
            }
        }
        let now = clock.now_monotonic_ns();
        self.last_now_ns = now;
        self.relayout_all_outputs(now);
        self.invalidate_all_outputs();
        true
    }

    pub fn sync_wayland(
        &mut self,
        wl: &mut WaylandServer,
        clk: &dyn Clock,
    ) -> Result<WaylandSyncReport> {
        let (mut rep, now_ns) = (WaylandSyncReport::default(), clk.now_monotonic_ns());
        self.last_now_ns = now_ns;
        self.flush_pointer_to_wayland(wl);
        let events = wl.drain_events();
        rep.events_processed = events.len();
        for ev in events {
            self.handle_wl_event(wl, ev, clk, now_ns, &mut rep);
        }
        for (cid, tid) in core::mem::take(&mut self.pending_close_requests) {
            let _ = wl.send_toplevel_close(cid, tid);
        }
        self.pending_frame_callbacks
            .retain(|&(c, s)| wl.surface(c, s).is_some());
        self.sync_wl_outputs_and_focus(wl, &mut rep);
        self.sync_wl_pointer_focus(wl);
        Ok(rep)
    }

    pub fn flush_rendered_frame_callbacks(
        &mut self,
        wl: &mut WaylandServer,
        clk: &dyn Clock,
    ) -> usize {
        self.pending_frame_callbacks
            .retain(|&(c, s)| wl.surface(c, s).is_some());
        let (ms, mut fired) = ((clk.now_monotonic_ns() / 1_000_000) as u32, 0usize);
        for key in core::mem::take(&mut self.rendered_frame_surfaces) {
            if self.pending_frame_callbacks.remove(&key)
                && let Ok(n) = wl.send_frame_done(key.0, key.1, ms)
            {
                fired += n;
            }
        }
        fired
    }

    pub fn request_pending_clipboard_transfer(
        &mut self,
        wl: &mut WaylandServer,
        fd: WireFd,
    ) -> Result<Option<(u64, String)>> {
        let Some(p) = self.clipboard.pending_selection().cloned() else {
            return Ok(None);
        };
        let generation = wl.request_clipboard_transfer(&p.mime_type, fd)?;
        Ok(Some((generation, p.mime_type)))
    }

    pub fn complete_clipboard_transfer(
        &mut self,
        gen_id: u64,
        mime: impl Into<String>,
        data: Vec<u8>,
        clk: &dyn Clock,
    ) -> Result<ClipboardEntryId> {
        self.clipboard
            .attach_wayland_payload(gen_id, mime, data, clk.now_monotonic_ns())
    }

    fn sync_wl_min_max(
        &mut self,
        wl: &WaylandServer,
        wid: WindowId,
        c: ClientId,
        t: u32,
        clk: &dyn Clock,
    ) {
        let Some(tl) = wl.toplevel(c, t) else { return };
        let mn = (tl.min_size.0.max(0) as u32, tl.min_size.1.max(0) as u32);
        let mx = (tl.max_size.0.max(0) as u32, tl.max_size.1.max(0) as u32);
        if self
            .windows
            .get(&wid)
            .is_some_and(|w| w.min_size != mn || w.max_size != mx)
        {
            let _ = self.set_window_min_max_size(wid, mn, mx, clk);
        }
    }

    fn try_client_drag(
        &mut self,
        c: ClientId,
        t: u32,
        ser: u32,
        edges: Option<u32>,
        clk: &dyn Clock,
    ) {
        let Some(&wid) = self.wayland_toplevels.get(&(c, t)) else {
            return;
        };
        let Some(w) = self.windows.get(&wid) else {
            return;
        };
        let vis = !w.parked && self.is_active_ws(w.output, w.workspace);
        let ok = vis && self.pressed_pointer_buttons != 0 && self.pointer_focus == Some(wid);
        if !ok || self.last_pointer_button_serial != Some((c, ser)) {
            return;
        }
        if matches!(w.mode, WindowMode::Tiled) {
            let _ = self.toggle_floating(wid, clk);
        }
        let _ = match edges {
            Some(e) => self.begin_interactive_resize(wid, ResizeEdges(e)),
            None => self.begin_interactive_move(wid),
        };
    }

    fn handle_wl_event(
        &mut self,
        wl: &mut WaylandServer,
        ev: ServerEvent,
        clk: &dyn Clock,
        now: u64,
        rep: &mut WaylandSyncReport,
    ) {
        use ServerEvent as E;
        match ev {
            E::ToplevelMapped {
                client_id: c,
                surface_id: s,
                toplevel_id: t,
                title,
                app_id,
            } if !self.wayland_toplevels.contains_key(&(c, t)) => {
                let wb = WaylandBinding {
                    client_id: c,
                    surface_id: s,
                    toplevel_id: t,
                };
                if let Ok(wid) = self.open_window(title, app_id, WindowMode::Tiled, Some(wb), clk) {
                    self.sync_wl_min_max(wl, wid, c, t, clk);
                    rep.textures_uploaded += usize::from(self.upload_wl_texture(wl, wid, c, s));
                    rep.windows_mapped += 1;
                }
            }
            E::ToplevelMetadataChanged {
                client_id: c,
                toplevel_id: t,
                title,
                app_id,
            } => {
                if let Some(&wid) = self.wayland_toplevels.get(&(c, t)) {
                    if let Some(w) = self.windows.get_mut(&wid) {
                        (w.title, w.app_id) = (title, app_id);
                    }
                    self.sync_wl_min_max(wl, wid, c, t, clk);
                    self.damage_window_rect(wid);
                }
            }
            E::ToplevelStateRequested {
                client_id: c,
                toplevel_id: t,
                fullscreen: fs,
                ..
            } => {
                if let Some(&wid) = self.wayland_toplevels.get(&(c, t))
                    && self
                        .windows
                        .get(&wid)
                        .is_some_and(|w| matches!(w.mode, WindowMode::Fullscreen) != fs)
                {
                    let _ = self.toggle_fullscreen(wid, clk);
                }
            }
            E::ToplevelMoveRequested {
                client_id: c,
                toplevel_id: t,
                serial,
            } => self.try_client_drag(c, t, serial, None, clk),
            E::ToplevelResizeRequested {
                client_id: c,
                toplevel_id: t,
                serial,
                edges,
            } => self.try_client_drag(c, t, serial, Some(edges), clk),
            E::ToplevelClosed {
                client_id: c,
                toplevel_id: t,
            } => {
                if let Some(&wid) = self.wayland_toplevels.get(&(c, t)) {
                    rep.windows_closed += usize::from(self.close_window(wid, clk).is_ok());
                }
            }
            E::ClientDisconnected { client_id: c } => {
                self.pending_frame_callbacks.retain(|&(cid, _)| cid != c);
                self.rendered_frame_surfaces.retain(|&(cid, _)| cid != c);
                let mut ids = Vec::new();
                for w in self.windows.values() {
                    if w.wayland.is_some_and(|b| b.client_id == c) {
                        ids.push(w.id);
                    }
                }
                for wid in ids {
                    rep.windows_closed += usize::from(self.close_window(wid, clk).is_ok());
                }
            }
            E::SurfaceCommitted {
                client_id: c,
                surface_id: s,
                buffer_id,
                ..
            } => {
                if let Some(&wid) = self.wayland_surfaces.get(&(c, s)) {
                    if let Some(b) = self.windows.get(&wid).and_then(|w| w.wayland) {
                        self.sync_wl_min_max(wl, wid, c, b.toplevel_id, clk);
                    }
                    if buffer_id.is_none() && wl.surface(c, s).is_some_and(|sf| !sf.mapped) {
                        rep.windows_closed += usize::from(self.close_window(wid, clk).is_ok());
                    } else {
                        rep.textures_uploaded += usize::from(self.upload_wl_texture(wl, wid, c, s));
                    }
                }
            }
            E::ClipboardSelectionChanged { .. } => {
                if let Some(sel) = wl.clipboard_selection() {
                    rep.clipboard_updates +=
                        usize::from(self.clipboard.record_wayland_selection(sel, now).is_some());
                }
            }
            E::FrameCallbacksReady {
                client_id: c,
                surface_id: s,
                ..
            } => {
                self.pending_frame_callbacks.insert((c, s));
            }
            _ => {}
        }
    }

    fn apply_wl_ptr_target(wl: &mut WaylandServer, target: WlSurf, sx: i32, sy: i32) {
        match target {
            Some((c, s)) if wl.seat_focus().pointer_focus != Some((c, s)) => {
                let _ = wl.set_pointer_focus(c, s, WlFixed::from_i32(sx), WlFixed::from_i32(sy));
            }
            None if wl.seat_focus().pointer_focus.is_some() => wl.clear_pointer_focus(),
            _ => {}
        }
    }

    fn flush_pointer_to_wayland(&mut self, wl: &mut WaylandServer) {
        let fx = WlFixed::from_i32;
        for ev in core::mem::take(&mut self.queued_pointer) {
            match ev {
                QueuedPointer::Motion(t, sx, sy, ms) => {
                    Self::apply_wl_ptr_target(wl, t, sx, sy);
                    if t.is_some() {
                        let _ = wl.send_pointer_motion(ms, fx(sx), fx(sy));
                    }
                }
                QueuedPointer::Button(t, sx, sy, btn, pressed, ms) => {
                    Self::apply_wl_ptr_target(wl, t, sx, sy);
                    if let Some((cid, _)) = t {
                        let st = if pressed {
                            ButtonState::Pressed
                        } else {
                            ButtonState::Released
                        };
                        if let Ok(ser) = wl.send_pointer_button(ms, btn.evdev_code(), st)
                            && pressed
                        {
                            self.last_pointer_button_serial = Some((cid, ser));
                        }
                    }
                }
                QueuedPointer::Axis(t, sx, sy, v, h, ms) => {
                    Self::apply_wl_ptr_target(wl, t, sx, sy);
                    if t.is_some() {
                        if v != 0 {
                            let _ = wl.send_pointer_axis(ms, PointerAxis::Vertical, fx(v));
                        }
                        if h != 0 {
                            let _ = wl.send_pointer_axis(ms, PointerAxis::Horizontal, fx(h));
                        }
                    }
                }
            }
        }
    }

    fn sync_wl_pointer_focus(&self, wl: &mut WaylandServer) {
        if self.active_grab.is_some() {
            return Self::apply_wl_ptr_target(wl, None, 0, 0);
        }
        let (px, py) = self.pointer_pos;
        let (t, sx, sy) = match self.active_implicit_grab() {
            Some(g) => self.wl_hit(g, px, py, false),
            None => self
                .pointer_focus
                .map_or((None, 0, 0), |id| self.wl_hit(id, px, py, true)),
        };
        Self::apply_wl_ptr_target(wl, t, sx, sy);
    }

    fn sync_wl_outputs_and_focus(&mut self, wl: &mut WaylandServer, rep: &mut WaylandSyncReport) {
        let wids: Vec<_> = self.windows.keys().copied().collect();
        for wid in wids {
            let Some(win) = self.windows.get(&wid).filter(|w| !w.parked) else {
                continue;
            };
            let Some(b) = win.wayland else { continue };
            let (c, s, tl) = (b.client_id, b.surface_id, b.toplevel_id);
            let sc = self
                .outputs
                .get(&win.output)
                .map_or(self.config.scale_120, |o| o.scale_120);
            let (ns, nc, mode, tgt) = (
                win.last_sent_scale_120 != sc,
                win.configure_dirty,
                win.mode,
                win.target_rect,
            );
            if ns && wl.set_surface_fractional_scale(c, s, sc).is_ok() {
                self.windows.get_mut(&wid).unwrap().last_sent_scale_120 = sc;
                rep.scales_sent += 1;
            }
            if nc && !tgt.is_empty() {
                let cr = content_rect_for_rect(tgt, mode, &self.config);
                let (tw, th) = (cr.width.max(1) as i32, cr.height.max(1) as i32);
                let rs = matches!(self.active_grab, Some(InteractiveGrab::Resize { window_id: w, .. }) if w == wid);
                let st = xdg_states(self.focused_window == Some(wid), rs, mode);
                if wl.send_toplevel_configure(c, tl, tw, th, &st).is_ok() {
                    self.windows.get_mut(&wid).unwrap().configure_dirty = false;
                    rep.configures_sent += 1;
                }
            }
        }
        let kb = self
            .focused_window
            .and_then(|f| self.windows.get(&f))
            .filter(|w| !w.parked)
            .and_then(|w| w.wayland.map(|b| (b.client_id, b.surface_id)));
        if wl.seat_focus().keyboard_focus != kb {
            match kb {
                Some((c, s)) => drop(wl.set_keyboard_focus(c, s)),
                None => wl.clear_keyboard_focus(),
            }
        }
    }

    fn upload_wl_texture(
        &mut self,
        wl: &WaylandServer,
        wid: WindowId,
        c: ClientId,
        s: u32,
    ) -> bool {
        let Some(seq) = wl.surface(c, s).map(|sf| sf.committed.commit_seq) else {
            return false;
        };
        let Some(cur) = self.windows.get(&wid) else {
            return false;
        };
        if seq > 0 && cur.last_uploaded_commit_seq == seq {
            return false;
        }
        let Ok((w, h, px)) = wl.read_committed_surface_argb8888(c, s) else {
            return false;
        };
        let Some(stride) = w.checked_mul(4) else {
            return false;
        };
        let tid = cur.texture_id.unwrap_or_else(|| {
            self.next_texture_id += 1;
            TextureId(self.next_texture_id)
        });
        if self
            .textures
            .insert(tid, w, h, stride, PixelFormat::Argb8888, px)
            .is_err()
        {
            return false;
        }
        let win = self.windows.get_mut(&wid).unwrap();
        (win.texture_id, win.last_uploaded_commit_seq) = (Some(tid), seq);
        self.damage_window_rect(wid);
        true
    }

    pub fn build_draw_list(
        &self,
        oid: OutputId,
        pal: &ChromePalette,
    ) -> Result<kest_gfx::DrawList> {
        let o = self.out(oid)?;
        let ord = self.paint_order(oid, o.active_workspace);
        let sl = self
            .workspace_slides
            .get(&oid)
            .map_or(0, SlideAnim::current);
        build_output_draw_list(
            o,
            &ord,
            self.focused_window,
            sl,
            &self.config,
            pal,
            &self.textures,
        )
    }

    pub fn render_output(
        &mut self,
        oid: OutputId,
        fb: &mut Framebuffer,
        pal: &ChromePalette,
    ) -> Result<Vec<Rect>> {
        let list = self.build_draw_list(oid, pal)?;
        let vis = self.visible_wl_surfaces(oid, self.out(oid)?.active_workspace);
        let out = self.outputs.get_mut(&oid).ok_or(Error::NotFound)?;
        let dirty = render_output_frame(out, fb, &list, &self.textures)?;
        self.rendered_frame_surfaces.extend(vis);
        Ok(dirty)
    }

    fn visible_wl_surfaces(&self, oid: OutputId, ws: WorkspaceId) -> Vec<(ClientId, u32)> {
        if let Some(fid) = self.fullscreen_on(oid, ws) {
            return self
                .windows
                .get(&fid)
                .and_then(|w| w.wayland)
                .map(|b| vec![(b.client_id, b.surface_id)])
                .unwrap_or_default();
        }
        self.paint_order(oid, ws)
            .into_iter()
            .filter(|w| !w.animated_rect.is_empty())
            .filter_map(|w| w.wayland.map(|b| (b.client_id, b.surface_id)))
            .collect()
    }

    pub fn capture_screenshot(
        &self,
        oid: OutputId,
        fb: &Framebuffer,
        reg: ScreenshotRegion,
    ) -> Result<CapturedImage> {
        let rect = match reg {
            ScreenshotRegion::Full => fb.bounds(),
            ScreenshotRegion::Output(id) if id == oid => fb.bounds(),
            ScreenshotRegion::Output(_) => return Err(Error::InvalidInput),
            ScreenshotRegion::Rect(r) => r,
            ScreenshotRegion::Window(wid) => {
                let (win, out) = (self.win(wid)?, self.out(oid)?);
                let ws = out.active_workspace;
                let fs = self.fullscreen_on(oid, ws);
                let occluded =
                    !matches!(win.mode, WindowMode::Fullscreen) && fs.is_some_and(|f| f != wid);
                if !is_on(win, oid, ws) || win.animated_rect.is_empty() || occluded {
                    return Err(Error::InvalidInput);
                }
                if matches!(win.mode, WindowMode::Fullscreen) {
                    out.physical_bounds()
                } else {
                    out.logical_to_physical(win.animated_rect)
                }
            }
        };
        capture_framebuffer_region(fb, rect)
    }

    pub fn capture_screenshot_png(
        &self,
        oid: OutputId,
        fb: &Framebuffer,
        reg: ScreenshotRegion,
    ) -> Result<Vec<u8>> {
        self.capture_screenshot(oid, fb, reg)?.to_png()
    }

    pub fn tiled_windows_on(&self, oid: OutputId, ws: WorkspaceId) -> Vec<&WindowState> {
        let Some(order) = self.tiled_order.get(&(oid, ws)) else {
            return Vec::new();
        };
        order
            .iter()
            .filter_map(|id| self.windows.get(id))
            .filter(|w| !w.parked && matches!(w.mode, WindowMode::Tiled))
            .collect()
    }

    // --- Internal helpers ---

    fn out(&self, oid: OutputId) -> Result<&OutputState> {
        self.outputs.get(&oid).ok_or(Error::NotFound)
    }
    fn out_mut(&mut self, oid: OutputId) -> Result<&mut OutputState> {
        self.outputs.get_mut(&oid).ok_or(Error::NotFound)
    }
    fn win(&self, id: WindowId) -> Result<&WindowState> {
        self.windows.get(&id).ok_or(Error::NotFound)
    }
    fn win_mut(&mut self, id: WindowId) -> Result<&mut WindowState> {
        self.windows.get_mut(&id).ok_or(Error::NotFound)
    }
    fn clear_ptr_refs(&mut self, id: WindowId) {
        self.cancel_grab_for(id);
        if self.implicit_pointer_grab == Some(id) {
            self.implicit_pointer_grab = None;
        }
        if self.pointer_focus == Some(id) {
            self.pointer_focus = None;
        }
    }

    fn register_wl(&mut self, id: WindowId, wayland: Option<WaylandBinding>) {
        if let Some(b) = wayland {
            self.wayland_toplevels
                .insert((b.client_id, b.toplevel_id), id);
            self.wayland_surfaces
                .insert((b.client_id, b.surface_id), id);
        }
    }

    fn is_active_ws(&self, oid: OutputId, ws: WorkspaceId) -> bool {
        self.outputs
            .get(&oid)
            .is_some_and(|o| o.active_workspace == ws)
    }

    fn fullscreen_on(&self, oid: OutputId, ws: WorkspaceId) -> Option<WindowId> {
        self.windows
            .values()
            .find(|w| is_on(w, oid, ws) && matches!(w.mode, WindowMode::Fullscreen))
            .map(|w| w.id)
    }

    fn grabbed_window(&self) -> Option<WindowId> {
        match self.active_grab? {
            InteractiveGrab::Move { window_id, .. } | InteractiveGrab::Resize { window_id, .. } => {
                Some(window_id)
            }
        }
    }

    fn cancel_grab_for(&mut self, id: WindowId) {
        if self.grabbed_window() == Some(id) {
            self.end_interactive_grab();
        }
    }

    fn refresh_pointer_focus(&mut self) {
        if let Some(g) = self.implicit_pointer_grab
            && !self.is_window_visible(g)
        {
            self.implicit_pointer_grab = None;
        }
        if self.implicit_pointer_grab.is_none() {
            self.pointer_focus = self.window_at(self.pointer_pos.0, self.pointer_pos.1);
        }
    }

    fn float_meta(&self, id: WindowId) -> Result<FloatMeta> {
        let w = self.windows.get(&id).ok_or(Error::NotFound)?;
        if w.parked {
            return Err(Error::InvalidInput);
        }
        match w.mode {
            WindowMode::Floating(rect) => Ok(FloatMeta {
                oid: w.output,
                rect,
                anim_rect: w.animated_rect,
                min_s: w.min_size,
                max_s: w.max_size,
            }),
            _ => Err(Error::InvalidInput),
        }
    }

    fn update_active_grab(&mut self, x: i32, y: i32) -> Option<WindowId> {
        let grab = self.active_grab?;
        let wid = self.grabbed_window()?;
        let w = self.windows.get(&wid)?;
        if w.parked
            || !matches!(w.mode, WindowMode::Floating(_))
            || !self.is_active_ws(w.output, w.workspace)
        {
            self.active_grab = None;
            return None;
        }
        let (oid, prev, mn, mx) = (w.output, w.animated_rect, w.min_size, w.max_size);
        let wa = self.outputs.get(&oid)?.work_area();
        let next = match grab {
            InteractiveGrab::Move {
                start_pointer: sp,
                start_rect: sr,
                ..
            } => {
                let raw = Rect::new(
                    sr.x.saturating_add(x.saturating_sub(sp.0)),
                    sr.y.saturating_add(y.saturating_sub(sp.1)),
                    sr.width,
                    sr.height,
                );
                clamp_floating_rect(raw, wa, mn, mx)
            }
            InteractiveGrab::Resize {
                edges,
                start_pointer: sp,
                start_rect: sr,
                ..
            } => resize_floating_rect(
                sr,
                edges,
                x.saturating_sub(sp.0),
                y.saturating_sub(sp.1),
                wa,
                mn,
                mx,
            ),
        };
        self.apply_floating_immediate(wid, oid, prev, next);
        Some(wid)
    }

    fn attach_container(&mut self, id: WindowId, oid: OutputId, ws: WorkspaceId, mode: WindowMode) {
        match mode {
            WindowMode::Tiled => {
                let list = self.tiled_order.entry((oid, ws)).or_default();
                if !list.contains(&id) {
                    list.push(id);
                }
            }
            WindowMode::Floating(_) => {
                self.floating_stack.retain(|&w| w != id);
                self.floating_stack.push(id);
            }
            WindowMode::Fullscreen => self.demote_fullscreen(oid, ws, id),
        }
    }

    fn detach_containers(&mut self, id: WindowId, oid: OutputId, ws: WorkspaceId) {
        if let Some(list) = self.tiled_order.get_mut(&(oid, ws)) {
            list.retain(|&w| w != id);
        }
        self.floating_stack.retain(|&w| w != id);
    }

    fn active_output_id(&self) -> Option<OutputId> {
        // R6: `focused_output` is the primary source of truth.
        if let Some(fo) = self.focused_output
            && self.outputs.contains_key(&fo)
        {
            return Some(fo);
        }
        if let Some(fid) = self.focused_window
            && let Some(w) = self.windows.get(&fid)
            && !w.parked
            && self.outputs.contains_key(&w.output)
        {
            return Some(w.output);
        }
        self.output_at(self.pointer_pos.0, self.pointer_pos.1)
            .or(self.primary_output)
            .or_else(|| self.outputs.keys().next().copied())
    }

    fn set_focus_internal(&mut self, next: Option<WindowId>) {
        let prev = self.focused_window;
        if prev == next {
            if let Some(nid) = next
                && let Some(w) = self.windows.get(&nid)
                && !w.parked
            {
                self.focused_output = Some(w.output);
            }
            return;
        }
        self.focused_window = next;
        if let Some(nid) = next
            && let Some(w) = self.windows.get(&nid)
            && !w.parked
        {
            self.focused_output = Some(w.output);
            if matches!(w.mode, WindowMode::Tiled) {
                self.last_focused_tiled.insert((w.output, w.workspace), nid);
            }
        }
        for id in [prev, next].into_iter().flatten() {
            if let Some(w) = self.windows.get_mut(&id) {
                w.configure_dirty = w.wayland.is_some();
            }
            self.damage_window_rect(id);
        }
    }

    fn demote_fullscreen(&mut self, oid: OutputId, ws: WorkspaceId, except: WindowId) {
        let mut list = Vec::new();
        for w in self.windows.values() {
            if w.id != except && is_on(w, oid, ws) && matches!(w.mode, WindowMode::Fullscreen) {
                list.push((w.id, w.pre_fullscreen_mode.unwrap_or(WindowMode::Tiled)));
            }
        }
        if !list.is_empty() && self.is_active_ws(oid, ws) {
            self.invalidate_output(oid);
        }
        for (wid, restore) in list {
            self.cancel_grab_for(wid);
            if let Some(w) = self.windows.get_mut(&wid) {
                (w.mode, w.pre_fullscreen_mode) = (restore, None);
                w.configure_dirty = w.wayland.is_some();
            }
            self.attach_container(wid, oid, ws, restore);
            self.damage_window_rect(wid);
        }
    }

    fn floating_on(&self, oid: OutputId, ws: WorkspaceId) -> Vec<&WindowState> {
        let mut out = Vec::new();
        for id in &self.floating_stack {
            if let Some(w) = self.windows.get(id)
                && is_on(w, oid, ws)
                && matches!(w.mode, WindowMode::Floating(_))
            {
                out.push(w);
            }
        }
        out
    }

    fn select_fallback_focus(&mut self, oid: OutputId, ws: WorkspaceId) {
        let fs = self.fullscreen_on(oid, ws);
        let fl = self.floating_on(oid, ws).last().map(|w| w.id);
        let last = self
            .last_focused_tiled
            .get(&(oid, ws))
            .copied()
            .filter(|id| {
                self.windows
                    .get(id)
                    .is_some_and(|w| is_on(w, oid, ws) && matches!(w.mode, WindowMode::Tiled))
            });
        let tl = last.or_else(|| self.tiled_windows_on(oid, ws).first().map(|w| w.id));
        self.set_focus_internal(fs.or(fl).or(tl));
    }

    fn ensure_focus_invariant(&mut self) {
        if let Some(fid) = self.focused_window {
            match self
                .windows
                .get(&fid)
                .filter(|w| !w.parked && self.is_active_ws(w.output, w.workspace))
            {
                Some(w) => {
                    if let Some(fs) = self.fullscreen_on(w.output, w.workspace)
                        && fs != fid
                    {
                        self.set_focus_internal(Some(fs));
                    }
                }
                None => self.set_focus_internal(None),
            }
        }
    }

    fn workspace_cycle_order(&self, oid: OutputId, ws: WorkspaceId) -> Vec<WindowId> {
        let mut out: Vec<_> = self
            .tiled_windows_on(oid, ws)
            .iter()
            .map(|w| w.id)
            .collect();
        out.extend(self.floating_on(oid, ws).iter().map(|w| w.id));
        if let Some(fid) = self.fullscreen_on(oid, ws)
            && !out.contains(&fid)
        {
            out.push(fid);
        }
        out
    }

    fn paint_order(&self, oid: OutputId, ws: WorkspaceId) -> Vec<&WindowState> {
        let (mut out, mut foc) = (Vec::new(), None);
        for w in self.tiled_windows_on(oid, ws) {
            if self.focused_window == Some(w.id) {
                foc = Some(w);
            } else {
                out.push(w);
            }
        }
        out.extend(foc);
        out.extend(self.floating_on(oid, ws));
        out.extend(
            self.fullscreen_on(oid, ws)
                .and_then(|f| self.windows.get(&f)),
        );
        out
    }

    fn apply_floating_immediate(
        &mut self,
        id: WindowId,
        oid: OutputId,
        old_anim: Rect,
        next: Rect,
    ) {
        if let Some(w) = self.windows.get_mut(&id) {
            (w.mode, w.saved_floating_rect) = (WindowMode::Floating(next), Some(next));
            (w.target_rect, w.animated_rect) = (next, next);
            w.rect_anim.snap_to(next);
            w.configure_dirty = w.wayland.is_some();
        }
        self.damage_logical_rect(oid, old_anim);
        self.damage_logical_rect(oid, next);
        self.refresh_pointer_focus();
    }

    fn relayout_all_outputs(&mut self, now_ns: u64) {
        for oid in self.outputs.keys().copied().collect::<Vec<_>>() {
            self.relayout_output(oid, now_ns);
        }
    }

    fn relayout_output(&mut self, oid: OutputId, now_ns: u64) {
        let mut wss: Vec<_> = self
            .windows
            .values()
            .filter(|w| !w.parked && w.output == oid)
            .map(|w| w.workspace)
            .collect();
        wss.extend(self.outputs.get(&oid).map(|o| o.active_workspace));
        wss.sort_unstable();
        wss.dedup();
        for ws in wss {
            self.relayout_workspace(oid, ws, now_ns, false);
        }
    }

    fn relayout_workspace(&mut self, oid: OutputId, ws: WorkspaceId, now: u64, snap_new: bool) {
        let Some(out) = self.outputs.get(&oid) else {
            return;
        };
        let (wa, full, active) = (
            out.work_area(),
            out.logical_bounds(),
            out.active_workspace == ws,
        );
        let (mode, params) = (self.layout_mode_for(oid, ws), self.config.layout_params());
        let (dur, red) = (
            self.config.animation_duration_ns(),
            self.config.reduced_motion,
        );
        let entries: Vec<_> = self
            .tiled_windows_on(oid, ws)
            .into_iter()
            .map(|w| TiledEntry {
                id: w.id,
                min_size: w.min_size,
                max_size: w.max_size,
            })
            .collect();
        let has = |id: WindowId| entries.iter().any(|e| e.id == id);
        let m_foc = self.focused_window.filter(|&f| has(f)).or_else(|| {
            self.last_focused_tiled
                .get(&(oid, ws))
                .copied()
                .filter(|&id| has(id))
        });
        let newest = entries.last().map(|e| e.id);
        let mut dmg = Vec::new();
        let mut place = |w: &mut WindowState, target: Rect, snap: bool| {
            let prev = w.animated_rect;
            if snap || prev.intersect(full).is_none() {
                (w.target_rect, w.animated_rect) = (target, target);
                w.rect_anim.snap_to(target);
                w.configure_dirty = w.wayland.is_some();
            } else {
                w.set_target_rect(target, now, dur, red);
            }
            if active && (prev != w.animated_rect || prev != target) {
                dmg.extend_from_slice(&[prev, w.animated_rect]);
            }
        };
        for (wid, rect) in solve_tiled_layout(wa, mode, &entries, m_foc, &params) {
            if let Some(w) = self.windows.get_mut(&wid) {
                place(w, rect, snap_new && Some(wid) == newest);
            }
        }
        for w in self.windows.values_mut().filter(|w| is_on(w, oid, ws)) {
            let target = match w.mode {
                WindowMode::Floating(r) => {
                    let c = clamp_floating_rect(r, wa, w.min_size, w.max_size);
                    (w.mode, w.saved_floating_rect) = (WindowMode::Floating(c), Some(c));
                    c
                }
                WindowMode::Fullscreen => full,
                WindowMode::Tiled => continue,
            };
            place(w, target, false);
        }
        for r in dmg {
            self.damage_logical_rect(oid, r);
        }
        if active {
            self.refresh_pointer_focus();
        }
    }

    fn invalidate_output(&mut self, oid: OutputId) {
        if let Some(o) = self.outputs.get_mut(&oid) {
            o.invalidate_all();
        }
    }

    fn invalidate_all_outputs(&mut self) {
        self.outputs
            .values_mut()
            .for_each(OutputState::invalidate_all);
    }

    fn damage_window_rect(&mut self, id: WindowId) {
        if let Some(w) = self.windows.get(&id)
            && !w.parked
            && self.is_active_ws(w.output, w.workspace)
        {
            if matches!(w.mode, WindowMode::Fullscreen) {
                self.invalidate_output(w.output);
            } else {
                self.damage_logical_rect(w.output, w.animated_rect);
            }
        }
    }

    fn damage_logical_rect(&mut self, oid: OutputId, rect: Rect) {
        if rect.is_empty() {
            return;
        }
        if self
            .workspace_slides
            .get(&oid)
            .is_some_and(SlideAnim::is_active)
        {
            self.invalidate_output(oid);
        } else if let Some(o) = self.outputs.get_mut(&oid) {
            o.add_logical_damage(rect.inset(-SHADOW_DAMAGE_PAD, -SHADOW_DAMAGE_PAD));
        }
    }
}

fn xdg_states(focused: bool, resizing: bool, mode: WindowMode) -> Vec<u32> {
    let mut st = Vec::with_capacity(6);
    if focused {
        st.push(xdg_st::ACTIVATED);
    }
    if resizing {
        st.push(xdg_st::RESIZING);
    }
    match mode {
        WindowMode::Tiled => st.extend_from_slice(&[
            xdg_st::TILED_LEFT,
            xdg_st::TILED_RIGHT,
            xdg_st::TILED_TOP,
            xdg_st::TILED_BOTTOM,
        ]),
        WindowMode::Fullscreen => st.push(xdg_st::FULLSCREEN),
        WindowMode::Floating(_) => {}
    }
    st
}

fn is_on(w: &WindowState, oid: OutputId, ws: WorkspaceId) -> bool {
    !w.parked && w.output == oid && w.workspace == ws
}

fn rect_center(r: Rect) -> (i64, i64) {
    (
        i64::from(r.x) + i64::from(r.width) / 2,
        i64::from(r.y) + i64::from(r.height) / 2,
    )
}

fn match_keybinding(keycode: u32, mods: KeyMods) -> Option<CompositorAction> {
    use CompositorAction as A;
    use keycodes::*;
    if keycode == KEY_PRINT && !mods.super_key {
        return Some(A::CaptureScreenshot);
    }
    if !mods.super_key {
        return None;
    }
    if (KEY_1..=KEY_9).contains(&keycode) {
        let ws = (keycode - KEY_1 + 1) as u8;
        return Some(if mods.shift {
            A::MoveToWorkspace(ws)
        } else {
            A::SwitchWorkspace(ws)
        });
    }
    match (keycode, mods.shift) {
        (KEY_J, false) | (KEY_TAB, false) => Some(A::FocusNext),
        (KEY_K, false) | (KEY_TAB, true) => Some(A::FocusPrev),
        (KEY_LEFT, false) => Some(A::FocusDirection(Direction::Left)),
        (KEY_RIGHT, false) => Some(A::FocusDirection(Direction::Right)),
        (KEY_UP, false) => Some(A::FocusDirection(Direction::Up)),
        (KEY_DOWN, false) => Some(A::FocusDirection(Direction::Down)),
        (KEY_Q, false) => Some(A::CloseFocused),
        (KEY_V, false) | (KEY_SPACE, false) => Some(A::ToggleFloat),
        (KEY_F, false) => Some(A::ToggleFullscreen),
        (KEY_L, false) => Some(A::CycleLayout),
        (KEY_MINUS, false) => Some(A::AdjustMasterRatio(-50)),
        (KEY_EQUAL, false) => Some(A::AdjustMasterRatio(50)),
        (KEY_D, false) => Some(A::ToggleLauncher),
        (KEY_T, false) => Some(A::ToggleTheme),
        (KEY_P, false) | (KEY_PRINT, _) => Some(A::CaptureScreenshot),
        (KEY_E, true) => Some(A::Quit),
        _ => None,
    }
}

fn quadrant_edges(rect: Rect, x: i32, y: i32) -> ResizeEdges {
    let (mx, my) = rect_center(rect);
    let h = if i64::from(x) < mx {
        ResizeEdges::LEFT.0
    } else {
        ResizeEdges::RIGHT.0
    };
    let v = if i64::from(y) < my {
        ResizeEdges::TOP.0
    } else {
        ResizeEdges::BOTTOM.0
    };
    ResizeEdges(h | v)
}

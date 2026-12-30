//! Deterministic integer tiling (BSP, Master-Stack, Monocle) and floating window manager.

use kest_gfx::{Rect, TextureId};
use kest_proto::{Error, Result};
use kest_wayland::ClientId;

use crate::anim::{OpacityAnim, RectAnim};
use crate::output::OutputId;

pub const MIN_MASTER_RATIO_PERMILLE: u16 = 200;
pub const MAX_MASTER_RATIO_PERMILLE: u16 = 800;

const FLOATING_VISIBLE_MARGIN: u32 = 32;
const DEFAULT_MIN_FLOATING_W: u32 = 80;
const DEFAULT_MIN_FLOATING_H: u32 = 60;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WindowId(pub u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WorkspaceId(u8);

impl WorkspaceId {
    pub const MIN: u8 = 1;
    pub const MAX: u8 = 9;
    pub const ONE: Self = Self(1);
    pub const fn new(id: u8) -> Result<Self> {
        if id >= Self::MIN && id <= Self::MAX {
            Ok(Self(id))
        } else {
            Err(Error::InvalidInput)
        }
    }
    pub const fn get(self) -> u8 {
        self.0
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum LayoutMode {
    #[default]
    Bsp,
    MasterStack,
    Monocle,
}

impl LayoutMode {
    pub const fn next(self) -> Self {
        match self {
            Self::Bsp => Self::MasterStack,
            Self::MasterStack => Self::Monocle,
            Self::Monocle => Self::Bsp,
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "bsp" => Some(Self::Bsp),
            "master_stack" | "master-stack" | "masterstack" => Some(Self::MasterStack),
            "monocle" => Some(Self::Monocle),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bsp => "bsp",
            Self::MasterStack => "master_stack",
            Self::Monocle => "monocle",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WindowMode {
    Tiled,
    Floating(Rect),
    Fullscreen,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct WaylandBinding {
    pub client_id: ClientId,
    pub surface_id: u32,
    pub toplevel_id: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Direction {
    Left,
    Right,
    Up,
    Down,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ResizeEdges(pub u32);

impl ResizeEdges {
    pub const NONE: Self = Self(0);
    pub const TOP: Self = Self(1);
    pub const BOTTOM: Self = Self(2);
    pub const LEFT: Self = Self(4);
    pub const RIGHT: Self = Self(8);
    pub const TOP_LEFT: Self = Self(5);
    pub const BOTTOM_LEFT: Self = Self(6);
    pub const TOP_RIGHT: Self = Self(9);
    pub const BOTTOM_RIGHT: Self = Self(10);
    pub const fn contains(self, flag: Self) -> bool {
        (self.0 & flag.0) == flag.0 && flag.0 != 0
    }
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LayoutParams {
    pub outer_gap: u16,
    pub inner_gap: u16,
    pub master_ratio_permille: u16,
    pub split_ratio_permille: u16,
}

impl Default for LayoutParams {
    fn default() -> Self {
        Self {
            outer_gap: 8,
            inner_gap: 8,
            master_ratio_permille: 550,
            split_ratio_permille: 500,
        }
    }
}

impl LayoutParams {
    pub const fn clamped_master_ratio(self) -> u16 {
        clamp_ratio(self.master_ratio_permille)
    }
    pub const fn clamped_split_ratio(self) -> u16 {
        clamp_ratio(self.split_ratio_permille)
    }
}

const fn clamp_ratio(v: u16) -> u16 {
    if v < MIN_MASTER_RATIO_PERMILLE {
        MIN_MASTER_RATIO_PERMILLE
    } else if v > MAX_MASTER_RATIO_PERMILLE {
        MAX_MASTER_RATIO_PERMILLE
    } else {
        v
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowState {
    pub id: WindowId,
    pub wayland: Option<WaylandBinding>,
    pub title: String,
    pub app_id: String,
    pub workspace: WorkspaceId,
    pub output: OutputId,
    pub parked: bool,
    pub mode: WindowMode,
    pub saved_floating_rect: Option<Rect>,
    pub pre_fullscreen_mode: Option<WindowMode>,
    pub target_rect: Rect,
    pub animated_rect: Rect,
    pub opacity: u8,
    pub min_size: (u32, u32),
    pub max_size: (u32, u32),
    pub texture_id: Option<TextureId>,
    pub urgent: bool,
    pub(crate) rect_anim: RectAnim,
    pub(crate) opacity_anim: OpacityAnim,
    pub(crate) configure_dirty: bool,
    pub(crate) last_sent_scale_120: u32,
    pub(crate) last_uploaded_commit_seq: u64,
}

impl WindowState {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: WindowId,
        wayland: Option<WaylandBinding>,
        title: impl Into<String>,
        app_id: impl Into<String>,
        workspace: WorkspaceId,
        output: OutputId,
        mode: WindowMode,
        initial_rect: Rect,
    ) -> Self {
        let saved_floating_rect = match mode {
            WindowMode::Floating(r) => Some(r),
            _ => None,
        };
        Self {
            id,
            wayland,
            title: title.into(),
            app_id: app_id.into(),
            workspace,
            output,
            parked: false,
            mode,
            saved_floating_rect,
            pre_fullscreen_mode: None,
            target_rect: initial_rect,
            animated_rect: initial_rect,
            opacity: 255,
            min_size: (0, 0),
            max_size: (0, 0),
            texture_id: None,
            urgent: false,
            rect_anim: RectAnim::snapped(initial_rect),
            opacity_anim: OpacityAnim::snapped(255),
            configure_dirty: wayland.is_some(),
            last_sent_scale_120: 0,
            last_uploaded_commit_seq: 0,
        }
    }

    pub fn set_target_rect(&mut self, target: Rect, now_ns: u64, dur: u64, reduced: bool) {
        if self.target_rect != target {
            self.target_rect = target;
            self.configure_dirty = self.wayland.is_some();
        }
        self.rect_anim.retarget(target, now_ns, dur, reduced);
        self.animated_rect = self.rect_anim.current();
    }

    pub fn set_target_opacity(&mut self, opacity: u8, now_ns: u64, dur: u64, reduced: bool) {
        self.opacity_anim.retarget(opacity, now_ns, dur, reduced);
        self.opacity = self.opacity_anim.current();
    }

    pub fn tick_animations(&mut self, now_ns: u64) -> bool {
        let mut changed = false;
        if self.rect_anim.tick(now_ns) {
            self.animated_rect = self.rect_anim.current();
            changed = true;
        }
        if self.opacity_anim.tick(now_ns) {
            self.opacity = self.opacity_anim.current();
            changed = true;
        }
        changed
    }

    pub const fn is_animating(&self) -> bool {
        self.rect_anim.is_active() || self.opacity_anim.is_active()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TiledEntry {
    pub id: WindowId,
    pub min_size: (u32, u32),
    pub max_size: (u32, u32),
}

pub fn solve_tiled_layout(
    work_area: Rect,
    mode: LayoutMode,
    windows: &[TiledEntry],
    focused: Option<WindowId>,
    params: &LayoutParams,
) -> Vec<(WindowId, Rect)> {
    if windows.is_empty() {
        return Vec::new();
    }
    if work_area.is_empty() {
        return windows.iter().map(|w| (w.id, Rect::ZERO)).collect();
    }
    let area = inset_outer_gap(work_area, params.outer_gap);
    let mut out = Vec::with_capacity(windows.len());
    match mode {
        LayoutMode::Monocle => {
            let active = focused
                .and_then(|f| windows.iter().position(|w| w.id == f))
                .unwrap_or(0);
            for (idx, w) in windows.iter().enumerate() {
                let r = if idx == active {
                    fit_cell(area, w.max_size)
                } else {
                    Rect::ZERO
                };
                out.push((w.id, r));
            }
        }
        LayoutMode::MasterStack => solve_master_stack(area, windows, params, &mut out),
        LayoutMode::Bsp => solve_bsp(area, windows, params, &mut out),
    }
    out
}

fn inset_outer_gap(wa: Rect, outer_gap: u16) -> Rect {
    let gx = u32::from(outer_gap).min(wa.width.saturating_sub(1) / 2);
    let gy = u32::from(outer_gap).min(wa.height.saturating_sub(1) / 2);
    Rect::new(
        wa.x.saturating_add(gx as i32),
        wa.y.saturating_add(gy as i32),
        wa.width.saturating_sub(gx * 2).max(1),
        wa.height.saturating_sub(gy * 2).max(1),
    )
}

fn fit_cell(cell: Rect, max_size: (u32, u32)) -> Rect {
    if cell.is_empty() {
        return Rect::ZERO;
    }
    let w = if max_size.0 > 0 {
        cell.width.min(max_size.0).max(1)
    } else {
        cell.width
    };
    let h = if max_size.1 > 0 {
        cell.height.min(max_size.1).max(1)
    } else {
        cell.height
    };
    Rect::new(
        cell.x.saturating_add(((cell.width - w) / 2) as i32),
        cell.y.saturating_add(((cell.height - h) / 2) as i32),
        w,
        h,
    )
}

fn split_axis(
    cell: Rect,
    horiz: bool,
    ratio: u16,
    gap: u16,
    min_a: u32,
    min_b: u32,
) -> (Rect, Rect) {
    if cell.is_empty() {
        return (Rect::ZERO, Rect::ZERO);
    }
    let ext = if horiz { cell.width } else { cell.height };
    if ext <= 1 {
        return (cell, Rect::ZERO);
    }
    let eg = u32::from(gap).min(ext.saturating_sub(2));
    let avail = ext - eg;
    let mut s1 = (((u64::from(avail) * u64::from(ratio) + 500) / 1000) as u32).clamp(1, avail - 1);
    let (ma, mb) = (min_a.max(1), min_b.max(1));
    if u64::from(ma) + u64::from(mb) <= u64::from(avail) {
        s1 = s1.clamp(ma, avail - mb);
    }
    let s2 = avail - s1;
    let off = (s1 + eg) as i32;
    if horiz {
        (
            Rect::new(cell.x, cell.y, s1, cell.height),
            Rect::new(cell.x.saturating_add(off), cell.y, s2, cell.height),
        )
    } else {
        (
            Rect::new(cell.x, cell.y, cell.width, s1),
            Rect::new(cell.x, cell.y.saturating_add(off), cell.width, s2),
        )
    }
}

fn solve_master_stack(
    area: Rect,
    wins: &[TiledEntry],
    p: &LayoutParams,
    out: &mut Vec<(WindowId, Rect)>,
) {
    if wins.len() == 1 {
        return out.push((wins[0].id, fit_cell(area, wins[0].max_size)));
    }
    let stack = &wins[1..];
    let smw = stack.iter().map(|w| w.min_size.0).max().unwrap_or(0);
    let (mc, sc) = split_axis(
        area,
        true,
        p.clamped_master_ratio(),
        p.inner_gap,
        wins[0].min_size.0,
        smw,
    );
    out.push((wins[0].id, fit_cell(mc, wins[0].max_size)));
    let n = stack.len() as u32;
    if sc.is_empty() {
        return out.extend(stack.iter().map(|w| (w.id, Rect::ZERO)));
    }
    let gaps = n.saturating_sub(1);
    let eg = if sc.height < n {
        0
    } else {
        u32::from(p.inner_gap).min((sc.height - n).checked_div(gaps).unwrap_or(0))
    };
    let avail = sc.height.saturating_sub(gaps * eg);
    let (base, rem, mut y) = (avail / n, avail % n, sc.y);
    for (i, w) in stack.iter().enumerate() {
        let h = base + u32::from((i as u32) < rem);
        let r = if h == 0 {
            Rect::ZERO
        } else {
            fit_cell(Rect::new(sc.x, y, sc.width, h), w.max_size)
        };
        out.push((w.id, r));
        y = y.saturating_add((h + eg) as i32);
    }
}

fn solve_bsp(cell: Rect, wins: &[TiledEntry], p: &LayoutParams, out: &mut Vec<(WindowId, Rect)>) {
    match wins {
        [] => {}
        [w] => out.push((w.id, fit_cell(cell, w.max_size))),
        _ if cell.is_empty() => out.extend(wins.iter().map(|w| (w.id, Rect::ZERO))),
        _ => {
            let (l, r) = wins.split_at(wins.len() / 2);
            let h = cell.width >= cell.height;
            let pick = |w: &TiledEntry| if h { w.min_size.0 } else { w.min_size.1 };
            let (ml, mr) = (
                l.iter().map(pick).max().unwrap_or(0),
                r.iter().map(pick).max().unwrap_or(0),
            );
            let (c1, c2) = split_axis(cell, h, p.clamped_split_ratio(), p.inner_gap, ml, mr);
            solve_bsp(c1, l, p, out);
            solve_bsp(c2, r, p, out);
        }
    }
}

fn float_limits(wa: Rect, min_s: (u32, u32), max_s: (u32, u32)) -> (u32, u32, u32, u32) {
    let axis = |mn: u32, mx: u32, def: u32, b: u32| -> (u32, u32) {
        let lo = (if mn > 0 { mn } else { def }).min(b).max(1);
        (
            lo,
            if mx > 0 {
                mx.max(lo)
            } else {
                b.saturating_mul(2).max(lo)
            },
        )
    };
    let (min_w, max_w) = axis(min_s.0, max_s.0, DEFAULT_MIN_FLOATING_W, wa.width.max(1));
    let (min_h, max_h) = axis(min_s.1, max_s.1, DEFAULT_MIN_FLOATING_H, wa.height.max(1));
    (min_w, min_h, max_w, max_h)
}

pub fn default_floating_rect(
    wa: Rect,
    min_s: (u32, u32),
    max_s: (u32, u32),
    cascade: usize,
) -> Rect {
    let (w, h) = (
        ((u64::from(wa.width) * 60) / 100).max(1) as u32,
        ((u64::from(wa.height) * 60) / 100).max(1) as u32,
    );
    let off = ((cascade % 6) as i32) * 24;
    let x =
        wa.x.saturating_add((wa.width.saturating_sub(w) / 2) as i32)
            .saturating_add(off);
    let y =
        wa.y.saturating_add((wa.height.saturating_sub(h) / 2) as i32)
            .saturating_add(off);
    clamp_floating_rect(Rect::new(x, y, w, h), wa, min_s, max_s)
}

pub fn clamp_floating_rect(rect: Rect, wa: Rect, min_s: (u32, u32), max_s: (u32, u32)) -> Rect {
    let (min_w, min_h, max_w, max_h) = float_limits(wa, min_s, max_s);
    let (w, h) = (
        rect.width.clamp(min_w, max_w),
        rect.height.clamp(min_h, max_h),
    );
    let vx = i64::from(FLOATING_VISIBLE_MARGIN.min(w).min(wa.width.max(1)));
    let vy = i64::from(FLOATING_VISIBLE_MARGIN.min(h).min(wa.height.max(1)));
    let min_x = i64::from(wa.x) - i64::from(w) + vx;
    let x = i64::from(rect.x).clamp(min_x, (wa.right() - vx).max(min_x)) as i32;
    let y =
        i64::from(rect.y).clamp(i64::from(wa.y), (wa.bottom() - vy).max(i64::from(wa.y))) as i32;
    Rect::new(x, y, w, h)
}

/// Apply an interactive floating resize delta `(dx, dy)` along `edges`, strictly anchoring opposite edges.
pub fn resize_floating_rect(
    start: Rect,
    edges: ResizeEdges,
    dx: i32,
    dy: i32,
    wa: Rect,
    min_s: (u32, u32),
    max_s: (u32, u32),
) -> Rect {
    let (mw, mh, xw, xh) = float_limits(wa, min_s, max_s);
    let (min_w, min_h, max_w, max_h) = (i64::from(mw), i64::from(mh), i64::from(xw), i64::from(xh));
    let (mut x0, mut y0, mut x1, mut y1) = (
        i64::from(start.x),
        i64::from(start.y),
        start.right(),
        start.bottom(),
    );
    let vx = i64::from(FLOATING_VISIBLE_MARGIN.min(wa.width.max(1)));
    let vy = i64::from(FLOATING_VISIBLE_MARGIN.min(wa.height.max(1)));
    if edges.contains(ResizeEdges::LEFT) {
        let hi = (x1 - min_w).min(wa.right() - vx);
        x0 = (x0 + i64::from(dx)).clamp((x1 - max_w).min(hi), hi);
    } else if edges.contains(ResizeEdges::RIGHT) {
        let lo = (x0 + min_w).max(i64::from(wa.x) + vx);
        x1 = (x1 + i64::from(dx)).clamp(lo, (x0 + max_w).max(lo));
    }
    if edges.contains(ResizeEdges::TOP) {
        let hi = (y1 - min_h).min(wa.bottom() - vy);
        let lo = (y1 - max_h).max(i64::from(wa.y)).min(hi);
        y0 = (y0 + i64::from(dy)).clamp(lo, hi);
    } else if edges.contains(ResizeEdges::BOTTOM) {
        let lo = (y0 + min_h).max(i64::from(wa.y) + vy);
        y1 = (y1 + i64::from(dy)).clamp(lo, (y0 + max_h).max(lo));
    }
    let (lo, hi) = (i64::from(i32::MIN), i64::from(i32::MAX));
    let (w, h) = (
        (x1 - x0).clamp(1, i64::from(u32::MAX)) as u32,
        (y1 - y0).clamp(1, i64::from(u32::MAX)) as u32,
    );
    Rect::new(x0.clamp(lo, hi) as i32, y0.clamp(lo, hi) as i32, w, h)
}

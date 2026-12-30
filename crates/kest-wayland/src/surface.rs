//! Double-buffered Wayland surface, exact 2D region, buffer, and `xdg-shell` state.

use std::collections::VecDeque;
use std::sync::Arc;

use crate::shm::{SharedShmPool, ShmBufferSpec};
use crate::wire::{WireFd, WlFixed};

pub const MAX_DAMAGE_RECTS: usize = 64;
pub const MAX_REGION_RECTS: usize = 4_096;
pub const MAX_DMABUF_PLANES: usize = 4;

/// Stable monotonic identifier for a `wl_buffer` (never reused across protocol ID reuse).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BufferUid(pub u64);

/// Integer axis-aligned rectangle in surface or buffer coordinates.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rect {
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
}

impl Rect {
    pub const fn new(x: i32, y: i32, width: i32, height: i32) -> Self {
        Self {
            x,
            y,
            width,
            height,
        }
    }
    pub fn union(self, o: Self) -> Self {
        let (x, y) = (self.x.min(o.x), self.y.min(o.y));
        let (x2, y2) = (
            self.x
                .saturating_add(self.width)
                .max(o.x.saturating_add(o.width)),
            self.y
                .saturating_add(self.height)
                .max(o.y.saturating_add(o.height)),
        );
        Self::new(x, y, x2.saturating_sub(x), y2.saturating_sub(y))
    }
}

fn push_bounded_rect(rects: &mut Vec<Rect>, rect: Rect) {
    if rect.width <= 0 || rect.height <= 0 {
        return;
    }
    if rects.len() >= MAX_DAMAGE_RECTS {
        let merged = rects.drain(..).fold(rect, Rect::union);
        rects.push(merged);
    } else {
        rects.push(rect);
    }
}

fn coalesce_region_rects(rects: &mut Vec<Rect>) {
    rects.sort_by_key(|r| (r.y, r.height, r.x, r.width));
    let mut out: Vec<Rect> = Vec::with_capacity(rects.len());
    for r in rects.drain(..) {
        if let Some(last) = out.last_mut()
            && last.y == r.y
            && last.height == r.height
            && last.x.saturating_add(last.width) >= r.x
        {
            let end = last
                .x
                .saturating_add(last.width)
                .max(r.x.saturating_add(r.width));
            last.width = end.saturating_sub(last.x);
        } else {
            out.push(r);
        }
    }
    *rects = out;
}

fn push_region_rect(rects: &mut Vec<Rect>, rect: Rect) {
    if rect.width <= 0 || rect.height <= 0 {
        return;
    }
    if rects.len() >= MAX_REGION_RECTS {
        coalesce_region_rects(rects);
    }
    if rects.len() < MAX_REGION_RECTS {
        rects.push(rect);
    }
}

/// Exact bounded set of rectangles representing a `wl_region` (never expands into subtracted space).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Region {
    pub rects: Vec<Rect>,
}

impl Region {
    pub fn add(&mut self, rect: Rect) {
        push_region_rect(&mut self.rects, rect);
    }

    pub fn subtract(&mut self, sub: Rect) {
        if sub.width <= 0 || sub.height <= 0 {
            return;
        }
        let (sx1, sy1) = (sub.x, sub.y);
        let (sx2, sy2) = (
            sub.x.saturating_add(sub.width),
            sub.y.saturating_add(sub.height),
        );
        let mut next = Vec::with_capacity(self.rects.len());
        for r in self.rects.drain(..) {
            let (rx1, ry1) = (r.x, r.y);
            let (rx2, ry2) = (r.x.saturating_add(r.width), r.y.saturating_add(r.height));
            let (ix1, iy1, ix2, iy2) = (rx1.max(sx1), ry1.max(sy1), rx2.min(sx2), ry2.min(sy2));
            if ix1 >= ix2 || iy1 >= iy2 {
                push_region_rect(&mut next, r);
                continue;
            }
            for strip in [
                Rect::new(rx1, ry1, rx2 - rx1, iy1 - ry1),
                Rect::new(rx1, iy2, rx2 - rx1, ry2 - iy2),
                Rect::new(rx1, iy1, ix1 - rx1, iy2 - iy1),
                Rect::new(ix2, iy1, rx2 - ix2, iy2 - iy1),
            ] {
                push_region_rect(&mut next, strip);
            }
        }
        self.rects = next;
    }
}

/// Bounded per-commit damage rectangle accumulator that coalesces on overflow.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DamageTracker {
    rects: Vec<Rect>,
}

impl DamageTracker {
    pub fn add(&mut self, rect: Rect) {
        push_bounded_rect(&mut self.rects, rect);
    }
    pub fn take(&mut self) -> Vec<Rect> {
        core::mem::take(&mut self.rects)
    }
}

#[derive(Debug)]
pub struct DmabufPlane {
    pub fd: WireFd,
    pub plane_idx: u32,
    pub offset: u32,
    pub stride: u32,
    pub modifier_hi: u32,
    pub modifier_lo: u32,
}

#[derive(Debug)]
pub struct DmabufBufferSpec {
    pub width: u32,
    pub height: u32,
    pub format: u32,
    pub flags: u32,
    pub planes: Vec<DmabufPlane>,
}

#[derive(Debug)]
pub enum BufferBacking {
    Shm {
        pool: SharedShmPool,
        spec: ShmBufferSpec,
    },
    Dmabuf(DmabufBufferSpec),
}

#[derive(Clone, Debug)]
pub enum CommittedBuffer {
    Shm {
        width: u32,
        height: u32,
        pixels: Arc<Vec<u8>>,
    },
    Dmabuf {
        width: u32,
        height: u32,
        format: u32,
    },
}

#[derive(Debug)]
pub struct SurfaceBuffer {
    pub uid: BufferUid,
    pub buffer_id: u32,
    pub backing: BufferBacking,
    pub released: bool,
}

impl SurfaceBuffer {
    pub fn dimensions(&self) -> (u32, u32) {
        match &self.backing {
            BufferBacking::Shm { spec, .. } => (spec.width, spec.height),
            BufferBacking::Dmabuf(d) => (d.width, d.height),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DecorationMode {
    ClientSide = 1,
    #[default]
    ServerSide = 2,
}

impl DecorationMode {
    pub const fn from_wl(raw: u32) -> Option<Self> {
        match raw {
            1 => Some(Self::ClientSide),
            2 => Some(Self::ServerSide),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ConstraintKind {
    #[default]
    Locked,
    Confined,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PointerConstraintState {
    pub kind: ConstraintKind,
    pub object_id: u32,
    pub pointer_id: u32,
    pub lifetime: u32,
    pub active: bool,
    pub exhausted: bool,
    pub pending_region: Option<Option<Region>>,
    pub region: Option<Region>,
    pub pending_cursor_hint: Option<(WlFixed, WlFixed)>,
    pub cursor_hint: Option<(WlFixed, WlFixed)>,
}

/// Permanent role assigned to a `wl_surface` (cannot change to a different role once set).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SurfaceRole {
    #[default]
    None,
    XdgToplevel(u32),
    XdgPopup(u32),
    Cursor,
    DestroyedToplevel,
    DestroyedPopup,
    DestroyedCursor,
}

impl SurfaceRole {
    pub const fn can_be_cursor(self) -> bool {
        matches!(self, Self::None | Self::Cursor | Self::DestroyedCursor)
    }
    pub const fn can_be_toplevel(self) -> bool {
        matches!(self, Self::None | Self::DestroyedToplevel)
    }
    pub const fn can_be_popup(self) -> bool {
        matches!(self, Self::None | Self::DestroyedPopup)
    }
}

#[derive(Clone, Debug, Default)]
pub struct SurfacePendingState {
    pub buffer_attached: bool,
    pub buffer_uid: Option<BufferUid>,
    pub buffer_id: Option<u32>,
    pub attach_offset: (i32, i32),
    pub buffer_scale: i32,
    pub buffer_transform: i32,
    pub surface_damage: DamageTracker,
    pub buffer_damage: DamageTracker,
    pub opaque_region: Option<Option<Region>>,
    pub input_region: Option<Option<Region>>,
    pub frame_callbacks: Vec<u32>,
}

#[derive(Clone, Debug, Default)]
pub struct SurfaceCommittedState {
    pub buffer_uid: Option<BufferUid>,
    pub buffer_id: Option<u32>,
    pub buffer: Option<CommittedBuffer>,
    pub buffer_size: Option<(u32, u32)>,
    pub attach_offset: (i32, i32),
    pub buffer_scale: i32,
    pub buffer_transform: i32,
    pub surface_damage: Vec<Rect>,
    pub buffer_damage: Vec<Rect>,
    pub opaque_region: Option<Region>,
    pub input_region: Option<Region>,
    pub frame_callbacks: Vec<u32>,
    pub commit_seq: u64,
}

#[derive(Clone, Debug, Default)]
pub struct SurfaceState {
    pub surface_id: u32,
    pub role: SurfaceRole,
    pub pending: SurfacePendingState,
    pub committed: SurfaceCommittedState,
    pub fractional_scale_id: Option<u32>,
    pub preferred_scale_120: u32,
    pub pointer_constraint: Option<PointerConstraintState>,
    pub mapped: bool,
}

impl SurfaceState {
    pub fn new(surface_id: u32) -> Self {
        let mut s = Self {
            surface_id,
            preferred_scale_120: 120,
            ..Self::default()
        };
        (s.pending.buffer_scale, s.committed.buffer_scale) = (1, 1);
        s
    }

    pub fn apply_commit(
        &mut self,
        validated: Option<(BufferUid, CommittedBuffer, (u32, u32))>,
    ) -> (Option<(BufferUid, u32)>, Vec<u32>) {
        let mut released = None;
        if self.pending.buffer_attached {
            let prev = self.committed.buffer_uid.zip(self.committed.buffer_id);
            let next_uid = validated.as_ref().map(|(u, _, _)| *u);
            if let Some((puid, pid)) = prev
                && Some(puid) != next_uid
            {
                released = Some((puid, pid));
            }
            self.committed.buffer_id = self.pending.buffer_id;
            (
                self.committed.buffer_uid,
                self.committed.buffer,
                self.committed.buffer_size,
            ) = match validated {
                Some((u, h, d)) => (Some(u), Some(h), Some(d)),
                None => (None, None, None),
            };
            (
                self.pending.buffer_attached,
                self.pending.buffer_uid,
                self.pending.buffer_id,
            ) = (false, None, None);
        }
        self.committed.attach_offset = core::mem::take(&mut self.pending.attach_offset);
        self.committed.buffer_scale = self.pending.buffer_scale;
        self.committed.buffer_transform = self.pending.buffer_transform;
        self.committed.surface_damage = self.pending.surface_damage.take();
        self.committed.buffer_damage = self.pending.buffer_damage.take();
        if let Some(op) = self.pending.opaque_region.take() {
            self.committed.opaque_region = op;
        }
        if let Some(inp) = self.pending.input_region.take() {
            self.committed.input_region = inp;
        }
        if let Some(pc) = self.pointer_constraint.as_mut() {
            if let Some(reg) = pc.pending_region.take() {
                pc.region = reg;
            }
            if let Some(hint) = pc.pending_cursor_hint.take() {
                pc.cursor_hint = Some(hint);
            }
        }
        let callbacks = core::mem::take(&mut self.pending.frame_callbacks);
        self.committed.frame_callbacks.extend_from_slice(&callbacks);
        self.committed.commit_seq = self.committed.commit_seq.saturating_add(1);
        (released, callbacks)
    }
}

/// Direction signs `(x_dir, y_dir)` for `xdg_positioner::{anchor, gravity}` values `0..=8`:
/// `-1` = left/top, `0` = center, `+1` = right/bottom.
const POS_DIR: [(i32, i32); 9] = [
    (0, 0),   // none
    (0, -1),  // top
    (0, 1),   // bottom
    (-1, 0),  // left
    (1, 0),   // right
    (-1, -1), // top_left
    (-1, 1),  // bottom_left
    (1, -1),  // top_right
    (1, 1),   // bottom_right
];

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct XdgPositionerState {
    pub size: (i32, i32),
    pub anchor_rect: Rect,
    pub anchor: u32,
    pub gravity: u32,
    pub constraint_adjustment: u32,
    pub offset: (i32, i32),
    pub reactive: bool,
}

impl XdgPositionerState {
    pub fn is_complete(&self) -> bool {
        self.size.0 > 0
            && self.size.1 > 0
            && self.anchor_rect.width > 0
            && self.anchor_rect.height > 0
    }

    pub fn computed_geometry(&self) -> Rect {
        let dir = |v: u32| POS_DIR.get(v as usize).copied().unwrap_or((0, 0));
        let edge = |d: i32, len: i32| match d {
            -1 => 0,
            1 => len,
            _ => len / 2,
        };
        let ar = self.anchor_rect;
        let ((ax_d, ay_d), (gx_d, gy_d)) = (dir(self.anchor), dir(self.gravity));
        let ax = ar.x.saturating_add(edge(ax_d, ar.width));
        let ay = ar.y.saturating_add(edge(ay_d, ar.height));
        let gx = ax.saturating_sub(edge(-gx_d, self.size.0));
        let gy = ay.saturating_sub(edge(-gy_d, self.size.1));
        Rect::new(
            gx.saturating_add(self.offset.0),
            gy.saturating_add(self.offset.1),
            self.size.0,
            self.size.1,
        )
    }
}

#[derive(Clone, Debug, Default)]
pub struct XdgSurfaceState {
    pub xdg_surface_id: u32,
    pub surface_id: u32,
    pub pending_window_geometry: Option<Rect>,
    pub window_geometry: Option<Rect>,
    pub pending_configure_serials: VecDeque<u32>,
    pub last_acked_serial: Option<u32>,
    pub needs_configure: bool,
    pub initial_commit_done: bool,
    pub toplevel_id: Option<u32>,
    pub popup_id: Option<u32>,
}

impl XdgSurfaceState {
    pub fn new(xdg_surface_id: u32, surface_id: u32) -> Self {
        Self {
            xdg_surface_id,
            surface_id,
            needs_configure: true,
            ..Self::default()
        }
    }

    pub fn push_configure_serial(&mut self, serial: u32) {
        if self.pending_configure_serials.len() >= 64 {
            if self.last_acked_serial.is_none() && self.pending_configure_serials.len() >= 2 {
                self.pending_configure_serials.remove(1);
            } else {
                self.pending_configure_serials.pop_front();
            }
        }
        self.pending_configure_serials.push_back(serial);
    }

    pub fn ack_configure(&mut self, serial: u32) -> bool {
        let Some(pos) = self
            .pending_configure_serials
            .iter()
            .position(|&s| s == serial)
        else {
            return false;
        };
        for _ in 0..=pos {
            self.pending_configure_serials.pop_front();
        }
        self.last_acked_serial = Some(serial);
        self.needs_configure = false;
        true
    }
}

#[derive(Clone, Debug, Default)]
pub struct XdgToplevelState {
    pub toplevel_id: u32,
    pub xdg_surface_id: u32,
    pub surface_id: u32,
    pub parent: Option<u32>,
    pub title: String,
    pub app_id: String,
    pub pending_min_size: Option<(i32, i32)>,
    pub pending_max_size: Option<(i32, i32)>,
    pub min_size: (i32, i32),
    pub max_size: (i32, i32),
    pub maximized: bool,
    pub fullscreen: bool,
    pub minimized: bool,
    pub decoration_id: Option<u32>,
    pub decoration_mode: DecorationMode,
}

impl XdgToplevelState {
    pub fn new(toplevel_id: u32, xdg_surface_id: u32, surface_id: u32) -> Self {
        Self {
            toplevel_id,
            xdg_surface_id,
            surface_id,
            ..Self::default()
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XdgPopupState {
    pub popup_id: u32,
    pub xdg_surface_id: u32,
    pub root_xdg_surface: u32,
    pub surface_id: u32,
    pub parent_xdg_surface: u32,
    pub geometry: Rect,
    pub grabbed: bool,
}

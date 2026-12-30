//! Multi-monitor output state and overflow-safe fractional HiDPI coordinate transforms.

use kest_gfx::{DamageTracker, MAX_FB_DIMENSION, Rect};
use kest_proto::{Error, Result};

use crate::layout::WorkspaceId;

pub const SCALE_100: u32 = 120;
pub const SCALE_125: u32 = 150;
pub const SCALE_150: u32 = 180;
pub const SCALE_200: u32 = 240;
pub const MIN_SCALE_120: u32 = 60;
pub const MAX_SCALE_120: u32 = 480;
pub const MIN_REFRESH_HZ: u32 = 60;
pub const MAX_REFRESH_HZ: u32 = 240;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OutputId(pub u32);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Insets {
    pub top: u32,
    pub right: u32,
    pub bottom: u32,
    pub left: u32,
}

impl Insets {
    pub const ZERO: Self = Self::new(0, 0, 0, 0);
    pub const fn new(top: u32, right: u32, bottom: u32, left: u32) -> Self {
        Self {
            top,
            right,
            bottom,
            left,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutputState {
    pub id: OutputId,
    pub name: String,
    pub logical_x: i32,
    pub logical_y: i32,
    pub physical_width: u32,
    pub physical_height: u32,
    pub scale_120: u32,
    pub refresh_hz: u32,
    pub insets: Insets,
    pub active_workspace: WorkspaceId,
    pub damage: DamageTracker,
}

impl OutputState {
    pub fn new(
        id: OutputId,
        name: impl Into<String>,
        logical_origin: (i32, i32),
        physical_size: (u32, u32),
        scale_120: u32,
        refresh_hz: u32,
    ) -> Result<Self> {
        let (pw, ph) = physical_size;
        if pw == 0 || ph == 0 || pw > MAX_FB_DIMENSION || ph > MAX_FB_DIMENSION {
            return Err(Error::InvalidInput);
        }
        validate_scale_origin(logical_origin, (pw, ph), scale_120)?;
        Ok(Self {
            id,
            name: name.into(),
            logical_x: logical_origin.0,
            logical_y: logical_origin.1,
            physical_width: pw,
            physical_height: ph,
            scale_120,
            refresh_hz: refresh_hz.clamp(MIN_REFRESH_HZ, MAX_REFRESH_HZ),
            insets: Insets::ZERO,
            active_workspace: WorkspaceId::ONE,
            damage: DamageTracker::new(pw, ph),
        })
    }

    pub fn logical_size(&self) -> (u32, u32) {
        compute_logical_size(self.physical_width, self.physical_height, self.scale_120)
    }

    pub fn logical_bounds(&self) -> Rect {
        let (w, h) = self.logical_size();
        Rect::new(self.logical_x, self.logical_y, w, h)
    }

    pub fn local_logical_bounds(&self) -> Rect {
        let (w, h) = self.logical_size();
        Rect::new(0, 0, w, h)
    }

    pub const fn physical_bounds(&self) -> Rect {
        Rect::new(0, 0, self.physical_width, self.physical_height)
    }

    pub fn work_area(&self) -> Rect {
        let (lw, lh) = self.logical_size();
        let l = self.insets.left.min(lw.saturating_sub(1));
        let r = self.insets.right.min(lw.saturating_sub(l + 1));
        let t = self.insets.top.min(lh.saturating_sub(1));
        let b = self.insets.bottom.min(lh.saturating_sub(t + 1));
        Rect::new(
            clamp_i32(i64::from(self.logical_x) + i64::from(l)),
            clamp_i32(i64::from(self.logical_y) + i64::from(t)),
            lw.saturating_sub(l + r).max(1),
            lh.saturating_sub(t + b).max(1),
        )
    }

    pub fn local_work_area(&self) -> Rect {
        let wa = self.work_area();
        Rect::new(
            clamp_i32(i64::from(wa.x) - i64::from(self.logical_x)),
            clamp_i32(i64::from(wa.y) - i64::from(self.logical_y)),
            wa.width,
            wa.height,
        )
    }

    /// Convert global logical rect to output-local physical pixels WITHOUT clipping to bounds.
    pub fn logical_to_physical_unclipped(&self, rect: Rect) -> Rect {
        if rect.is_empty() {
            return Rect::ZERO;
        }
        let s = i128::from(self.scale_120);
        let (ox, oy) = (i64::from(self.logical_x), i64::from(self.logical_y));
        let (lo, hi) = (i128::from(i32::MIN), i128::from(i32::MAX));
        let sc = |v: i64| ((i128::from(v) * s + 60).div_euclid(120)).clamp(lo, hi);
        let (px0, py0) = (sc(i64::from(rect.x) - ox), sc(i64::from(rect.y) - oy));
        let (px1, py1) = (sc(rect.right() - ox), sc(rect.bottom() - oy));
        if px1 <= px0 || py1 <= py0 {
            return Rect::ZERO;
        }
        let w = (px1 - px0).clamp(0, i128::from(u32::MAX)) as u32;
        let h = (py1 - py0).clamp(0, i128::from(u32::MAX)) as u32;
        Rect::new(px0 as i32, py0 as i32, w, h)
    }

    /// Convert global logical rect to output-local physical pixels clipped to physical bounds.
    pub fn logical_to_physical(&self, rect: Rect) -> Rect {
        self.logical_to_physical_unclipped(rect)
            .intersect(self.physical_bounds())
            .unwrap_or(Rect::ZERO)
    }

    pub fn local_logical_to_physical(&self, rect: Rect) -> Rect {
        rect.scale_fractional(self.scale_120)
    }

    pub fn physical_to_logical(&self, px: i32, py: i32) -> (i32, i32) {
        let s = i128::from(self.scale_120.max(1));
        let map = |v: i32| -> i64 {
            let n = i128::from(v) * 120;
            let r = if n >= 0 {
                (n + s / 2) / s
            } else {
                -((-n + s / 2) / s)
            };
            r.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
        };
        (
            clamp_i32(i64::from(self.logical_x).saturating_add(map(px))),
            clamp_i32(i64::from(self.logical_y).saturating_add(map(py))),
        )
    }

    pub fn scale_u16(&self, logical_px: u16) -> u16 {
        let scaled = ((u64::from(logical_px) * u64::from(self.scale_120)) + 60) / 120;
        scaled.min(u64::from(u16::MAX)) as u16
    }

    pub const fn frame_interval_ns(&self) -> u64 {
        1_000_000_000 / (self.refresh_hz as u64)
    }

    pub fn set_scale_120(&mut self, scale_120: u32) -> Result<()> {
        let orig = (self.logical_x, self.logical_y);
        validate_scale_origin(orig, (self.physical_width, self.physical_height), scale_120)?;
        if self.scale_120 != scale_120 {
            self.scale_120 = scale_120;
            self.damage.invalidate_all();
        }
        Ok(())
    }

    pub fn set_insets(&mut self, insets: Insets) {
        if self.insets != insets {
            self.insets = insets;
            self.damage.invalidate_all();
        }
    }

    pub fn resize_physical(&mut self, width: u32, height: u32) -> Result<()> {
        if width == 0 || height == 0 || width > MAX_FB_DIMENSION || height > MAX_FB_DIMENSION {
            return Err(Error::InvalidInput);
        }
        (self.physical_width, self.physical_height) = (width, height);
        self.damage.resize(width, height);
        Ok(())
    }

    pub fn invalidate_all(&mut self) {
        self.damage.invalidate_all();
    }

    pub fn add_logical_damage(&mut self, logical_rect: Rect) {
        self.add_physical_damage(self.logical_to_physical(logical_rect));
    }

    pub fn add_physical_damage(&mut self, physical_rect: Rect) {
        if !physical_rect.is_empty() {
            self.damage.add_rect(physical_rect);
        }
    }
}

fn clamp_i32(v: i64) -> i32 {
    v.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32
}

fn validate_scale_origin(origin: (i32, i32), phys: (u32, u32), scale_120: u32) -> Result<()> {
    if !(MIN_SCALE_120..=MAX_SCALE_120).contains(&scale_120) {
        return Err(Error::InvalidInput);
    }
    let (lw, lh) = compute_logical_size(phys.0, phys.1, scale_120);
    if i64::from(origin.0) + i64::from(lw) > i64::from(i32::MAX)
        || i64::from(origin.1) + i64::from(lh) > i64::from(i32::MAX)
    {
        return Err(Error::InvalidInput);
    }
    Ok(())
}

fn compute_logical_size(pw: u32, ph: u32, scale_120: u32) -> (u32, u32) {
    let s = u64::from(scale_120.max(1));
    let half = s / 2;
    let lw = ((u64::from(pw) * 120 + half) / s).clamp(1, u64::from(u32::MAX));
    let lh = ((u64::from(ph) * 120 + half) / s).clamp(1, u64::from(u32::MAX));
    (lw as u32, lh as u32)
}

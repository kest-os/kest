//! Deterministic integer/fixed-point 60–240Hz animation engine driven by `kest_pal::Clock`.

use kest_gfx::Rect;

pub const FP_ONE: i64 = 1_000_000;

/// Compute fixed-point cubic ease-out `1 - (1 - t)^3` in `[0, FP_ONE]`.
pub fn ease_out_cubic_fp(elapsed_ns: u64, duration_ns: u64) -> i64 {
    if duration_ns == 0 || elapsed_ns >= duration_ns {
        return FP_ONE;
    }
    if elapsed_ns == 0 {
        return 0;
    }
    let fp = i128::from(FP_ONE);
    let t = ((u128::from(elapsed_ns) * (fp as u128)) / u128::from(duration_ns)) as i128;
    let inv = (fp - t).clamp(0, fp);
    let fp_sq = fp * fp;
    (fp - (inv * inv * inv + fp_sq / 2) / fp_sq).clamp(0, fp) as i64
}

fn lerp_i64(from: i64, to: i64, p: i64) -> i64 {
    if p <= 0 {
        return from;
    }
    if p >= FP_ONE {
        return to;
    }
    let diff = i128::from(to) - i128::from(from);
    let fp = i128::from(FP_ONE);
    let mag = (diff.abs() * i128::from(p) + fp / 2) / fp;
    let delta = if diff >= 0 { mag } else { -mag };
    (i128::from(from) + delta).clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
}

const fn rects_eq(a: Rect, b: Rect) -> bool {
    a.x == b.x && a.y == b.y && a.width == b.width && a.height == b.height
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RectAnim {
    from: Rect,
    to: Rect,
    start_ns: u64,
    duration_ns: u64,
    current: Rect,
    finished: bool,
}

impl RectAnim {
    pub const fn snapped(r: Rect) -> Self {
        Self::start(r, r, 0, 0, true)
    }
    pub const fn start(from: Rect, to: Rect, start_ns: u64, dur: u64, reduced: bool) -> Self {
        let done = reduced || dur == 0 || rects_eq(from, to);
        Self {
            from: if done { to } else { from },
            to,
            start_ns,
            duration_ns: if done { 0 } else { dur },
            current: if done { to } else { from },
            finished: done,
        }
    }

    pub fn retarget(&mut self, target: Rect, now_ns: u64, dur: u64, reduced: bool) {
        if self.to != target || (!self.finished && reduced) {
            *self = Self::start(self.current, target, now_ns, dur, reduced);
        }
    }

    pub fn snap_to(&mut self, target: Rect) {
        *self = Self::snapped(target);
    }

    pub fn tick(&mut self, now_ns: u64) -> bool {
        if self.finished {
            return false;
        }
        let elapsed = now_ns.saturating_sub(self.start_ns);
        if elapsed >= self.duration_ns || self.duration_ns == 0 {
            (self.current, self.finished) = (self.to, true);
            return true;
        }
        let p = ease_out_cubic_fp(elapsed, self.duration_ns);
        let x0 = lerp_i64(i64::from(self.from.x), i64::from(self.to.x), p);
        let y0 = lerp_i64(i64::from(self.from.y), i64::from(self.to.y), p);
        let x1 = lerp_i64(self.from.right(), self.to.right(), p);
        let y1 = lerp_i64(self.from.bottom(), self.to.bottom(), p);
        let (lo, hi) = (i64::from(i32::MIN), i64::from(i32::MAX));
        let w = x1.saturating_sub(x0).clamp(0, i64::from(u32::MAX)) as u32;
        let h = y1.saturating_sub(y0).clamp(0, i64::from(u32::MAX)) as u32;
        let next = Rect::new(x0.clamp(lo, hi) as i32, y0.clamp(lo, hi) as i32, w, h);
        let changed = next != self.current;
        self.current = next;
        changed
    }

    pub const fn current(&self) -> Rect {
        self.current
    }
    pub const fn target(&self) -> Rect {
        self.to
    }
    pub const fn is_active(&self) -> bool {
        !self.finished
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ScalarAnim {
    from: i64,
    to: i64,
    start_ns: u64,
    duration_ns: u64,
    current: i64,
    finished: bool,
}

impl ScalarAnim {
    const fn start(from: i64, to: i64, start_ns: u64, dur: u64, reduced: bool) -> Self {
        let done = reduced || dur == 0 || from == to;
        Self {
            from: if done { to } else { from },
            to,
            start_ns,
            duration_ns: if done { 0 } else { dur },
            current: if done { to } else { from },
            finished: done,
        }
    }

    fn tick(&mut self, now_ns: u64) -> bool {
        if self.finished {
            return false;
        }
        let elapsed = now_ns.saturating_sub(self.start_ns);
        if elapsed >= self.duration_ns || self.duration_ns == 0 {
            (self.current, self.finished) = (self.to, true);
            return true;
        }
        let next = lerp_i64(
            self.from,
            self.to,
            ease_out_cubic_fp(elapsed, self.duration_ns),
        );
        let changed = next != self.current;
        self.current = next;
        changed
    }
}

macro_rules! define_scalar_anim {
    ($name:ident, $ty:ty) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub struct $name(ScalarAnim);
        impl $name {
            pub const fn snapped(v: $ty) -> Self {
                Self(ScalarAnim::start(v as i64, v as i64, 0, 0, true))
            }
            pub const fn start(from: $ty, to: $ty, start_ns: u64, dur: u64, reduced: bool) -> Self {
                Self(ScalarAnim::start(
                    from as i64,
                    to as i64,
                    start_ns,
                    dur,
                    reduced,
                ))
            }
            pub fn retarget(&mut self, target: $ty, now_ns: u64, dur: u64, reduced: bool) {
                let t = i64::from(target);
                if self.0.to != t || (!self.0.finished && reduced) {
                    self.0 = ScalarAnim::start(self.0.current, t, now_ns, dur, reduced);
                }
            }
            pub fn tick(&mut self, now_ns: u64) -> bool {
                self.0.tick(now_ns)
            }
            pub const fn current(&self) -> $ty {
                self.0.current as $ty
            }
            pub const fn target(&self) -> $ty {
                self.0.to as $ty
            }
            pub const fn is_active(&self) -> bool {
                !self.0.finished
            }
        }
    };
}

define_scalar_anim!(OpacityAnim, u8);
define_scalar_anim!(SlideAnim, i32);

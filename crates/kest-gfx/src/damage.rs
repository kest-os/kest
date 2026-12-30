//! Per-frame dirty-region damage tracker with bounded pairwise-disjoint coalescing.

use crate::types::Rect;

/// Maximum tracked dirty rectangles before coalescing into a single bounding rectangle.
pub const MAX_DAMAGE_RECTS: usize = 16;

/// Tracks damaged regions for a single output across a frame.
///
/// Invariant: all rectangles stored in `rects` are non-empty, clipped to `output_bounds`,
/// and pairwise disjoint (neither overlapping nor touching edge-to-edge).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DamageTracker {
    output_bounds: Rect,
    rects: Vec<Rect>,
    full_damage: bool,
}

impl DamageTracker {
    /// Create a damage tracker for an output of `(width, height)`, initially marked fully dirty.
    pub fn new(width: u32, height: u32) -> Self {
        Self {
            output_bounds: Rect::new(0, 0, width, height),
            rects: Vec::with_capacity(MAX_DAMAGE_RECTS),
            full_damage: width > 0 && height > 0,
        }
    }

    /// Update output dimensions and invalidate the entire frame.
    pub fn resize(&mut self, width: u32, height: u32) {
        self.output_bounds = Rect::new(0, 0, width, height);
        self.rects.clear();
        self.full_damage = width > 0 && height > 0;
    }

    /// Mark the entire output dirty (e.g. on theme switch, scale change, or output hotplug).
    pub fn invalidate_all(&mut self) {
        self.rects.clear();
        self.full_damage = !self.output_bounds.is_empty();
    }

    /// Record a damaged rectangle, clipping to output bounds and merging overlaps/adjacencies.
    pub fn add_rect(&mut self, rect: Rect) {
        if self.full_damage || self.output_bounds.is_empty() {
            return;
        }
        let Some(mut candidate) = rect.intersect(self.output_bounds) else {
            return;
        };
        if candidate == self.output_bounds {
            self.invalidate_all();
            return;
        }

        // Fast skip if an existing rect already covers `candidate`.
        if self.rects.iter().any(|r| r.contains_rect(candidate)) {
            return;
        }

        // Iteratively merge any existing rects that overlap or touch `candidate` so the
        // resulting list remains strictly pairwise disjoint.
        loop {
            let mut merged_any = false;
            let mut idx = 0;
            while idx < self.rects.len() {
                if candidate.overlaps_or_touches(self.rects[idx]) {
                    candidate = candidate.union(self.rects[idx]);
                    self.rects.swap_remove(idx);
                    merged_any = true;
                } else {
                    idx += 1;
                }
            }
            if !merged_any {
                break;
            }
        }

        if candidate == self.output_bounds {
            self.invalidate_all();
            return;
        }

        self.rects.push(candidate);

        if self.rects.len() > MAX_DAMAGE_RECTS {
            let mut bounds = self.rects[0];
            for &r in &self.rects[1..] {
                bounds = bounds.union(r);
            }
            self.rects.clear();
            if bounds == self.output_bounds {
                self.full_damage = true;
            } else if !bounds.is_empty() {
                self.rects.push(bounds);
            }
        }
    }

    /// Record multiple damaged rectangles.
    pub fn add_rects(&mut self, rects: &[Rect]) {
        for &r in rects {
            self.add_rect(r);
        }
    }

    /// Return the current pairwise-disjoint damaged rectangles clipped to output bounds.
    pub fn damage_rects(&self) -> Vec<Rect> {
        if self.output_bounds.is_empty() {
            return Vec::new();
        }
        if self.full_damage {
            return vec![self.output_bounds];
        }
        self.rects.clone()
    }

    /// Output bounds currently tracked.
    #[inline]
    pub const fn output_bounds(&self) -> Rect {
        self.output_bounds
    }

    /// Returns `true` if no pixels are currently marked dirty.
    #[inline]
    pub fn is_empty(&self) -> bool {
        !self.full_damage && self.rects.is_empty()
    }

    /// Returns `true` if the entire output is currently marked dirty.
    #[inline]
    pub const fn is_full(&self) -> bool {
        self.full_damage
    }

    /// Clear accumulated damage after presenting a frame.
    pub fn clear(&mut self) {
        self.rects.clear();
        self.full_damage = false;
    }

    /// Normalize an arbitrary slice of rectangles into clipped, non-empty, strictly
    /// pairwise-disjoint rectangles within `bounds`.
    pub fn normalize_disjoint(bounds: Rect, rects: &[Rect]) -> Vec<Rect> {
        if bounds.is_empty() || rects.is_empty() {
            return Vec::new();
        }
        let mut tracker = Self {
            output_bounds: bounds,
            rects: Vec::with_capacity(rects.len().min(MAX_DAMAGE_RECTS)),
            full_damage: false,
        };
        tracker.add_rects(rects);
        tracker.damage_rects()
    }
}

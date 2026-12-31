//! Per-frame dirty-region damage tracker with bounded pairwise-disjoint coalescing.

use crate::scene::{DrawCmd, DrawList, TextureStore};
use crate::types::{Rect, TextureId};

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

/// Collect `(TextureId, generation)` pairs for all textures referenced by `list`.
pub fn collect_texture_generations(
    list: &DrawList,
    textures: &TextureStore,
) -> Vec<(TextureId, Option<u64>)> {
    let mut out = Vec::new();
    for cmd in list.commands() {
        if let DrawCmd::TextureBlit { texture_id, .. } = cmd
            && !out.iter().any(|(id, _)| id == texture_id)
        {
            out.push((*texture_id, textures.generation(*texture_id)));
        }
    }
    out
}

/// Conservatively compute minimal pairwise-disjoint damage rectangles between `prev` and `curr`
/// draw lists (accounting for texture content generations).
pub fn diff_draw_lists(
    bounds: Rect,
    prev: &DrawList,
    prev_tex_gens: &[(TextureId, Option<u64>)],
    curr: &DrawList,
    curr_textures: &TextureStore,
) -> Vec<Rect> {
    if bounds.is_empty() {
        return Vec::new();
    }
    let gen_changed = |id: TextureId| {
        prev_tex_gens
            .iter()
            .find(|(tid, _)| *tid == id)
            .and_then(|(_, g)| *g)
            != curr_textures.generation(id)
    };
    if prev == curr
        && !curr.commands().iter().any(|cmd| {
            matches!(cmd, DrawCmd::TextureBlit { texture_id, .. } if gen_changed(*texture_id))
        })
    {
        return Vec::new();
    }
    let mut tracker = DamageTracker {
        output_bounds: bounds,
        rects: Vec::with_capacity(MAX_DAMAGE_RECTS),
        full_damage: false,
    };
    let (p_cmds, c_cmds) = (prev.commands(), curr.commands());
    let shared = p_cmds.len().min(c_cmds.len());
    let mut stack: Vec<Option<Rect>> = vec![Some(bounds)];
    let add_bounds = |tr: &mut DamageTracker, cmd: &DrawCmd, active: Option<Rect>| {
        if let (Some(ac), Some(cb)) = (active, cmd.bounds(bounds))
            && let Some(hit) = cb.intersect(ac)
        {
            tr.add_rect(hit);
        }
    };
    for (pc, cc) in p_cmds[..shared].iter().zip(&c_cmds[..shared]) {
        match (pc, cc) {
            (DrawCmd::ClipPush(pr), DrawCmd::ClipPush(cr)) if pr == cr => {
                stack.push(
                    stack
                        .last()
                        .copied()
                        .flatten()
                        .and_then(|c| c.intersect(*pr)),
                );
            }
            (DrawCmd::ClipPop, DrawCmd::ClipPop) if stack.len() > 1 => {
                stack.pop();
            }
            (DrawCmd::ClipPush(_) | DrawCmd::ClipPop, _)
            | (_, DrawCmd::ClipPush(_) | DrawCmd::ClipPop) => return vec![bounds],
            _ => {
                let tex_dirty = matches!(cc, DrawCmd::TextureBlit { texture_id, .. } if gen_changed(*texture_id));
                if pc != cc || tex_dirty {
                    if matches!(pc, DrawCmd::Clear(_)) || matches!(cc, DrawCmd::Clear(_)) {
                        return vec![bounds];
                    }
                    let active = stack.last().copied().flatten();
                    add_bounds(&mut tracker, pc, active);
                    add_bounds(&mut tracker, cc, active);
                }
            }
        }
    }
    for tail in [&p_cmds[shared..], &c_cmds[shared..]] {
        let mut st = stack.clone();
        for cmd in tail {
            match cmd {
                DrawCmd::ClipPush(r) => {
                    st.push(st.last().copied().flatten().and_then(|c| c.intersect(*r)));
                }
                DrawCmd::ClipPop if st.len() > 1 => {
                    st.pop();
                }
                DrawCmd::ClipPop => {}
                DrawCmd::Clear(_) => return vec![bounds],
                _ => add_bounds(&mut tracker, cmd, st.last().copied().flatten()),
            }
        }
    }
    tracker.damage_rects()
}

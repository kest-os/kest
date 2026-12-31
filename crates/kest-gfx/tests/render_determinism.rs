//! Tier 1 deterministic rendering, damage equivalence, geometry, font, and WCAG tests.

use kest_gfx::{
    Color, DamageTracker, DrawList, Framebuffer, GLYPH_HEIGHT, GLYPH_WIDTH, MAX_CLIP_DEPTH,
    MAX_DAMAGE_RECTS, PixelFormat, Rect, Renderer, TextureId, TextureStore, lookup_glyph,
    measure_text, render_damaged, render_full,
};
use kest_pal::SimRng;
use kest_proto::Error;

fn test_seed() -> u64 {
    std::env::var("SEED")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(42)
}

#[derive(Clone)]
struct SimWindow {
    rect: Rect,
    radius: u16,
    border: u16,
    fill: Color,
    border_color: Color,
    shadow_blur: u16,
    shadow_spread: u16,
    shadow_ox: i32,
    shadow_oy: i32,
    label: String,
    use_gradient: bool,
    grad_bottom: Color,
    tex_opacity: u8,
}

impl SimWindow {
    fn visual_bounds(&self) -> Rect {
        let shadow_base = Rect::new(
            self.rect.x.saturating_add(self.shadow_ox),
            self.rect.y.saturating_add(self.shadow_oy),
            self.rect.width,
            self.rect.height,
        )
        .inset(
            -(i32::from(self.shadow_spread) + i32::from(self.shadow_blur)),
            -(i32::from(self.shadow_spread) + i32::from(self.shadow_blur)),
        );
        self.rect.union(shadow_base)
    }
}

fn rand_color(rng: &mut SimRng, alpha: u8) -> Color {
    let v = rng.next_u64();
    Color::rgba(
        (v & 0xFF) as u8,
        ((v >> 8) & 0xFF) as u8,
        ((v >> 16) & 0xFF) as u8,
        alpha,
    )
}

fn rand_window(rng: &mut SimRng, w_max: u32, h_max: u32, idx: usize) -> SimWindow {
    let w = 28 + (rng.next_u64() % 64) as u32;
    let h = 24 + (rng.next_u64() % 52) as u32;
    let x = -8 + (rng.next_u64() % u64::from(w_max + 8)) as i32;
    let y = -8 + (rng.next_u64() % u64::from(h_max + 8)) as i32;
    let alpha = if rng.next_u64().is_multiple_of(3) {
        190
    } else {
        255
    };
    SimWindow {
        rect: Rect::new(x, y, w, h),
        radius: (rng.next_u64() % 12) as u16,
        border: (rng.next_u64() % 4) as u16,
        fill: rand_color(rng, alpha),
        border_color: rand_color(rng, 230),
        shadow_blur: (rng.next_u64() % 8) as u16,
        shadow_spread: (rng.next_u64() % 3) as u16,
        shadow_ox: (rng.next_u64() % 5) as i32 - 2,
        shadow_oy: (rng.next_u64() % 5) as i32 - 1,
        label: format!("W{idx}:ok"),
        use_gradient: rng.next_u64().is_multiple_of(2),
        grad_bottom: rand_color(rng, 255),
        tex_opacity: 120 + (rng.next_u64() % 136) as u8,
    }
}

fn build_scene(bg: Color, windows: &[SimWindow], tex_id: TextureId) -> DrawList {
    let mut list = DrawList::new();
    list.clear(bg).unwrap();
    for (i, win) in windows.iter().enumerate() {
        list.shadow(
            win.rect,
            win.radius,
            win.shadow_spread,
            win.shadow_blur,
            win.shadow_ox,
            win.shadow_oy,
            Color::rgba(0, 0, 0, 96),
        )
        .unwrap();
        list.rounded_rect(win.rect, win.radius, win.fill, win.border, win.border_color)
            .unwrap();
        let inner = win.rect.inset(4, 4);
        if !inner.is_empty() {
            list.push_clip(inner).unwrap();
            if win.use_gradient {
                list.linear_gradient(inner, win.fill.with_alpha(200), win.grad_bottom)
                    .unwrap();
            }
            if i % 2 == 0 {
                let tex_dst = Rect::new(
                    inner.x + 2,
                    inner.y + 2,
                    (inner.width / 2).max(4),
                    (inner.height / 2).max(4),
                );
                list.texture_blit(tex_dst, 0, 0, tex_id, win.tex_opacity, 4)
                    .unwrap();
            }
            list.text(inner.x + 2, inner.y + 2, &win.label, Color::WHITE, 1)
                .unwrap();
            list.pop_clip().unwrap();
        }
    }
    list
}

fn make_checker_texture(width: u32, height: u32, format: PixelFormat) -> Vec<u8> {
    let mut pixels = vec![0u8; (width * height * 4) as usize];
    for y in 0..height {
        for x in 0..width {
            let off = ((y * width + x) * 4) as usize;
            let checker = ((x / 4) + (y / 4)).is_multiple_of(2);
            let (r, g, b, a) = if checker {
                (220u8, 80u8, 40u8, 255u8)
            } else if format == PixelFormat::Argb8888 {
                (25u8, 100u8, 138u8, 160u8)
            } else if format == PixelFormat::Argb8888Straight {
                (40u8, 160u8, 220u8, 160u8)
            } else {
                (40u8, 160u8, 220u8, 255u8)
            };
            pixels[off] = b;
            pixels[off + 1] = g;
            pixels[off + 2] = r;
            pixels[off + 3] = a;
        }
    }
    pixels
}

#[test]
fn damage_equivalence_500_randomized_frames() {
    let seed = test_seed();
    let mut rng = SimRng::new(seed);
    let (w, h) = (160u32, 120u32);

    let mut textures = TextureStore::new();
    let tex_id = TextureId(1);
    let tex_pixels = make_checker_texture(24, 24, PixelFormat::Argb8888);
    textures
        .insert(tex_id, 24, 24, 24 * 4, PixelFormat::Argb8888, tex_pixels)
        .unwrap();

    let mut bg = Color::from_hex(0x161925);
    let mut windows: Vec<SimWindow> = (0..5).map(|i| rand_window(&mut rng, w, h, i)).collect();

    let mut fb_damaged = Framebuffer::new(w, h).unwrap();
    let mut fb_full = Framebuffer::new(w, h).unwrap();
    let mut tracker = DamageTracker::new(w, h);

    // Frame 0: initial full paint.
    let list0 = build_scene(bg, &windows, tex_id);
    let dmg0 = tracker.damage_rects();
    render_damaged(&mut fb_damaged, &list0, &textures, &dmg0).unwrap();
    render_full(&mut fb_full, &list0, &textures).unwrap();
    assert_eq!(fb_damaged.diff_pixels(&fb_full), Some(0));
    tracker.clear();

    // 500 randomized multi-frame mutations.
    for frame in 1..=500u32 {
        if frame % 50 == 0 {
            // Simulate theme switch / wallpaper change -> full invalidation.
            bg = rand_color(&mut rng, 255);
            tracker.invalidate_all();
        } else {
            let mutations = 1 + (rng.next_u64() % 3) as usize;
            for _ in 0..mutations {
                let idx = (rng.next_u64() as usize) % windows.len();
                let old_bounds = windows[idx].visual_bounds();
                windows[idx] = rand_window(&mut rng, w, h, idx);
                let new_bounds = windows[idx].visual_bounds();
                tracker.add_rect(old_bounds);
                tracker.add_rect(new_bounds);
            }
        }

        let dirty = tracker.damage_rects();
        assert!(dirty.len() <= MAX_DAMAGE_RECTS);
        // Verify pairwise disjointness invariant.
        for i in 0..dirty.len() {
            for j in (i + 1)..dirty.len() {
                assert!(
                    !dirty[i].overlaps_or_touches(dirty[j]),
                    "seed={seed} frame={frame}: overlapping/touching damage rects {:?} and {:?}",
                    dirty[i],
                    dirty[j]
                );
            }
        }

        let list = build_scene(bg, &windows, tex_id);
        render_damaged(&mut fb_damaged, &list, &textures, &dirty).unwrap();
        render_full(&mut fb_full, &list, &textures).unwrap();

        let diffs = fb_damaged.diff_pixels(&fb_full).unwrap();
        assert_eq!(
            diffs, 0,
            "seed={seed} frame={frame}: damage rendering diverged by {diffs} pixels"
        );
        assert_eq!(fb_damaged.crc32(), fb_full.crc32());
        tracker.clear();
    }
}

#[test]
fn damage_tracker_coalesces_above_cap() {
    let mut tracker = DamageTracker::new(400, 400);
    tracker.clear();
    assert!(tracker.is_empty());

    // Insert 20 non-overlapping 4x4 rects spaced by 16px.
    for i in 0..20 {
        let x = (i % 5) * 32;
        let y = (i / 5) * 32;
        tracker.add_rect(Rect::new(x, y, 4, 4));
    }
    let dirty = tracker.damage_rects();
    assert!(dirty.len() <= MAX_DAMAGE_RECTS);
    assert_eq!(
        dirty.len(),
        1,
        "exceeding MAX_DAMAGE_RECTS must coalesce to bounding box"
    );
    assert_eq!(dirty[0], Rect::new(0, 0, 4 * 32 + 4, 3 * 32 + 4));
}

#[test]
fn rounded_rect_aa_symmetry_and_borders() {
    for &(w, h) in &[(40u32, 30u32), (41u32, 31u32)] {
        let mut fb = Framebuffer::new(64, 64).unwrap();
        let rect = Rect::new(10, 12, w, h);
        let fill = Color::rgb(40, 120, 220);
        let border = Color::rgb(250, 200, 60);
        let mut list = DrawList::new();
        list.clear(Color::BLACK).unwrap();
        list.rounded_rect(rect, 10, fill, 3, border).unwrap();
        render_full(&mut fb, &list, &TextureStore::new()).unwrap();

        // Exact 4-quadrant mirror symmetry.
        for dy in 0..h {
            for dx in 0..w {
                let p_tl = fb.get_pixel_rgb(10 + dx, 12 + dy).unwrap();
                let p_tr = fb.get_pixel_rgb(10 + w - 1 - dx, 12 + dy).unwrap();
                let p_bl = fb.get_pixel_rgb(10 + dx, 12 + h - 1 - dy).unwrap();
                let p_br = fb.get_pixel_rgb(10 + w - 1 - dx, 12 + h - 1 - dy).unwrap();
                assert_eq!(p_tl, p_tr, "X symmetry failed at ({dx},{dy}) for {w}x{h}");
                assert_eq!(p_tl, p_bl, "Y symmetry failed at ({dx},{dy}) for {w}x{h}");
                assert_eq!(p_tl, p_br, "XY symmetry failed at ({dx},{dy}) for {w}x{h}");
            }
        }

        // Far corner outside radius must remain background black.
        assert_eq!(fb.get_pixel_rgb(10, 12), Some((0, 0, 0)));
        // Center pixel must match fill color exactly.
        assert_eq!(
            fb.get_pixel_rgb(10 + w / 2, 12 + h / 2),
            Some((fill.r, fill.g, fill.b))
        );
        // Top-edge middle pixel (inside 3px border) must match border color exactly.
        assert_eq!(
            fb.get_pixel_rgb(10 + w / 2, 12 + 1),
            Some((border.r, border.g, border.b))
        );
        // Verify smooth anti-aliasing exists along the rounded corner arc (intermediate values).
        let mut has_aa = false;
        for dy in 0..10 {
            for dx in 0..10 {
                let (r, g, b) = fb.get_pixel_rgb(10 + dx, 12 + dy).unwrap();
                if r > 0 && r < border.r && g > 0 && b < border.b {
                    has_aa = true;
                }
            }
        }
        assert!(
            has_aa,
            "expected smooth analytic AA pixels along rounded corner"
        );
    }
}

#[test]
fn shadow_monotonic_falloff_and_bounds() {
    let mut fb = Framebuffer::new(100, 100).unwrap();
    let rect = Rect::new(30, 30, 40, 40);
    let mut list = DrawList::new();
    list.clear(Color::WHITE).unwrap();
    list.shadow(rect, 6, 0, 10, 0, 0, Color::rgba(0, 0, 0, 200))
        .unwrap();
    render_full(&mut fb, &list, &TextureStore::new()).unwrap();

    // Moving right from center x=50 to x=85 along y=50: brightness must increase monotonically
    // (shadow darkness decreases monotonically) and hit pure white at x >= 80 (30 + 40 + blur 10).
    let mut prev_r = 0u8;
    for x in 50..=85 {
        let (r, g, b) = fb.get_pixel_rgb(x, 50).unwrap();
        assert_eq!(r, g);
        assert_eq!(g, b);
        assert!(r >= prev_r, "shadow not monotonic at x={x}: {r} < {prev_r}");
        prev_r = r;
    }
    assert_eq!(fb.get_pixel_rgb(50, 50).unwrap().0, 55); // 255 - 200
    assert_eq!(fb.get_pixel_rgb(80, 50), Some((255, 255, 255)));
    assert_eq!(fb.get_pixel_rgb(85, 50), Some((255, 255, 255)));
}

#[test]
fn clip_stack_nesting_and_validation() {
    let mut fb = Framebuffer::new(64, 64).unwrap();
    let mut list = DrawList::new();
    list.clear(Color::BLACK).unwrap();
    list.push_clip(Rect::new(10, 10, 40, 40)).unwrap();
    list.push_clip(Rect::new(20, 20, 40, 40)).unwrap(); // intersection: [20..50, 20..50]
    list.fill_rect(Rect::new(0, 0, 64, 64), Color::rgb(10, 200, 30))
        .unwrap();
    list.pop_clip().unwrap();
    list.pop_clip().unwrap();

    render_full(&mut fb, &list, &TextureStore::new()).unwrap();
    assert_eq!(fb.get_pixel_rgb(15, 15), Some((0, 0, 0)));
    assert_eq!(fb.get_pixel_rgb(20, 20), Some((10, 200, 30)));
    assert_eq!(fb.get_pixel_rgb(49, 49), Some((10, 200, 30)));
    assert_eq!(fb.get_pixel_rgb(50, 50), Some((0, 0, 0)));

    // Unbalanced clip stack must be rejected.
    let mut bad = DrawList::new();
    assert_eq!(bad.pop_clip(), Err(Error::InvalidInput));
    bad.push_clip(Rect::new(0, 0, 10, 10)).unwrap();
    assert_eq!(bad.validate(), Err(Error::InvalidInput));
    assert_eq!(
        render_full(&mut fb, &bad, &TextureStore::new()),
        Err(Error::InvalidInput)
    );

    // Exceeding MAX_CLIP_DEPTH must be rejected.
    let mut deep = DrawList::new();
    for _ in 0..MAX_CLIP_DEPTH {
        deep.push_clip(Rect::new(0, 0, 10, 10)).unwrap();
    }
    assert_eq!(
        deep.push_clip(Rect::new(0, 0, 10, 10)),
        Err(Error::InvalidInput)
    );
}

#[test]
fn alpha_blending_exact_integer_math() {
    let mut fb = Framebuffer::new(16, 16).unwrap();
    let mut list = DrawList::new();
    list.clear(Color::rgb(100, 50, 200)).unwrap();
    list.fill_rect(Rect::new(0, 0, 16, 16), Color::rgba(200, 150, 0, 128))
        .unwrap();
    render_full(&mut fb, &list, &TextureStore::new()).unwrap();

    // Expected exact rounding: (src * 128 + dst * 127 + 127) / 255.
    let blend = |src: u32, dst: u32| -> u8 { ((src * 128 + dst * 127 + 127) / 255) as u8 };
    assert_eq!(
        fb.get_pixel_rgb(8, 8),
        Some((blend(200, 100), blend(150, 50), blend(0, 200)))
    );
}

#[test]
fn glyph_atlas_coverage_bounds_and_scaling() {
    // Every printable non-space ASCII char + all required UI/box-drawing glyphs have lit pixels.
    for b in 0x21u8..=0x7Eu8 {
        let ch = char::from(b);
        let bmp = lookup_glyph(ch);
        assert!(
            bmp.iter().any(|&row| row != 0),
            "ASCII glyph '{ch}' (0x{b:02x}) is blank"
        );
    }
    for ch in ['●', '○', '▸', '✓', '×', '─', '│', '┌', '┐', '└', '┘'] {
        let bmp = lookup_glyph(ch);
        assert!(bmp.iter().any(|&row| row != 0), "UI glyph '{ch}' is blank");
    }

    assert_eq!(measure_text("", 1), (0, 0));
    assert_eq!(measure_text("Kest", 1), (4 * GLYPH_WIDTH, GLYPH_HEIGHT));
    assert_eq!(
        measure_text("Kest", 2),
        (4 * GLYPH_WIDTH * 2, GLYPH_HEIGHT * 2)
    );
    assert_eq!(
        measure_text("Kest", 3),
        (4 * GLYPH_WIDTH * 3, GLYPH_HEIGHT * 3)
    );
    assert_eq!(
        measure_text("ab\ncdef", 2),
        (4 * GLYPH_WIDTH * 2, 2 * GLYPH_HEIGHT * 2)
    );

    // Render text partially offscreen and verify clean clipping without panic.
    let mut fb = Framebuffer::new(32, 32).unwrap();
    let mut list = DrawList::new();
    list.clear(Color::BLACK).unwrap();
    list.text(-4, -4, "Kest ●✓", Color::WHITE, 2).unwrap();
    render_full(&mut fb, &list, &TextureStore::new()).unwrap();
    let lit = (0..32)
        .flat_map(|y| (0..32).map(move |x| (x, y)))
        .filter(|&(x, y)| fb.get_pixel_rgb(x, y) == Some((255, 255, 255)))
        .count();
    assert!(lit > 20, "expected lit glyph pixels, got {lit}");
}

#[test]
fn texture_blit_opacity_scaling_and_rounded_clip() {
    let mut textures = TextureStore::new();
    let id = TextureId(7);
    let pixels = make_checker_texture(8, 8, PixelFormat::Xrgb8888);
    textures
        .insert(id, 8, 8, 8 * 4, PixelFormat::Xrgb8888, pixels)
        .unwrap();

    let mut fb = Framebuffer::new(48, 48).unwrap();
    let mut list = DrawList::new();
    list.clear(Color::BLACK).unwrap();
    list.texture_blit(Rect::new(8, 8, 32, 32), 0, 0, id, 128, 10)
        .unwrap();
    render_full(&mut fb, &list, &textures).unwrap();

    // Rounded corner outside radius remains untouched black.
    assert_eq!(fb.get_pixel_rgb(8, 8), Some((0, 0, 0)));
    // Center pixel is blended at opacity 128 against black.
    let center = fb.get_pixel_rgb(24, 24).unwrap();
    assert!(center.0 > 0 || center.1 > 0 || center.2 > 0);
    assert!(center.0 <= 120 && center.1 <= 120 && center.2 <= 120);

    // Check RGB24 export matches framebuffer dimensions and pixel values.
    let rgb24 = fb.to_rgb24();
    assert_eq!(rgb24.len(), 48 * 48 * 3);
    let off = (24 * 48 + 24) * 3;
    assert_eq!((rgb24[off], rgb24[off + 1], rgb24[off + 2]), center);
}

#[test]
fn wcag_contrast_ratio_and_rect_geometry() {
    assert!((Color::BLACK.relative_luminance() - 0.0).abs() < 1e-12);
    assert!((Color::WHITE.relative_luminance() - 1.0).abs() < 1e-12);
    assert!((Color::BLACK.contrast_ratio(Color::WHITE) - 21.0).abs() < 1e-9);
    assert!((Color::WHITE.contrast_ratio(Color::BLACK) - 21.0).abs() < 1e-9);
    let mid = Color::from_hex(0x595959);
    assert!((mid.contrast_ratio(mid) - 1.0).abs() < 1e-12);
    // #767676 on #FFFFFF is the canonical WCAG 2.1 AA boundary (~4.54:1).
    let aa_gray = Color::from_hex(0x767676);
    assert!(aa_gray.meets_wcag_aa(Color::WHITE));
    assert!(!aa_gray.meets_wcag_aaa(Color::WHITE));
    // #595959 on #FFFFFF is the canonical WCAG 2.1 AAA boundary (~7.00:1).
    assert!(mid.meets_wcag_aaa(Color::WHITE));

    // Overflow-safe Rect ops.
    let huge = Rect::new(i32::MAX - 10, i32::MAX - 10, 100, 100);
    assert!(huge.contains(i32::MAX, i32::MAX));
    assert!(
        huge.intersect(Rect::new(i32::MAX - 5, i32::MAX - 5, 20, 20))
            .is_some()
    );
    assert_eq!(
        Rect::new(0, 0, 100, 50).scale_fractional(180),
        Rect::new(0, 0, 150, 75)
    );
    // Adjacent tiles remain gap-free under fractional scaling (e.g. 1.25x = 150/120).
    let a = Rect::new(0, 0, 13, 10).scale_fractional(150);
    let b = Rect::new(13, 0, 17, 10).scale_fractional(150);
    assert_eq!(a.right(), i64::from(b.x));

    // End-to-end headless Renderer smoke check.
    let mut renderer = Renderer::headless(64, 64).unwrap();
    let mut list = DrawList::new();
    list.clear(Color::from_hex(0x112233)).unwrap();
    let dirty = renderer
        .render_and_present(&list, &TextureStore::new())
        .unwrap();
    assert_eq!(dirty, vec![Rect::new(0, 0, 64, 64)]);
    assert_eq!(
        renderer.framebuffer().get_pixel_rgb(0, 0),
        Some((0x11, 0x22, 0x33))
    );
    renderer.resize(32, 32).unwrap();
    assert!(renderer.damage_mut().is_full());

    // Minor #9: reject signed hex strings.
    assert_eq!(Color::parse_hex("+112233"), Err(Error::InvalidInput));
    assert_eq!(Color::parse_hex("#+11223"), Err(Error::InvalidInput));
    assert_eq!(Color::parse_hex("-112233"), Err(Error::InvalidInput));
    assert_eq!(
        Color::parse_hex("#112233"),
        Ok(Color::rgb(0x11, 0x22, 0x33))
    );
}

#[test]
fn texture_blit_extreme_i32_min_dst_no_overflow() {
    let mut textures = TextureStore::new();
    let id = TextureId(99);
    let pixels = make_checker_texture(8, 8, PixelFormat::Xrgb8888);
    textures
        .insert(id, 8, 8, 8 * 4, PixelFormat::Xrgb8888, pixels)
        .unwrap();

    let mut fb = Framebuffer::new(32, 16).unwrap();
    let mut list = DrawList::new();
    list.clear(Color::BLACK).unwrap();
    // I4 + Minor #7: extreme origin + u32::MAX width must not panic or overflow.
    list.texture_blit(Rect::new(i32::MIN, 0, u32::MAX, 8), 0, 0, id, 255, 0)
        .unwrap();
    render_full(&mut fb, &list, &textures).unwrap();
    assert!(fb.get_pixel_rgb(0, 0).is_some());
}

#[test]
fn damage_equivalence_overlapping_rects_and_no_clear_translucent() {
    let mut list = DrawList::new();
    // Deliberately NO Clear command; translucent red over default black background.
    list.fill_rect(Rect::new(0, 0, 32, 32), Color::rgba(255, 0, 0, 128))
        .unwrap();

    let mut fb_full = Framebuffer::new(32, 32).unwrap();
    render_full(&mut fb_full, &list, &TextureStore::new()).unwrap();

    // (a) Overlapping damage rects [0..20] and [10..32] must NOT double-blend the overlap.
    let mut fb_overlap = Framebuffer::new(32, 32).unwrap();
    let overlapping = [Rect::new(0, 0, 20, 32), Rect::new(10, 0, 22, 32)];
    render_damaged(&mut fb_overlap, &list, &TextureStore::new(), &overlapping).unwrap();
    assert_eq!(
        fb_overlap.diff_pixels(&fb_full),
        Some(0),
        "overlapping damage rects must produce 0 diffs vs render_full"
    );

    // (b) Second-frame partial damage over an already-painted translucent framebuffer
    // without a Clear command must still match render_full with 0 diffs.
    let mut fb_second = fb_full.clone();
    render_damaged(
        &mut fb_second,
        &list,
        &TextureStore::new(),
        &[Rect::new(4, 4, 12, 12)],
    )
    .unwrap();
    assert_eq!(
        fb_second.diff_pixels(&fb_full),
        Some(0),
        "partial damage replay without Clear must produce 0 diffs vs render_full"
    );
}

#[test]
fn premultiplied_argb8888_blending_and_subrect_crop() {
    let mut textures = TextureStore::new();

    // I6: 50% premultiplied white (0x80, 0x80, 0x80, 0x80) over opaque white -> (255, 255, 255).
    let premul_id = TextureId(10);
    let premul_px = [0x80u8, 0x80, 0x80, 0x80].repeat(4);
    textures
        .insert(premul_id, 2, 2, 8, PixelFormat::Argb8888, premul_px)
        .unwrap();

    // Malformed >alpha premultiplied pixel must clamp safely to 255.
    let malformed_id = TextureId(11);
    let malformed_px = [0xFFu8, 0xFF, 0xFF, 0x80].repeat(4);
    textures
        .insert(malformed_id, 2, 2, 8, PixelFormat::Argb8888, malformed_px)
        .unwrap();

    // Straight-alpha variant blends (128 * 128 + 255 * 127) / 255 = 191.
    let straight_id = TextureId(12);
    let straight_px = [0x80u8, 0x80, 0x80, 0x80].repeat(4);
    textures
        .insert(
            straight_id,
            2,
            2,
            8,
            PixelFormat::Argb8888Straight,
            straight_px,
        )
        .unwrap();

    let mut fb = Framebuffer::new(16, 16).unwrap();
    let mut list = DrawList::new();
    list.clear(Color::WHITE).unwrap();
    list.texture_blit(Rect::new(0, 0, 2, 2), 0, 0, premul_id, 255, 0)
        .unwrap();
    list.texture_blit(Rect::new(4, 0, 2, 2), 0, 0, malformed_id, 255, 0)
        .unwrap();
    list.texture_blit(Rect::new(8, 0, 2, 2), 0, 0, straight_id, 255, 0)
        .unwrap();
    render_full(&mut fb, &list, &textures).unwrap();

    assert_eq!(fb.get_pixel_rgb(0, 0), Some((255, 255, 255)));
    assert_eq!(fb.get_pixel_rgb(4, 0), Some((255, 255, 255)));
    assert_eq!(fb.get_pixel_rgb(8, 0), Some((191, 191, 191)));

    // Minor #8: sub-rect cropping selects only the requested quadrant of a 4x4 texture.
    let atlas_id = TextureId(13);
    let mut atlas = vec![0u8; 4 * 4 * 4];
    for y in 0..4u32 {
        for x in 0..4u32 {
            let off = ((y * 4 + x) * 4) as usize;
            let (r, g, b) = if x >= 2 && y >= 2 {
                (10u8, 200u8, 40u8)
            } else {
                (200u8, 10u8, 10u8)
            };
            atlas[off] = b;
            atlas[off + 1] = g;
            atlas[off + 2] = r;
            atlas[off + 3] = 255;
        }
    }
    textures
        .insert(atlas_id, 4, 4, 16, PixelFormat::Xrgb8888, atlas)
        .unwrap();

    let mut fb_crop = Framebuffer::new(8, 8).unwrap();
    let mut crop_list = DrawList::new();
    crop_list.clear(Color::BLACK).unwrap();
    crop_list
        .texture_blit_subrect(Rect::new(0, 0, 4, 4), 2, 2, 2, 2, atlas_id, 255, 0)
        .unwrap();
    render_full(&mut fb_crop, &crop_list, &textures).unwrap();
    for y in 0..4 {
        for x in 0..4 {
            assert_eq!(fb_crop.get_pixel_rgb(x, y), Some((10, 200, 40)));
        }
    }
}

#[test]
fn span_fast_paths_match_clipped_reference_bit_for_bit() {
    let mut textures = TextureStore::new();
    let tex_id = TextureId(77);
    let (tw, th) = (40u32, 32u32);
    let mut tex_px = vec![0u8; (tw * th * 4) as usize];
    for y in 0..th {
        for x in 0..tw {
            let off = ((y * tw + x) * 4) as usize;
            tex_px[off] = ((x * 5 + y * 3) & 0xFF) as u8;
            tex_px[off + 1] = ((x * 7 + y * 11) & 0xFF) as u8;
            tex_px[off + 2] = ((x * 13 + y * 2) & 0xFF) as u8;
            // Deliberately non-0xFF padding byte in Xrgb8888 to verify output forces 0xFF.
            tex_px[off + 3] = ((x + y) & 0x7F) as u8;
        }
    }
    textures
        .insert(tex_id, tw, th, tw * 4, PixelFormat::Xrgb8888, tex_px)
        .unwrap();

    let mut list = DrawList::new();
    list.clear(Color::rgb(18, 22, 30)).unwrap();
    list.shadow(
        Rect::new(8, 8, 56, 44),
        10,
        2,
        8,
        2,
        4,
        Color::rgba(0, 0, 0, 140),
    )
    .unwrap();
    list.rounded_rect(
        Rect::new(8, 8, 56, 44),
        10,
        Color::rgb(40, 50, 70),
        2,
        Color::rgba(120, 180, 255, 220),
    )
    .unwrap();
    list.rounded_rect(
        Rect::new(14, 14, 44, 32),
        6,
        Color::rgba(200, 120, 60, 130),
        1,
        Color::rgb(255, 200, 100),
    )
    .unwrap();
    list.rounded_rect(
        Rect::new(4, 4, 64, 52),
        8,
        Color::rgba(0, 0, 0, 0),
        1,
        Color::rgb(90, 210, 160),
    )
    .unwrap();
    list.texture_blit(Rect::new(16, 16, tw, th), 0, 0, tex_id, 255, 8)
        .unwrap();
    list.texture_blit(Rect::new(2, 2, tw, th), 0, 0, tex_id, 255, 0)
        .unwrap();

    let (w, h) = (72u32, 60u32);
    let mut fb_fast = Framebuffer::new(w, h).unwrap();
    render_full(&mut fb_fast, &list, &textures).unwrap();

    // Render using narrow 2px vertical strips so interior spans either split or fall back to
    // per-pixel SDF evaluation, verifying 0 differing pixels everywhere.
    let mut fb_strips = Framebuffer::new(w, h).unwrap();
    for x in (0..w as i32).step_by(2) {
        render_damaged(&mut fb_strips, &list, &textures, &[Rect::new(x, 0, 2, h)]).unwrap();
    }
    assert_eq!(fb_fast.diff_pixels(&fb_strips), Some(0));

    // Verify Xrgb8888 1:1 blit wrote exact RGB and 0xFF alpha on every pixel of the unrounded blit.
    for y in 0..th {
        for x in 0..tw {
            let px = x + 2;
            let py = y + 2;
            let off = ((py * w + px) * 4) as usize;
            let raw = &fb_fast.as_bytes()[off..off + 4];
            assert_eq!(raw[0], ((x * 5 + y * 3) & 0xFF) as u8);
            assert_eq!(raw[1], ((x * 7 + y * 11) & 0xFF) as u8);
            assert_eq!(raw[2], ((x * 13 + y * 2) & 0xFF) as u8);
            assert_eq!(raw[3], 0xFF);
        }
    }
}

#[test]
fn opaque_occlusion_and_shadow_edges_match_unoccluded_tiles_bit_for_bit() {
    use kest_gfx::{collect_texture_generations, diff_draw_lists};

    let (w, h) = (320u32, 240u32);
    let mut textures = TextureStore::new();
    let tid = TextureId(90);
    let (tw, th) = (260u32, 160u32);
    let mut px = vec![0u8; (tw * th * 4) as usize];
    for y in 0..th {
        for x in 0..tw {
            let o = ((y * tw + x) * 4) as usize;
            px[o] = ((x + y * 3) & 0xFF) as u8;
            px[o + 1] = ((x * 2 + y) & 0xFF) as u8;
            px[o + 2] = ((x * 5 + y * 7) & 0xFF) as u8;
            px[o + 3] = 0xFF;
        }
    }
    textures
        .insert(tid, tw, th, tw * 4, PixelFormat::Xrgb8888, px.clone())
        .unwrap();

    let mut list = DrawList::new();
    list.clear(Color::rgb(11, 16, 27)).unwrap();
    list.linear_gradient(
        Rect::new(0, 0, w, h),
        Color::rgb(11, 16, 27),
        Color::rgb(30, 50, 80),
    )
    .unwrap();
    list.shadow(
        Rect::new(20, 36, 280, 188),
        10,
        2,
        12,
        0,
        4,
        Color::rgba(0, 0, 0, 140),
    )
    .unwrap();
    list.rounded_rect(
        Rect::new(20, 36, 280, 188),
        10,
        Color::rgb(22, 30, 44),
        2,
        Color::rgb(99, 179, 255),
    )
    .unwrap();
    list.texture_blit(Rect::new(30, 56, tw, th), 0, 0, tid, 255, 6)
        .unwrap();
    list.fill_rect(Rect::new(0, 0, w, 28), Color::rgb(13, 19, 31))
        .unwrap();

    let mut fb_full = Framebuffer::new(w, h).unwrap();
    render_full(&mut fb_full, &list, &textures).unwrap();

    // 32x32 tiles have area 1024 (< MIN_OCCLUDER_AREA 16384), disabling occlusion culling
    // completely so this proves 100% bit-exact equivalence between occluded and unoccluded paths.
    let mut fb_tiles = Framebuffer::new(w, h).unwrap();
    for ty in (0..h as i32).step_by(32) {
        for tx in (0..w as i32).step_by(32) {
            render_damaged(
                &mut fb_tiles,
                &list,
                &textures,
                &[Rect::new(tx, ty, 32, 32)],
            )
            .unwrap();
        }
    }
    assert_eq!(fb_full.diff_pixels(&fb_tiles), Some(0));

    // Verify diff_draw_lists: unchanged -> empty; texture update -> dst rect; small rect edit -> union.
    let bounds = Rect::new(0, 0, w, h);
    let gens = collect_texture_generations(&list, &textures);
    assert!(diff_draw_lists(bounds, &list, &gens, &list, &textures).is_empty());

    textures
        .insert(tid, tw, th, tw * 4, PixelFormat::Xrgb8888, px)
        .unwrap();
    let tex_dirty = diff_draw_lists(bounds, &list, &gens, &list, &textures);
    assert_eq!(tex_dirty, vec![Rect::new(30, 56, tw, th)]);

    let gens2 = collect_texture_generations(&list, &textures);
    let mut list2 = list.clone();
    list2
        .fill_rect(Rect::new(4, 4, 24, 18), Color::rgb(255, 255, 255))
        .unwrap();
    let tail_dirty = diff_draw_lists(bounds, &list, &gens2, &list2, &textures);
    assert_eq!(tail_dirty, vec![Rect::new(4, 4, 24, 18)]);

    // Incomplete prev_tex_gens must still detect TextureBlit generation mismatch on identical lists.
    let missing_gen_dirty = diff_draw_lists(bounds, &list, &[], &list, &textures);
    assert_eq!(missing_gen_dirty, vec![Rect::new(30, 56, tw, th)]);

    // Non-zero-origin bounds must preserve offset coordinates instead of clipping to (0, 0).
    let off_bounds = Rect::new(100, 50, 80, 60);
    let mut off_a = DrawList::new();
    let mut off_b = DrawList::new();
    off_b
        .fill_rect(Rect::new(110, 60, 20, 15), Color::WHITE)
        .unwrap();
    assert_eq!(
        diff_draw_lists(off_bounds, &off_a, &[], &off_b, &textures),
        vec![Rect::new(110, 60, 20, 15)]
    );
    let _ = &mut off_a;
}

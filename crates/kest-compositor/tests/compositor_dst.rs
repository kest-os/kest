//! Tier 1 deterministic simulation tests (DST) for `kest-compositor`.
//!
//! Covers:
//! 1. Seeded (`SEED`, default 42) 1,500-op layout & focus property fuzzer
//! 2. Multi-monitor + fractional HiDPI (`120`, `150`, `180`, `240`) & `preferred_scale`
//! 3. 60Hz / 120Hz / 240Hz `SimPal` (`Clock`) animation convergence & `reduced_motion`
//! 4. Full Wayland protocol bridge round-trip (SHM pixels in framebuffer + clipboard sync)
//! 5. Lossless full/window/region RGB24 + multi-block PNG screenshot encode/decode
//! 6. Live `kest-state` next-frame config updates (gaps, layout, theme, scale)
//! 7. Hit-testing z-order, interactive floating move/resize, and keybinding dispatch

use std::collections::VecDeque;

use kest_compositor::compositor::keycodes;
use kest_compositor::{
    ChromePalette, Compositor, CompositorAction, CompositorConfig, Direction, Insets, KeyEvent,
    KeyMods, LayoutMode, MAX_CLIPBOARD_HISTORY, MAX_ENTRY_BYTES, OutputId, OutputState,
    PNG_SIGNATURE, PointerButton, PointerEvent, ResizeEdges, SCALE_100, SCALE_125, SCALE_150,
    SCALE_200, ScreenshotRegion, ThemeMode, WindowId, WindowMode, WorkspaceId, decode_png_rgb24,
    encode_png_rgb24,
};
use kest_gfx::{Framebuffer, Rect};
use kest_pal::{Clock, SimPal, SimRng};
use kest_proto::Error;
use kest_state::{OwnedStateKey, OwnedStateValue, StateChange, StateStore};
use kest_wayland::protocol::{
    GLOBAL_INTERFACES, wl_compositor, wl_data_device, wl_data_device_manager, wl_data_source,
    wl_display, wl_keyboard, wl_registry, wl_seat, wl_shm, wl_shm_pool, wl_surface,
    wp_fractional_scale_manager_v1, wp_fractional_scale_v1, xdg_surface, xdg_toplevel, xdg_wm_base,
};
use kest_wayland::{
    ClientId, SimShmPool, WaylandServer, WireDecoder, WireEncoder, WireFd, WireHeader,
    peek_frame_len,
};

fn test_seed() -> u64 {
    std::env::var("SEED")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(42)
}

fn send_req<F>(server: &mut WaylandServer, cid: ClientId, obj: u32, op: u16, f: F)
where
    F: FnOnce(&mut kest_wayland::MsgWriter<'_>) -> kest_proto::Result<()>,
{
    let mut enc = WireEncoder::new();
    enc.message(obj, op, f).unwrap();
    let (bytes, fds) = enc.take();
    server.feed_bytes(cid, &bytes, fds).unwrap();
}

fn decode_all_events(bytes: &[u8]) -> Vec<(WireHeader, Vec<u8>)> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off < bytes.len() {
        let len = peek_frame_len(&bytes[off..]).unwrap().unwrap();
        let hdr = WireHeader::decode(&bytes[off..off + len]).unwrap();
        out.push((hdr, bytes[off..off + len].to_vec()));
        off += len;
    }
    out
}

fn bind_global(server: &mut WaylandServer, cid: ClientId, reg_id: u32, iface: &str, new_id: u32) {
    let g = GLOBAL_INTERFACES
        .iter()
        .find(|g| g.interface == iface)
        .unwrap();
    send_req(server, cid, reg_id, wl_registry::req::BIND, |w| {
        w.put_u32(g.name);
        w.put_string(iface)?;
        w.put_u32(g.version);
        w.put_new_id(new_id);
        Ok(())
    });
}

fn assert_compositor_invariants(comp: &Compositor, step: usize) {
    // 1. Focus invariant: focused window must exist, reside on its output's active workspace,
    // and never sit behind a fullscreen window on that workspace.
    if let Some(fid) = comp.focused_window() {
        let win = comp
            .window(fid)
            .unwrap_or_else(|| panic!("step {step}: focused window {fid:?} missing"));
        let out = comp
            .output(win.output)
            .unwrap_or_else(|| panic!("step {step}: focused window output missing"));
        assert_eq!(
            out.active_workspace, win.workspace,
            "step {step}: focused window {fid:?} not on active workspace"
        );
        if let Some(fs) = comp.windows().values().find(|w| {
            !w.parked
                && w.output == win.output
                && w.workspace == win.workspace
                && matches!(w.mode, WindowMode::Fullscreen)
        }) {
            assert_eq!(
                fid, fs.id,
                "step {step}: focused window {fid:?} hidden behind fullscreen {:?}",
                fs.id
            );
        }
    }
    // 1b. Pointer focus invariant: with no grab active, pointer_focus == window_at(pointer_pos).
    if comp.active_grab().is_none() {
        let (px, py) = comp.pointer_pos();
        assert_eq!(
            comp.pointer_focus(),
            comp.window_at(px, py),
            "step {step}: stale pointer_focus {:?} at ({px},{py}); window_at={:?}",
            comp.pointer_focus(),
            comp.window_at(px, py)
        );
    }

    // 2. For every (output, workspace), all tiled rects are strictly inside work_area & pairwise disjoint.
    for (&oid, out) in comp.outputs() {
        let wa = out.work_area();
        for ws_num in WorkspaceId::MIN..=WorkspaceId::MAX {
            let ws = WorkspaceId::new(ws_num).unwrap();
            let tiled = comp.tiled_windows_on(oid, ws);
            for (i, wi) in tiled.iter().enumerate() {
                assert!(
                    wa.contains_rect(wi.target_rect),
                    "step {step}: tiled window {:?} target {:?} escaped work_area {:?}",
                    wi.id,
                    wi.target_rect,
                    wa
                );
                for wj in &tiled[i + 1..] {
                    assert!(
                        wi.target_rect.intersect(wj.target_rect).is_none(),
                        "step {step}: tiled overlap between {:?} ({:?}) and {:?} ({:?})",
                        wi.id,
                        wi.target_rect,
                        wj.id,
                        wj.target_rect
                    );
                }
            }
        }
    }
}

fn run_fuzz_workload(
    seed: u64,
    verify_every_step: bool,
) -> (u32, Vec<(WindowId, Rect, WorkspaceId, OutputId)>) {
    let mut rng = SimRng::new(seed);
    let mut sim = SimPal::new(seed);
    let mut comp = Compositor::new(CompositorConfig {
        animation_ms: 120,
        reduced_motion: false,
        ..Default::default()
    });

    let mut out1 =
        OutputState::new(OutputId(1), "DP-1", (0, 0), (200, 150), SCALE_100, 120).unwrap();
    out1.set_insets(Insets::new(12, 0, 0, 0));
    let mut out2 =
        OutputState::new(OutputId(2), "HDMI-1", (200, 0), (300, 225), SCALE_150, 60).unwrap();
    out2.set_insets(Insets::new(12, 0, 4, 0));
    comp.add_output(out1).unwrap();
    comp.add_output(out2).unwrap();

    let mut fb1 = Framebuffer::new(200, 150).unwrap();
    let mut fb_full = Framebuffer::new(200, 150).unwrap();
    let scales = [SCALE_100, SCALE_125, SCALE_150, SCALE_200];

    for step in 0..1_500usize {
        let dt_ns = (rng.range_u64(25) + 4) * 1_000_000;
        sim.sleep_ns(dt_ns);

        let wids: Vec<WindowId> = comp.windows().keys().copied().collect();
        let op = rng.range_u64(20);
        match op {
            0..=3 => {
                if wids.len() < 16 {
                    let oid = if rng.range_u64(2) == 0 {
                        OutputId(1)
                    } else {
                        OutputId(2)
                    };
                    let mode = match rng.range_u64(5) {
                        0 => WindowMode::Floating(Rect::new(40, 40, 120, 90)),
                        _ => WindowMode::Tiled,
                    };
                    let wid = comp
                        .open_window_on(
                            oid,
                            None,
                            format!("W-{step}"),
                            "org.kest.app",
                            mode,
                            None,
                            &sim,
                        )
                        .unwrap();
                    if rng.range_u64(3) == 0 {
                        let min_w = (rng.range_u64(40) + 24) as u32;
                        let min_h = (rng.range_u64(30) + 24) as u32;
                        let max_w = if rng.range_u64(2) == 0 {
                            0
                        } else {
                            min_w + 140
                        };
                        let max_h = if rng.range_u64(2) == 0 {
                            0
                        } else {
                            min_h + 100
                        };
                        let _ =
                            comp.set_window_min_max_size(wid, (min_w, min_h), (max_w, max_h), &sim);
                    }
                }
            }
            4 => {
                if !wids.is_empty() {
                    let idx = rng.range_u64(wids.len() as u64) as usize;
                    let _ = comp.close_window(wids[idx], &sim);
                }
            }
            5 => {
                if !wids.is_empty() {
                    let idx = rng.range_u64(wids.len() as u64) as usize;
                    let _ = comp.toggle_floating(wids[idx], &sim);
                }
            }
            6 => {
                if !wids.is_empty() {
                    let idx = rng.range_u64(wids.len() as u64) as usize;
                    let _ = comp.toggle_fullscreen(wids[idx], &sim);
                }
            }
            7 => {
                let ws = WorkspaceId::new((rng.range_u64(9) + 1) as u8).unwrap();
                let oid = if rng.range_u64(2) == 0 {
                    OutputId(1)
                } else {
                    OutputId(2)
                };
                let _ = comp.switch_workspace_on(oid, ws, &sim);
            }
            8 => {
                if !wids.is_empty() {
                    let idx = rng.range_u64(wids.len() as u64) as usize;
                    let ws = WorkspaceId::new((rng.range_u64(9) + 1) as u8).unwrap();
                    let _ = comp.move_window_to_workspace(wids[idx], ws, &sim);
                }
            }
            9 => {
                if !wids.is_empty() {
                    let idx = rng.range_u64(wids.len() as u64) as usize;
                    let target = if rng.range_u64(2) == 0 {
                        OutputId(1)
                    } else {
                        OutputId(2)
                    };
                    let _ = comp.move_window_to_output(wids[idx], target, &sim);
                }
            }
            10 => {
                let _ = comp.cycle_layout(&sim);
            }
            11 => {
                comp.adjust_master_ratio(if rng.range_u64(2) == 0 { 40 } else { -40 }, &sim);
            }
            12 => {
                if rng.range_u64(2) == 0 {
                    let _ = comp.focus_next(&sim);
                } else {
                    let _ = comp.focus_prev(&sim);
                }
            }
            13 => {
                let dir = [
                    Direction::Left,
                    Direction::Right,
                    Direction::Up,
                    Direction::Down,
                ][rng.range_u64(4) as usize];
                let _ = comp.focus_direction(dir, &sim);
            }
            14 => {
                if wids.len() >= 2 {
                    let a = wids[rng.range_u64(wids.len() as u64) as usize];
                    let b = wids[rng.range_u64(wids.len() as u64) as usize];
                    let _ = comp.swap_windows(a, b, &sim);
                }
            }
            15 => {
                if let Some(&wid) = wids.iter().find(|&&id| {
                    matches!(
                        comp.window(id).map(|w| w.mode),
                        Some(WindowMode::Floating(_))
                    )
                }) {
                    let dx = (rng.range_u64(81) as i32) - 40;
                    let dy = (rng.range_u64(81) as i32) - 40;
                    if rng.range_u64(2) == 0 {
                        let _ = comp.move_floating_by(wid, dx, dy);
                    } else {
                        let _ = comp.resize_floating_by(
                            wid,
                            ResizeEdges((rng.range_u64(15) + 1) as u32),
                            dx,
                            dy,
                        );
                    }
                }
            }
            16 => {
                // Interactive pointer drag & mode-change-during-drag (C1 + I14 stress!).
                if comp.active_grab().is_some() {
                    let x = rng.range_u64(200) as i32;
                    let y = rng.range_u64(150) as i32;
                    let _ = comp.handle_pointer(
                        PointerEvent::Motion {
                            x,
                            y,
                            timestamp_ns: sim.now_monotonic_ns(),
                        },
                        &sim,
                    );
                    if rng.range_u64(3) == 0 {
                        let _ = comp.dispatch_action(CompositorAction::ToggleFloat, &sim);
                    } else if rng.range_u64(2) == 0 {
                        let _ = comp.handle_pointer(
                            PointerEvent::Button {
                                button: PointerButton::Left,
                                pressed: false,
                                x,
                                y,
                                mods: KeyMods::NONE,
                                timestamp_ns: sim.now_monotonic_ns(),
                            },
                            &sim,
                        );
                    }
                } else if let Some(&wid) = wids.iter().find(|&&id| {
                    comp.window(id).is_some_and(|w| {
                        matches!(w.mode, WindowMode::Floating(_)) && w.output == OutputId(1)
                    })
                }) {
                    let _ = comp.begin_interactive_move(wid);
                }
            }
            17 => {
                let oid = if rng.range_u64(2) == 0 {
                    OutputId(1)
                } else {
                    OutputId(2)
                };
                let sc = scales[rng.range_u64(scales.len() as u64) as usize];
                let _ = comp.set_output_scale(oid, sc, &sim);
            }
            _ => {
                let gap = rng.range_u64(12);
                let changes = vec![
                    StateChange {
                        key: OwnedStateKey::new("compositor.outer_gap").unwrap(),
                        value: Some(OwnedStateValue::Uint(gap)),
                    },
                    StateChange {
                        key: OwnedStateKey::new("compositor.inner_gap").unwrap(),
                        value: Some(OwnedStateValue::Uint(gap / 2)),
                    },
                ];
                let _ = comp.apply_state_changes(&changes, &sim);
            }
        }

        let _ = comp.tick(&sim);
        assert_compositor_invariants(&comp, step);

        // Render every frame and verify 0 differing pixels vs render_full + reachability on EVERY step!
        let pal = comp.config().palette();
        let _ = comp.render_output(OutputId(1), &mut fb1, &pal).unwrap();
        if verify_every_step {
            let list = comp.build_draw_list(OutputId(1), &pal).unwrap();
            kest_gfx::render_full(&mut fb_full, &list, comp.textures()).unwrap();
            assert_eq!(
                fb1.diff_pixels(&fb_full),
                Some(0),
                "seed {seed} step {step}: damaged render diverged from full render!"
            );
            let ws1 = comp.output(OutputId(1)).unwrap().active_workspace;
            let bounds1 = comp.output(OutputId(1)).unwrap().logical_bounds();
            let has_fs = comp.windows().values().any(|w| {
                !w.parked
                    && w.output == OutputId(1)
                    && w.workspace == ws1
                    && matches!(w.mode, WindowMode::Fullscreen)
            });
            if !has_fs {
                for w in comp.windows().values() {
                    if !w.parked
                        && w.output == OutputId(1)
                        && w.workspace == ws1
                        && !w.animated_rect.is_empty()
                    {
                        assert!(
                            w.animated_rect.intersect(bounds1).is_some(),
                            "seed {seed} step {step}: active window {:?} mode={:?} anim={:?} target={:?} bounds={:?}",
                            w.id,
                            w.mode,
                            w.animated_rect,
                            w.target_rect,
                            bounds1
                        );
                    }
                }
            }
        }
    }

    (
        fb1.crc32(),
        comp.windows()
            .values()
            .map(|w| (w.id, w.target_rect, w.workspace, w.output))
            .collect(),
    )
}

#[test]
fn seeded_1500_op_layout_and_focus_property_fuzzer() {
    let seed = test_seed();
    let run_a = run_fuzz_workload(seed, true);
    let run_b = run_fuzz_workload(seed, false);
    assert_eq!(
        run_a, run_b,
        "seeded compositor fuzzer must be bit-for-bit deterministic"
    );
}

#[test]
fn multi_monitor_fractional_hidpi_and_preferred_scale_sync() {
    let mut sim = SimPal::new(test_seed());
    let mut comp = Compositor::new(CompositorConfig::default());

    // Monitor 1: 1920x1080 @ 1.0x (120), origin (0, 0), 32px top bar.
    let mut out1 =
        OutputState::new(OutputId(1), "eDP-1", (0, 0), (1920, 1080), SCALE_100, 120).unwrap();
    out1.set_insets(Insets::new(32, 0, 0, 0));
    assert_eq!(out1.logical_size(), (1920, 1080));
    assert_eq!(out1.work_area(), Rect::new(0, 32, 1920, 1048));

    // Monitor 2: 3840x2160 @ 1.5x (180), origin (1920, 0) -> logical 2560x1440.
    let out2 =
        OutputState::new(OutputId(2), "DP-1", (1920, 0), (3840, 2160), SCALE_150, 144).unwrap();
    assert_eq!(out2.logical_size(), (2560, 1440));
    assert_eq!(out2.logical_bounds(), Rect::new(1920, 0, 2560, 1440));
    // Verify logical_to_physical edge rounding and physical_to_logical round-trip.
    let p_rect = out2.logical_to_physical(Rect::new(1920 + 100, 200, 400, 300));
    assert_eq!(p_rect, Rect::new(150, 300, 600, 450));
    assert_eq!(out2.physical_to_logical(150, 300), (2020, 200));

    // Monitor 3: 3000x2000 @ 1.25x (150) -> logical 2400x1600, and 2.0x (240) -> 1500x1000.
    let mut out3 =
        OutputState::new(OutputId(3), "DP-2", (4480, 0), (3000, 2000), SCALE_125, 240).unwrap();
    assert_eq!(out3.logical_size(), (2400, 1600));
    assert_eq!(out3.physical_to_logical(125, 250), (4580, 200));
    out3.set_scale_120(SCALE_200).unwrap();
    assert_eq!(out3.logical_size(), (1500, 1000));
    assert_eq!(
        out3.logical_to_physical(Rect::new(4480, 0, 1500, 1000)),
        Rect::new(0, 0, 3000, 2000)
    );

    comp.add_output(out1).unwrap();
    comp.add_output(out2).unwrap();
    assert_eq!(comp.output_at(500, 500), Some(OutputId(1)));
    assert_eq!(comp.output_at(2500, 500), Some(OutputId(2)));

    // Verify Wayland `wp_fractional_scale_v1.preferred_scale` tracks output scale changes!
    let mut wl = WaylandServer::new();
    let cid = wl.connect_client();
    send_req(&mut wl, cid, 1, wl_display::req::GET_REGISTRY, |w| {
        w.put_new_id(2);
        Ok(())
    });
    bind_global(&mut wl, cid, 2, "wl_compositor", 3);
    bind_global(&mut wl, cid, 2, "wl_shm", 4);
    bind_global(&mut wl, cid, 2, "xdg_wm_base", 5);
    bind_global(&mut wl, cid, 2, "wp_fractional_scale_manager_v1", 6);
    send_req(&mut wl, cid, 3, wl_compositor::req::CREATE_SURFACE, |w| {
        w.put_new_id(10);
        Ok(())
    });
    send_req(
        &mut wl,
        cid,
        6,
        wp_fractional_scale_manager_v1::req::GET_FRACTIONAL_SCALE,
        |w| {
            w.put_new_id(13);
            w.put_object(10);
            Ok(())
        },
    );
    send_req(&mut wl, cid, 5, xdg_wm_base::req::GET_XDG_SURFACE, |w| {
        w.put_new_id(11);
        w.put_object(10);
        Ok(())
    });
    send_req(&mut wl, cid, 11, xdg_surface::req::GET_TOPLEVEL, |w| {
        w.put_new_id(12);
        Ok(())
    });
    let _ = wl.take_outgoing(cid);
    send_req(&mut wl, cid, 10, wl_surface::req::COMMIT, |_| Ok(()));
    let (bytes, _) = wl.take_outgoing(cid);
    let mut fds = VecDeque::new();
    let serial = decode_all_events(&bytes)
        .iter()
        .find_map(|(h, f)| {
            if h.object_id == 11 && h.opcode == xdg_surface::evt::CONFIGURE {
                Some(WireDecoder::exact(f, &mut fds).unwrap().read_u32().unwrap())
            } else {
                None
            }
        })
        .unwrap();

    wl.register_sim_shm_fd(cid, 1, SimShmPool::new(vec![0xFF; 16]))
        .unwrap();
    send_req(&mut wl, cid, 4, wl_shm::req::CREATE_POOL, |w| {
        w.put_new_id(20);
        w.put_i32(16);
        w.put_fd(WireFd::Sim(1))
    });
    send_req(&mut wl, cid, 20, wl_shm_pool::req::CREATE_BUFFER, |w| {
        w.put_new_id(21);
        w.put_i32(0);
        w.put_i32(2);
        w.put_i32(2);
        w.put_i32(8);
        w.put_u32(wl_shm::format::ARGB8888);
        Ok(())
    });
    send_req(&mut wl, cid, 11, xdg_surface::req::ACK_CONFIGURE, |w| {
        w.put_u32(serial);
        Ok(())
    });
    send_req(&mut wl, cid, 10, wl_surface::req::ATTACH, |w| {
        w.put_object(21);
        w.put_i32(0);
        w.put_i32(0);
        Ok(())
    });
    send_req(&mut wl, cid, 10, wl_surface::req::COMMIT, |_| Ok(()));
    let _ = wl.take_outgoing(cid);

    let rep = comp.sync_wayland(&mut wl, &sim).unwrap();
    assert_eq!(rep.windows_mapped, 1);
    assert_eq!(rep.scales_sent, 1);
    let wid = *comp.windows().keys().next().unwrap();
    let _ = wl.take_outgoing(cid);

    // Move window to 1.5x monitor (OutputId(2)) and verify `preferred_scale(180)` is emitted!
    comp.move_window_to_output(wid, OutputId(2), &sim).unwrap();
    sim.sleep_ns(16_000_000);
    let rep2 = comp.sync_wayland(&mut wl, &sim).unwrap();
    assert_eq!(rep2.scales_sent, 1);
    let (out_bytes, _) = wl.take_outgoing(cid);
    let scales: Vec<u32> = decode_all_events(&out_bytes)
        .iter()
        .filter_map(|(h, f)| {
            if h.object_id == 13 && h.opcode == wp_fractional_scale_v1::evt::PREFERRED_SCALE {
                Some(WireDecoder::exact(f, &mut fds).unwrap().read_u32().unwrap())
            } else {
                None
            }
        })
        .collect();
    assert_eq!(scales, vec![SCALE_150]);
}

#[test]
fn clock_driven_60_120_240hz_animation_convergence_and_reduced_motion() {
    let mut snapshots = Vec::new();
    for hz in [60u32, 120u32, 240u32] {
        let mut sim = SimPal::new(test_seed());
        let cfg = CompositorConfig {
            animation_ms: 200,
            reduced_motion: false,
            ..Default::default()
        };
        let mut comp = Compositor::new(cfg);
        comp.add_output(
            OutputState::new(OutputId(1), "DP-1", (0, 0), (1920, 1080), SCALE_100, hz).unwrap(),
        )
        .unwrap();

        let w1 = comp
            .open_window("First", "app.one", WindowMode::Tiled, None, &sim)
            .unwrap();
        let initial_w = comp.window(w1).unwrap().animated_rect.width;
        let _w2 = comp
            .open_window("Second", "app.two", WindowMode::Tiled, None, &sim)
            .unwrap();
        let target_rect = comp.window(w1).unwrap().target_rect;
        assert!(target_rect.width < initial_w);
        assert!(comp.has_active_animations());

        let t0 = sim.now_monotonic_ns();
        let step_ns = 1_000_000_000u64 / u64::from(hz);
        let mut prev_w = comp.window(w1).unwrap().animated_rect.width;
        let mut mid_sample = None;
        for _ in 0..=(hz / 2) {
            sim.sleep_ns(step_ns);
            let _ = comp.tick(&sim);
            let cur_w = comp.window(w1).unwrap().animated_rect.width;
            // Cubic ease-out shrinks monotonically toward target_rect.width.
            assert!(
                cur_w <= prev_w,
                "hz={hz}: width increased mid-animation ({prev_w} -> {cur_w})"
            );
            prev_w = cur_w;
            if mid_sample.is_none() && sim.now_monotonic_ns().saturating_sub(t0) >= 100_000_000 {
                mid_sample = Some((sim.now_monotonic_ns().saturating_sub(t0), cur_w));
            }
        }
        assert!(
            !comp.has_active_animations(),
            "hz={hz}: animations must converge completely"
        );
        assert_eq!(comp.window(w1).unwrap().animated_rect, target_rect);
        snapshots.push(mid_sample.unwrap().1);
    }

    // Mid-flight sample around 100ms is consistent across 60Hz, 120Hz, 240Hz (within 1 frame step).
    let max_diff = snapshots
        .iter()
        .copied()
        .max()
        .unwrap()
        .abs_diff(snapshots.iter().copied().min().unwrap());
    assert!(
        max_diff <= 40,
        "frame-rate independence violated across 60/120/240Hz: {snapshots:?}"
    );

    // Reduced motion snaps immediately on frame 0 without animating.
    let sim = SimPal::new(test_seed());
    let cfg = CompositorConfig {
        reduced_motion: true,
        ..Default::default()
    };
    let mut comp = Compositor::new(cfg);
    comp.add_output(
        OutputState::new(OutputId(1), "DP-1", (0, 0), (1920, 1080), SCALE_100, 120).unwrap(),
    )
    .unwrap();
    let w1 = comp
        .open_window("One", "app.one", WindowMode::Tiled, None, &sim)
        .unwrap();
    let _w2 = comp
        .open_window("Two", "app.two", WindowMode::Tiled, None, &sim)
        .unwrap();
    assert!(!comp.has_active_animations());
    assert_eq!(
        comp.window(w1).unwrap().animated_rect,
        comp.window(w1).unwrap().target_rect
    );
}

#[test]
fn wayland_bridge_roundtrip_renders_client_pixels_and_syncs_clipboard() {
    let mut sim = SimPal::new(test_seed());
    let cfg = CompositorConfig {
        reduced_motion: true,
        ..Default::default()
    };
    let mut comp = Compositor::new(cfg);
    comp.add_output(
        OutputState::new(OutputId(1), "DP-1", (0, 0), (320, 240), SCALE_100, 60).unwrap(),
    )
    .unwrap();

    let mut wl = WaylandServer::new();
    let cid = wl.connect_client();
    send_req(&mut wl, cid, 1, wl_display::req::GET_REGISTRY, |w| {
        w.put_new_id(2);
        Ok(())
    });
    bind_global(&mut wl, cid, 2, "wl_compositor", 3);
    bind_global(&mut wl, cid, 2, "wl_shm", 4);
    bind_global(&mut wl, cid, 2, "xdg_wm_base", 5);
    bind_global(&mut wl, cid, 2, "wl_seat", 6);
    bind_global(&mut wl, cid, 2, "wl_data_device_manager", 7);
    send_req(&mut wl, cid, 6, wl_seat::req::GET_KEYBOARD, |w| {
        w.put_new_id(8);
        Ok(())
    });
    send_req(
        &mut wl,
        cid,
        7,
        wl_data_device_manager::req::GET_DATA_DEVICE,
        |w| {
            w.put_new_id(9);
            w.put_object(6);
            Ok(())
        },
    );

    // Create surface + xdg_toplevel.
    send_req(&mut wl, cid, 3, wl_compositor::req::CREATE_SURFACE, |w| {
        w.put_new_id(10);
        Ok(())
    });
    send_req(&mut wl, cid, 5, xdg_wm_base::req::GET_XDG_SURFACE, |w| {
        w.put_new_id(11);
        w.put_object(10);
        Ok(())
    });
    send_req(&mut wl, cid, 11, xdg_surface::req::GET_TOPLEVEL, |w| {
        w.put_new_id(12);
        Ok(())
    });
    send_req(&mut wl, cid, 12, xdg_toplevel::req::SET_TITLE, |w| {
        w.put_string("Wayland Terminal")
    });
    send_req(&mut wl, cid, 12, xdg_toplevel::req::SET_APP_ID, |w| {
        w.put_string("org.kest.term")
    });
    let _ = wl.take_outgoing(cid);
    send_req(&mut wl, cid, 10, wl_surface::req::COMMIT, |_| Ok(()));
    let (cfg_bytes, _) = wl.take_outgoing(cid);
    let mut fds = VecDeque::new();
    let serial = decode_all_events(&cfg_bytes)
        .iter()
        .find_map(|(h, f)| {
            if h.object_id == 11 && h.opcode == xdg_surface::evt::CONFIGURE {
                Some(WireDecoder::exact(f, &mut fds).unwrap().read_u32().unwrap())
            } else {
                None
            }
        })
        .unwrap();

    // Create distinctive solid-magenta ARGB8888 SHM buffer (R=0xE0, G=0x30, B=0xA0, A=0xFF).
    let (bw, bh) = (64u32, 64u32);
    let mut pixels = Vec::with_capacity((bw * bh * 4) as usize);
    for _ in 0..(bw * bh) {
        pixels.extend_from_slice(&[0xA0, 0x30, 0xE0, 0xFF]); // little-endian [B, G, R, A]
    }
    wl.register_sim_shm_fd(cid, 1, SimShmPool::new(pixels))
        .unwrap();
    send_req(&mut wl, cid, 4, wl_shm::req::CREATE_POOL, |w| {
        w.put_new_id(20);
        w.put_i32((bw * bh * 4) as i32);
        w.put_fd(WireFd::Sim(1))
    });
    send_req(&mut wl, cid, 20, wl_shm_pool::req::CREATE_BUFFER, |w| {
        w.put_new_id(21);
        w.put_i32(0);
        w.put_i32(bw as i32);
        w.put_i32(bh as i32);
        w.put_i32((bw * 4) as i32);
        w.put_u32(wl_shm::format::ARGB8888);
        Ok(())
    });
    send_req(&mut wl, cid, 11, xdg_surface::req::ACK_CONFIGURE, |w| {
        w.put_u32(serial);
        Ok(())
    });
    send_req(&mut wl, cid, 10, wl_surface::req::ATTACH, |w| {
        w.put_object(21);
        w.put_i32(0);
        w.put_i32(0);
        Ok(())
    });
    send_req(&mut wl, cid, 10, wl_surface::req::COMMIT, |_| Ok(()));
    let _ = wl.take_outgoing(cid);

    let report = comp.sync_wayland(&mut wl, &sim).unwrap();
    assert_eq!(report.windows_mapped, 1);
    assert_eq!(report.textures_uploaded, 1);
    assert_eq!(report.configures_sent, 1);

    // Verify server sent xdg_toplevel.configure + wl_keyboard.enter to client.
    let (out_bytes, _) = wl.take_outgoing(cid);
    let evts = decode_all_events(&out_bytes);
    assert!(
        evts.iter()
            .any(|(h, _)| h.object_id == 12 && h.opcode == xdg_toplevel::evt::CONFIGURE)
    );
    assert!(
        evts.iter()
            .any(|(h, _)| h.object_id == 8 && h.opcode == wl_keyboard::evt::ENTER)
    );

    // Render output and prove client magenta pixels appear in the framebuffer!
    let mut fb = Framebuffer::new(320, 240).unwrap();
    let palette = comp.config().palette();
    let dirty = comp.render_output(OutputId(1), &mut fb, &palette).unwrap();
    assert!(!dirty.is_empty());
    assert_eq!(fb.get_pixel_rgb(160, 140), Some((0xE0, 0x30, 0xA0)));

    // Exercise Wayland clipboard selection sync -> ClipboardHistory.
    send_req(
        &mut wl,
        cid,
        7,
        wl_data_device_manager::req::CREATE_DATA_SOURCE,
        |w| {
            w.put_new_id(30);
            Ok(())
        },
    );
    send_req(&mut wl, cid, 30, wl_data_source::req::OFFER, |w| {
        w.put_string("text/plain;charset=utf-8")
    });
    send_req(&mut wl, cid, 9, wl_data_device::req::SET_SELECTION, |w| {
        w.put_object(30);
        w.put_u32(1);
        Ok(())
    });
    sim.sleep_ns(10_000_000);
    let _ = wl.take_outgoing(cid);
    let clip_rep = comp.sync_wayland(&mut wl, &sim).unwrap();
    assert_eq!(clip_rep.clipboard_updates, 1);
    assert!(comp.clipboard().latest().is_none());
    let (clip_gen, clip_mime) = comp
        .request_pending_clipboard_transfer(&mut wl, WireFd::Sim(99))
        .unwrap()
        .expect("pending clipboard transfer");
    assert_eq!(clip_mime, "text/plain;charset=utf-8");
    let (send_bytes, send_fds) = wl.take_outgoing(cid);
    assert!(!send_fds.is_empty());
    assert!(
        decode_all_events(&send_bytes)
            .iter()
            .any(|(h, _)| h.object_id == 30 && h.opcode == wl_data_source::evt::SEND)
    );
    comp.complete_clipboard_transfer(clip_gen, &clip_mime, b"copied from wayland".to_vec(), &sim)
        .unwrap();
    assert_eq!(
        comp.clipboard().latest().unwrap().data,
        b"copied from wayland"
    );

    // Verify bounded ring, deduplication, sensitive upgrade + redacted Debug (M2), and bounds.
    let clip = comp.clipboard_mut();
    let id_a = clip
        .push(100, "text/plain", b"hello".to_vec(), false)
        .unwrap();
    let id_a_dup = clip
        .push(200, "text/plain", b"hello".to_vec(), false)
        .unwrap();
    assert_eq!(id_a, id_a_dup);
    let id_a_sens = clip
        .push(250, "text/plain", b"hello".to_vec(), true)
        .unwrap();
    assert_eq!(id_a_sens, id_a);
    assert!(clip.latest().unwrap().sensitive);
    assert!(!clip.persistable_entries().iter().any(|e| e.id == id_a));
    let id_secret = clip
        .push(300, "text/plain", b"s3cr3t-pass".to_vec(), true)
        .unwrap();
    assert_eq!(clip.latest().unwrap().display_preview(), "[REDACTED]");
    let dbg_str = format!("{:?}", clip.latest().unwrap());
    assert!(dbg_str.contains("[REDACTED]") && !dbg_str.contains("s3cr3t-pass"));
    assert!(!clip.persistable_entries().iter().any(|e| e.id == id_secret));
    assert_eq!(clip.select(id_a).unwrap().id, id_a);
    assert_eq!(
        clip.push(400, "text/plain", vec![0u8; MAX_ENTRY_BYTES + 1], false),
        Err(Error::InvalidInput)
    );
    for i in 0..(MAX_CLIPBOARD_HISTORY + 10) {
        clip.push(
            500 + i as u64,
            "text/plain",
            format!("item-{i}").into_bytes(),
            false,
        )
        .unwrap();
    }
    assert_eq!(clip.len(), MAX_CLIPBOARD_HISTORY);
}

#[test]
fn lossless_png_screenshots_full_window_region_and_multiblock() {
    let sim = SimPal::new(test_seed());
    let cfg = CompositorConfig {
        reduced_motion: true,
        ..Default::default()
    };
    let mut comp = Compositor::new(cfg);
    comp.add_output(
        OutputState::new(OutputId(1), "DP-1", (0, 0), (200, 150), SCALE_100, 60).unwrap(),
    )
    .unwrap();
    let w1 = comp
        .open_window("Shot-A", "org.kest.a", WindowMode::Tiled, None, &sim)
        .unwrap();
    let _w2 = comp
        .open_window("Shot-B", "org.kest.b", WindowMode::Tiled, None, &sim)
        .unwrap();

    let mut fb = Framebuffer::new(200, 150).unwrap();
    let palette = comp.config().palette();
    let _ = comp.render_output(OutputId(1), &mut fb, &palette).unwrap();

    // 1. Full screenshot (> 65,535 bytes raw scanlines -> exercises multi-block stored DEFLATE!).
    let full_img = comp
        .capture_screenshot(OutputId(1), &fb, ScreenshotRegion::Full)
        .unwrap();
    assert_eq!((full_img.width, full_img.height), (200, 150));
    assert_eq!(full_img.rgb24, fb.to_rgb24());
    let full_png = comp
        .capture_screenshot_png(OutputId(1), &fb, ScreenshotRegion::Full)
        .unwrap();
    assert_eq!(&full_png[..8], &PNG_SIGNATURE);
    let decoded_full = decode_png_rgb24(&full_png).unwrap();
    assert_eq!(decoded_full, full_img);

    // 2. Window screenshot round-trip.
    let win_img = comp
        .capture_screenshot(OutputId(1), &fb, ScreenshotRegion::Window(w1))
        .unwrap();
    let win_png = win_img.to_png().unwrap();
    assert_eq!(decode_png_rgb24(&win_png).unwrap(), win_img);
    let w1_rect = comp.window(w1).unwrap().animated_rect;
    assert_eq!(
        (win_img.width, win_img.height),
        (w1_rect.width, w1_rect.height)
    );

    // 3. Sub-rect screenshot round-trip.
    let sub = Rect::new(15, 20, 48, 36);
    let sub_img = comp
        .capture_screenshot(OutputId(1), &fb, ScreenshotRegion::Rect(sub))
        .unwrap();
    assert_eq!((sub_img.width, sub_img.height), (48, 36));
    assert_eq!(sub_img.get_pixel(0, 0), fb.get_pixel_rgb(15, 20));
    let sub_png = encode_png_rgb24(sub_img.width, sub_img.height, &sub_img.rgb24).unwrap();
    assert_eq!(decode_png_rgb24(&sub_png).unwrap(), sub_img);

    // 4. Corruption detection (flipped byte breaks CRC-32 / Adler-32).
    let mut corrupted = sub_png.clone();
    let mid = corrupted.len() / 2;
    corrupted[mid] ^= 0xFF;
    assert_eq!(decode_png_rgb24(&corrupted), Err(Error::CorruptFrame));

    // 5. Canonical RFC 1950 Adler-32 and PNG IEND IEEE CRC-32 constants.
    assert_eq!(
        kest_compositor::screenshot::adler32(b"Wikipedia"),
        0x11E6_0398
    );
    assert_eq!(
        &sub_png[sub_png.len() - 12..],
        &[0, 0, 0, 0, b'I', b'E', b'N', b'D', 0xAE, 0x42, 0x60, 0x82]
    );
}

#[test]
fn live_kest_state_next_frame_config_updates_without_restart() {
    let mut sim = SimPal::new(test_seed());
    let mut store = StateStore::open(&sim, "/var/lib/kest/state").unwrap();

    let mut comp = Compositor::new(CompositorConfig::from_state_store(&store));
    comp.add_output(
        OutputState::new(OutputId(1), "DP-1", (0, 0), (400, 300), SCALE_100, 60).unwrap(),
    )
    .unwrap();
    // Enable reduced motion first so layout updates snap immediately for crisp pixel inspection.
    let mut tx0 = store.begin();
    tx0.set("compositor.reduced_motion", OwnedStateValue::Bool(true))
        .unwrap();
    store.commit(&mut sim, tx0).unwrap();
    assert!(comp.apply_state_store(&store, &sim));

    let w1 = comp
        .open_window("One", "app.one", WindowMode::Tiled, None, &sim)
        .unwrap();
    let w2 = comp
        .open_window("Two", "app.two", WindowMode::Tiled, None, &sim)
        .unwrap();
    let w3 = comp
        .open_window("Three", "app.three", WindowMode::Tiled, None, &sim)
        .unwrap();

    let mut fb_dark = Framebuffer::new(400, 300).unwrap();
    let dark_palette = comp.config().palette();
    let _ = comp
        .render_output(OutputId(1), &mut fb_dark, &dark_palette)
        .unwrap();
    // Top-left corner (2, 2) is inside the 8px outer gap -> shows Dark background_top!
    let dark_bg = ChromePalette::for_theme(ThemeMode::Dark).background_top;
    assert_eq!(
        fb_dark.get_pixel_rgb(2, 2),
        Some((dark_bg.r, dark_bg.g, dark_bg.b))
    );
    assert!(comp.output(OutputId(1)).unwrap().damage.is_empty());

    // Live-commit theme, outer_gap, layout, and master_ratio in `kest-state`!
    let mut tx1 = store.begin();
    tx1.set("theme.mode", OwnedStateValue::text("light").unwrap())
        .unwrap();
    tx1.set("compositor.outer_gap", OwnedStateValue::Uint(24))
        .unwrap();
    tx1.set(
        "compositor.layout",
        OwnedStateValue::text("master_stack").unwrap(),
    )
    .unwrap();
    tx1.set(
        "compositor.master_ratio_permille",
        OwnedStateValue::Uint(650),
    )
    .unwrap();
    store.commit(&mut sim, tx1).unwrap();

    assert!(comp.apply_state_store(&store, &sim));
    assert!(comp.output(OutputId(1)).unwrap().damage.is_full());
    assert_eq!(comp.config().theme, ThemeMode::Light);
    assert_eq!(comp.config().outer_gap, 24);
    assert_eq!(
        comp.layout_mode_for(OutputId(1), WorkspaceId::ONE),
        LayoutMode::MasterStack
    );

    // Master window (w1) now starts at x=24, y=24 and is wider than stack windows (w2, w3).
    let r1 = comp.window(w1).unwrap().target_rect;
    let r2 = comp.window(w2).unwrap().target_rect;
    let r3 = comp.window(w3).unwrap().target_rect;
    assert_eq!((r1.x, r1.y), (24, 24));
    assert!(r1.width > r2.width);
    assert_eq!(r2.x, r3.x);
    assert!(r3.y > r2.y);

    // Next rendered frame immediately reflects Light theme pixels with zero restarts!
    let light_palette = comp.config().palette();
    let dirty = comp
        .render_output(OutputId(1), &mut fb_dark, &light_palette)
        .unwrap();
    assert_eq!(dirty, vec![Rect::new(0, 0, 400, 300)]);
    let light_bg = ChromePalette::for_theme(ThemeMode::Light).background_top;
    assert_eq!(
        fb_dark.get_pixel_rgb(2, 2),
        Some((light_bg.r, light_bg.g, light_bg.b))
    );
}

#[test]
fn z_order_hittest_interactive_move_resize_and_keybindings() {
    let sim = SimPal::new(test_seed());
    let cfg = CompositorConfig {
        reduced_motion: true,
        ..Default::default()
    };
    let mut comp = Compositor::new(cfg);
    comp.add_output(
        OutputState::new(OutputId(1), "DP-1", (0, 0), (1000, 800), SCALE_100, 60).unwrap(),
    )
    .unwrap();

    let tiled = comp
        .open_window("Tiled", "app.tiled", WindowMode::Tiled, None, &sim)
        .unwrap();
    let float1 = comp
        .open_window(
            "Float1",
            "app.f1",
            WindowMode::Floating(Rect::new(200, 200, 300, 220)),
            None,
            &sim,
        )
        .unwrap();
    let float2 = comp
        .open_window(
            "Float2",
            "app.f2",
            WindowMode::Floating(Rect::new(250, 250, 300, 220)),
            None,
            &sim,
        )
        .unwrap();

    // Hit-test respects z-order: float2 above float1 above tiled.
    assert_eq!(comp.window_at(300, 300), Some(float2));
    assert_eq!(comp.window_at(210, 210), Some(float1));
    assert_eq!(comp.window_at(50, 50), Some(tiled));

    // Clicking float1 raises it above float2 and starts a titlebar move grab.
    let _ = comp.handle_pointer(
        PointerEvent::Button {
            button: PointerButton::Left,
            pressed: true,
            x: 210,
            y: 210,
            mods: KeyMods::NONE,
            timestamp_ns: 1,
        },
        &sim,
    );
    assert_eq!(comp.focused_window(), Some(float1));
    assert_eq!(comp.window_at(300, 300), Some(float1));
    let _ = comp.handle_pointer(
        PointerEvent::Motion {
            x: 260,
            y: 240,
            timestamp_ns: 2,
        },
        &sim,
    );
    let _ = comp.handle_pointer(
        PointerEvent::Button {
            button: PointerButton::Left,
            pressed: false,
            x: 260,
            y: 240,
            mods: KeyMods::NONE,
            timestamp_ns: 3,
        },
        &sim,
    );
    assert_eq!(
        comp.window(float1).unwrap().target_rect,
        Rect::new(250, 230, 300, 220)
    );

    // Super + Right-drag bottom-right corner resizes float1 cleanly.
    let _ = comp.handle_pointer(
        PointerEvent::Button {
            button: PointerButton::Right,
            pressed: true,
            x: 500,
            y: 420,
            mods: KeyMods::SUPER,
            timestamp_ns: 4,
        },
        &sim,
    );
    let _ = comp.handle_pointer(
        PointerEvent::Motion {
            x: 560,
            y: 470,
            timestamp_ns: 5,
        },
        &sim,
    );
    let _ = comp.handle_pointer(
        PointerEvent::Button {
            button: PointerButton::Right,
            pressed: false,
            x: 560,
            y: 470,
            mods: KeyMods::SUPER,
            timestamp_ns: 6,
        },
        &sim,
    );
    assert_eq!(
        comp.window(float1).unwrap().target_rect,
        Rect::new(250, 230, 360, 270)
    );

    // Keybinding dispatch: Super+F (fullscreen), Super+L (cycle layout), Super+D (launcher), Super+T (theme).
    assert_eq!(
        comp.handle_key(
            KeyEvent {
                keycode: keycodes::KEY_F,
                pressed: true,
                mods: KeyMods::SUPER,
                timestamp_ns: 7,
            },
            &sim
        ),
        Some(CompositorAction::ToggleFullscreen)
    );
    assert_eq!(comp.window(float1).unwrap().mode, WindowMode::Fullscreen);
    assert_eq!(comp.window_at(50, 50), Some(float1));

    assert_eq!(
        comp.handle_key(
            KeyEvent {
                keycode: keycodes::KEY_D,
                pressed: true,
                mods: KeyMods::SUPER,
                timestamp_ns: 8,
            },
            &sim
        ),
        Some(CompositorAction::ToggleLauncher)
    );
    assert_eq!(
        comp.drain_pending_actions(),
        vec![CompositorAction::ToggleLauncher]
    );

    assert_eq!(
        comp.handle_key(
            KeyEvent {
                keycode: keycodes::KEY_T,
                pressed: true,
                mods: KeyMods::SUPER,
                timestamp_ns: 9,
            },
            &sim
        ),
        Some(CompositorAction::ToggleTheme)
    );
    assert_eq!(comp.config().theme, ThemeMode::Light);
}

#[test]
fn damaged_rendering_matches_full_rendering_pixel_for_pixel() {
    let sim = SimPal::new(test_seed());
    let cfg = CompositorConfig {
        reduced_motion: true,
        ..Default::default()
    };
    let mut comp = Compositor::new(cfg);
    comp.add_output(
        OutputState::new(OutputId(1), "DP-1", (0, 0), (320, 240), SCALE_100, 60).unwrap(),
    )
    .unwrap();

    let w1 = comp
        .open_window("Left", "app.l", WindowMode::Tiled, None, &sim)
        .unwrap();
    let w2 = comp
        .open_window("Right", "app.r", WindowMode::Tiled, None, &sim)
        .unwrap();
    let fl = comp
        .open_window(
            "Popup",
            "app.p",
            WindowMode::Floating(Rect::new(60, 50, 120, 90)),
            None,
            &sim,
        )
        .unwrap();

    let mut fb_inc = Framebuffer::new(320, 240).unwrap();
    let palette = comp.config().palette();
    let _ = comp
        .render_output(OutputId(1), &mut fb_inc, &palette)
        .unwrap();

    // Perform incremental mutations: move floating window, change focus, close a window.
    comp.move_floating_by(fl, 40, 30).unwrap();
    let _ = comp
        .render_output(OutputId(1), &mut fb_inc, &palette)
        .unwrap();
    comp.set_focus(w1, &sim).unwrap();
    let _ = comp
        .render_output(OutputId(1), &mut fb_inc, &palette)
        .unwrap();
    comp.close_window(w2, &sim).unwrap();
    let _ = comp
        .render_output(OutputId(1), &mut fb_inc, &palette)
        .unwrap();

    // Compare against a fresh full-frame render.
    let mut fb_full = Framebuffer::new(320, 240).unwrap();
    let list = comp.build_draw_list(OutputId(1), &palette).unwrap();
    kest_gfx::render_full(&mut fb_full, &list, comp.textures()).unwrap();
    assert_eq!(fb_inc.diff_pixels(&fb_full), Some(0));
}

#[test]
fn monocle_directional_focus_and_workspace_slide_convergence() {
    let mut sim = SimPal::new(test_seed());
    let cfg = CompositorConfig {
        animation_ms: 150,
        reduced_motion: false,
        ..Default::default()
    };
    let mut comp = Compositor::new(cfg);
    comp.add_output(
        OutputState::new(OutputId(1), "DP-1", (0, 0), (800, 600), SCALE_100, 120).unwrap(),
    )
    .unwrap();

    let w1 = comp
        .open_window("A", "app.a", WindowMode::Tiled, None, &sim)
        .unwrap();
    let w2 = comp
        .open_window("B", "app.b", WindowMode::Tiled, None, &sim)
        .unwrap();
    // In BSP with 2 windows, w1 is left and w2 is right.
    comp.set_focus(w1, &sim).unwrap();
    assert_eq!(comp.focus_direction(Direction::Right, &sim), Some(w2));
    assert_eq!(comp.focus_direction(Direction::Left, &sim), Some(w1));

    // Switch to Monocle: only focused tiled window has non-empty target rect (0 overlap).
    comp.set_layout(LayoutMode::Monocle, &sim).unwrap();
    assert!(!comp.window(w1).unwrap().target_rect.is_empty());
    assert!(comp.window(w2).unwrap().target_rect.is_empty());
    comp.focus_next(&sim);
    assert_eq!(comp.focused_window(), Some(w2));
    assert!(comp.window(w1).unwrap().target_rect.is_empty());
    assert!(!comp.window(w2).unwrap().target_rect.is_empty());

    // Switch workspace triggers slide animation that converges cleanly to 0.
    comp.switch_workspace(WorkspaceId::new(2).unwrap(), &sim)
        .unwrap();
    assert!(comp.has_active_animations());
    for _ in 0..30 {
        sim.sleep_ns(8_333_333);
        let _ = comp.tick(&sim);
    }
    assert!(!comp.has_active_animations());
}

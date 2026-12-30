//! Targeted regression tests for every C1–C5, I1–I13, and M1–M5 finding.

use std::collections::VecDeque;

use kest_compositor::compositor::keycodes;
use kest_compositor::{
    Compositor, CompositorAction, CompositorConfig, Insets, KeyEvent, KeyMods, LayoutMode,
    OutputId, OutputState, PointerButton, PointerEvent, ResizeEdges, SCALE_100, SCALE_150,
    ScreenshotRegion, WindowMode, WorkspaceId, content_rect_for_rect,
};
use kest_gfx::{Framebuffer, PixelFormat, Rect, TextureId};
use kest_pal::{Clock, SimPal};
use kest_proto::Error;
use kest_state::{OwnedStateValue, StateStore};
use kest_wayland::protocol::{
    GLOBAL_INTERFACES, wl_callback, wl_compositor, wl_data_device, wl_data_device_manager,
    wl_data_source, wl_display, wl_pointer, wl_registry, wl_seat, wl_shm, wl_shm_pool, wl_surface,
    xdg_surface, xdg_toplevel, xdg_wm_base,
};
use kest_wayland::{
    ClientId, SimShmPool, WaylandServer, WireDecoder, WireEncoder, WireFd, WireHeader,
    peek_frame_len,
};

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

struct TestWlClient {
    cid: ClientId,
    surf_id: u32,
    toplevel_id: u32,
    seat_id: u32,
    pointer_id: u32,
    data_dev_mgr_id: u32,
    data_dev_id: u32,
}

fn setup_mapped_client(wl: &mut WaylandServer, title: &str) -> TestWlClient {
    let cid = wl.connect_client();
    send_req(wl, cid, 1, wl_display::req::GET_REGISTRY, |w| {
        w.put_new_id(2);
        Ok(())
    });
    bind_global(wl, cid, 2, "wl_compositor", 3);
    bind_global(wl, cid, 2, "wl_shm", 4);
    bind_global(wl, cid, 2, "xdg_wm_base", 5);
    bind_global(wl, cid, 2, "wl_seat", 6);
    bind_global(wl, cid, 2, "wl_data_device_manager", 7);
    send_req(wl, cid, 6, wl_seat::req::GET_KEYBOARD, |w| {
        w.put_new_id(8);
        Ok(())
    });
    send_req(wl, cid, 6, wl_seat::req::GET_POINTER, |w| {
        w.put_new_id(9);
        Ok(())
    });
    send_req(
        wl,
        cid,
        7,
        wl_data_device_manager::req::GET_DATA_DEVICE,
        |w| {
            w.put_new_id(15);
            w.put_object(6);
            Ok(())
        },
    );
    send_req(wl, cid, 3, wl_compositor::req::CREATE_SURFACE, |w| {
        w.put_new_id(10);
        Ok(())
    });
    send_req(wl, cid, 5, xdg_wm_base::req::GET_XDG_SURFACE, |w| {
        w.put_new_id(11);
        w.put_object(10);
        Ok(())
    });
    send_req(wl, cid, 11, xdg_surface::req::GET_TOPLEVEL, |w| {
        w.put_new_id(12);
        Ok(())
    });
    send_req(wl, cid, 12, xdg_toplevel::req::SET_TITLE, |w| {
        w.put_string(title)
    });
    let _ = wl.take_outgoing(cid);
    send_req(wl, cid, 10, wl_surface::req::COMMIT, |_| Ok(()));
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
    wl.register_sim_shm_fd(cid, 1, SimShmPool::new(vec![0xFF; 64]))
        .unwrap();
    send_req(wl, cid, 4, wl_shm::req::CREATE_POOL, |w| {
        w.put_new_id(20);
        w.put_i32(64);
        w.put_fd(WireFd::Sim(1))
    });
    send_req(wl, cid, 20, wl_shm_pool::req::CREATE_BUFFER, |w| {
        w.put_new_id(21);
        w.put_i32(0);
        w.put_i32(4);
        w.put_i32(4);
        w.put_i32(16);
        w.put_u32(wl_shm::format::ARGB8888);
        Ok(())
    });
    send_req(wl, cid, 11, xdg_surface::req::ACK_CONFIGURE, |w| {
        w.put_u32(serial);
        Ok(())
    });
    send_req(wl, cid, 10, wl_surface::req::ATTACH, |w| {
        w.put_object(21);
        w.put_i32(0);
        w.put_i32(0);
        Ok(())
    });
    send_req(wl, cid, 10, wl_surface::req::COMMIT, |_| Ok(()));
    let _ = wl.take_outgoing(cid);
    TestWlClient {
        cid,
        surf_id: 10,
        toplevel_id: 12,
        seat_id: 6,
        pointer_id: 9,
        data_dev_mgr_id: 7,
        data_dev_id: 15,
    }
}

#[test]
fn c1_mode_or_workspace_change_during_drag_cancels_grab() {
    let sim = SimPal::new(10);
    let mut comp = Compositor::new(CompositorConfig {
        reduced_motion: true,
        ..Default::default()
    });
    comp.add_output(
        OutputState::new(OutputId(1), "DP-1", (0, 0), (800, 600), SCALE_100, 60).unwrap(),
    )
    .unwrap();
    let wid = comp
        .open_window(
            "Float",
            "app.f",
            WindowMode::Floating(Rect::new(100, 100, 300, 200)),
            None,
            &sim,
        )
        .unwrap();

    // Start titlebar drag, then press Super+V (toggle back to tiled), then move pointer.
    comp.handle_pointer(
        PointerEvent::Button {
            button: PointerButton::Left,
            pressed: true,
            x: 150,
            y: 110,
            mods: KeyMods::NONE,
            timestamp_ns: 1,
        },
        &sim,
    );
    assert!(comp.active_grab().is_some());
    comp.handle_key(
        KeyEvent {
            keycode: keycodes::KEY_V,
            pressed: true,
            mods: KeyMods::SUPER,
            timestamp_ns: 2,
        },
        &sim,
    );
    assert!(comp.active_grab().is_none());
    comp.handle_pointer(
        PointerEvent::Motion {
            x: 400,
            y: 300,
            timestamp_ns: 3,
        },
        &sim,
    );
    assert_eq!(comp.window(wid).unwrap().mode, WindowMode::Tiled);
    assert_eq!(comp.window_at(400, 300), Some(wid));

    // Toggle back to floating, start drag, press Super+F (fullscreen) -> grab cancelled & visible.
    comp.toggle_floating(wid, &sim).unwrap();
    comp.begin_interactive_move(wid).unwrap();
    comp.handle_key(
        KeyEvent {
            keycode: keycodes::KEY_F,
            pressed: true,
            mods: KeyMods::SUPER,
            timestamp_ns: 4,
        },
        &sim,
    );
    assert!(comp.active_grab().is_none());
    assert_eq!(comp.window(wid).unwrap().mode, WindowMode::Fullscreen);

    // Exit fullscreen, start drag, switch workspace -> grab cancelled!
    comp.toggle_fullscreen(wid, &sim).unwrap();
    comp.begin_interactive_move(wid).unwrap();
    comp.switch_workspace(WorkspaceId::new(2).unwrap(), &sim)
        .unwrap();
    assert!(comp.active_grab().is_none());
    comp.switch_workspace(WorkspaceId::ONE, &sim).unwrap();
    let r = comp.window(wid).unwrap().animated_rect;
    assert_eq!(comp.window_at(r.x + 10, r.y + 10), Some(wid));
}

#[test]
fn c2_configure_uses_target_rect_and_skips_hidden_monocle() {
    let sim = SimPal::new(11);
    let mut comp = Compositor::new(CompositorConfig {
        animation_ms: 250,
        reduced_motion: false, // animations ENABLED
        ..Default::default()
    });
    comp.add_output(
        OutputState::new(OutputId(1), "DP-1", (0, 0), (800, 600), SCALE_100, 60).unwrap(),
    )
    .unwrap();
    let mut wl = WaylandServer::new();
    let c1 = setup_mapped_client(&mut wl, "Win1");
    comp.sync_wayland(&mut wl, &sim).unwrap();
    let w1 = *comp.windows().keys().next().unwrap();
    let _ = wl.take_outgoing(c1.cid);

    // Map neighbor W2 -> W1's animated_rect is still full width while target_rect is half width!
    let _c2 = setup_mapped_client(&mut wl, "Win2");
    comp.sync_wayland(&mut wl, &sim).unwrap();
    let target_content = content_rect_for_rect(
        comp.window(w1).unwrap().target_rect,
        comp.window(w1).unwrap().mode,
        comp.config(),
    );
    assert!(
        comp.window(w1).unwrap().animated_rect.width > comp.window(w1).unwrap().target_rect.width
    );

    let (bytes, _) = wl.take_outgoing(c1.cid);
    let mut fds = VecDeque::new();
    let cfg_sizes: Vec<(i32, i32)> = decode_all_events(&bytes)
        .iter()
        .filter_map(|(h, f)| {
            if h.object_id == c1.toplevel_id && h.opcode == xdg_toplevel::evt::CONFIGURE {
                let mut d = WireDecoder::exact(f, &mut fds).unwrap();
                Some((d.read_i32().unwrap(), d.read_i32().unwrap()))
            } else {
                None
            }
        })
        .collect();
    assert_eq!(
        cfg_sizes,
        vec![(target_content.width as i32, target_content.height as i32)]
    );

    // Switch to Monocle (W2 is focused -> W1 is hidden with target_rect = ZERO): W1 gets NO 1x1 configure!
    comp.set_layout(LayoutMode::Monocle, &sim).unwrap();
    let _ = wl.take_outgoing(c1.cid);
    comp.sync_wayland(&mut wl, &sim).unwrap();
    let (monocle_bytes, _) = wl.take_outgoing(c1.cid);
    assert!(
        !decode_all_events(&monocle_bytes)
            .iter()
            .any(|(h, _)| h.object_id == c1.toplevel_id && h.opcode == xdg_toplevel::evt::CONFIGURE),
        "hidden monocle window must NOT receive a 1x1 configure"
    );
}

#[test]
fn c3_damaged_rendering_zero_stale_pixels_across_focus_outputs_and_mid_anim_move() {
    let mut sim = SimPal::new(12);
    let mut comp = Compositor::new(CompositorConfig {
        animation_ms: 200,
        reduced_motion: false,
        ..Default::default()
    });
    comp.add_output(
        OutputState::new(OutputId(1), "DP-1", (0, 0), (320, 240), SCALE_100, 60).unwrap(),
    )
    .unwrap();
    comp.add_output(
        OutputState::new(OutputId(2), "DP-2", (320, 0), (320, 240), SCALE_100, 60).unwrap(),
    )
    .unwrap();

    let mut fb1 = Framebuffer::new(320, 240).unwrap();
    let pal = comp.config().palette();

    let w1 = comp
        .open_window_on(
            OutputId(1),
            None,
            "T1",
            "app.t1",
            WindowMode::Tiled,
            None,
            &sim,
        )
        .unwrap();
    let _ = comp.render_output(OutputId(1), &mut fb1, &pal).unwrap();

    // Open a window on output 2 while output 1 had focus -> output 1's unfocused border MUST redraw!
    let _w2 = comp
        .open_window_on(
            OutputId(2),
            None,
            "T2",
            "app.t2",
            WindowMode::Tiled,
            None,
            &sim,
        )
        .unwrap();
    let _ = comp.render_output(OutputId(1), &mut fb1, &pal).unwrap();
    let mut fb_full = Framebuffer::new(320, 240).unwrap();
    let list = comp.build_draw_list(OutputId(1), &pal).unwrap();
    kest_gfx::render_full(&mut fb_full, &list, comp.textures()).unwrap();
    assert_eq!(fb1.diff_pixels(&fb_full), Some(0));

    // Toggle w1 floating (starts animation), tick once mid-flight, then move_floating_by!
    comp.toggle_floating(w1, &sim).unwrap();
    sim.sleep_ns(40_000_000);
    comp.tick(&sim);
    let _ = comp.render_output(OutputId(1), &mut fb1, &pal).unwrap();
    comp.move_floating_by(w1, 35, 25).unwrap();
    let _ = comp.render_output(OutputId(1), &mut fb1, &pal).unwrap();

    let list2 = comp.build_draw_list(OutputId(1), &pal).unwrap();
    kest_gfx::render_full(&mut fb_full, &list2, comp.textures()).unwrap();
    assert_eq!(fb1.diff_pixels(&fb_full), Some(0));
}

#[test]
fn c4_offscreen_window_not_squashed_and_i7_fractional_fullscreen_exact() {
    let sim = SimPal::new(13);
    let mut comp = Compositor::new(CompositorConfig {
        border_width: 2,
        border_radius: 0,
        titlebar_height: 20,
        reduced_motion: true,
        ..Default::default()
    });
    comp.add_output(
        OutputState::new(OutputId(1), "DP-1", (0, 0), (320, 240), SCALE_100, 60).unwrap(),
    )
    .unwrap();

    // Create 200x100 texture: left 100px = RED (255,0,0), right 100px = GREEN (0,255,0).
    let mut tex_px = Vec::with_capacity(200 * 100 * 4);
    for _y in 0..100 {
        for x in 0..200 {
            if x < 100 {
                tex_px.extend_from_slice(&[0, 0, 255, 255]); // B,G,R,A = RED
            } else {
                tex_px.extend_from_slice(&[0, 255, 0, 255]); // GREEN
            }
        }
    }
    comp.textures_mut()
        .insert(
            TextureId(1),
            200,
            100,
            200 * 4,
            PixelFormat::Argb8888,
            tex_px,
        )
        .unwrap();

    // Floating window of total size 204x124 (so content is exact 200x100), moved to x = -102!
    let wid = comp
        .open_window(
            "Split",
            "app.s",
            WindowMode::Floating(Rect::new(0, 20, 204, 124)),
            None,
            &sim,
        )
        .unwrap();
    comp.set_window_texture(wid, Some(TextureId(1))).unwrap();
    let moved = comp.move_floating_by(wid, -102, 0).unwrap();
    assert_eq!(moved.x, -102);

    let mut fb = Framebuffer::new(320, 240).unwrap();
    let pal = comp.config().palette();
    comp.render_output(OutputId(1), &mut fb, &pal).unwrap();
    // Content starts at x = -100, y = 42. Screen x = 5 corresponds to texture x = 105 -> GREEN!
    assert_eq!(fb.get_pixel_rgb(5, 60), Some((0, 255, 0)));

    // I7: 1920x1080 at scale_120 = 270 (2.25x): fullscreen covers exact 1920x1080 including (1919, 1079)!
    let mut comp_fs = Compositor::new(CompositorConfig {
        reduced_motion: true,
        ..Default::default()
    });
    comp_fs
        .add_output(OutputState::new(OutputId(1), "4K", (0, 0), (1920, 1080), 270, 60).unwrap())
        .unwrap();
    let fs_tex = vec![0, 0, 250, 255]; // 1x1 red
    comp_fs
        .textures_mut()
        .insert(TextureId(2), 1, 1, 4, PixelFormat::Argb8888, fs_tex)
        .unwrap();
    let fsw = comp_fs
        .open_window("FS", "app.fs", WindowMode::Fullscreen, None, &sim)
        .unwrap();
    comp_fs.set_window_texture(fsw, Some(TextureId(2))).unwrap();
    let mut fb_fs = Framebuffer::new(1920, 1080).unwrap();
    comp_fs
        .render_output(OutputId(1), &mut fb_fs, &pal)
        .unwrap();
    assert_eq!(fb_fs.get_pixel_rgb(1919, 1079), Some((250, 0, 0)));
}

#[test]
fn c5_close_focused_sends_xdg_close_and_i1_clears_keyboard_focus() {
    let sim = SimPal::new(14);
    let mut comp = Compositor::new(CompositorConfig::default());
    comp.add_output(
        OutputState::new(OutputId(1), "DP-1", (0, 0), (800, 600), SCALE_100, 60).unwrap(),
    )
    .unwrap();
    let mut wl = WaylandServer::new();
    let c = setup_mapped_client(&mut wl, "App");
    comp.sync_wayland(&mut wl, &sim).unwrap();
    assert_eq!(wl.seat_focus().keyboard_focus, Some((c.cid, c.surf_id)));
    let _ = wl.take_outgoing(c.cid);

    // Super+Q queues xdg_toplevel.close and keeps window until client destroys/unmaps!
    assert_eq!(
        comp.handle_key(
            KeyEvent {
                keycode: keycodes::KEY_Q,
                pressed: true,
                mods: KeyMods::SUPER,
                timestamp_ns: 1,
            },
            &sim
        ),
        Some(CompositorAction::CloseFocused)
    );
    assert_eq!(comp.windows().len(), 1);
    comp.sync_wayland(&mut wl, &sim).unwrap();
    let (bytes, _) = wl.take_outgoing(c.cid);
    assert!(
        decode_all_events(&bytes)
            .iter()
            .any(|(h, _)| h.object_id == c.toplevel_id && h.opcode == xdg_toplevel::evt::CLOSE)
    );
    assert_eq!(comp.windows().len(), 1);

    // I1: Switching to empty workspace 2 clears Wayland keyboard focus!
    comp.switch_workspace(WorkspaceId::new(2).unwrap(), &sim)
        .unwrap();
    comp.sync_wayland(&mut wl, &sim).unwrap();
    assert_eq!(wl.seat_focus().keyboard_focus, None);

    // Client honors close and destroys toplevel -> window is removed on sync_wayland!
    send_req(
        &mut wl,
        c.cid,
        c.toplevel_id,
        xdg_toplevel::req::DESTROY,
        |_| Ok(()),
    );
    let rep = comp.sync_wayland(&mut wl, &sim).unwrap();
    assert_eq!(rep.windows_closed, 1);
    assert!(comp.windows().is_empty());
}

#[test]
fn i2_bad_event_does_not_abort_batch_and_i4_unplug_parks_windows() {
    let sim = SimPal::new(15);
    let mut comp = Compositor::new(CompositorConfig::default());
    comp.add_output(
        OutputState::new(OutputId(1), "DP-1", (0, 0), (800, 600), SCALE_100, 60).unwrap(),
    )
    .unwrap();
    let mut wl = WaylandServer::new();
    let c1 = setup_mapped_client(&mut wl, "BadClip");
    comp.sync_wayland(&mut wl, &sim).unwrap();

    // Client 1 sets clipboard selection with an empty MIME string, while Client 2 maps in same batch!
    send_req(
        &mut wl,
        c1.cid,
        c1.data_dev_mgr_id,
        wl_data_device_manager::req::CREATE_DATA_SOURCE,
        |w| {
            w.put_new_id(40);
            Ok(())
        },
    );
    send_req(&mut wl, c1.cid, 40, wl_data_source::req::OFFER, |w| {
        w.put_string("")
    });
    send_req(
        &mut wl,
        c1.cid,
        c1.data_dev_id,
        wl_data_device::req::SET_SELECTION,
        |w| {
            w.put_object(40);
            w.put_u32(1);
            Ok(())
        },
    );
    let _c2 = setup_mapped_client(&mut wl, "GoodWin");
    let rep = comp.sync_wayland(&mut wl, &sim).unwrap();
    assert_eq!(rep.windows_mapped, 1);
    assert_eq!(comp.windows().len(), 2);

    // I4: Unplugging the ONLY monitor parks both windows instead of losing them!
    comp.remove_output(OutputId(1), &sim).unwrap();
    assert_eq!(comp.windows().len(), 2);
    assert!(comp.windows().values().all(|w| w.parked));

    // Re-plugging a new monitor automatically re-attaches and layouts both windows!
    comp.add_output(
        OutputState::new(OutputId(2), "DP-2", (0, 0), (1000, 600), SCALE_100, 60).unwrap(),
    )
    .unwrap();
    assert!(
        comp.windows()
            .values()
            .all(|w| !w.parked && w.output == OutputId(2) && !w.target_rect.is_empty())
    );
}

#[test]
fn i5_edge_resize_strictly_anchors_opposite_edge() {
    let sim = SimPal::new(16);
    let mut comp = Compositor::new(CompositorConfig {
        reduced_motion: true,
        ..Default::default()
    });
    let mut out = OutputState::new(OutputId(1), "DP-1", (0, 0), (800, 600), SCALE_100, 60).unwrap();
    out.set_insets(Insets::new(40, 0, 0, 0));
    comp.add_output(out).unwrap();

    // Drag top edge above work_area.y (40): bottom edge MUST stay unchanged!
    let w1 = comp
        .open_window(
            "TopDrag",
            "app.t",
            WindowMode::Floating(Rect::new(100, 100, 200, 150)),
            None,
            &sim,
        )
        .unwrap();
    let orig_bottom = comp.window(w1).unwrap().target_rect.bottom();
    let r = comp
        .resize_floating_by(w1, ResizeEdges::TOP, 0, -200)
        .unwrap();
    assert_eq!(r.y, 40);
    assert_eq!(r.bottom(), orig_bottom);

    // Shrink right edge of a partly off-screen window at x = -180: left edge MUST stay -180!
    let w2 = comp
        .open_window(
            "OffLeft",
            "app.o",
            WindowMode::Floating(Rect::new(0, 100, 300, 150)),
            None,
            &sim,
        )
        .unwrap();
    let moved = comp.move_floating_by(w2, -180, 0).unwrap();
    assert_eq!(moved.x, -180);
    let resized = comp
        .resize_floating_by(w2, ResizeEdges::RIGHT, -50, 0)
        .unwrap();
    assert_eq!(resized.x, -180);
    assert_eq!(resized.width, 250);
}

#[test]
fn i6_frame_callbacks_fire_only_after_rendering_visible_surfaces() {
    let mut sim = SimPal::new(17);
    let mut comp = Compositor::new(CompositorConfig {
        reduced_motion: true,
        ..Default::default()
    });
    comp.add_output(
        OutputState::new(OutputId(1), "DP-1", (0, 0), (320, 240), SCALE_100, 60).unwrap(),
    )
    .unwrap();
    let mut wl = WaylandServer::new();
    let c1 = setup_mapped_client(&mut wl, "Visible");
    let c2 = setup_mapped_client(&mut wl, "Hidden");
    comp.sync_wayland(&mut wl, &sim).unwrap();
    let w2 = comp
        .windows()
        .values()
        .find(|w| w.title == "Hidden")
        .unwrap()
        .id;
    comp.move_window_to_workspace(w2, WorkspaceId::new(2).unwrap(), &sim)
        .unwrap();

    // Queue 50 frame callbacks on c1 & 1 on c2 WITHOUT rendering -> 0 done events!
    for i in 0..50u32 {
        send_req(&mut wl, c1.cid, c1.surf_id, wl_surface::req::FRAME, |w| {
            w.put_new_id(100 + i);
            Ok(())
        });
    }
    send_req(&mut wl, c1.cid, c1.surf_id, wl_surface::req::COMMIT, |_| {
        Ok(())
    });
    send_req(&mut wl, c2.cid, c2.surf_id, wl_surface::req::FRAME, |w| {
        w.put_new_id(100);
        Ok(())
    });
    send_req(&mut wl, c2.cid, c2.surf_id, wl_surface::req::COMMIT, |_| {
        Ok(())
    });
    let _ = wl.take_outgoing(c1.cid);
    let _ = wl.take_outgoing(c2.cid);

    comp.sync_wayland(&mut wl, &sim).unwrap();
    assert_eq!(comp.flush_rendered_frame_callbacks(&mut wl, &sim), 0);
    let (b1, _) = wl.take_outgoing(c1.cid);
    assert!(
        !decode_all_events(&b1)
            .iter()
            .any(|(h, _)| (100..150).contains(&h.object_id) && h.opcode == wl_callback::evt::DONE)
    );

    // Render output 1 -> c1 receives all 50 done callbacks, hidden-workspace c2 receives 0!
    let mut fb = Framebuffer::new(320, 240).unwrap();
    let pal = comp.config().palette();
    comp.render_output(OutputId(1), &mut fb, &pal).unwrap();
    sim.sleep_ns(16_000_000);
    assert_eq!(comp.flush_rendered_frame_callbacks(&mut wl, &sim), 50);
    let (b1_after, _) = wl.take_outgoing(c1.cid);
    let (b2_after, _) = wl.take_outgoing(c2.cid);
    assert_eq!(
        decode_all_events(&b1_after)
            .iter()
            .filter(|(h, _)| (100..150).contains(&h.object_id) && h.opcode == wl_callback::evt::DONE)
            .count(),
        50
    );
    assert!(
        !decode_all_events(&b2_after)
            .iter()
            .any(|(h, _)| h.object_id == 100 && h.opcode == wl_callback::evt::DONE)
    );
}

#[test]
fn i8_focused_output_i9_fullscreen_focus_i10_live_config_m4_monocle_memory() {
    let mut sim = SimPal::new(18);
    let mut store = StateStore::open(&sim, "/var/lib/kest/state_i10").unwrap();
    let mut tx = store.begin();
    tx.set(
        "compositor.scale_120",
        OwnedStateValue::Uint(u64::from(SCALE_150)),
    )
    .unwrap();
    tx.set(
        "compositor.layout",
        OwnedStateValue::text("master_stack").unwrap(),
    )
    .unwrap();
    store.commit(&mut sim, tx).unwrap();

    // I10: configure scale_120=180 before add_output -> new output gets 180!
    let mut comp = Compositor::new(CompositorConfig::from_state_store(&store));
    comp.add_output(
        OutputState::new(OutputId(1), "DP-1", (0, 0), (1200, 900), SCALE_100, 60).unwrap(),
    )
    .unwrap();
    comp.add_output(
        OutputState::new(OutputId(2), "DP-2", (1200, 0), (1200, 900), SCALE_100, 60).unwrap(),
    )
    .unwrap();
    assert_eq!(comp.output(OutputId(1)).unwrap().scale_120, SCALE_150);
    assert_eq!(
        comp.layout_mode_for(OutputId(1), WorkspaceId::ONE),
        LayoutMode::MasterStack
    );

    // Live config update master_stack -> monocle applies cleanly to workspace 1!
    let mut tx2 = store.begin();
    tx2.set(
        "compositor.layout",
        OwnedStateValue::text("monocle").unwrap(),
    )
    .unwrap();
    store.commit(&mut sim, tx2).unwrap();
    assert!(comp.apply_state_store(&store, &sim));
    assert_eq!(
        comp.layout_mode_for(OutputId(1), WorkspaceId::ONE),
        LayoutMode::Monocle
    );

    // M4: In Monocle with tiled W1, W2 (W2 focused), focusing floating popup W3 keeps W2 active!
    let w1 = comp
        .open_window_on(
            OutputId(1),
            None,
            "M1",
            "app.m1",
            WindowMode::Tiled,
            None,
            &sim,
        )
        .unwrap();
    let w2 = comp
        .open_window_on(
            OutputId(1),
            None,
            "M2",
            "app.m2",
            WindowMode::Tiled,
            None,
            &sim,
        )
        .unwrap();
    assert_eq!(comp.focused_window(), Some(w2));
    assert!(!comp.window(w2).unwrap().target_rect.is_empty());
    let _popup = comp
        .open_window_on(
            OutputId(1),
            None,
            "Pop",
            "app.p",
            WindowMode::Floating(Rect::new(50, 50, 200, 150)),
            None,
            &sim,
        )
        .unwrap();
    assert!(!comp.window(w2).unwrap().target_rect.is_empty());
    assert!(comp.window(w1).unwrap().target_rect.is_empty());

    // I8: Focus output 2 -> switch to empty workspace 2 -> open_window opens on output 2!
    comp.set_focused_output(OutputId(2)).unwrap();
    comp.switch_workspace_on(OutputId(2), WorkspaceId::new(2).unwrap(), &sim)
        .unwrap();
    let w_out2 = comp
        .open_window("On2", "app.o2", WindowMode::Tiled, None, &sim)
        .unwrap();
    assert_eq!(comp.window(w_out2).unwrap().output, OutputId(2));

    // I9: Fullscreen window keeps keyboard focus when a new window opens behind it!
    comp.toggle_fullscreen(w_out2, &sim).unwrap();
    assert_eq!(comp.focused_window(), Some(w_out2));
    let _behind = comp
        .open_window_on(
            OutputId(2),
            Some(WorkspaceId::new(2).unwrap()),
            "Behind",
            "app.b",
            WindowMode::Tiled,
            None,
            &sim,
        )
        .unwrap();
    assert_eq!(comp.focused_window(), Some(w_out2));
}

#[test]
fn i11_unauthenticated_drag_rejected_i12_pointer_bridge_m3_post_map_minmax() {
    let sim = SimPal::new(19);
    let mut comp = Compositor::new(CompositorConfig {
        reduced_motion: true,
        ..Default::default()
    });
    comp.add_output(
        OutputState::new(OutputId(1), "DP-1", (0, 0), (800, 600), SCALE_100, 60).unwrap(),
    )
    .unwrap();
    let mut wl = WaylandServer::new();
    let c = setup_mapped_client(&mut wl, "Interactive");
    comp.sync_wayland(&mut wl, &sim).unwrap();
    let wid = *comp.windows().keys().next().unwrap();

    // I11: Client StartMove with NO button held & bogus serial is rejected!
    send_req(
        &mut wl,
        c.cid,
        c.toplevel_id,
        xdg_toplevel::req::MOVE,
        |w| {
            w.put_object(c.seat_id);
            w.put_u32(9999);
            Ok(())
        },
    );
    comp.sync_wayland(&mut wl, &sim).unwrap();
    assert_eq!(comp.window(wid).unwrap().mode, WindowMode::Tiled);
    assert!(comp.active_grab().is_none());

    // I12: Pointer motion onto window sets wl pointer_focus; button + axis reach client!
    let _ = wl.take_outgoing(c.cid);
    comp.handle_pointer(
        PointerEvent::Motion {
            x: 200,
            y: 200,
            timestamp_ns: 10_000_000,
        },
        &sim,
    );
    comp.handle_pointer(
        PointerEvent::Button {
            button: PointerButton::Left,
            pressed: true,
            x: 200,
            y: 200,
            mods: KeyMods::NONE,
            timestamp_ns: 20_000_000,
        },
        &sim,
    );
    comp.handle_pointer(
        PointerEvent::Axis {
            vertical: 15,
            horizontal: 0,
            timestamp_ns: 30_000_000,
        },
        &sim,
    );
    comp.sync_wayland(&mut wl, &sim).unwrap();
    assert_eq!(wl.seat_focus().pointer_focus, Some((c.cid, c.surf_id)));
    let (ptr_bytes, _) = wl.take_outgoing(c.cid);
    let ptr_evts = decode_all_events(&ptr_bytes);
    assert!(
        ptr_evts
            .iter()
            .any(|(h, _)| h.object_id == c.pointer_id && h.opcode == wl_pointer::evt::ENTER)
    );
    assert!(
        ptr_evts
            .iter()
            .any(|(h, _)| h.object_id == c.pointer_id && h.opcode == wl_pointer::evt::AXIS)
    );
    let mut fds = VecDeque::new();
    let btn_serial = ptr_evts
        .iter()
        .find_map(|(h, f)| {
            if h.object_id == c.pointer_id && h.opcode == wl_pointer::evt::BUTTON {
                Some(WireDecoder::exact(f, &mut fds).unwrap().read_u32().unwrap())
            } else {
                None
            }
        })
        .expect("wl_pointer.button serial");

    // Authenticated StartMove with held button + matching serial succeeds!
    send_req(
        &mut wl,
        c.cid,
        c.toplevel_id,
        xdg_toplevel::req::MOVE,
        |w| {
            w.put_object(c.seat_id);
            w.put_u32(btn_serial);
            Ok(())
        },
    );
    comp.sync_wayland(&mut wl, &sim).unwrap();
    assert!(comp.active_grab().is_some());

    // Release button and move pointer off window -> pointer_focus clears!
    comp.handle_pointer(
        PointerEvent::Button {
            button: PointerButton::Left,
            pressed: false,
            x: 200,
            y: 200,
            mods: KeyMods::NONE,
            timestamp_ns: 40_000_000,
        },
        &sim,
    );
    comp.handle_pointer(
        PointerEvent::Motion {
            x: 2,
            y: 2,
            timestamp_ns: 50_000_000,
        },
        &sim,
    );
    comp.sync_wayland(&mut wl, &sim).unwrap();
    assert_eq!(wl.seat_focus().pointer_focus, None);

    // M3: Post-map min_size/max_size update takes effect on commit!
    send_req(
        &mut wl,
        c.cid,
        c.toplevel_id,
        xdg_toplevel::req::SET_MIN_SIZE,
        |w| {
            w.put_i32(180);
            w.put_i32(120);
            Ok(())
        },
    );
    send_req(
        &mut wl,
        c.cid,
        c.toplevel_id,
        xdg_toplevel::req::SET_MAX_SIZE,
        |w| {
            w.put_i32(600);
            w.put_i32(450);
            Ok(())
        },
    );
    send_req(&mut wl, c.cid, c.surf_id, wl_surface::req::COMMIT, |_| {
        Ok(())
    });
    comp.sync_wayland(&mut wl, &sim).unwrap();
    assert_eq!(comp.window(wid).unwrap().min_size, (180, 120));
    assert_eq!(comp.window(wid).unwrap().max_size, (600, 450));
}

#[test]
fn i13_hidden_window_screenshot_rejected_and_m1_overflow_safe() {
    let sim = SimPal::new(20);
    // M1: Reject overflowing output origin!
    assert_eq!(
        OutputState::new(
            OutputId(99),
            "Bad",
            (i32::MAX, 0),
            (800, 600),
            SCALE_100,
            60
        ),
        Err(Error::InvalidInput)
    );

    let mut comp = Compositor::new(CompositorConfig::default());
    comp.add_output(
        OutputState::new(OutputId(1), "DP-1", (0, 0), (320, 240), SCALE_100, 60).unwrap(),
    )
    .unwrap();
    let wid = comp
        .open_window("W1", "app.w1", WindowMode::Tiled, None, &sim)
        .unwrap();

    // M1: Saturating master ratio adjustment never panics on i32::MAX / i32::MIN.
    comp.dispatch_action(CompositorAction::AdjustMasterRatio(i32::MAX), &sim)
        .unwrap();
    assert_eq!(comp.config().master_ratio_permille, 800);
    comp.dispatch_action(CompositorAction::AdjustMasterRatio(i32::MIN), &sim)
        .unwrap();
    assert_eq!(comp.config().master_ratio_permille, 200);

    // I13: Capturing a window on an inactive workspace returns Err!
    comp.switch_workspace(WorkspaceId::new(2).unwrap(), &sim)
        .unwrap();
    let fb = Framebuffer::new(320, 240).unwrap();
    assert_eq!(
        comp.capture_screenshot(OutputId(1), &fb, ScreenshotRegion::Window(wid)),
        Err(Error::InvalidInput)
    );
}

#[test]
fn r1_exit_fullscreen_mid_anim_and_floating_move_during_slide_zero_stale_pixels() {
    let mut sim = SimPal::new(101);
    let mut comp = Compositor::new(CompositorConfig {
        animation_ms: 200,
        reduced_motion: false,
        ..Default::default()
    });
    comp.add_output(
        OutputState::new(OutputId(1), "DP-1", (0, 0), (320, 240), SCALE_100, 60).unwrap(),
    )
    .unwrap();
    let mut fb = Framebuffer::new(320, 240).unwrap();
    let mut fb_full = Framebuffer::new(320, 240).unwrap();
    let pal = comp.config().palette();

    let w1 = comp
        .open_window("W1", "app.1", WindowMode::Tiled, None, &sim)
        .unwrap();
    let _w2 = comp
        .open_window("W2", "app.2", WindowMode::Tiled, None, &sim)
        .unwrap();
    comp.render_output(OutputId(1), &mut fb, &pal).unwrap();

    // Enter fullscreen, tick mid-animation: window_at MUST hit fullscreen at all corners!
    comp.toggle_fullscreen(w1, &sim).unwrap();
    sim.sleep_ns(40_000_000);
    comp.tick(&sim);
    assert_eq!(comp.window_at(0, 0), Some(w1));
    assert_eq!(comp.window_at(319, 239), Some(w1));
    comp.render_output(OutputId(1), &mut fb, &pal).unwrap();

    // Exit fullscreen mid-animation -> full invalidation prevents any stale pixels!
    comp.toggle_fullscreen(w1, &sim).unwrap();
    comp.render_output(OutputId(1), &mut fb, &pal).unwrap();
    let list = comp.build_draw_list(OutputId(1), &pal).unwrap();
    kest_gfx::render_full(&mut fb_full, &list, comp.textures()).unwrap();
    assert_eq!(fb.diff_pixels(&fb_full), Some(0));

    // Switch to workspace 2 (starts slide), open floating window & move it DURING the slide!
    let ws2 = WorkspaceId::new(2).unwrap();
    let wf = comp
        .open_window_on(
            OutputId(1),
            Some(ws2),
            "SlideFloat",
            "app.sf",
            WindowMode::Floating(Rect::new(40, 40, 120, 90)),
            None,
            &sim,
        )
        .unwrap();
    comp.switch_workspace(ws2, &sim).unwrap();
    sim.sleep_ns(30_000_000);
    comp.tick(&sim);
    comp.render_output(OutputId(1), &mut fb, &pal).unwrap();
    comp.move_floating_by(wf, 30, 20).unwrap();
    comp.render_output(OutputId(1), &mut fb, &pal).unwrap();
    let list2 = comp.build_draw_list(OutputId(1), &pal).unwrap();
    kest_gfx::render_full(&mut fb_full, &list2, comp.textures()).unwrap();
    assert_eq!(fb.diff_pixels(&fb_full), Some(0));
}

#[test]
fn r2_stale_or_cleared_clipboard_transfer_rejected_and_never_leaks_secret() {
    let mut sim = SimPal::new(102);
    let mut comp = Compositor::new(CompositorConfig::default());
    comp.add_output(
        OutputState::new(OutputId(1), "DP-1", (0, 0), (640, 480), SCALE_100, 60).unwrap(),
    )
    .unwrap();
    let mut wl = WaylandServer::new();
    let c = setup_mapped_client(&mut wl, "PassMgr");
    comp.sync_wayland(&mut wl, &sim).unwrap();

    // Selection 1: sensitive password manager entry!
    send_req(
        &mut wl,
        c.cid,
        c.data_dev_mgr_id,
        wl_data_device_manager::req::CREATE_DATA_SOURCE,
        |w| {
            w.put_new_id(50);
            Ok(())
        },
    );
    send_req(&mut wl, c.cid, 50, wl_data_source::req::OFFER, |w| {
        w.put_string("x-kde-passwordManagerHint")
    });
    send_req(&mut wl, c.cid, 50, wl_data_source::req::OFFER, |w| {
        w.put_string("text/plain")
    });
    send_req(
        &mut wl,
        c.cid,
        c.data_dev_id,
        wl_data_device::req::SET_SELECTION,
        |w| {
            w.put_object(50);
            w.put_u32(1);
            Ok(())
        },
    );
    comp.sync_wayland(&mut wl, &sim).unwrap();
    let (gen1, mime1) = comp
        .request_pending_clipboard_transfer(&mut wl, WireFd::Sim(10))
        .unwrap()
        .unwrap();

    // Before gen1 finishes, Selection 2 (non-sensitive) arrives and supersedes gen1!
    sim.sleep_ns(10_000_000);
    send_req(
        &mut wl,
        c.cid,
        c.data_dev_mgr_id,
        wl_data_device_manager::req::CREATE_DATA_SOURCE,
        |w| {
            w.put_new_id(51);
            Ok(())
        },
    );
    send_req(&mut wl, c.cid, 51, wl_data_source::req::OFFER, |w| {
        w.put_string("text/plain")
    });
    send_req(
        &mut wl,
        c.cid,
        c.data_dev_id,
        wl_data_device::req::SET_SELECTION,
        |w| {
            w.put_object(51);
            w.put_u32(2);
            Ok(())
        },
    );
    comp.sync_wayland(&mut wl, &sim).unwrap();

    // Stale Selection 1 payload completes -> MUST be rejected and NEVER leak "hunter2"!
    assert_eq!(
        comp.complete_clipboard_transfer(gen1, mime1, b"hunter2".to_vec(), &sim),
        Err(Error::InvalidInput)
    );
    assert!(
        comp.clipboard()
            .persistable_entries()
            .iter()
            .all(|e| e.data != b"hunter2")
    );
    assert!(comp.clipboard().entries().is_empty());

    // Selection 2 starts transfer, then clear() runs -> stale Selection 2 MUST be rejected!
    let (gen2, mime2) = comp
        .request_pending_clipboard_transfer(&mut wl, WireFd::Sim(11))
        .unwrap()
        .unwrap();
    comp.clipboard_mut().clear();
    assert_eq!(
        comp.complete_clipboard_transfer(gen2, mime2, b"stale".to_vec(), &sim),
        Err(Error::InvalidInput)
    );
}

#[test]
fn r3_r4_fifo_pointer_targets_implicit_grab_and_no_titlebar_client_click() {
    let sim = SimPal::new(103);
    let mut comp = Compositor::new(CompositorConfig {
        reduced_motion: true,
        ..Default::default()
    });
    comp.add_output(
        OutputState::new(OutputId(1), "DP-1", (0, 0), (800, 600), SCALE_100, 60).unwrap(),
    )
    .unwrap();
    let mut wl = WaylandServer::new();
    let ca = setup_mapped_client(&mut wl, "WinA");
    let cb = setup_mapped_client(&mut wl, "WinB");
    comp.sync_wayland(&mut wl, &sim).unwrap();
    let wa = comp
        .windows()
        .values()
        .find(|w| w.title == "WinA")
        .unwrap()
        .target_rect;
    let wb = comp
        .windows()
        .values()
        .find(|w| w.title == "WinB")
        .unwrap()
        .target_rect;
    let (ax, ay) = (wa.x + 60, wa.y + 80); // inside A's content
    let (bx, by) = (wb.x + 60, wb.y + 80); // inside B's content
    let _ = wl.take_outgoing(ca.cid);
    let _ = wl.take_outgoing(cb.cid);

    // (a) R3: Click A (press + release) then move to B BEFORE a single sync_wayland!
    comp.handle_pointer(
        PointerEvent::Motion {
            x: ax,
            y: ay,
            timestamp_ns: 1_000_000,
        },
        &sim,
    );
    comp.handle_pointer(
        PointerEvent::Button {
            button: PointerButton::Left,
            pressed: true,
            x: ax,
            y: ay,
            mods: KeyMods::NONE,
            timestamp_ns: 2_000_000,
        },
        &sim,
    );
    comp.handle_pointer(
        PointerEvent::Button {
            button: PointerButton::Left,
            pressed: false,
            x: ax,
            y: ay,
            mods: KeyMods::NONE,
            timestamp_ns: 3_000_000,
        },
        &sim,
    );
    comp.handle_pointer(
        PointerEvent::Motion {
            x: bx,
            y: by,
            timestamp_ns: 4_000_000,
        },
        &sim,
    );
    comp.sync_wayland(&mut wl, &sim).unwrap();

    let ev_a = decode_all_events(&wl.take_outgoing(ca.cid).0);
    let ev_b = decode_all_events(&wl.take_outgoing(cb.cid).0);
    assert_eq!(
        ev_a.iter()
            .filter(|(h, _)| h.object_id == ca.pointer_id && h.opcode == wl_pointer::evt::BUTTON)
            .count(),
        2,
        "WinA must receive press + release"
    );
    assert_eq!(
        ev_b.iter()
            .filter(|(h, _)| h.object_id == cb.pointer_id && h.opcode == wl_pointer::evt::BUTTON)
            .count(),
        0,
        "WinB must receive 0 button events"
    );
    assert!(
        ev_b.iter()
            .any(|(h, _)| h.object_id == cb.pointer_id && h.opcode == wl_pointer::evt::MOTION)
    );

    // (b) R4: Press in A, drag into B, release in B -> A gets motion+release, B gets NO spurious release!
    comp.handle_pointer(
        PointerEvent::Motion {
            x: ax,
            y: ay,
            timestamp_ns: 5_000_000,
        },
        &sim,
    );
    comp.sync_wayland(&mut wl, &sim).unwrap();
    let _ = wl.take_outgoing(ca.cid);
    let _ = wl.take_outgoing(cb.cid);

    comp.handle_pointer(
        PointerEvent::Button {
            button: PointerButton::Left,
            pressed: true,
            x: ax,
            y: ay,
            mods: KeyMods::NONE,
            timestamp_ns: 6_000_000,
        },
        &sim,
    );
    comp.handle_pointer(
        PointerEvent::Motion {
            x: bx,
            y: by,
            timestamp_ns: 7_000_000,
        },
        &sim,
    );
    comp.handle_pointer(
        PointerEvent::Button {
            button: PointerButton::Left,
            pressed: false,
            x: bx,
            y: by,
            mods: KeyMods::NONE,
            timestamp_ns: 8_000_000,
        },
        &sim,
    );
    comp.sync_wayland(&mut wl, &sim).unwrap();

    let ev_a2 = decode_all_events(&wl.take_outgoing(ca.cid).0);
    let ev_b2 = decode_all_events(&wl.take_outgoing(cb.cid).0);
    assert_eq!(
        ev_a2
            .iter()
            .filter(|(h, _)| h.object_id == ca.pointer_id && h.opcode == wl_pointer::evt::BUTTON)
            .count(),
        2,
        "grabbed WinA must receive both press and release even when released over WinB"
    );
    assert!(
        ev_a2
            .iter()
            .any(|(h, _)| h.object_id == ca.pointer_id && h.opcode == wl_pointer::evt::MOTION)
    );
    assert_eq!(
        ev_b2
            .iter()
            .filter(|(h, _)| h.object_id == cb.pointer_id && h.opcode == wl_pointer::evt::BUTTON)
            .count(),
        0,
        "WinB must NOT receive a spurious button release without press"
    );

    // (c) Titlebar click (sy < 0) focuses WinA without forwarding button press to client surface!
    let _ = wl.take_outgoing(ca.cid);
    comp.handle_pointer(
        PointerEvent::Button {
            button: PointerButton::Left,
            pressed: true,
            x: wa.x + 40,
            y: wa.y + 8,
            mods: KeyMods::NONE,
            timestamp_ns: 9_000_000,
        },
        &sim,
    );
    comp.handle_pointer(
        PointerEvent::Button {
            button: PointerButton::Left,
            pressed: false,
            x: wa.x + 40,
            y: wa.y + 8,
            mods: KeyMods::NONE,
            timestamp_ns: 10_000_000,
        },
        &sim,
    );
    comp.sync_wayland(&mut wl, &sim).unwrap();
    let ev_a3 = decode_all_events(&wl.take_outgoing(ca.cid).0);
    assert_eq!(
        ev_a3
            .iter()
            .filter(|(h, _)| h.object_id == ca.pointer_id && h.opcode == wl_pointer::evt::BUTTON)
            .count(),
        0,
        "titlebar clicks must not be forwarded to client surface"
    );
}

#[test]
fn r5_workspace_switch_refreshes_pointer_focus_and_blocks_hidden_drag_and_scroll() {
    let sim = SimPal::new(105);
    let mut comp = Compositor::new(CompositorConfig {
        reduced_motion: true,
        ..Default::default()
    });
    comp.add_output(
        OutputState::new(OutputId(1), "DP-1", (0, 0), (800, 600), SCALE_100, 60).unwrap(),
    )
    .unwrap();
    let mut wl = WaylandServer::new();
    let ca = setup_mapped_client(&mut wl, "WinA");
    comp.sync_wayland(&mut wl, &sim).unwrap();
    let wid = *comp.windows().keys().next().unwrap();

    // Hover & press button on WinA to get a real pointer button serial.
    let _ = wl.take_outgoing(ca.cid);
    comp.handle_pointer(
        PointerEvent::Motion {
            x: 200,
            y: 200,
            timestamp_ns: 1_000_000,
        },
        &sim,
    );
    comp.handle_pointer(
        PointerEvent::Button {
            button: PointerButton::Left,
            pressed: true,
            x: 200,
            y: 200,
            mods: KeyMods::NONE,
            timestamp_ns: 2_000_000,
        },
        &sim,
    );
    comp.sync_wayland(&mut wl, &sim).unwrap();
    let (bytes, _) = wl.take_outgoing(ca.cid);
    let mut fds = VecDeque::new();
    let serial = decode_all_events(&bytes)
        .iter()
        .find_map(|(h, f)| {
            if h.object_id == ca.pointer_id && h.opcode == wl_pointer::evt::BUTTON {
                Some(WireDecoder::exact(f, &mut fds).unwrap().read_u32().unwrap())
            } else {
                None
            }
        })
        .unwrap();

    // Switch to empty workspace 2 while hovering WinA!
    comp.switch_workspace(WorkspaceId::new(2).unwrap(), &sim)
        .unwrap();
    assert_eq!(comp.pointer_focus(), None);

    // Scroll AND send client ToplevelMoveRequested with the old serial -> neither reaches hidden WinA!
    comp.handle_pointer(
        PointerEvent::Axis {
            vertical: 20,
            horizontal: 0,
            timestamp_ns: 3_000_000,
        },
        &sim,
    );
    send_req(
        &mut wl,
        ca.cid,
        ca.toplevel_id,
        xdg_toplevel::req::MOVE,
        |w| {
            w.put_object(ca.seat_id);
            w.put_u32(serial);
            Ok(())
        },
    );
    comp.sync_wayland(&mut wl, &sim).unwrap();
    assert_eq!(comp.window(wid).unwrap().mode, WindowMode::Tiled);
    assert!(comp.active_grab().is_none());
    assert_eq!(wl.seat_focus().pointer_focus, None);
    let evs = decode_all_events(&wl.take_outgoing(ca.cid).0);
    assert!(
        !evs.iter()
            .any(|(h, _)| h.object_id == ca.pointer_id && h.opcode == wl_pointer::evt::AXIS)
    );
}

#[test]
fn r6_focused_output_is_primary_source_of_truth() {
    let sim = SimPal::new(106);
    let mut comp = Compositor::new(CompositorConfig {
        reduced_motion: true,
        ..Default::default()
    });
    comp.add_output(
        OutputState::new(OutputId(1), "DP-1", (0, 0), (800, 600), SCALE_100, 60).unwrap(),
    )
    .unwrap();
    comp.add_output(
        OutputState::new(OutputId(2), "DP-2", (800, 0), (800, 600), SCALE_100, 60).unwrap(),
    )
    .unwrap();

    let w1 = comp
        .open_window_on(
            OutputId(1),
            None,
            "On1",
            "app.1",
            WindowMode::Tiled,
            None,
            &sim,
        )
        .unwrap();
    assert_eq!(comp.focused_window(), Some(w1));

    // Click empty output 2 -> open_window & switch_workspace BOTH operate on output 2!
    comp.handle_pointer(
        PointerEvent::Button {
            button: PointerButton::Left,
            pressed: true,
            x: 1100,
            y: 300,
            mods: KeyMods::NONE,
            timestamp_ns: 1_000_000,
        },
        &sim,
    );
    let ws3 = WorkspaceId::new(3).unwrap();
    comp.switch_workspace(ws3, &sim).unwrap();
    assert_eq!(comp.output(OutputId(2)).unwrap().active_workspace, ws3);
    assert_eq!(
        comp.output(OutputId(1)).unwrap().active_workspace,
        WorkspaceId::ONE
    );
    let w2 = comp
        .open_window("On2Click", "app.2", WindowMode::Tiled, None, &sim)
        .unwrap();
    assert_eq!(comp.window(w2).unwrap().output, OutputId(2));

    // Focus output 1 again, then call set_focused_output(OutputId(2)) -> operates on output 2!
    comp.set_focus(w1, &sim).unwrap();
    comp.set_focused_output(OutputId(2)).unwrap();
    let ws4 = WorkspaceId::new(4).unwrap();
    comp.switch_workspace(ws4, &sim).unwrap();
    assert_eq!(comp.output(OutputId(2)).unwrap().active_workspace, ws4);
    let w3 = comp
        .open_window("On2Api", "app.3", WindowMode::Tiled, None, &sim)
        .unwrap();
    assert_eq!(comp.window(w3).unwrap().output, OutputId(2));
}

#[test]
fn r7_titlebar_height_and_border_width_changes_reconfigure_wayland() {
    let mut sim = SimPal::new(107);
    let mut comp = Compositor::new(CompositorConfig {
        reduced_motion: true,
        ..Default::default()
    });
    comp.add_output(
        OutputState::new(OutputId(1), "DP-1", (0, 0), (800, 600), SCALE_100, 60).unwrap(),
    )
    .unwrap();
    let mut wl = WaylandServer::new();
    let c = setup_mapped_client(&mut wl, "Sized");
    comp.sync_wayland(&mut wl, &sim).unwrap();
    let wid = *comp.windows().keys().next().unwrap();
    let orig_h = content_rect_for_rect(
        comp.window(wid).unwrap().target_rect,
        WindowMode::Tiled,
        comp.config(),
    )
    .height;
    let _ = wl.take_outgoing(c.cid);

    // Change titlebar_height from 28 to 60 -> sync_wayland sends updated configure with shrunken height!
    assert!(comp.set_titlebar_height(60, &sim));
    let rep = comp.sync_wayland(&mut wl, &sim).unwrap();
    assert_eq!(rep.configures_sent, 1);
    let mut fds = VecDeque::new();
    let sizes: Vec<(i32, i32)> = decode_all_events(&wl.take_outgoing(c.cid).0)
        .iter()
        .filter_map(|(h, f)| {
            if h.object_id == c.toplevel_id && h.opcode == xdg_toplevel::evt::CONFIGURE {
                let mut d = WireDecoder::exact(f, &mut fds).unwrap();
                Some((d.read_i32().unwrap(), d.read_i32().unwrap()))
            } else {
                None
            }
        })
        .collect();
    assert_eq!(sizes.len(), 1);
    assert_eq!(sizes[0].1, (orig_h - 32) as i32);

    // Change border_width via live StateStore -> also reconfigures Wayland window!
    let mut store = StateStore::open(&sim, "/var/lib/kest/state_r7").unwrap();
    let mut tx = store.begin();
    tx.set("compositor.titlebar_height", OwnedStateValue::Uint(60))
        .unwrap();
    tx.set("compositor.border_width", OwnedStateValue::Uint(10))
        .unwrap();
    store.commit(&mut sim, tx).unwrap();
    assert!(comp.apply_state_store(&store, &sim));
    let rep2 = comp.sync_wayland(&mut wl, &sim).unwrap();
    assert_eq!(rep2.configures_sent, 1);
}

#[test]
fn r8_fullscreen_focus_lock_and_background_fullscreen_request_and_bonuses() {
    let mut sim = SimPal::new(108);
    let mut comp = Compositor::new(CompositorConfig {
        animation_ms: 200,
        reduced_motion: false,
        ..Default::default()
    });
    comp.add_output(
        OutputState::new(OutputId(1), "DP-1", (0, 0), (800, 600), SCALE_100, 60).unwrap(),
    )
    .unwrap();
    let mut wl = WaylandServer::new();
    let c1 = setup_mapped_client(&mut wl, "FS1");
    let c2 = setup_mapped_client(&mut wl, "FS2");
    comp.sync_wayland(&mut wl, &sim).unwrap();
    let w1 = comp
        .windows()
        .values()
        .find(|w| w.title == "FS1")
        .unwrap()
        .id;
    let w2 = comp
        .windows()
        .values()
        .find(|w| w.title == "FS2")
        .unwrap()
        .id;

    // (a) Fullscreen W1 + tiled W2 -> FocusNext / FocusPrev / FocusDirection keep focus on W1!
    comp.set_focus(w1, &sim).unwrap();
    comp.toggle_fullscreen(w1, &sim).unwrap();
    assert_eq!(comp.focused_window(), Some(w1));
    assert_eq!(comp.focus_next(&sim), Some(w1));
    assert_eq!(comp.focus_prev(&sim), Some(w1));
    assert_eq!(comp.focused_window(), Some(w1));

    // (b) Background client W2 requests fullscreen while W1 is focused -> W2 becomes focused!
    send_req(
        &mut wl,
        c2.cid,
        c2.toplevel_id,
        xdg_toplevel::req::SET_FULLSCREEN,
        |w| {
            w.put_object(0);
            Ok(())
        },
    );
    comp.sync_wayland(&mut wl, &sim).unwrap();
    assert_eq!(comp.window(w2).unwrap().mode, WindowMode::Fullscreen);
    assert_eq!(comp.focused_window(), Some(w2));

    // (c) Bonus 1: Starting drag on animating newly-floated window uses target_rect size!
    comp.toggle_fullscreen(w2, &sim).unwrap();
    sim.sleep_ns(250_000_000);
    comp.tick(&sim);
    let tile_w = comp.window(w1).unwrap().animated_rect.width;
    comp.toggle_floating(w1, &sim).unwrap();
    let float_target = comp.window(w1).unwrap().target_rect;
    assert_ne!(float_target.width, tile_w);
    comp.begin_interactive_move(w1).unwrap();
    match comp.active_grab() {
        Some(kest_compositor::InteractiveGrab::Move { start_rect, .. }) => {
            assert_eq!(start_rect, float_target);
        }
        other => panic!("expected Move grab, got {other:?}"),
    }
    comp.end_interactive_grab();

    // (d) Bonus 2: Destroyed non-toplevel surface is pruned from pending_frame_callbacks!
    send_req(
        &mut wl,
        c1.cid,
        3,
        wl_compositor::req::CREATE_SURFACE,
        |w| {
            w.put_new_id(70);
            Ok(())
        },
    );
    send_req(&mut wl, c1.cid, 70, wl_surface::req::FRAME, |w| {
        w.put_new_id(71);
        Ok(())
    });
    send_req(&mut wl, c1.cid, 70, wl_surface::req::COMMIT, |_| Ok(()));
    comp.sync_wayland(&mut wl, &sim).unwrap();
    send_req(&mut wl, c1.cid, 70, wl_surface::req::DESTROY, |_| Ok(()));
    comp.sync_wayland(&mut wl, &sim).unwrap();
    assert_eq!(comp.flush_rendered_frame_callbacks(&mut wl, &sim), 0);
}

#[test]
fn r8_move_or_unplug_onto_fullscreen_output_keeps_focus_on_fullscreen() {
    let sim = SimPal::new(109);
    let mut comp = Compositor::new(CompositorConfig::default());
    comp.add_output(
        OutputState::new(OutputId(1), "DP-1", (0, 0), (640, 480), SCALE_100, 60).unwrap(),
    )
    .unwrap();
    comp.add_output(
        OutputState::new(OutputId(2), "DP-2", (640, 0), (640, 480), SCALE_100, 60).unwrap(),
    )
    .unwrap();

    let w_fs = comp
        .open_window_on(
            OutputId(1),
            None,
            "FS",
            "app.fs",
            WindowMode::Tiled,
            None,
            &sim,
        )
        .unwrap();
    comp.toggle_fullscreen(w_fs, &sim).unwrap();

    let w2 = comp
        .open_window_on(
            OutputId(2),
            None,
            "T2",
            "app.t2",
            WindowMode::Tiled,
            None,
            &sim,
        )
        .unwrap();
    assert_eq!(comp.focused_window(), Some(w2));

    // Moving focused w2 onto output 1 (where w_fs is fullscreen) must focus w_fs, not hidden w2!
    comp.move_window_to_output(w2, OutputId(1), &sim).unwrap();
    assert_eq!(comp.focused_window(), Some(w_fs));

    // Unplugging output 2 while focused w3 is on output 2 must also focus w_fs on output 1!
    let w3 = comp
        .open_window_on(
            OutputId(2),
            None,
            "T3",
            "app.t3",
            WindowMode::Tiled,
            None,
            &sim,
        )
        .unwrap();
    assert_eq!(comp.focused_window(), Some(w3));
    comp.remove_output(OutputId(2), &sim).unwrap();
    assert_eq!(comp.focused_window(), Some(w_fs));

    // Non-blocking polish: set_focus on an already-focused window updates focused_output.
    comp.add_output(
        OutputState::new(OutputId(2), "DP-2", (640, 0), (640, 480), SCALE_100, 60).unwrap(),
    )
    .unwrap();
    comp.set_focused_output(OutputId(2)).unwrap();
    assert_eq!(comp.focused_output(), Some(OutputId(2)));
    comp.set_focus(w_fs, &sim).unwrap();
    assert_eq!(comp.focused_output(), Some(OutputId(1)));
}

#[test]
fn r5_stationary_pointer_focus_updates_on_raise_and_animation_settle() {
    let mut sim = SimPal::new(110);
    let mut comp = Compositor::new(CompositorConfig {
        animation_ms: 100,
        reduced_motion: false,
        ..Default::default()
    });
    comp.add_output(
        OutputState::new(OutputId(1), "DP-1", (0, 0), (640, 480), SCALE_100, 60).unwrap(),
    )
    .unwrap();

    // (a) Overlapping floating windows: raising A under a stationary pointer updates pointer_focus.
    let fa = comp
        .open_window(
            "FA",
            "app.fa",
            WindowMode::Floating(Rect::new(100, 100, 200, 160)),
            None,
            &sim,
        )
        .unwrap();
    let fb = comp
        .open_window(
            "FB",
            "app.fb",
            WindowMode::Floating(Rect::new(100, 100, 200, 160)),
            None,
            &sim,
        )
        .unwrap();
    comp.handle_pointer(
        PointerEvent::Motion {
            x: 150,
            y: 150,
            timestamp_ns: 1,
        },
        &sim,
    );
    assert_eq!(comp.pointer_focus(), Some(fb));
    comp.focus_next(&sim);
    assert_eq!(comp.window_at(150, 150), Some(fa));
    assert_eq!(comp.pointer_focus(), Some(fa));

    comp.close_window(fa, &sim).unwrap();
    comp.close_window(fb, &sim).unwrap();

    // (b) Tiled swap & close animations settling under stationary pointer refresh pointer_focus.
    let t1 = comp
        .open_window("T1", "app.t1", WindowMode::Tiled, None, &sim)
        .unwrap();
    let t2 = comp
        .open_window("T2", "app.t2", WindowMode::Tiled, None, &sim)
        .unwrap();
    sim.sleep_ns(150_000_000);
    comp.tick(&sim);
    let r1 = comp.window(t1).unwrap().animated_rect;
    let (px, py) = (r1.x + r1.width as i32 / 2, r1.y + r1.height as i32 / 2);
    comp.handle_pointer(
        PointerEvent::Motion {
            x: px,
            y: py,
            timestamp_ns: 2,
        },
        &sim,
    );
    assert_eq!(comp.pointer_focus(), Some(t1));

    // Swap t1 and t2 -> after animation settles, pointer_focus must match window_at (t2).
    comp.swap_windows(t1, t2, &sim).unwrap();
    sim.sleep_ns(150_000_000);
    comp.tick(&sim);
    assert_eq!(comp.window_at(px, py), Some(t2));
    assert_eq!(comp.pointer_focus(), Some(t2));

    // Close t2 -> t1 expands under stationary pointer -> after settle, pointer_focus == Some(t1).
    comp.close_window(t2, &sim).unwrap();
    sim.sleep_ns(150_000_000);
    comp.tick(&sim);
    assert_eq!(comp.window_at(px, py), Some(t1));
    assert_eq!(comp.pointer_focus(), Some(t1));
}

//! Tier 1 deterministic protocol state-machine and seeded fuzz tests (`SEED`, default 42).

use std::collections::VecDeque;
use std::io::{Seek, SeekFrom, Write};

use kest_pal::{Clock, SimPal, SimRng};
use kest_wayland::ffi::create_memfd;
use kest_wayland::protocol::{
    GLOBAL_INTERFACES, wl_buffer, wl_callback, wl_compositor, wl_data_device,
    wl_data_device_manager, wl_data_offer, wl_data_source, wl_display, wl_keyboard, wl_output,
    wl_pointer, wl_registry, wl_seat, wl_shm, wl_shm_pool, wl_surface,
    wp_fractional_scale_manager_v1, wp_fractional_scale_v1, xdg_popup, xdg_positioner, xdg_surface,
    xdg_toplevel, xdg_wm_base, zwp_linux_buffer_params_v1, zwp_linux_dmabuf_v1,
    zwp_locked_pointer_v1, zwp_pointer_constraints_v1, zwp_text_input_manager_v3,
    zwp_text_input_v3, zxdg_decoration_manager_v1, zxdg_toplevel_decoration_v1,
};
use kest_wayland::{
    ButtonState, ClientId, ConstraintKind, DecorationMode, KeyState, ModifiersState, PointerAxis,
    Rect, SERVER_ID_MIN, ServerEvent, SimShmPool, WaylandServer, WireDecoder, WireEncoder, WireFd,
    WireHeader, WlFixed, peek_frame_len,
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
    let _ = server.feed_bytes(cid, &bytes, fds);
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

fn global_name(iface: &str) -> (u32, u32) {
    let g = GLOBAL_INTERFACES
        .iter()
        .find(|g| g.interface == iface)
        .unwrap();
    (g.name, g.version)
}

fn bind_global(server: &mut WaylandServer, cid: ClientId, reg_id: u32, iface: &str, new_id: u32) {
    let (name, ver) = global_name(iface);
    send_req(server, cid, reg_id, wl_registry::req::BIND, |w| {
        w.put_u32(name);
        w.put_string(iface)?;
        w.put_u32(ver);
        w.put_new_id(new_id);
        Ok(())
    });
}

#[test]
fn xdg_toplevel_double_buffered_commit_and_serial_enforcement() {
    let mut sim = SimPal::new(test_seed());
    let mut srv = WaylandServer::new();
    let cid = srv.connect_client();

    // Registry + globals.
    send_req(&mut srv, cid, 1, wl_display::req::GET_REGISTRY, |w| {
        w.put_new_id(2);
        Ok(())
    });
    bind_global(&mut srv, cid, 2, "wl_compositor", 3);
    bind_global(&mut srv, cid, 2, "wl_shm", 4);
    bind_global(&mut srv, cid, 2, "xdg_wm_base", 5);

    // Create surface, xdg_surface, xdg_toplevel.
    send_req(&mut srv, cid, 3, wl_compositor::req::CREATE_SURFACE, |w| {
        w.put_new_id(10);
        Ok(())
    });
    send_req(&mut srv, cid, 5, xdg_wm_base::req::GET_XDG_SURFACE, |w| {
        w.put_new_id(11);
        w.put_object(10);
        Ok(())
    });
    send_req(&mut srv, cid, 11, xdg_surface::req::GET_TOPLEVEL, |w| {
        w.put_new_id(12);
        Ok(())
    });
    send_req(&mut srv, cid, 12, xdg_toplevel::req::SET_TITLE, |w| {
        w.put_string("Kest Shell")
    });
    send_req(&mut srv, cid, 12, xdg_toplevel::req::SET_APP_ID, |w| {
        w.put_string("org.kest.shell")
    });

    // Clear outgoing before initial commit.
    let _ = srv.take_outgoing(cid);
    let _ = srv.drain_events();

    // Initial empty commit triggers automatic configure(serial).
    send_req(&mut srv, cid, 10, wl_surface::req::COMMIT, |_| Ok(()));
    let (out_bytes, _) = srv.take_outgoing(cid);
    let evts = decode_all_events(&out_bytes);
    let mut conf_serial = None;
    let mut fds = VecDeque::new();
    for (hdr, frame) in &evts {
        if hdr.object_id == 11 && hdr.opcode == xdg_surface::evt::CONFIGURE {
            let mut dec = WireDecoder::exact(frame, &mut fds).unwrap();
            conf_serial = Some(dec.read_u32().unwrap());
        }
    }
    let serial = conf_serial.expect("expected xdg_surface.configure serial");

    // Register two SimShmPool buffers to verify atomic commit + wl_buffer.release.
    let pix1 = vec![
        0x11, 0x22, 0x33, 0xFF, 0x44, 0x55, 0x66, 0xFF, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    let pix2 = vec![
        0xAA, 0xBB, 0xCC, 0xFF, 0xDD, 0xEE, 0xFF, 0xFF, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    srv.register_sim_shm_fd(cid, 1, SimShmPool::new(pix1.clone()))
        .unwrap();
    srv.register_sim_shm_fd(cid, 2, SimShmPool::new(pix2.clone()))
        .unwrap();
    send_req(&mut srv, cid, 4, wl_shm::req::CREATE_POOL, |w| {
        w.put_new_id(20);
        w.put_i32(16);
        w.put_fd(WireFd::Sim(1))
    });
    send_req(&mut srv, cid, 20, wl_shm_pool::req::CREATE_BUFFER, |w| {
        w.put_new_id(21);
        w.put_i32(0);
        w.put_i32(2);
        w.put_i32(2);
        w.put_i32(8);
        w.put_u32(wl_shm::format::ARGB8888);
        Ok(())
    });
    send_req(&mut srv, cid, 4, wl_shm::req::CREATE_POOL, |w| {
        w.put_new_id(22);
        w.put_i32(16);
        w.put_fd(WireFd::Sim(2))
    });
    send_req(&mut srv, cid, 22, wl_shm_pool::req::CREATE_BUFFER, |w| {
        w.put_new_id(23);
        w.put_i32(0);
        w.put_i32(2);
        w.put_i32(2);
        w.put_i32(8);
        w.put_u32(wl_shm::format::ARGB8888);
        Ok(())
    });

    // Attach buffer 21 BEFORE commit: committed state must remain unchanged (double-buffered!).
    send_req(&mut srv, cid, 11, xdg_surface::req::ACK_CONFIGURE, |w| {
        w.put_u32(serial);
        Ok(())
    });
    send_req(&mut srv, cid, 10, wl_surface::req::ATTACH, |w| {
        w.put_object(21);
        w.put_i32(0);
        w.put_i32(0);
        Ok(())
    });
    send_req(&mut srv, cid, 10, wl_surface::req::DAMAGE_BUFFER, |w| {
        w.put_i32(0);
        w.put_i32(0);
        w.put_i32(2);
        w.put_i32(2);
        Ok(())
    });
    send_req(&mut srv, cid, 10, wl_surface::req::FRAME, |w| {
        w.put_new_id(30);
        Ok(())
    });
    assert_eq!(srv.surface(cid, 10).unwrap().committed.buffer_id, None);

    // Commit promotes buffer 21 atomically and maps toplevel.
    send_req(&mut srv, cid, 10, wl_surface::req::COMMIT, |_| Ok(()));
    assert_eq!(srv.surface(cid, 10).unwrap().committed.buffer_id, Some(21));
    assert!(srv.surface(cid, 10).unwrap().mapped);
    assert_eq!(
        srv.read_committed_surface_argb8888(cid, 10).unwrap(),
        (2, 2, pix1)
    );

    let evs = srv.drain_events();
    assert!(evs.iter().any(|e| matches!(
        e,
        ServerEvent::ToplevelMapped {
            toplevel_id: 12,
            title,
            app_id,
            ..
        } if title == "Kest Shell" && app_id == "org.kest.shell"
    )));
    assert!(evs.iter().any(|e| matches!(
        e,
        ServerEvent::FrameCallbacksReady { callback_ids, .. } if callback_ids == &[30]
    )));

    // Fire frame callback via SimPal virtual clock!
    sim.sleep_ns(55_000_000);
    let _ = srv.take_outgoing(cid);
    assert_eq!(srv.send_frame_done_now(&sim, cid, 10).unwrap(), 1);
    let (cb_bytes, _) = srv.take_outgoing(cid);
    let cb_evts = decode_all_events(&cb_bytes);
    assert!(
        cb_evts
            .iter()
            .any(|(h, _)| h.object_id == 30 && h.opcode == wl_callback::evt::DONE)
    );

    // Attach buffer 23 and commit: old buffer 21 receives wl_buffer.release!
    send_req(&mut srv, cid, 10, wl_surface::req::ATTACH, |w| {
        w.put_object(23);
        w.put_i32(0);
        w.put_i32(0);
        Ok(())
    });
    send_req(&mut srv, cid, 10, wl_surface::req::COMMIT, |_| Ok(()));
    let (rel_bytes, _) = srv.take_outgoing(cid);
    let rel_evts = decode_all_events(&rel_bytes);
    assert!(
        rel_evts
            .iter()
            .any(|(h, _)| h.object_id == 21 && h.opcode == wl_buffer::evt::RELEASE)
    );
    assert_eq!(
        srv.read_committed_surface_argb8888(cid, 10).unwrap(),
        (2, 2, pix2)
    );

    // Forged ack_configure serial triggers protocol error!
    send_req(&mut srv, cid, 11, xdg_surface::req::ACK_CONFIGURE, |w| {
        w.put_u32(999_999);
        Ok(())
    });
    assert!(srv.client_has_error(cid));
    assert!(srv.drain_events().iter().any(|e| matches!(
        e,
        ServerEvent::ProtocolError {
            object_id: 11,
            code,
            ..
        } if *code == xdg_surface::error::INVALID_SERIAL
    )));
}

#[test]
fn seat_input_routing_and_cross_client_clipboard() {
    let mut srv = WaylandServer::new();
    let c1 = srv.connect_client();
    let c2 = srv.connect_client();

    for cid in [c1, c2] {
        send_req(&mut srv, cid, 1, wl_display::req::GET_REGISTRY, |w| {
            w.put_new_id(2);
            Ok(())
        });
        bind_global(&mut srv, cid, 2, "wl_compositor", 3);
        bind_global(&mut srv, cid, 2, "wl_seat", 4);
        bind_global(&mut srv, cid, 2, "wl_data_device_manager", 5);
        send_req(&mut srv, cid, 3, wl_compositor::req::CREATE_SURFACE, |w| {
            w.put_new_id(10);
            Ok(())
        });
        send_req(&mut srv, cid, 4, wl_seat::req::GET_KEYBOARD, |w| {
            w.put_new_id(11);
            Ok(())
        });
        send_req(&mut srv, cid, 4, wl_seat::req::GET_POINTER, |w| {
            w.put_new_id(12);
            Ok(())
        });
        send_req(
            &mut srv,
            cid,
            5,
            wl_data_device_manager::req::GET_DATA_DEVICE,
            |w| {
                w.put_new_id(13);
                w.put_object(4);
                Ok(())
            },
        );
        let _ = srv.take_outgoing(cid);
    }

    // Keyboard + pointer focus on c1, then switch to c2.
    srv.set_keyboard_focus(c1, 10).unwrap();
    srv.send_key(100, 30, KeyState::Pressed).unwrap();
    srv.send_modifiers(ModifiersState {
        depressed: 1,
        ..Default::default()
    })
    .unwrap();
    srv.set_pointer_focus(c1, 10, WlFixed::from_i32(10), WlFixed::from_i32(20))
        .unwrap();
    srv.send_pointer_motion(101, WlFixed::from_i32(15), WlFixed::from_i32(25))
        .unwrap();
    srv.send_pointer_button(102, 272, ButtonState::Pressed)
        .unwrap();
    srv.send_pointer_axis(103, PointerAxis::Vertical, WlFixed::from_f64(10.0))
        .unwrap();

    let (b1, _) = srv.take_outgoing(c1);
    let e1 = decode_all_events(&b1);
    assert!(
        e1.iter()
            .any(|(h, _)| h.object_id == 11 && h.opcode == wl_keyboard::evt::ENTER)
    );
    assert!(
        e1.iter()
            .any(|(h, _)| h.object_id == 11 && h.opcode == wl_keyboard::evt::KEY)
    );
    assert!(
        e1.iter()
            .any(|(h, _)| h.object_id == 12 && h.opcode == wl_pointer::evt::ENTER)
    );
    assert!(
        e1.iter()
            .any(|(h, _)| h.object_id == 12 && h.opcode == wl_pointer::evt::MOTION)
    );
    assert!(
        e1.iter()
            .any(|(h, _)| h.object_id == 12 && h.opcode == wl_pointer::evt::BUTTON)
    );
    assert!(
        e1.iter()
            .any(|(h, _)| h.object_id == 12 && h.opcode == wl_pointer::evt::AXIS)
    );

    // Clipboard selection set by focused c1: unfocused c2 MUST NOT receive any offer yet!
    let _ = srv.take_outgoing(c2);
    send_req(
        &mut srv,
        c1,
        5,
        wl_data_device_manager::req::CREATE_DATA_SOURCE,
        |w| {
            w.put_new_id(20);
            Ok(())
        },
    );
    send_req(&mut srv, c1, 20, wl_data_source::req::OFFER, |w| {
        w.put_string("text/plain;charset=utf-8")
    });
    send_req(&mut srv, c1, 13, wl_data_device::req::SET_SELECTION, |w| {
        w.put_object(20);
        w.put_u32(7);
        Ok(())
    });
    assert_eq!(
        srv.clipboard_selection().unwrap().mime_types,
        vec!["text/plain;charset=utf-8".to_string()]
    );
    let (c2_unfocused, _) = srv.take_outgoing(c2);
    assert!(
        c2_unfocused.is_empty(),
        "C3: unfocused client must not receive clipboard offers"
    );

    // Switch focus to c2 -> c1 receives leave + selection(0), c2 receives enter + fresh offer!
    srv.set_keyboard_focus(c2, 10).unwrap();
    srv.set_pointer_focus(c2, 10, WlFixed::from_i32(5), WlFixed::from_i32(5))
        .unwrap();
    let (b1_leave, _) = srv.take_outgoing(c1);
    assert!(
        decode_all_events(&b1_leave)
            .iter()
            .any(|(h, _)| h.object_id == 11 && h.opcode == wl_keyboard::evt::LEAVE)
    );
    assert!(
        decode_all_events(&b1_leave)
            .iter()
            .any(|(h, _)| h.object_id == 12 && h.opcode == wl_pointer::evt::LEAVE)
    );

    let (c2_clip, _) = srv.take_outgoing(c2);
    let c2_evts = decode_all_events(&c2_clip);
    let mut offer_id = None;
    let mut offered_mime = None;
    let mut fds = VecDeque::new();
    for (hdr, frame) in &c2_evts {
        if hdr.object_id == 13 && hdr.opcode == wl_data_device::evt::DATA_OFFER {
            let mut dec = WireDecoder::exact(frame, &mut fds).unwrap();
            offer_id = Some(dec.read_new_id().unwrap());
        } else if Some(hdr.object_id) == offer_id && hdr.opcode == wl_data_offer::evt::OFFER {
            let mut dec = WireDecoder::exact(frame, &mut fds).unwrap();
            offered_mime = Some(dec.read_string().unwrap());
        }
    }
    assert!(offer_id.unwrap() >= SERVER_ID_MIN);
    assert_eq!(offered_mime.as_deref(), Some("text/plain;charset=utf-8"));
}

#[test]
fn desktop_extension_protocols_roundtrip() {
    let mut srv = WaylandServer::new();
    let cid = srv.connect_client();
    send_req(&mut srv, cid, 1, wl_display::req::GET_REGISTRY, |w| {
        w.put_new_id(2);
        Ok(())
    });
    bind_global(&mut srv, cid, 2, "wl_compositor", 3);
    bind_global(&mut srv, cid, 2, "wl_seat", 4);
    bind_global(&mut srv, cid, 2, "xdg_wm_base", 5);
    bind_global(&mut srv, cid, 2, "zwp_linux_dmabuf_v1", 6);
    bind_global(&mut srv, cid, 2, "wp_fractional_scale_manager_v1", 7);
    bind_global(&mut srv, cid, 2, "zxdg_decoration_manager_v1", 8);
    bind_global(&mut srv, cid, 2, "zwp_pointer_constraints_v1", 9);
    bind_global(&mut srv, cid, 2, "zwp_text_input_manager_v3", 10);

    send_req(&mut srv, cid, 3, wl_compositor::req::CREATE_SURFACE, |w| {
        w.put_new_id(20);
        Ok(())
    });
    send_req(&mut srv, cid, 4, wl_seat::req::GET_POINTER, |w| {
        w.put_new_id(21);
        Ok(())
    });
    send_req(&mut srv, cid, 5, xdg_wm_base::req::GET_XDG_SURFACE, |w| {
        w.put_new_id(22);
        w.put_object(20);
        Ok(())
    });
    send_req(&mut srv, cid, 22, xdg_surface::req::GET_TOPLEVEL, |w| {
        w.put_new_id(23);
        Ok(())
    });

    // 1. linux-dmabuf
    send_req(
        &mut srv,
        cid,
        6,
        zwp_linux_dmabuf_v1::req::CREATE_PARAMS,
        |w| {
            w.put_new_id(30);
            Ok(())
        },
    );
    send_req(
        &mut srv,
        cid,
        30,
        zwp_linux_buffer_params_v1::req::ADD,
        |w| {
            w.put_fd(WireFd::Sim(99))?;
            w.put_u32(0);
            w.put_u32(0);
            w.put_u32(256);
            w.put_u32(0);
            w.put_u32(0);
            Ok(())
        },
    );
    send_req(
        &mut srv,
        cid,
        30,
        zwp_linux_buffer_params_v1::req::CREATE_IMMED,
        |w| {
            w.put_new_id(31);
            w.put_i32(64);
            w.put_i32(64);
            w.put_u32(0x3432_5241);
            w.put_u32(0);
            Ok(())
        },
    );

    // 2. fractional-scale
    send_req(
        &mut srv,
        cid,
        7,
        wp_fractional_scale_manager_v1::req::GET_FRACTIONAL_SCALE,
        |w| {
            w.put_new_id(40);
            w.put_object(20);
            Ok(())
        },
    );
    let _ = srv.take_outgoing(cid);
    srv.set_surface_fractional_scale(cid, 20, 180).unwrap();
    let (fs_bytes, _) = srv.take_outgoing(cid);
    let mut fds = VecDeque::new();
    let mut dec = WireDecoder::exact(&fs_bytes, &mut fds).unwrap();
    assert_eq!(dec.header().object_id, 40);
    assert_eq!(
        dec.header().opcode,
        wp_fractional_scale_v1::evt::PREFERRED_SCALE
    );
    assert_eq!(dec.read_u32().unwrap(), 180);

    // 3. xdg-decoration
    send_req(
        &mut srv,
        cid,
        8,
        zxdg_decoration_manager_v1::req::GET_TOPLEVEL_DECORATION,
        |w| {
            w.put_new_id(50);
            w.put_object(23);
            Ok(())
        },
    );
    send_req(
        &mut srv,
        cid,
        50,
        zxdg_toplevel_decoration_v1::req::SET_MODE,
        |w| {
            w.put_u32(zxdg_toplevel_decoration_v1::mode::CLIENT_SIDE);
            Ok(())
        },
    );
    assert_eq!(
        srv.toplevel(cid, 23).unwrap().decoration_mode,
        DecorationMode::ClientSide
    );

    // 4. pointer-constraints
    send_req(
        &mut srv,
        cid,
        9,
        zwp_pointer_constraints_v1::req::LOCK_POINTER,
        |w| {
            w.put_new_id(60);
            w.put_object(20);
            w.put_object(21);
            w.put_object(0);
            w.put_u32(zwp_pointer_constraints_v1::lifetime::PERSISTENT);
            Ok(())
        },
    );
    send_req(
        &mut srv,
        cid,
        60,
        zwp_locked_pointer_v1::req::SET_CURSOR_POSITION_HINT,
        |w| {
            w.put_fixed(WlFixed::from_i32(100));
            w.put_fixed(WlFixed::from_i32(200));
            Ok(())
        },
    );
    let pc = srv
        .surface(cid, 20)
        .unwrap()
        .pointer_constraint
        .as_ref()
        .unwrap();
    assert_eq!(pc.kind, ConstraintKind::Locked);
    assert_eq!(
        pc.cursor_hint, None,
        "I9: cursor hint must be double-buffered"
    );
    send_req(&mut srv, cid, 20, wl_surface::req::COMMIT, |_| Ok(()));
    assert_eq!(
        srv.surface(cid, 20)
            .unwrap()
            .pointer_constraint
            .as_ref()
            .unwrap()
            .cursor_hint,
        Some((WlFixed::from_i32(100), WlFixed::from_i32(200)))
    );
    let _ = srv.take_outgoing(cid);
    srv.activate_pointer_constraint(cid, 20).unwrap();
    srv.deactivate_pointer_constraint(cid, 20).unwrap();
    let (pc_bytes, _) = srv.take_outgoing(cid);
    let pc_evts = decode_all_events(&pc_bytes);
    assert!(
        pc_evts
            .iter()
            .any(|(h, _)| h.object_id == 60 && h.opcode == zwp_locked_pointer_v1::evt::LOCKED)
    );
    assert!(
        pc_evts
            .iter()
            .any(|(h, _)| h.object_id == 60 && h.opcode == zwp_locked_pointer_v1::evt::UNLOCKED)
    );

    // 5. text-input-v3 (requires keyboard focus per spec)
    srv.set_keyboard_focus(cid, 20).unwrap();
    send_req(
        &mut srv,
        cid,
        10,
        zwp_text_input_manager_v3::req::GET_TEXT_INPUT,
        |w| {
            w.put_new_id(70);
            w.put_object(4);
            Ok(())
        },
    );
    send_req(
        &mut srv,
        cid,
        70,
        zwp_text_input_v3::req::ENABLE,
        |_| Ok(()),
    );
    send_req(
        &mut srv,
        cid,
        70,
        zwp_text_input_v3::req::SET_SURROUNDING_TEXT,
        |w| {
            w.put_string("hello kest")?;
            w.put_i32(5);
            w.put_i32(5);
            Ok(())
        },
    );
    send_req(
        &mut srv,
        cid,
        70,
        zwp_text_input_v3::req::COMMIT,
        |_| Ok(()),
    );
    let ti = srv.text_input(cid, 70).unwrap();
    assert!(ti.committed.enabled);
    assert_eq!(ti.committed.surrounding_text, "hello kest");
    assert_eq!(ti.commit_serial, 1);
    assert!(!srv.client_has_error(cid));
}

#[test]
fn seeded_protocol_state_machine_fuzz_2500_ops() {
    let seed = test_seed();
    let mut rng = SimRng::new(seed);
    let mut srv = WaylandServer::new();

    // Maintain a pool of live client sessions + one malicious client recycled on error.
    let mut good_clients = Vec::new();
    for _ in 0..4 {
        let cid = srv.connect_client();
        send_req(&mut srv, cid, 1, wl_display::req::GET_REGISTRY, |w| {
            w.put_new_id(2);
            Ok(())
        });
        bind_global(&mut srv, cid, 2, "wl_compositor", 3);
        bind_global(&mut srv, cid, 2, "wl_shm", 4);
        bind_global(&mut srv, cid, 2, "xdg_wm_base", 5);
        bind_global(&mut srv, cid, 2, "wl_seat", 6);
        bind_global(&mut srv, cid, 2, "wl_data_device_manager", 7);
        good_clients.push((cid, 100u32, Vec::<u32>::new()));
    }

    let mut bad_cid = srv.connect_client();
    let mut valid_commits = 0usize;
    let mut proto_errors = 0usize;

    for step in 0..2_500u32 {
        let op = rng.range_u64(12);
        if op < 7 {
            // Valid randomized operations on healthy clients.
            let idx = rng.range_u64(good_clients.len() as u64) as usize;
            let (cid, next_id, surfs) = &mut good_clients[idx];
            match op {
                0 => {
                    let sid = *next_id;
                    *next_id += 1;
                    send_req(&mut srv, *cid, 3, wl_compositor::req::CREATE_SURFACE, |w| {
                        w.put_new_id(sid);
                        Ok(())
                    });
                    surfs.push(sid);
                }
                1 if !surfs.is_empty() => {
                    let sid = surfs[rng.range_u64(surfs.len() as u64) as usize];
                    let x = rng.range_u64(100) as i32;
                    let y = rng.range_u64(100) as i32;
                    send_req(&mut srv, *cid, sid, wl_surface::req::DAMAGE_BUFFER, |w| {
                        w.put_i32(x);
                        w.put_i32(y);
                        w.put_i32(16);
                        w.put_i32(16);
                        Ok(())
                    });
                    send_req(&mut srv, *cid, sid, wl_surface::req::COMMIT, |_| Ok(()));
                    valid_commits += 1;
                }
                2 if !surfs.is_empty() => {
                    let sid = surfs[rng.range_u64(surfs.len() as u64) as usize];
                    let scale = (rng.range_u64(3) + 1) as i32;
                    send_req(
                        &mut srv,
                        *cid,
                        sid,
                        wl_surface::req::SET_BUFFER_SCALE,
                        |w| {
                            w.put_i32(scale);
                            Ok(())
                        },
                    );
                }
                3 => {
                    let cb = *next_id;
                    *next_id += 1;
                    send_req(&mut srv, *cid, 1, wl_display::req::SYNC, |w| {
                        w.put_new_id(cb);
                        Ok(())
                    });
                }
                4 => {
                    let reg = *next_id;
                    *next_id += 1;
                    send_req(&mut srv, *cid, 3, wl_compositor::req::CREATE_REGION, |w| {
                        w.put_new_id(reg);
                        Ok(())
                    });
                    send_req(
                        &mut srv,
                        *cid,
                        reg,
                        kest_wayland::protocol::wl_region::req::ADD,
                        |w| {
                            w.put_i32(0);
                            w.put_i32(0);
                            w.put_i32(32);
                            w.put_i32(32);
                            Ok(())
                        },
                    );
                    send_req(
                        &mut srv,
                        *cid,
                        reg,
                        kest_wayland::protocol::wl_region::req::DESTROY,
                        |_| Ok(()),
                    );
                }
                5 if !surfs.is_empty() => {
                    let sid = surfs[rng.range_u64(surfs.len() as u64) as usize];
                    let _ = srv.set_keyboard_focus(*cid, sid);
                    let _ = srv.send_key(step, 30 + (step % 20), KeyState::Pressed);
                    let _ = srv.set_pointer_focus(
                        *cid,
                        sid,
                        WlFixed::from_i32((step % 200) as i32),
                        WlFixed::from_i32((step % 150) as i32),
                    );
                }
                _ => {
                    let _ = srv.take_outgoing(*cid);
                }
            }
            assert!(
                !srv.client_has_error(*cid),
                "healthy client errored at step {step} (seed={seed})"
            );
        } else {
            // Malformed / adversarial protocol inputs on `bad_cid`: must NEVER panic and MUST emit error.
            if srv.client_has_error(bad_cid) {
                srv.disconnect_client(bad_cid);
                bad_cid = srv.connect_client();
            }
            match op {
                7 => {
                    // Server-range object id allocated by client.
                    send_req(&mut srv, bad_cid, 1, wl_display::req::SYNC, |w| {
                        w.put_new_id(SERVER_ID_MIN + (step % 100));
                        Ok(())
                    });
                }
                8 => {
                    // Duplicate object id 1 (wl_display).
                    send_req(&mut srv, bad_cid, 1, wl_display::req::GET_REGISTRY, |w| {
                        w.put_new_id(1);
                        Ok(())
                    });
                }
                9 => {
                    // Unknown object id dispatch.
                    send_req(&mut srv, bad_cid, 77_777, 0, |_| Ok(()));
                }
                10 => {
                    // Random corrupt raw bytes.
                    let mut junk = [0u8; 16];
                    for b in &mut junk {
                        *b = (rng.next_u64() & 0xFF) as u8;
                    }
                    // Force invalid size (either < 8 or unaligned) to guarantee rejection.
                    junk[6] = 3;
                    junk[7] = 0;
                    let _ = srv.feed_bytes(bad_cid, &junk, Vec::new());
                }
                _ => {
                    // Invalid opcode on wl_display.
                    send_req(&mut srv, bad_cid, 1, 99, |_| Ok(()));
                }
            }
            assert!(
                srv.client_has_error(bad_cid),
                "adversarial op {op} at step {step} failed to trigger protocol error"
            );
            let (err_bytes, _) = srv.take_outgoing(bad_cid);
            assert!(
                decode_all_events(&err_bytes)
                    .iter()
                    .any(|(h, _)| h.object_id == 1 && h.opcode == wl_display::evt::ERROR)
            );
            proto_errors += 1;
        }

        if step % 128 == 0 {
            let _ = srv.drain_events();
        }
    }

    assert!(valid_commits > 100);
    assert!(proto_errors > 500);
    assert_eq!(srv.client_count(), 5);
}

fn bind_global_ver(
    server: &mut WaylandServer,
    cid: ClientId,
    reg_id: u32,
    iface: &str,
    ver: u32,
    new_id: u32,
) {
    let (name, _) = global_name(iface);
    send_req(server, cid, reg_id, wl_registry::req::BIND, |w| {
        w.put_u32(name);
        w.put_string(iface)?;
        w.put_u32(ver);
        w.put_new_id(new_id);
        Ok(())
    });
}

fn setup_basic(srv: &mut WaylandServer) -> ClientId {
    let cid = srv.connect_client();
    send_req(srv, cid, 1, wl_display::req::GET_REGISTRY, |w| {
        w.put_new_id(2);
        Ok(())
    });
    bind_global(srv, cid, 2, "wl_compositor", 3);
    bind_global(srv, cid, 2, "wl_shm", 4);
    bind_global(srv, cid, 2, "xdg_wm_base", 5);
    bind_global(srv, cid, 2, "wl_seat", 6);
    bind_global(srv, cid, 2, "wl_data_device_manager", 7);
    let _ = srv.take_outgoing(cid);
    let _ = srv.drain_events();
    cid
}

#[test]
fn c2_shm_pool_destroy_and_id_reuse_preserves_live_buffers_and_committed_surface() {
    let mut srv = WaylandServer::new();
    let cid = setup_basic(&mut srv);
    send_req(&mut srv, cid, 3, wl_compositor::req::CREATE_SURFACE, |w| {
        w.put_new_id(10);
        Ok(())
    });

    // Pool 20 holds pixel [10, 10, 10, 10]; buffer 21 references it.
    srv.register_sim_shm_fd(cid, 1, SimShmPool::new(vec![10, 10, 10, 10]))
        .unwrap();
    send_req(&mut srv, cid, 4, wl_shm::req::CREATE_POOL, |w| {
        w.put_new_id(20);
        w.put_i32(4);
        w.put_fd(WireFd::Sim(1))
    });
    send_req(&mut srv, cid, 20, wl_shm_pool::req::CREATE_BUFFER, |w| {
        w.put_new_id(21);
        w.put_i32(0);
        w.put_i32(1);
        w.put_i32(1);
        w.put_i32(4);
        w.put_u32(wl_shm::format::ARGB8888);
        Ok(())
    });

    // Destroy pool 20, then reuse protocol ID 20 with completely different pixel bytes [99,99,99,99].
    send_req(&mut srv, cid, 20, wl_shm_pool::req::DESTROY, |_| Ok(()));
    srv.register_sim_shm_fd(cid, 2, SimShmPool::new(vec![99, 99, 99, 99]))
        .unwrap();
    send_req(&mut srv, cid, 4, wl_shm::req::CREATE_POOL, |w| {
        w.put_new_id(20);
        w.put_i32(4);
        w.put_fd(WireFd::Sim(2))
    });

    // Committing buffer 21 after pool destruction & ID reuse MUST still yield [10,10,10,10]!
    send_req(&mut srv, cid, 10, wl_surface::req::ATTACH, |w| {
        w.put_object(21);
        w.put_i32(0);
        w.put_i32(0);
        Ok(())
    });
    send_req(&mut srv, cid, 10, wl_surface::req::COMMIT, |_| Ok(()));
    assert!(!srv.client_has_error(cid));
    assert_eq!(
        srv.read_committed_surface_argb8888(cid, 10).unwrap(),
        (1, 1, vec![10, 10, 10, 10])
    );

    // Even destroying buffer 21 and reusing ID 21 for the [99,99,99,99] pool MUST NOT mutate surface 10.
    send_req(&mut srv, cid, 21, wl_buffer::req::DESTROY, |_| Ok(()));
    send_req(&mut srv, cid, 20, wl_shm_pool::req::CREATE_BUFFER, |w| {
        w.put_new_id(21);
        w.put_i32(0);
        w.put_i32(1);
        w.put_i32(1);
        w.put_i32(4);
        w.put_u32(wl_shm::format::ARGB8888);
        Ok(())
    });
    assert_eq!(
        srv.read_committed_surface_argb8888(cid, 10).unwrap(),
        (1, 1, vec![10, 10, 10, 10])
    );
}

#[test]
fn c3_clipboard_isolation_invalid_replacement_and_offer_invalidation() {
    let mut srv = WaylandServer::new();
    let c1 = setup_basic(&mut srv);
    let c2 = setup_basic(&mut srv);
    for cid in [c1, c2] {
        send_req(&mut srv, cid, 3, wl_compositor::req::CREATE_SURFACE, |w| {
            w.put_new_id(10);
            Ok(())
        });
        send_req(
            &mut srv,
            cid,
            7,
            wl_data_device_manager::req::GET_DATA_DEVICE,
            |w| {
                w.put_new_id(11);
                w.put_object(6);
                Ok(())
            },
        );
        let _ = srv.take_outgoing(cid);
    }

    // Focus c1, set selection with source 20.
    srv.set_keyboard_focus(c1, 10).unwrap();
    send_req(
        &mut srv,
        c1,
        7,
        wl_data_device_manager::req::CREATE_DATA_SOURCE,
        |w| {
            w.put_new_id(20);
            Ok(())
        },
    );
    send_req(&mut srv, c1, 20, wl_data_source::req::OFFER, |w| {
        w.put_string("text/plain")
    });
    let _ = srv.take_outgoing(c1);
    send_req(&mut srv, c1, 11, wl_data_device::req::SET_SELECTION, |w| {
        w.put_object(20);
        w.put_u32(1);
        Ok(())
    });
    let (c1_sel_bytes, _) = srv.take_outgoing(c1);
    let mut fds = VecDeque::new();
    let c1_offer = decode_all_events(&c1_sel_bytes)
        .iter()
        .find_map(|(h, f)| {
            (h.object_id == 11 && h.opcode == wl_data_device::evt::DATA_OFFER).then(|| {
                WireDecoder::exact(f, &mut fds)
                    .unwrap()
                    .read_new_id()
                    .unwrap()
            })
        })
        .expect("focused c1 receives offer");

    // Switch focus to c2 -> c1's old offer is invalidated & c2 receives fresh offer.
    srv.set_keyboard_focus(c2, 10).unwrap();
    let (c1_after, _) = srv.take_outgoing(c1);
    assert!(decode_all_events(&c1_after).iter().any(|(h, f)| {
        h.object_id == 11
            && h.opcode == wl_data_device::evt::SELECTION
            && WireDecoder::exact(f, &mut fds).unwrap().read_u32().unwrap() == 0
    }));
    let (c2_after, _) = srv.take_outgoing(c2);
    let c2_offer = decode_all_events(&c2_after)
        .iter()
        .find_map(|(h, f)| {
            (h.object_id == 11 && h.opcode == wl_data_device::evt::DATA_OFFER).then(|| {
                WireDecoder::exact(f, &mut fds)
                    .unwrap()
                    .read_new_id()
                    .unwrap()
            })
        })
        .expect("newly focused c2 receives fresh offer");

    // Stale/unfocused c1 calling receive on old offer MUST NOT leak wl_data_source.send!
    send_req(&mut srv, c1, c1_offer, wl_data_offer::req::RECEIVE, |w| {
        w.put_string("text/plain")?;
        w.put_fd(WireFd::Sim(5))
    });
    assert!(srv.take_outgoing(c1).0.is_empty());

    // Focused c2 calling receive with valid MIME DOES trigger wl_data_source.send to c1!
    send_req(&mut srv, c2, c2_offer, wl_data_offer::req::RECEIVE, |w| {
        w.put_string("text/plain")?;
        w.put_fd(WireFd::Sim(6))
    });
    let (c1_send, c1_send_fds) = srv.take_outgoing(c1);
    assert!(
        decode_all_events(&c1_send)
            .iter()
            .any(|(h, _)| h.object_id == 20 && h.opcode == wl_data_source::evt::SEND)
    );
    assert_eq!(c1_send_fds.len(), 1);

    // Invalid replacement source on focused c2 errors WITHOUT clearing c1's active selection!
    send_req(&mut srv, c2, 11, wl_data_device::req::SET_SELECTION, |w| {
        w.put_object(999);
        w.put_u32(2);
        Ok(())
    });
    assert!(srv.client_has_error(c2));
    assert_eq!(srv.clipboard_selection().unwrap().source_client, c1);
    assert_eq!(srv.clipboard_selection().unwrap().source_id, 20);
}

#[test]
fn i2_delayed_fd_arrival_keeps_frame_buffered_until_fd_arrives() {
    let mut srv = WaylandServer::new();
    let cid = setup_basic(&mut srv);
    srv.register_sim_shm_fd(cid, 1, SimShmPool::new(vec![7; 16]))
        .unwrap();

    // Encode wl_shm.create_pool bytes WITHOUT delivering the fd yet.
    let mut enc = WireEncoder::new();
    enc.message(4, wl_shm::req::CREATE_POOL, |w| {
        w.put_new_id(20);
        w.put_i32(16);
        Ok(())
    })
    .unwrap();
    let (bytes, _) = enc.take();

    // Feed bytes alone: must NOT error, must keep frame buffered awaiting the fd!
    srv.feed_bytes(cid, &bytes, Vec::new()).unwrap();
    assert!(!srv.client_has_error(cid));

    // Now deliver the delayed fd with empty byte slice: frame dispatches cleanly!
    srv.feed_bytes(cid, &[], vec![WireFd::Sim(1)]).unwrap();
    assert!(!srv.client_has_error(cid));

    // Verify pool 20 is live by creating a buffer on it.
    send_req(&mut srv, cid, 20, wl_shm_pool::req::CREATE_BUFFER, |w| {
        w.put_new_id(21);
        w.put_i32(0);
        w.put_i32(2);
        w.put_i32(2);
        w.put_i32(8);
        w.put_u32(wl_shm::format::ARGB8888);
        Ok(())
    });
    assert!(!srv.client_has_error(cid));
}

#[test]
fn i3_negotiated_version_gates_outgoing_events_and_incoming_requests() {
    let mut srv = WaylandServer::new();
    let cid = srv.connect_client();
    send_req(&mut srv, cid, 1, wl_display::req::GET_REGISTRY, |w| {
        w.put_new_id(2);
        Ok(())
    });
    let _ = srv.take_outgoing(cid);

    // Bind wl_output v1 and wl_seat v1: MUST NOT emit v2+ (`scale`/`done`/`name`) or v4+ events!
    bind_global_ver(&mut srv, cid, 2, "wl_output", 1, 10);
    bind_global_ver(&mut srv, cid, 2, "wl_seat", 1, 11);
    let (bytes, _) = srv.take_outgoing(cid);
    let evts = decode_all_events(&bytes);
    assert!(
        !evts.iter().any(|(h, _)| h.object_id == 10
            && matches!(
                h.opcode,
                wl_output::evt::SCALE
                    | wl_output::evt::DONE
                    | wl_output::evt::NAME
                    | wl_output::evt::DESCRIPTION
            )),
        "wl_output v1 must not emit v2+/v4+ events"
    );
    assert!(
        !evts
            .iter()
            .any(|(h, _)| h.object_id == 11 && h.opcode == wl_seat::evt::NAME),
        "wl_seat v1 must not emit v2 wl_seat.name"
    );

    // Bind wl_compositor v4 and create wl_surface(v4): sending v5 `wl_surface.offset` MUST error!
    bind_global_ver(&mut srv, cid, 2, "wl_compositor", 4, 12);
    send_req(&mut srv, cid, 12, wl_compositor::req::CREATE_SURFACE, |w| {
        w.put_new_id(13);
        Ok(())
    });
    assert!(!srv.client_has_error(cid));
    send_req(&mut srv, cid, 13, wl_surface::req::OFFSET, |w| {
        w.put_i32(1);
        w.put_i32(2);
        Ok(())
    });
    assert!(srv.client_has_error(cid));
}

#[test]
fn i4_dmabuf_v3_retains_plane_fds_and_validates_format_and_planes() {
    let mut srv = WaylandServer::new();
    let cid = setup_basic(&mut srv);
    bind_global(&mut srv, cid, 2, "zwp_linux_dmabuf_v1", 8);
    send_req(
        &mut srv,
        cid,
        8,
        zwp_linux_dmabuf_v1::req::CREATE_PARAMS,
        |w| {
            w.put_new_id(30);
            Ok(())
        },
    );
    send_req(
        &mut srv,
        cid,
        30,
        zwp_linux_buffer_params_v1::req::ADD,
        |w| {
            w.put_fd(WireFd::Sim(11))?;
            w.put_u32(0);
            w.put_u32(0);
            w.put_u32(256);
            w.put_u32(0);
            w.put_u32(0);
            Ok(())
        },
    );
    send_req(
        &mut srv,
        cid,
        30,
        zwp_linux_buffer_params_v1::req::CREATE_IMMED,
        |w| {
            w.put_new_id(31);
            w.put_i32(64);
            w.put_i32(64);
            w.put_u32(0x3432_5241); // ARGB8888
            w.put_u32(0);
            Ok(())
        },
    );
    assert!(!srv.client_has_error(cid));
    assert_eq!(srv.dmabuf_plane_count(cid, 31), Some(1));
    send_req(&mut srv, cid, 31, wl_buffer::req::DESTROY, |_| Ok(()));
    assert_eq!(srv.dmabuf_plane_count(cid, 31), None);

    // Unsupported format rejected.
    let bad1 = setup_basic(&mut srv);
    bind_global(&mut srv, bad1, 2, "zwp_linux_dmabuf_v1", 8);
    send_req(
        &mut srv,
        bad1,
        8,
        zwp_linux_dmabuf_v1::req::CREATE_PARAMS,
        |w| {
            w.put_new_id(30);
            Ok(())
        },
    );
    send_req(
        &mut srv,
        bad1,
        30,
        zwp_linux_buffer_params_v1::req::ADD,
        |w| {
            w.put_fd(WireFd::Sim(1))?;
            w.put_u32(0);
            w.put_u32(0);
            w.put_u32(64);
            w.put_u32(0);
            w.put_u32(0);
            Ok(())
        },
    );
    send_req(
        &mut srv,
        bad1,
        30,
        zwp_linux_buffer_params_v1::req::CREATE_IMMED,
        |w| {
            w.put_new_id(31);
            w.put_i32(4);
            w.put_i32(4);
            w.put_u32(0xDEAD_BEEF);
            w.put_u32(0);
            Ok(())
        },
    );
    assert!(srv.client_has_error(bad1));

    // Duplicate plane index rejected.
    let bad2 = setup_basic(&mut srv);
    bind_global(&mut srv, bad2, 2, "zwp_linux_dmabuf_v1", 8);
    send_req(
        &mut srv,
        bad2,
        8,
        zwp_linux_dmabuf_v1::req::CREATE_PARAMS,
        |w| {
            w.put_new_id(30);
            Ok(())
        },
    );
    for _ in 0..2 {
        send_req(
            &mut srv,
            bad2,
            30,
            zwp_linux_buffer_params_v1::req::ADD,
            |w| {
                w.put_fd(WireFd::Sim(1))?;
                w.put_u32(0);
                w.put_u32(0);
                w.put_u32(64);
                w.put_u32(0);
                w.put_u32(0);
                Ok(())
            },
        );
    }
    assert!(srv.client_has_error(bad2));
}

#[test]
fn i5_i6_xdg_lifecycle_permanent_roles_popups_and_toplevel_validation() {
    let mut srv = WaylandServer::new();

    // 1. Roleless xdg_surface committing a buffer MUST fail with NOT_CONSTRUCTED.
    let c_roleless = setup_basic(&mut srv);
    srv.register_sim_shm_fd(c_roleless, 1, SimShmPool::new(vec![1; 16]))
        .unwrap();
    send_req(&mut srv, c_roleless, 4, wl_shm::req::CREATE_POOL, |w| {
        w.put_new_id(20);
        w.put_i32(16);
        w.put_fd(WireFd::Sim(1))
    });
    send_req(
        &mut srv,
        c_roleless,
        20,
        wl_shm_pool::req::CREATE_BUFFER,
        |w| {
            w.put_new_id(21);
            w.put_i32(0);
            w.put_i32(2);
            w.put_i32(2);
            w.put_i32(8);
            w.put_u32(wl_shm::format::ARGB8888);
            Ok(())
        },
    );
    send_req(
        &mut srv,
        c_roleless,
        3,
        wl_compositor::req::CREATE_SURFACE,
        |w| {
            w.put_new_id(10);
            Ok(())
        },
    );
    send_req(
        &mut srv,
        c_roleless,
        5,
        xdg_wm_base::req::GET_XDG_SURFACE,
        |w| {
            w.put_new_id(11);
            w.put_object(10);
            Ok(())
        },
    );
    send_req(&mut srv, c_roleless, 10, wl_surface::req::ATTACH, |w| {
        w.put_object(21);
        w.put_i32(0);
        w.put_i32(0);
        Ok(())
    });
    send_req(
        &mut srv,
        c_roleless,
        10,
        wl_surface::req::COMMIT,
        |_| Ok(()),
    );
    assert!(srv.client_has_error(c_roleless));
    assert!(srv.drain_events().iter().any(|e| matches!(
        e,
        ServerEvent::ProtocolError { code, .. } if *code == xdg_surface::error::NOT_CONSTRUCTED
    )));

    // 2. Full lifecycle: v6 wm_capabilities, unmap -> remap requires fresh configure+ack, permanent role, popup geometry & topmost order.
    let cid = setup_basic(&mut srv);
    srv.register_sim_shm_fd(cid, 1, SimShmPool::new(vec![1; 16]))
        .unwrap();
    send_req(&mut srv, cid, 4, wl_shm::req::CREATE_POOL, |w| {
        w.put_new_id(20);
        w.put_i32(16);
        w.put_fd(WireFd::Sim(1))
    });
    send_req(&mut srv, cid, 20, wl_shm_pool::req::CREATE_BUFFER, |w| {
        w.put_new_id(21);
        w.put_i32(0);
        w.put_i32(2);
        w.put_i32(2);
        w.put_i32(8);
        w.put_u32(wl_shm::format::ARGB8888);
        Ok(())
    });
    send_req(&mut srv, cid, 3, wl_compositor::req::CREATE_SURFACE, |w| {
        w.put_new_id(10);
        Ok(())
    });
    send_req(&mut srv, cid, 5, xdg_wm_base::req::GET_XDG_SURFACE, |w| {
        w.put_new_id(11);
        w.put_object(10);
        Ok(())
    });
    send_req(&mut srv, cid, 11, xdg_surface::req::GET_TOPLEVEL, |w| {
        w.put_new_id(12);
        Ok(())
    });
    let _ = srv.take_outgoing(cid);
    send_req(&mut srv, cid, 10, wl_surface::req::COMMIT, |_| Ok(()));
    let (cfg_bytes, _) = srv.take_outgoing(cid);
    let cfg_evts = decode_all_events(&cfg_bytes);
    assert!(
        cfg_evts
            .iter()
            .any(|(h, _)| h.object_id == 12 && h.opcode == xdg_toplevel::evt::WM_CAPABILITIES),
        "I5: v5+ initial configure must emit wm_capabilities"
    );
    let mut fds = VecDeque::new();
    let s1 = cfg_evts
        .iter()
        .find_map(|(h, f)| {
            (h.object_id == 11 && h.opcode == xdg_surface::evt::CONFIGURE)
                .then(|| WireDecoder::exact(f, &mut fds).unwrap().read_u32().unwrap())
        })
        .unwrap();
    send_req(&mut srv, cid, 11, xdg_surface::req::ACK_CONFIGURE, |w| {
        w.put_u32(s1);
        Ok(())
    });
    send_req(&mut srv, cid, 10, wl_surface::req::ATTACH, |w| {
        w.put_object(21);
        w.put_i32(0);
        w.put_i32(0);
        Ok(())
    });
    send_req(&mut srv, cid, 10, wl_surface::req::COMMIT, |_| Ok(()));
    assert!(srv.surface(cid, 10).unwrap().mapped);

    // Unmap with null buffer.
    send_req(&mut srv, cid, 10, wl_surface::req::ATTACH, |w| {
        w.put_object(0);
        w.put_i32(0);
        w.put_i32(0);
        Ok(())
    });
    send_req(&mut srv, cid, 10, wl_surface::req::COMMIT, |_| Ok(()));
    assert!(!srv.surface(cid, 10).unwrap().mapped);

    // Remapping immediately after unmap without a fresh configure + ack MUST fail (UNCONFIGURED_BUFFER).
    let c_remap = setup_basic(&mut srv);
    srv.register_sim_shm_fd(c_remap, 1, SimShmPool::new(vec![1; 16]))
        .unwrap();
    send_req(&mut srv, c_remap, 4, wl_shm::req::CREATE_POOL, |w| {
        w.put_new_id(20);
        w.put_i32(16);
        w.put_fd(WireFd::Sim(1))
    });
    send_req(
        &mut srv,
        c_remap,
        20,
        wl_shm_pool::req::CREATE_BUFFER,
        |w| {
            w.put_new_id(21);
            w.put_i32(0);
            w.put_i32(2);
            w.put_i32(2);
            w.put_i32(8);
            w.put_u32(wl_shm::format::ARGB8888);
            Ok(())
        },
    );
    send_req(
        &mut srv,
        c_remap,
        3,
        wl_compositor::req::CREATE_SURFACE,
        |w| {
            w.put_new_id(10);
            Ok(())
        },
    );
    send_req(
        &mut srv,
        c_remap,
        5,
        xdg_wm_base::req::GET_XDG_SURFACE,
        |w| {
            w.put_new_id(11);
            w.put_object(10);
            Ok(())
        },
    );
    send_req(&mut srv, c_remap, 11, xdg_surface::req::GET_TOPLEVEL, |w| {
        w.put_new_id(12);
        Ok(())
    });
    let _ = srv.take_outgoing(c_remap);
    send_req(&mut srv, c_remap, 10, wl_surface::req::COMMIT, |_| Ok(()));
    let (rb, _) = srv.take_outgoing(c_remap);
    let rs = decode_all_events(&rb)
        .iter()
        .find_map(|(h, f)| {
            (h.object_id == 11 && h.opcode == xdg_surface::evt::CONFIGURE)
                .then(|| WireDecoder::exact(f, &mut fds).unwrap().read_u32().unwrap())
        })
        .unwrap();
    send_req(
        &mut srv,
        c_remap,
        11,
        xdg_surface::req::ACK_CONFIGURE,
        |w| {
            w.put_u32(rs);
            Ok(())
        },
    );
    send_req(&mut srv, c_remap, 10, wl_surface::req::ATTACH, |w| {
        w.put_object(21);
        w.put_i32(0);
        w.put_i32(0);
        Ok(())
    });
    send_req(&mut srv, c_remap, 10, wl_surface::req::COMMIT, |_| Ok(()));
    // Unmap, then attempt to remap without fresh configure/ack -> UNCONFIGURED_BUFFER!
    send_req(&mut srv, c_remap, 10, wl_surface::req::ATTACH, |w| {
        w.put_object(0);
        w.put_i32(0);
        w.put_i32(0);
        Ok(())
    });
    send_req(&mut srv, c_remap, 10, wl_surface::req::COMMIT, |_| Ok(()));
    send_req(&mut srv, c_remap, 10, wl_surface::req::ATTACH, |w| {
        w.put_object(21);
        w.put_i32(0);
        w.put_i32(0);
        Ok(())
    });
    send_req(&mut srv, c_remap, 10, wl_surface::req::COMMIT, |_| Ok(()));
    assert!(srv.client_has_error(c_remap));
    assert!(srv.drain_events().iter().any(|e| matches!(
        e,
        ServerEvent::ProtocolError { code, .. } if *code == xdg_surface::error::UNCONFIGURED_BUFFER
    )));

    // Popup anchor + gravity geometry check + nested popup topmost destruction check.
    send_req(&mut srv, cid, 5, xdg_wm_base::req::CREATE_POSITIONER, |w| {
        w.put_new_id(40);
        Ok(())
    });
    send_req(&mut srv, cid, 40, xdg_positioner::req::SET_SIZE, |w| {
        w.put_i32(80);
        w.put_i32(40);
        Ok(())
    });
    send_req(
        &mut srv,
        cid,
        40,
        xdg_positioner::req::SET_ANCHOR_RECT,
        |w| {
            w.put_i32(10);
            w.put_i32(20);
            w.put_i32(100);
            w.put_i32(50);
            Ok(())
        },
    );
    send_req(&mut srv, cid, 40, xdg_positioner::req::SET_ANCHOR, |w| {
        w.put_u32(xdg_positioner::anchor::BOTTOM_RIGHT);
        Ok(())
    });
    send_req(&mut srv, cid, 40, xdg_positioner::req::SET_GRAVITY, |w| {
        w.put_u32(xdg_positioner::gravity::BOTTOM_RIGHT);
        Ok(())
    });
    send_req(&mut srv, cid, 40, xdg_positioner::req::SET_OFFSET, |w| {
        w.put_i32(3);
        w.put_i32(5);
        Ok(())
    });
    for (sid, xid) in [(50u32, 51u32), (60, 61)] {
        send_req(&mut srv, cid, 3, wl_compositor::req::CREATE_SURFACE, |w| {
            w.put_new_id(sid);
            Ok(())
        });
        send_req(&mut srv, cid, 5, xdg_wm_base::req::GET_XDG_SURFACE, |w| {
            w.put_new_id(xid);
            w.put_object(sid);
            Ok(())
        });
    }
    let _ = srv.drain_events();
    send_req(&mut srv, cid, 51, xdg_surface::req::GET_POPUP, |w| {
        w.put_new_id(52);
        w.put_object(11);
        w.put_object(40);
        Ok(())
    });
    assert!(srv.drain_events().iter().any(|e| matches!(
        e,
        ServerEvent::PopupCreated { popup_id: 52, geometry, .. }
            if *geometry == Rect::new(113, 75, 80, 40)
    )));
    send_req(&mut srv, cid, 61, xdg_surface::req::GET_POPUP, |w| {
        w.put_new_id(62);
        w.put_object(51);
        w.put_object(40);
        Ok(())
    });
    assert!(!srv.client_has_error(cid));
    // Destroying non-topmost popup 52 while child popup 62 is alive -> NOT_THE_TOPMOST_POPUP!
    send_req(&mut srv, cid, 52, xdg_popup::req::DESTROY, |_| Ok(()));
    assert!(srv.client_has_error(cid));
    assert!(srv.drain_events().iter().any(|e| matches!(
        e,
        ServerEvent::ProtocolError { code, .. } if *code == xdg_wm_base::error::NOT_THE_TOPMOST_POPUP
    )));

    // 3. Permanent role enforcement: destroying xdg_toplevel prevents turning surface into cursor!
    let c_perm = setup_basic(&mut srv);
    send_req(&mut srv, c_perm, 6, wl_seat::req::GET_POINTER, |w| {
        w.put_new_id(15);
        Ok(())
    });
    send_req(
        &mut srv,
        c_perm,
        3,
        wl_compositor::req::CREATE_SURFACE,
        |w| {
            w.put_new_id(10);
            Ok(())
        },
    );
    send_req(
        &mut srv,
        c_perm,
        5,
        xdg_wm_base::req::GET_XDG_SURFACE,
        |w| {
            w.put_new_id(11);
            w.put_object(10);
            Ok(())
        },
    );
    send_req(&mut srv, c_perm, 11, xdg_surface::req::GET_TOPLEVEL, |w| {
        w.put_new_id(12);
        Ok(())
    });
    send_req(&mut srv, c_perm, 12, xdg_toplevel::req::DESTROY, |_| Ok(()));
    send_req(&mut srv, c_perm, 15, wl_pointer::req::SET_CURSOR, |w| {
        w.put_u32(1);
        w.put_object(10);
        w.put_i32(0);
        w.put_i32(0);
        Ok(())
    });
    assert!(srv.client_has_error(c_perm));

    // 4. Toplevel parent cycle + invalid resize edge + double-buffered min > max.
    let c_tl = setup_basic(&mut srv);
    for (sid, xid, tid) in [(10u32, 11u32, 12u32), (20, 21, 22)] {
        send_req(&mut srv, c_tl, 3, wl_compositor::req::CREATE_SURFACE, |w| {
            w.put_new_id(sid);
            Ok(())
        });
        send_req(&mut srv, c_tl, 5, xdg_wm_base::req::GET_XDG_SURFACE, |w| {
            w.put_new_id(xid);
            w.put_object(sid);
            Ok(())
        });
        send_req(&mut srv, c_tl, xid, xdg_surface::req::GET_TOPLEVEL, |w| {
            w.put_new_id(tid);
            Ok(())
        });
    }
    send_req(&mut srv, c_tl, 22, xdg_toplevel::req::SET_PARENT, |w| {
        w.put_object(12);
        Ok(())
    });
    send_req(&mut srv, c_tl, 12, xdg_toplevel::req::SET_PARENT, |w| {
        w.put_object(22);
        Ok(())
    });
    assert!(srv.client_has_error(c_tl));

    let c_edge = setup_basic(&mut srv);
    send_req(
        &mut srv,
        c_edge,
        3,
        wl_compositor::req::CREATE_SURFACE,
        |w| {
            w.put_new_id(10);
            Ok(())
        },
    );
    send_req(
        &mut srv,
        c_edge,
        5,
        xdg_wm_base::req::GET_XDG_SURFACE,
        |w| {
            w.put_new_id(11);
            w.put_object(10);
            Ok(())
        },
    );
    send_req(&mut srv, c_edge, 11, xdg_surface::req::GET_TOPLEVEL, |w| {
        w.put_new_id(12);
        Ok(())
    });
    send_req(&mut srv, c_edge, 12, xdg_toplevel::req::RESIZE, |w| {
        w.put_object(6);
        w.put_u32(1);
        w.put_u32(3); // TOP | BOTTOM = invalid!
        Ok(())
    });
    assert!(srv.client_has_error(c_edge));

    let c_mm = setup_basic(&mut srv);
    send_req(&mut srv, c_mm, 3, wl_compositor::req::CREATE_SURFACE, |w| {
        w.put_new_id(10);
        Ok(())
    });
    send_req(&mut srv, c_mm, 5, xdg_wm_base::req::GET_XDG_SURFACE, |w| {
        w.put_new_id(11);
        w.put_object(10);
        Ok(())
    });
    send_req(&mut srv, c_mm, 11, xdg_surface::req::GET_TOPLEVEL, |w| {
        w.put_new_id(12);
        Ok(())
    });
    send_req(&mut srv, c_mm, 12, xdg_toplevel::req::SET_MIN_SIZE, |w| {
        w.put_i32(400);
        w.put_i32(300);
        Ok(())
    });
    send_req(&mut srv, c_mm, 12, xdg_toplevel::req::SET_MAX_SIZE, |w| {
        w.put_i32(200);
        w.put_i32(300);
        Ok(())
    });
    assert!(!srv.client_has_error(c_mm), "min/max validated on commit");
    send_req(&mut srv, c_mm, 10, wl_surface::req::COMMIT, |_| Ok(()));
    assert!(srv.client_has_error(c_mm));
}

#[test]
fn i7_delete_id_client_only_surface_teardown_and_single_buffer_release() {
    let mut srv = WaylandServer::new();
    let cid = setup_basic(&mut srv);
    let base_objs = srv.client_object_count(cid);

    // 1. Destroying surface with pending frame callback leaks 0 objects.
    send_req(&mut srv, cid, 3, wl_compositor::req::CREATE_SURFACE, |w| {
        w.put_new_id(10);
        Ok(())
    });
    send_req(&mut srv, cid, 10, wl_surface::req::FRAME, |w| {
        w.put_new_id(11);
        Ok(())
    });
    assert_eq!(srv.client_object_count(cid), base_objs + 2);
    send_req(&mut srv, cid, 10, wl_surface::req::DESTROY, |_| Ok(()));
    assert_eq!(srv.client_object_count(cid), base_objs);

    // 2. Destroying a server-allocated wl_data_offer MUST NOT emit wl_display.delete_id!
    send_req(&mut srv, cid, 3, wl_compositor::req::CREATE_SURFACE, |w| {
        w.put_new_id(12);
        Ok(())
    });
    send_req(
        &mut srv,
        cid,
        7,
        wl_data_device_manager::req::GET_DATA_DEVICE,
        |w| {
            w.put_new_id(13);
            w.put_object(6);
            Ok(())
        },
    );
    srv.set_keyboard_focus(cid, 12).unwrap();
    send_req(
        &mut srv,
        cid,
        7,
        wl_data_device_manager::req::CREATE_DATA_SOURCE,
        |w| {
            w.put_new_id(14);
            Ok(())
        },
    );
    let _ = srv.take_outgoing(cid);
    send_req(&mut srv, cid, 13, wl_data_device::req::SET_SELECTION, |w| {
        w.put_object(14);
        w.put_u32(1);
        Ok(())
    });
    let (sel_bytes, _) = srv.take_outgoing(cid);
    let mut fds = VecDeque::new();
    let offer_id = decode_all_events(&sel_bytes)
        .iter()
        .find_map(|(h, f)| {
            (h.object_id == 13 && h.opcode == wl_data_device::evt::DATA_OFFER).then(|| {
                WireDecoder::exact(f, &mut fds)
                    .unwrap()
                    .read_new_id()
                    .unwrap()
            })
        })
        .unwrap();
    assert!(offer_id >= SERVER_ID_MIN);
    send_req(&mut srv, cid, offer_id, wl_data_offer::req::DESTROY, |_| {
        Ok(())
    });
    let (del_bytes, _) = srv.take_outgoing(cid);
    assert!(
        !decode_all_events(&del_bytes)
            .iter()
            .any(|(h, _)| h.object_id == 1 && h.opcode == wl_display::evt::DELETE_ID),
        "I7: server-created IDs must never emit wl_display.delete_id"
    );

    // 3. Never-committed buffer emits 0 releases; committed+detached buffer emits 1 and never double-releases.
    srv.register_sim_shm_fd(cid, 1, SimShmPool::new(vec![0; 16]))
        .unwrap();
    send_req(&mut srv, cid, 4, wl_shm::req::CREATE_POOL, |w| {
        w.put_new_id(20);
        w.put_i32(16);
        w.put_fd(WireFd::Sim(1))
    });
    send_req(&mut srv, cid, 20, wl_shm_pool::req::CREATE_BUFFER, |w| {
        w.put_new_id(21);
        w.put_i32(0);
        w.put_i32(2);
        w.put_i32(2);
        w.put_i32(8);
        w.put_u32(wl_shm::format::ARGB8888);
        Ok(())
    });
    let _ = srv.take_outgoing(cid);
    srv.send_buffer_release(cid, 21).unwrap();
    assert!(
        srv.take_outgoing(cid).0.is_empty(),
        "never-committed buffer must not emit wl_buffer.release"
    );
    send_req(&mut srv, cid, 3, wl_compositor::req::CREATE_SURFACE, |w| {
        w.put_new_id(22);
        Ok(())
    });
    send_req(&mut srv, cid, 22, wl_surface::req::ATTACH, |w| {
        w.put_object(21);
        w.put_i32(0);
        w.put_i32(0);
        Ok(())
    });
    send_req(&mut srv, cid, 22, wl_surface::req::COMMIT, |_| Ok(()));
    let _ = srv.take_outgoing(cid);
    send_req(&mut srv, cid, 22, wl_surface::req::ATTACH, |w| {
        w.put_object(0);
        w.put_i32(0);
        w.put_i32(0);
        Ok(())
    });
    send_req(&mut srv, cid, 22, wl_surface::req::COMMIT, |_| Ok(()));
    srv.send_buffer_release(cid, 21).unwrap();
    srv.send_buffer_release(cid, 21).unwrap();
    let (rel_bytes, _) = srv.take_outgoing(cid);
    let rel_count = decode_all_events(&rel_bytes)
        .iter()
        .filter(|(h, _)| h.object_id == 21 && h.opcode == wl_buffer::evt::RELEASE)
        .count();
    assert_eq!(rel_count, 1);
}

#[test]
fn i8_surface_scale_divisibility_and_v5_attach_offset() {
    let mut srv = WaylandServer::new();
    let cid = setup_basic(&mut srv);
    srv.register_sim_shm_fd(cid, 1, SimShmPool::new(vec![0; 36]))
        .unwrap();
    send_req(&mut srv, cid, 4, wl_shm::req::CREATE_POOL, |w| {
        w.put_new_id(20);
        w.put_i32(36);
        w.put_fd(WireFd::Sim(1))
    });
    send_req(&mut srv, cid, 20, wl_shm_pool::req::CREATE_BUFFER, |w| {
        w.put_new_id(21);
        w.put_i32(0);
        w.put_i32(3);
        w.put_i32(3);
        w.put_i32(12);
        w.put_u32(wl_shm::format::ARGB8888);
        Ok(())
    });
    send_req(&mut srv, cid, 3, wl_compositor::req::CREATE_SURFACE, |w| {
        w.put_new_id(10);
        Ok(())
    });
    // v5 surface: attach(0, 0) + offset(4, 6) + commit preserves committed attach_offset!
    send_req(&mut srv, cid, 10, wl_surface::req::ATTACH, |w| {
        w.put_object(21);
        w.put_i32(0);
        w.put_i32(0);
        Ok(())
    });
    send_req(&mut srv, cid, 10, wl_surface::req::OFFSET, |w| {
        w.put_i32(4);
        w.put_i32(6);
        Ok(())
    });
    send_req(&mut srv, cid, 10, wl_surface::req::COMMIT, |_| Ok(()));
    assert_eq!(
        srv.surface(cid, 10).unwrap().committed.attach_offset,
        (4, 6)
    );

    // Non-divisible buffer scale (3x3 at scale=2) rejected on commit!
    send_req(&mut srv, cid, 10, wl_surface::req::SET_BUFFER_SCALE, |w| {
        w.put_i32(2);
        Ok(())
    });
    send_req(&mut srv, cid, 10, wl_surface::req::COMMIT, |_| Ok(()));
    assert!(srv.client_has_error(cid));

    // v5 non-zero attach offset rejected with INVALID_OFFSET.
    let c2 = setup_basic(&mut srv);
    send_req(&mut srv, c2, 3, wl_compositor::req::CREATE_SURFACE, |w| {
        w.put_new_id(10);
        Ok(())
    });
    send_req(&mut srv, c2, 10, wl_surface::req::ATTACH, |w| {
        w.put_object(0);
        w.put_i32(1);
        w.put_i32(0);
        Ok(())
    });
    assert!(srv.client_has_error(c2));
    assert!(srv.drain_events().iter().any(|e| matches!(
        e,
        ServerEvent::ProtocolError { code, .. } if *code == wl_surface::error::INVALID_OFFSET
    )));
}

#[test]
fn i9_keyboard_keymap_decoration_orphan_and_text_input_lifecycle() {
    let mut srv = WaylandServer::new();
    let cid = setup_basic(&mut srv);
    bind_global(&mut srv, cid, 2, "zxdg_decoration_manager_v1", 8);
    bind_global(&mut srv, cid, 2, "zwp_text_input_manager_v3", 9);
    let _ = srv.take_outgoing(cid);

    // 1. wl_seat.get_keyboard emits wl_keyboard.keymap with XKB_V1 + OS memfd!
    send_req(&mut srv, cid, 6, wl_seat::req::GET_KEYBOARD, |w| {
        w.put_new_id(15);
        Ok(())
    });
    let (kb_bytes, kb_fds) = srv.take_outgoing(cid);
    assert!(
        decode_all_events(&kb_bytes)
            .iter()
            .any(|(h, _)| h.object_id == 15 && h.opcode == wl_keyboard::evt::KEYMAP)
    );
    assert_eq!(kb_fds.len(), 1);
    assert!(matches!(kb_fds[0], WireFd::Os(_)));

    // 2. text-input-v3 enter/leave + pending reset on leave + UTF-8 char boundary check.
    send_req(&mut srv, cid, 3, wl_compositor::req::CREATE_SURFACE, |w| {
        w.put_new_id(10);
        Ok(())
    });
    send_req(&mut srv, cid, 3, wl_compositor::req::CREATE_SURFACE, |w| {
        w.put_new_id(11);
        Ok(())
    });
    send_req(
        &mut srv,
        cid,
        9,
        zwp_text_input_manager_v3::req::GET_TEXT_INPUT,
        |w| {
            w.put_new_id(16);
            w.put_object(6);
            Ok(())
        },
    );
    let _ = srv.take_outgoing(cid);
    srv.set_keyboard_focus(cid, 10).unwrap();
    send_req(
        &mut srv,
        cid,
        16,
        zwp_text_input_v3::req::ENABLE,
        |_| Ok(()),
    );
    assert!(srv.text_input(cid, 16).unwrap().pending.enabled);
    srv.set_keyboard_focus(cid, 11).unwrap();
    assert!(
        !srv.text_input(cid, 16).unwrap().pending.enabled,
        "leave must reset pending"
    );
    let (ti_bytes, _) = srv.take_outgoing(cid);
    let ti_evts = decode_all_events(&ti_bytes);
    assert!(
        ti_evts
            .iter()
            .any(|(h, _)| h.object_id == 16 && h.opcode == zwp_text_input_v3::evt::ENTER)
    );
    assert!(
        ti_evts
            .iter()
            .any(|(h, _)| h.object_id == 16 && h.opcode == zwp_text_input_v3::evt::LEAVE)
    );

    // Invalid UTF-8 char boundary in surrounding_text ("é" is 2 bytes; cursor=1 splits codepoint!).
    send_req(
        &mut srv,
        cid,
        16,
        zwp_text_input_v3::req::SET_SURROUNDING_TEXT,
        |w| {
            w.put_string("é")?;
            w.put_i32(1);
            w.put_i32(1);
            Ok(())
        },
    );
    send_req(
        &mut srv,
        cid,
        16,
        zwp_text_input_v3::req::COMMIT,
        |_| Ok(()),
    );
    assert!(srv.client_has_error(cid));

    // 3. Destroying xdg_toplevel while zxdg_toplevel_decoration_v1 still exists -> ORPHANED.
    let c2 = setup_basic(&mut srv);
    bind_global(&mut srv, c2, 2, "zxdg_decoration_manager_v1", 8);
    send_req(&mut srv, c2, 3, wl_compositor::req::CREATE_SURFACE, |w| {
        w.put_new_id(10);
        Ok(())
    });
    send_req(&mut srv, c2, 5, xdg_wm_base::req::GET_XDG_SURFACE, |w| {
        w.put_new_id(11);
        w.put_object(10);
        Ok(())
    });
    send_req(&mut srv, c2, 11, xdg_surface::req::GET_TOPLEVEL, |w| {
        w.put_new_id(12);
        Ok(())
    });
    send_req(
        &mut srv,
        c2,
        8,
        zxdg_decoration_manager_v1::req::GET_TOPLEVEL_DECORATION,
        |w| {
            w.put_new_id(13);
            w.put_object(12);
            Ok(())
        },
    );
    send_req(&mut srv, c2, 12, xdg_toplevel::req::DESTROY, |_| Ok(()));
    assert!(srv.client_has_error(c2));
    assert!(srv.drain_events().iter().any(|e| matches!(
        e,
        ServerEvent::ProtocolError { code, .. } if *code == zxdg_toplevel_decoration_v1::error::ORPHANED
    )));
}

#[test]
fn c2_i7_shm_commit_snapshot_and_multi_surface_buffer_refcount() {
    let mut srv = WaylandServer::new();
    let cid = setup_basic(&mut srv);
    for sid in [10u32, 11u32] {
        send_req(&mut srv, cid, 3, wl_compositor::req::CREATE_SURFACE, |w| {
            w.put_new_id(sid);
            Ok(())
        });
    }

    // (a) Real memfd with 0x07 pixels: commit -> release -> client overwrites with 0x09 -> committed stays 0x07!
    let memfd = create_memfd("kest-snap", &[0x07u8; 16]).unwrap();
    let mut writer = std::fs::File::from(memfd.try_clone().unwrap());
    send_req(&mut srv, cid, 4, wl_shm::req::CREATE_POOL, |w| {
        w.put_new_id(20);
        w.put_i32(16);
        w.put_fd(WireFd::Os(memfd))
    });
    send_req(&mut srv, cid, 20, wl_shm_pool::req::CREATE_BUFFER, |w| {
        w.put_new_id(21);
        w.put_i32(0);
        w.put_i32(2);
        w.put_i32(2);
        w.put_i32(8);
        w.put_u32(wl_shm::format::ARGB8888);
        Ok(())
    });
    send_req(&mut srv, cid, 10, wl_surface::req::ATTACH, |w| {
        w.put_object(21);
        w.put_i32(0);
        w.put_i32(0);
        Ok(())
    });
    send_req(&mut srv, cid, 10, wl_surface::req::COMMIT, |_| Ok(()));
    assert_eq!(
        srv.read_committed_surface_argb8888(cid, 10).unwrap(),
        (2, 2, vec![0x07; 16])
    );

    // Calling send_buffer_release while committed must respect refcount (emit NO release).
    let _ = srv.take_outgoing(cid);
    srv.send_buffer_release(cid, 21).unwrap();
    assert!(
        srv.take_outgoing(cid).0.is_empty(),
        "C2/I7: send_buffer_release must not release a buffer still referenced by a surface"
    );
    writer.seek(SeekFrom::Start(0)).unwrap();
    writer.write_all(&[0x09u8; 16]).unwrap();
    assert_eq!(
        srv.read_committed_surface_argb8888(cid, 10).unwrap(),
        (2, 2, vec![0x07; 16]),
        "C2: committed SHM snapshot must remain immutable after client mutation"
    );

    // (b) Shared buffer across S1(10) and S2(11): detaching S1 emits NO release; destroying S2 emits 1 release!
    srv.register_sim_shm_fd(cid, 5, SimShmPool::new(vec![0x33; 16]))
        .unwrap();
    send_req(&mut srv, cid, 4, wl_shm::req::CREATE_POOL, |w| {
        w.put_new_id(30);
        w.put_i32(16);
        w.put_fd(WireFd::Sim(5))
    });
    send_req(&mut srv, cid, 30, wl_shm_pool::req::CREATE_BUFFER, |w| {
        w.put_new_id(31);
        w.put_i32(0);
        w.put_i32(2);
        w.put_i32(2);
        w.put_i32(8);
        w.put_u32(wl_shm::format::ARGB8888);
        Ok(())
    });
    for sid in [10u32, 11u32] {
        send_req(&mut srv, cid, sid, wl_surface::req::ATTACH, |w| {
            w.put_object(31);
            w.put_i32(0);
            w.put_i32(0);
            Ok(())
        });
        send_req(&mut srv, cid, sid, wl_surface::req::COMMIT, |_| Ok(()));
    }
    let _ = srv.take_outgoing(cid);

    // Explicit send_buffer_release while committed on two surfaces MUST emit 0 releases!
    srv.send_buffer_release(cid, 31).unwrap();
    assert!(
        srv.take_outgoing(cid).0.is_empty(),
        "C2/I7: send_buffer_release must not release a buffer committed to two surfaces"
    );

    // Detach S1 -> S2 still references buffer 31, so NO wl_buffer.release yet!
    send_req(&mut srv, cid, 10, wl_surface::req::ATTACH, |w| {
        w.put_object(0);
        w.put_i32(0);
        w.put_i32(0);
        Ok(())
    });
    send_req(&mut srv, cid, 10, wl_surface::req::COMMIT, |_| Ok(()));
    let (b_after_s1, _) = srv.take_outgoing(cid);
    assert!(
        !decode_all_events(&b_after_s1)
            .iter()
            .any(|(h, _)| h.object_id == 31 && h.opcode == wl_buffer::evt::RELEASE),
        "I7: must not release buffer while another surface still references it"
    );

    // Destroy S2 (last referencing surface) -> MUST emit exactly 1 wl_buffer.release!
    send_req(&mut srv, cid, 11, wl_surface::req::DESTROY, |_| Ok(()));
    let (b_after_s2, _) = srv.take_outgoing(cid);
    let rel_count = decode_all_events(&b_after_s2)
        .iter()
        .filter(|(h, _)| h.object_id == 31 && h.opcode == wl_buffer::evt::RELEASE)
        .count();
    assert_eq!(rel_count, 1);

    // (c) Pending attachment replacement after another surface detaches MUST emit wl_buffer.release!
    send_req(&mut srv, cid, 3, wl_compositor::req::CREATE_SURFACE, |w| {
        w.put_new_id(12);
        Ok(())
    });
    // Commit buffer 31 on S1(10), attach buffer 31 as pending (uncommitted) on S3(12).
    send_req(&mut srv, cid, 10, wl_surface::req::ATTACH, |w| {
        w.put_object(31);
        w.put_i32(0);
        w.put_i32(0);
        Ok(())
    });
    send_req(&mut srv, cid, 10, wl_surface::req::COMMIT, |_| Ok(()));
    send_req(&mut srv, cid, 12, wl_surface::req::ATTACH, |w| {
        w.put_object(31);
        w.put_i32(0);
        w.put_i32(0);
        Ok(())
    });
    let _ = srv.take_outgoing(cid);
    // Detach S1 -> S3 still holds buffer 31 as pending attachment, so NO release yet.
    send_req(&mut srv, cid, 10, wl_surface::req::ATTACH, |w| {
        w.put_object(0);
        w.put_i32(0);
        w.put_i32(0);
        Ok(())
    });
    send_req(&mut srv, cid, 10, wl_surface::req::COMMIT, |_| Ok(()));
    assert!(
        !decode_all_events(&srv.take_outgoing(cid).0)
            .iter()
            .any(|(h, _)| h.object_id == 31 && h.opcode == wl_buffer::evt::RELEASE)
    );
    // Now replace S3's pending attachment with null -> last reference gone -> MUST emit 1 release!
    send_req(&mut srv, cid, 12, wl_surface::req::ATTACH, |w| {
        w.put_object(0);
        w.put_i32(0);
        w.put_i32(0);
        Ok(())
    });
    let rel_after_pending = decode_all_events(&srv.take_outgoing(cid).0)
        .iter()
        .filter(|(h, _)| h.object_id == 31 && h.opcode == wl_buffer::evt::RELEASE)
        .count();
    assert_eq!(
        rel_after_pending, 1,
        "I7: replacing last pending attachment must emit wl_buffer.release"
    );

    // (d) Replacing a newly created, never-committed pending buffer MUST NOT emit wl_buffer.release!
    send_req(&mut srv, cid, 30, wl_shm_pool::req::CREATE_BUFFER, |w| {
        w.put_new_id(32);
        w.put_i32(0);
        w.put_i32(2);
        w.put_i32(2);
        w.put_i32(8);
        w.put_u32(wl_shm::format::ARGB8888);
        Ok(())
    });
    send_req(&mut srv, cid, 12, wl_surface::req::ATTACH, |w| {
        w.put_object(32);
        w.put_i32(0);
        w.put_i32(0);
        Ok(())
    });
    let _ = srv.take_outgoing(cid);
    send_req(&mut srv, cid, 12, wl_surface::req::ATTACH, |w| {
        w.put_object(0);
        w.put_i32(0);
        w.put_i32(0);
        Ok(())
    });
    assert!(
        !decode_all_events(&srv.take_outgoing(cid).0)
            .iter()
            .any(|(h, _)| h.object_id == 32 && h.opcode == wl_buffer::evt::RELEASE),
        "Wayland spec forbids emitting wl_buffer.release for a never-committed pending buffer"
    );
}

#[test]
fn i5_i6_unmap_clears_serials_sibling_popup_lifo_and_surface_destroy_order() {
    let mut srv = WaylandServer::new();
    let mut fds = VecDeque::new();

    let map_toplevel = |srv: &mut WaylandServer, cid: ClientId| {
        srv.register_sim_shm_fd(cid, 1, SimShmPool::new(vec![1; 16]))
            .unwrap();
        send_req(srv, cid, 4, wl_shm::req::CREATE_POOL, |w| {
            w.put_new_id(20);
            w.put_i32(16);
            w.put_fd(WireFd::Sim(1))
        });
        send_req(srv, cid, 20, wl_shm_pool::req::CREATE_BUFFER, |w| {
            w.put_new_id(21);
            w.put_i32(0);
            w.put_i32(2);
            w.put_i32(2);
            w.put_i32(8);
            w.put_u32(wl_shm::format::ARGB8888);
            Ok(())
        });
        send_req(srv, cid, 3, wl_compositor::req::CREATE_SURFACE, |w| {
            w.put_new_id(10);
            Ok(())
        });
        send_req(srv, cid, 5, xdg_wm_base::req::GET_XDG_SURFACE, |w| {
            w.put_new_id(11);
            w.put_object(10);
            Ok(())
        });
        send_req(srv, cid, 11, xdg_surface::req::GET_TOPLEVEL, |w| {
            w.put_new_id(12);
            Ok(())
        });
        let _ = srv.take_outgoing(cid);
        send_req(srv, cid, 10, wl_surface::req::COMMIT, |_| Ok(()));
        let (cb, _) = srv.take_outgoing(cid);
        let mut local_fds = VecDeque::new();
        let s = decode_all_events(&cb)
            .iter()
            .find_map(|(h, f)| {
                (h.object_id == 11 && h.opcode == xdg_surface::evt::CONFIGURE).then(|| {
                    WireDecoder::exact(f, &mut local_fds)
                        .unwrap()
                        .read_u32()
                        .unwrap()
                })
            })
            .unwrap();
        send_req(srv, cid, 11, xdg_surface::req::ACK_CONFIGURE, |w| {
            w.put_u32(s);
            Ok(())
        });
        send_req(srv, cid, 10, wl_surface::req::ATTACH, |w| {
            w.put_object(21);
            w.put_i32(0);
            w.put_i32(0);
            Ok(())
        });
        send_req(srv, cid, 10, wl_surface::req::COMMIT, |_| Ok(()));
        assert!(srv.surface(cid, 10).unwrap().mapped);
    };

    // (a) Outstanding configure serial before unmap MUST be invalidated by unmap!
    let c1 = setup_basic(&mut srv);
    map_toplevel(&mut srv, c1);
    let stale_serial = srv.send_toplevel_configure(c1, 12, 300, 200, &[]).unwrap();
    send_req(&mut srv, c1, 10, wl_surface::req::ATTACH, |w| {
        w.put_object(0);
        w.put_i32(0);
        w.put_i32(0);
        Ok(())
    });
    send_req(&mut srv, c1, 10, wl_surface::req::COMMIT, |_| Ok(()));
    assert!(!srv.surface(c1, 10).unwrap().mapped);
    send_req(&mut srv, c1, 11, xdg_surface::req::ACK_CONFIGURE, |w| {
        w.put_u32(stale_serial);
        Ok(())
    });
    assert!(srv.client_has_error(c1));

    // (b) Empty commit after unmap emits fresh configure serial; ack + commit remaps cleanly!
    let c2 = setup_basic(&mut srv);
    map_toplevel(&mut srv, c2);
    let _ = srv.send_toplevel_configure(c2, 12, 300, 200, &[]).unwrap();
    send_req(&mut srv, c2, 10, wl_surface::req::ATTACH, |w| {
        w.put_object(0);
        w.put_i32(0);
        w.put_i32(0);
        Ok(())
    });
    send_req(&mut srv, c2, 10, wl_surface::req::COMMIT, |_| Ok(()));
    let _ = srv.take_outgoing(c2);
    send_req(&mut srv, c2, 10, wl_surface::req::COMMIT, |_| Ok(()));
    let (fresh_bytes, _) = srv.take_outgoing(c2);
    let fresh_serial = decode_all_events(&fresh_bytes)
        .iter()
        .find_map(|(h, f)| {
            (h.object_id == 11 && h.opcode == xdg_surface::evt::CONFIGURE)
                .then(|| WireDecoder::exact(f, &mut fds).unwrap().read_u32().unwrap())
        })
        .expect("empty commit after unmap must emit fresh configure");
    send_req(&mut srv, c2, 11, xdg_surface::req::ACK_CONFIGURE, |w| {
        w.put_u32(fresh_serial);
        Ok(())
    });
    send_req(&mut srv, c2, 10, wl_surface::req::ATTACH, |w| {
        w.put_object(21);
        w.put_i32(0);
        w.put_i32(0);
        Ok(())
    });
    send_req(&mut srv, c2, 10, wl_surface::req::COMMIT, |_| Ok(()));
    assert!(!srv.client_has_error(c2));
    assert!(srv.surface(c2, 10).unwrap().mapped);

    // (c) Two sibling popups under same toplevel: destroying P1 before P2 -> NOT_THE_TOPMOST_POPUP!
    let c3 = setup_basic(&mut srv);
    map_toplevel(&mut srv, c3);
    send_req(&mut srv, c3, 5, xdg_wm_base::req::CREATE_POSITIONER, |w| {
        w.put_new_id(40);
        Ok(())
    });
    send_req(&mut srv, c3, 40, xdg_positioner::req::SET_SIZE, |w| {
        w.put_i32(40);
        w.put_i32(40);
        Ok(())
    });
    send_req(
        &mut srv,
        c3,
        40,
        xdg_positioner::req::SET_ANCHOR_RECT,
        |w| {
            w.put_i32(0);
            w.put_i32(0);
            w.put_i32(10);
            w.put_i32(10);
            Ok(())
        },
    );
    for (sid, xid, pid) in [(50u32, 51u32, 52u32), (60, 61, 62)] {
        send_req(&mut srv, c3, 3, wl_compositor::req::CREATE_SURFACE, |w| {
            w.put_new_id(sid);
            Ok(())
        });
        send_req(&mut srv, c3, 5, xdg_wm_base::req::GET_XDG_SURFACE, |w| {
            w.put_new_id(xid);
            w.put_object(sid);
            Ok(())
        });
        send_req(&mut srv, c3, xid, xdg_surface::req::GET_POPUP, |w| {
            w.put_new_id(pid);
            w.put_object(11); // BOTH share same toplevel parent 11!
            w.put_object(40);
            Ok(())
        });
    }
    assert!(!srv.client_has_error(c3));
    send_req(&mut srv, c3, 52, xdg_popup::req::DESTROY, |_| Ok(()));
    assert!(srv.client_has_error(c3));
    assert!(srv.drain_events().iter().any(|e| matches!(
        e,
        ServerEvent::ProtocolError { code, .. } if *code == xdg_wm_base::error::NOT_THE_TOPMOST_POPUP
    )));

    // (d) Destroying wl_surface while xdg_surface is still alive MUST error!
    let c4 = setup_basic(&mut srv);
    send_req(&mut srv, c4, 3, wl_compositor::req::CREATE_SURFACE, |w| {
        w.put_new_id(10);
        Ok(())
    });
    send_req(&mut srv, c4, 5, xdg_wm_base::req::GET_XDG_SURFACE, |w| {
        w.put_new_id(11);
        w.put_object(10);
        Ok(())
    });
    send_req(&mut srv, c4, 10, wl_surface::req::DESTROY, |_| Ok(()));
    assert!(srv.client_has_error(c4));
    assert!(srv.drain_events().iter().any(|e| matches!(
        e,
        ServerEvent::ProtocolError { code, .. } if *code == xdg_surface::error::DEFUNCT_ROLE_OBJECT
    )));
}

#[test]
fn i4_dmabuf_exact_plane_counts_nv12_and_backing_extent() {
    const NV12: u32 = 0x3231_564E;
    const ARGB: u32 = 0x3432_5241;
    let mut srv = WaylandServer::new();

    // (a) Single-plane NV12 rejected.
    let c1 = setup_basic(&mut srv);
    bind_global(&mut srv, c1, 2, "zwp_linux_dmabuf_v1", 8);
    send_req(
        &mut srv,
        c1,
        8,
        zwp_linux_dmabuf_v1::req::CREATE_PARAMS,
        |w| {
            w.put_new_id(30);
            Ok(())
        },
    );
    send_req(
        &mut srv,
        c1,
        30,
        zwp_linux_buffer_params_v1::req::ADD,
        |w| {
            w.put_fd(WireFd::Sim(1))?;
            w.put_u32(0);
            w.put_u32(0);
            w.put_u32(64);
            w.put_u32(0);
            w.put_u32(0);
            Ok(())
        },
    );
    send_req(
        &mut srv,
        c1,
        30,
        zwp_linux_buffer_params_v1::req::CREATE_IMMED,
        |w| {
            w.put_new_id(31);
            w.put_i32(64);
            w.put_i32(64);
            w.put_u32(NV12);
            w.put_u32(0);
            Ok(())
        },
    );
    assert!(srv.client_has_error(c1));

    // (b) Two-plane NV12 with valid backing memfds accepted.
    let c2 = setup_basic(&mut srv);
    bind_global(&mut srv, c2, 2, "zwp_linux_dmabuf_v1", 8);
    send_req(
        &mut srv,
        c2,
        8,
        zwp_linux_dmabuf_v1::req::CREATE_PARAMS,
        |w| {
            w.put_new_id(30);
            Ok(())
        },
    );
    let y_fd = create_memfd("nv12-y", &[0u8; 64 * 64]).unwrap();
    let uv_fd = create_memfd("nv12-uv", &[0u8; 64 * 32]).unwrap();
    for (idx, fd) in [(0u32, y_fd), (1u32, uv_fd)] {
        send_req(
            &mut srv,
            c2,
            30,
            zwp_linux_buffer_params_v1::req::ADD,
            |w| {
                w.put_fd(WireFd::Os(fd))?;
                w.put_u32(idx);
                w.put_u32(0);
                w.put_u32(64);
                w.put_u32(0);
                w.put_u32(0);
                Ok(())
            },
        );
    }
    send_req(
        &mut srv,
        c2,
        30,
        zwp_linux_buffer_params_v1::req::CREATE_IMMED,
        |w| {
            w.put_new_id(31);
            w.put_i32(64);
            w.put_i32(64);
            w.put_u32(NV12);
            w.put_u32(0);
            Ok(())
        },
    );
    assert!(!srv.client_has_error(c2));
    assert_eq!(srv.dmabuf_plane_count(c2, 31), Some(2));

    // (c) Undersized backing memfd for ARGB8888 (16 bytes < 4*4*4=64) rejected.
    let c3 = setup_basic(&mut srv);
    bind_global(&mut srv, c3, 2, "zwp_linux_dmabuf_v1", 8);
    send_req(
        &mut srv,
        c3,
        8,
        zwp_linux_dmabuf_v1::req::CREATE_PARAMS,
        |w| {
            w.put_new_id(30);
            Ok(())
        },
    );
    let tiny = create_memfd("dmabuf-tiny", &[0u8; 16]).unwrap();
    send_req(
        &mut srv,
        c3,
        30,
        zwp_linux_buffer_params_v1::req::ADD,
        |w| {
            w.put_fd(WireFd::Os(tiny))?;
            w.put_u32(0);
            w.put_u32(0);
            w.put_u32(16);
            w.put_u32(0);
            w.put_u32(0);
            Ok(())
        },
    );
    send_req(
        &mut srv,
        c3,
        30,
        zwp_linux_buffer_params_v1::req::CREATE_IMMED,
        |w| {
            w.put_new_id(31);
            w.put_i32(4);
            w.put_i32(4);
            w.put_u32(ARGB);
            w.put_u32(0);
            Ok(())
        },
    );
    assert!(srv.client_has_error(c3));
}

#[test]
fn i9_i7_focused_surface_destroy_text_input_leave_gate_and_oneshot_exhaustion() {
    let mut srv = WaylandServer::new();
    let cid = setup_basic(&mut srv);
    bind_global(&mut srv, cid, 2, "zwp_pointer_constraints_v1", 8);
    bind_global(&mut srv, cid, 2, "zwp_text_input_manager_v3", 9);

    send_req(&mut srv, cid, 3, wl_compositor::req::CREATE_SURFACE, |w| {
        w.put_new_id(10);
        Ok(())
    });
    send_req(&mut srv, cid, 6, wl_seat::req::GET_KEYBOARD, |w| {
        w.put_new_id(11);
        Ok(())
    });
    send_req(&mut srv, cid, 6, wl_seat::req::GET_POINTER, |w| {
        w.put_new_id(12);
        Ok(())
    });
    send_req(
        &mut srv,
        cid,
        7,
        wl_data_device_manager::req::GET_DATA_DEVICE,
        |w| {
            w.put_new_id(13);
            w.put_object(6);
            Ok(())
        },
    );
    send_req(
        &mut srv,
        cid,
        9,
        zwp_text_input_manager_v3::req::GET_TEXT_INPUT,
        |w| {
            w.put_new_id(14);
            w.put_object(6);
            Ok(())
        },
    );

    // Focus S1(10), set clipboard selection, then destroy S1!
    srv.set_keyboard_focus(cid, 10).unwrap();
    send_req(
        &mut srv,
        cid,
        7,
        wl_data_device_manager::req::CREATE_DATA_SOURCE,
        |w| {
            w.put_new_id(15);
            Ok(())
        },
    );
    send_req(&mut srv, cid, 13, wl_data_device::req::SET_SELECTION, |w| {
        w.put_object(15);
        w.put_u32(1);
        Ok(())
    });
    let _ = srv.take_outgoing(cid);

    send_req(&mut srv, cid, 10, wl_surface::req::DESTROY, |_| Ok(()));
    assert_eq!(srv.seat_focus().keyboard_focus, None);
    assert_eq!(srv.text_input(cid, 14).unwrap().focused_surface, None);
    let (ev_bytes, _) = srv.take_outgoing(cid);
    let evts = decode_all_events(&ev_bytes);
    let mut fds = VecDeque::new();
    assert!(
        evts.iter()
            .any(|(h, _)| h.object_id == 14 && h.opcode == zwp_text_input_v3::evt::LEAVE)
    );
    assert!(evts.iter().any(|(h, f)| {
        h.object_id == 13
            && h.opcode == wl_data_device::evt::SELECTION
            && WireDecoder::exact(f, &mut fds).unwrap().read_u32().unwrap() == 0
    }));

    // Text-input enable + commit after leave MUST be ignored!
    send_req(
        &mut srv,
        cid,
        14,
        zwp_text_input_v3::req::ENABLE,
        |_| Ok(()),
    );
    send_req(
        &mut srv,
        cid,
        14,
        zwp_text_input_v3::req::COMMIT,
        |_| Ok(()),
    );
    assert!(!srv.text_input(cid, 14).unwrap().pending.enabled);
    assert!(!srv.text_input(cid, 14).unwrap().committed.enabled);
    assert_eq!(srv.text_input(cid, 14).unwrap().commit_serial, 0);
    assert!(srv.take_outgoing(cid).0.is_empty());

    // ONESHOT pointer constraint cannot reactivate after deactivation!
    send_req(&mut srv, cid, 3, wl_compositor::req::CREATE_SURFACE, |w| {
        w.put_new_id(20);
        Ok(())
    });
    send_req(
        &mut srv,
        cid,
        8,
        zwp_pointer_constraints_v1::req::LOCK_POINTER,
        |w| {
            w.put_new_id(21);
            w.put_object(20);
            w.put_object(12);
            w.put_object(0);
            w.put_u32(zwp_pointer_constraints_v1::lifetime::ONESHOT);
            Ok(())
        },
    );
    assert!(srv.activate_pointer_constraint(cid, 20).unwrap());
    assert!(srv.deactivate_pointer_constraint(cid, 20).unwrap());
    let _ = srv.take_outgoing(cid);
    assert!(
        !srv.activate_pointer_constraint(cid, 20).unwrap(),
        "I9: deactivated ONESHOT constraint must not reactivate"
    );
    assert!(srv.take_outgoing(cid).0.is_empty());
}

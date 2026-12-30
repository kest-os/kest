//! Real Linux Unix-domain socket + `SCM_RIGHTS` + `memfd` Wayland client/server round-trip tests.

use std::collections::VecDeque;
use std::os::fd::AsRawFd;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use kest_wayland::ffi::create_memfd;
use kest_wayland::protocol::{
    wl_callback, wl_compositor, wl_display, wl_registry, wl_seat, wl_shm, wl_shm_pool, wl_surface,
    wp_fractional_scale_manager_v1, wp_fractional_scale_v1, xdg_surface, xdg_toplevel, xdg_wm_base,
};
use kest_wayland::{
    ServerEvent, WaylandClientConn, WaylandSocketServer, WireDecoder, WireEncoder, WireHeader,
    peek_frame_len,
};

static SOCK_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_socket_path(tag: &str) -> PathBuf {
    let seq = SOCK_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    std::env::temp_dir().join(format!("kest-wl-{tag}-{pid}-{seq}.sock"))
}

fn recv_available(client: &WaylandClientConn, acc: &mut Vec<u8>) {
    let mut tmp = [0u8; 8192];
    loop {
        match client.recv(&mut tmp) {
            Ok((0, _)) => break,
            Ok((n, _)) => acc.extend_from_slice(&tmp[..n]),
            Err(kest_proto::Error::WouldBlock) => break,
            Err(e) => panic!("client recv error: {e}"),
        }
    }
}

fn drain_frames(buf: &mut Vec<u8>) -> Vec<(WireHeader, Vec<u8>)> {
    let mut out = Vec::new();
    while let Some(len) = peek_frame_len(buf).unwrap() {
        let frame: Vec<u8> = buf.drain(..len).collect();
        let hdr = WireHeader::decode(&frame).unwrap();
        out.push((hdr, frame));
    }
    out
}

#[test]
fn real_unix_socket_shm_scm_rights_toplevel_and_frame_callback() {
    let sock_path = temp_socket_path("roundtrip");
    let mut srv = WaylandSocketServer::bind(&sock_path).unwrap();
    let client = WaylandClientConn::connect(&sock_path).unwrap();
    let mut rx = Vec::new();

    // 1. Client requests registry + display sync.
    let mut enc = WireEncoder::new();
    enc.message(1, wl_display::req::GET_REGISTRY, |w| {
        w.put_new_id(2);
        Ok(())
    })
    .unwrap();
    enc.message(1, wl_display::req::SYNC, |w| {
        w.put_new_id(3);
        Ok(())
    })
    .unwrap();
    let (bytes, _) = enc.take();
    assert_eq!(client.send(&bytes, &[]).unwrap(), bytes.len());

    let evts = srv.poll_once().unwrap();
    let client_id = evts
        .iter()
        .find_map(|e| match e {
            ServerEvent::ClientConnected { client_id } => Some(*client_id),
            _ => None,
        })
        .expect("expected ClientConnected");

    recv_available(&client, &mut rx);
    let frames = drain_frames(&mut rx);
    let mut globals = Vec::new();
    let mut sync_done = false;
    let mut fds = VecDeque::new();
    for (hdr, frame) in &frames {
        if hdr.object_id == 2 && hdr.opcode == wl_registry::evt::GLOBAL {
            let mut dec = WireDecoder::exact(frame, &mut fds).unwrap();
            let name = dec.read_u32().unwrap();
            let iface = dec.read_string().unwrap();
            let ver = dec.read_u32().unwrap();
            globals.push((name, iface, ver));
        } else if hdr.object_id == 3 && hdr.opcode == wl_callback::evt::DONE {
            sync_done = true;
        }
    }
    assert!(sync_done, "expected wl_display.sync callback");

    let lookup = |iface: &str| -> (u32, u32) {
        globals
            .iter()
            .find(|(_, i, _)| i == iface)
            .map(|(n, _, v)| (*n, *v))
            .unwrap_or_else(|| panic!("global {iface} not advertised"))
    };

    // 2. Bind wl_compositor(10), wl_shm(11), xdg_wm_base(12), wl_seat(13), wp_fractional_scale_manager_v1(14).
    let mut enc = WireEncoder::new();
    for (iface, id) in [
        ("wl_compositor", 10u32),
        ("wl_shm", 11),
        ("xdg_wm_base", 12),
        ("wl_seat", 13),
        ("wp_fractional_scale_manager_v1", 14),
    ] {
        let (name, ver) = lookup(iface);
        enc.message(2, wl_registry::req::BIND, |w| {
            w.put_u32(name);
            w.put_string(iface)?;
            w.put_u32(ver);
            w.put_new_id(id);
            Ok(())
        })
        .unwrap();
    }
    // Create wl_surface(20), xdg_surface(21), xdg_toplevel(22), fractional_scale(23), and initial commit.
    enc.message(10, wl_compositor::req::CREATE_SURFACE, |w| {
        w.put_new_id(20);
        Ok(())
    })
    .unwrap();
    enc.message(12, xdg_wm_base::req::GET_XDG_SURFACE, |w| {
        w.put_new_id(21);
        w.put_object(20);
        Ok(())
    })
    .unwrap();
    enc.message(21, xdg_surface::req::GET_TOPLEVEL, |w| {
        w.put_new_id(22);
        Ok(())
    })
    .unwrap();
    enc.message(22, xdg_toplevel::req::SET_TITLE, |w| {
        w.put_string("Kest Wayland Demo")
    })
    .unwrap();
    enc.message(22, xdg_toplevel::req::SET_APP_ID, |w| {
        w.put_string("org.kest.demo")
    })
    .unwrap();
    enc.message(
        14,
        wp_fractional_scale_manager_v1::req::GET_FRACTIONAL_SCALE,
        |w| {
            w.put_new_id(23);
            w.put_object(20);
            Ok(())
        },
    )
    .unwrap();
    enc.message(20, wl_surface::req::COMMIT, |_| Ok(()))
        .unwrap();

    let (bytes, _) = enc.take();
    assert_eq!(client.send(&bytes, &[]).unwrap(), bytes.len());
    let _ = srv.poll_once().unwrap();

    recv_available(&client, &mut rx);
    let frames = drain_frames(&mut rx);
    let mut got_argb = false;
    let mut got_seat_caps = false;
    let mut got_frac_scale = false;
    let mut configure_serial = None;
    for (hdr, frame) in &frames {
        let mut dec = WireDecoder::exact(frame, &mut fds).unwrap();
        match (hdr.object_id, hdr.opcode) {
            (11, wl_shm::evt::FORMAT) => {
                if dec.read_u32().unwrap() == wl_shm::format::ARGB8888 {
                    got_argb = true;
                }
            }
            (13, wl_seat::evt::CAPABILITIES) => {
                let caps = dec.read_u32().unwrap();
                assert_ne!(caps & wl_seat::capability::POINTER, 0);
                assert_ne!(caps & wl_seat::capability::KEYBOARD, 0);
                got_seat_caps = true;
            }
            (23, wp_fractional_scale_v1::evt::PREFERRED_SCALE) => {
                assert_eq!(dec.read_u32().unwrap(), 120);
                got_frac_scale = true;
            }
            (21, xdg_surface::evt::CONFIGURE) => {
                configure_serial = Some(dec.read_u32().unwrap());
            }
            _ => {}
        }
    }
    assert!(got_argb && got_seat_caps && got_frac_scale);
    let serial = configure_serial.expect("expected xdg_surface.configure");

    // 3. Create real memfd with 4x3 ARGB8888 pixel pattern and pass over SCM_RIGHTS!
    let width = 4u32;
    let height = 3u32;
    let stride = width * 4;
    let mut expected_pixels = Vec::with_capacity((stride * height) as usize);
    for y in 0..height {
        for x in 0..width {
            expected_pixels.extend_from_slice(&[
                (x * 40) as u8,
                (y * 70) as u8,
                ((x + y) * 30) as u8,
                0xFF,
            ]);
        }
    }
    let memfd = create_memfd("kest-wl-frame", &expected_pixels).unwrap();

    let mut enc = WireEncoder::new();
    enc.message(11, wl_shm::req::CREATE_POOL, |w| {
        w.put_new_id(30);
        w.put_i32(expected_pixels.len() as i32);
        Ok(())
    })
    .unwrap();
    enc.message(30, wl_shm_pool::req::CREATE_BUFFER, |w| {
        w.put_new_id(31);
        w.put_i32(0);
        w.put_i32(width as i32);
        w.put_i32(height as i32);
        w.put_i32(stride as i32);
        w.put_u32(wl_shm::format::ARGB8888);
        Ok(())
    })
    .unwrap();
    enc.message(21, xdg_surface::req::ACK_CONFIGURE, |w| {
        w.put_u32(serial);
        Ok(())
    })
    .unwrap();
    enc.message(20, wl_surface::req::ATTACH, |w| {
        w.put_object(31);
        w.put_i32(0);
        w.put_i32(0);
        Ok(())
    })
    .unwrap();
    enc.message(20, wl_surface::req::DAMAGE_BUFFER, |w| {
        w.put_i32(0);
        w.put_i32(0);
        w.put_i32(width as i32);
        w.put_i32(height as i32);
        Ok(())
    })
    .unwrap();
    enc.message(20, wl_surface::req::FRAME, |w| {
        w.put_new_id(32);
        Ok(())
    })
    .unwrap();
    enc.message(20, wl_surface::req::COMMIT, |_| Ok(()))
        .unwrap();

    let (bytes, _) = enc.take();
    assert_eq!(
        client.send(&bytes, &[memfd.as_raw_fd()]).unwrap(),
        bytes.len()
    );
    drop(memfd);

    let evts = srv.poll_once().unwrap();
    assert!(evts.iter().any(|e| matches!(
        e,
        ServerEvent::ToplevelMapped {
            toplevel_id: 22,
            title,
            ..
        } if title == "Kest Wayland Demo"
    )));
    assert!(evts.iter().any(|e| matches!(
        e,
        ServerEvent::SurfaceCommitted {
            surface_id: 20,
            buffer_id: Some(31),
            size: Some((4, 3)),
            ..
        }
    )));
    assert!(evts.iter().any(|e| matches!(
        e,
        ServerEvent::FrameCallbacksReady {
            surface_id: 20,
            callback_ids,
            ..
        } if callback_ids == &[32]
    )));

    // Verify exact committed ARGB8888 pixels read back from the kernel mmap!
    let (w, h, pixels) = srv
        .server()
        .read_committed_surface_argb8888(client_id, 20)
        .unwrap();
    assert_eq!((w, h), (4, 3));
    assert_eq!(pixels, expected_pixels);

    // 4. Fire frame callback and verify client receives wl_callback.done(12345).
    assert_eq!(
        srv.server_mut()
            .send_frame_done(client_id, 20, 12_345)
            .unwrap(),
        1
    );
    srv.flush_all().unwrap();
    recv_available(&client, &mut rx);
    let cb_frames = drain_frames(&mut rx);
    let mut cb_time = None;
    for (hdr, frame) in &cb_frames {
        if hdr.object_id == 32 && hdr.opcode == wl_callback::evt::DONE {
            let mut dec = WireDecoder::exact(frame, &mut fds).unwrap();
            cb_time = Some(dec.read_u32().unwrap());
        }
    }
    assert_eq!(cb_time, Some(12_345));
}

#[test]
fn real_unix_socket_sends_protocol_error_on_bad_frame() {
    let sock_path = temp_socket_path("proto-err");
    let mut srv = WaylandSocketServer::bind(&sock_path).unwrap();
    let client = WaylandClientConn::connect(&sock_path).unwrap();

    // Send a request targeting unknown object ID 555.
    let mut enc = WireEncoder::new();
    enc.message(555, 0, |_| Ok(())).unwrap();
    let (bytes, _) = enc.take();
    client.send(&bytes, &[]).unwrap();

    let evts = srv.poll_once().unwrap();
    assert!(evts.iter().any(|e| matches!(
        e,
        ServerEvent::ProtocolError {
            object_id: 555,
            code,
            ..
        } if *code == wl_display::error::INVALID_OBJECT
    )));
    assert!(
        evts.iter()
            .any(|e| matches!(e, ServerEvent::ClientDisconnected { .. }))
    );
    assert_eq!(
        srv.server().client_count(),
        0,
        "I1: fatal protocol error must disconnect client after flushing wl_display.error"
    );

    let mut rx = Vec::new();
    recv_available(&client, &mut rx);
    let frames = drain_frames(&mut rx);
    assert!(
        frames
            .iter()
            .any(|(h, _)| h.object_id == 1 && h.opcode == wl_display::evt::ERROR)
    );
}

#[test]
fn i10_socket_drop_does_not_unlink_replaced_path() {
    let sock_path = temp_socket_path("safe-unlink");
    let moved_path = temp_socket_path("safe-unlink-moved");
    {
        let srv = WaylandSocketServer::bind(&sock_path).unwrap();
        std::fs::rename(&sock_path, &moved_path).unwrap();
        std::fs::write(&sock_path, b"replacement-file").unwrap();
        drop(srv);
    }
    assert_eq!(
        std::fs::read(&sock_path).unwrap(),
        b"replacement-file",
        "Drop must not delete a replaced file at the old socket path"
    );
    let _ = std::fs::remove_file(&sock_path);
    let _ = std::fs::remove_file(&moved_path);
}

#[test]
fn i10_flush_all_returns_err_and_disconnects_dead_peer() {
    let sock_path = temp_socket_path("flush-dead");
    let mut srv = WaylandSocketServer::bind(&sock_path).unwrap();
    let client = WaylandClientConn::connect(&sock_path).unwrap();

    // Register client and bind xdg_wm_base(12).
    let mut enc = WireEncoder::new();
    enc.message(1, wl_display::req::GET_REGISTRY, |w| {
        w.put_new_id(2);
        Ok(())
    })
    .unwrap();
    let (b, _) = enc.take();
    client.send(&b, &[]).unwrap();
    let evts = srv.poll_once().unwrap();
    let cid = evts
        .iter()
        .find_map(|e| match e {
            ServerEvent::ClientConnected { client_id } => Some(*client_id),
            _ => None,
        })
        .unwrap();

    let mut rx = Vec::new();
    recv_available(&client, &mut rx);
    let frames = drain_frames(&mut rx);
    let mut fds = VecDeque::new();
    let (wm_name, wm_ver) = frames
        .iter()
        .find_map(|(h, frame)| {
            if h.object_id == 2 && h.opcode == wl_registry::evt::GLOBAL {
                let mut dec = WireDecoder::exact(frame, &mut fds).unwrap();
                let n = dec.read_u32().unwrap();
                let iface = dec.read_string().unwrap();
                let v = dec.read_u32().unwrap();
                (iface == "xdg_wm_base").then_some((n, v))
            } else {
                None
            }
        })
        .unwrap();

    let mut enc = WireEncoder::new();
    enc.message(2, wl_registry::req::BIND, |w| {
        w.put_u32(wm_name);
        w.put_string("xdg_wm_base")?;
        w.put_u32(wm_ver);
        w.put_new_id(12);
        Ok(())
    })
    .unwrap();
    let (b, _) = enc.take();
    client.send(&b, &[]).unwrap();
    let _ = srv.poll_once().unwrap();
    assert_eq!(srv.server().client_count(), 1);

    // Close peer, queue an outgoing event, and verify flush_all returns Err and disconnects client.
    drop(client);
    srv.server_mut().send_wm_ping(cid, 12).unwrap();
    let res = srv.flush_all();
    assert!(
        res.is_err(),
        "I10: flush_all must propagate error on dead peer instead of returning Ok(())"
    );
    assert_eq!(srv.server().client_count(), 0);
}

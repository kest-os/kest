//! Standalone external Wayland client process for Kest OS.
//!
//! Connects over a real Linux Unix domain socket (`WAYLAND_SOCKET_PATH`),
//! binds `wl_compositor`, `wl_shm`, and `xdg_wm_base`, passes a real kernel
//! `memfd` pixel buffer over `SCM_RIGHTS`, and commits a live teal-green
//! (`#00C896`) `xdg_toplevel` window.

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::env;
use std::os::fd::AsRawFd;
use std::process::ExitCode;
use std::thread;
use std::time::Duration;

use kest_wayland::ffi::create_memfd;
use kest_wayland::protocol::{
    wl_callback, wl_compositor, wl_display, wl_registry, wl_shm, wl_shm_pool, wl_surface,
    xdg_surface, xdg_toplevel, xdg_wm_base,
};
use kest_wayland::{WaylandClientConn, WireDecoder, WireEncoder, WireHeader, peek_frame_len};

const WIDTH: u32 = 160;
const HEIGHT: u32 = 120;
// Vivid teal-green #00C896 in little-endian ARGB8888 ([B, G, R, A]).
const PIXEL_BGRA: [u8; 4] = [0x96, 0xC8, 0x00, 0xFF];

fn recv_some(conn: &WaylandClientConn, acc: &mut Vec<u8>) {
    let mut tmp = [0u8; 8192];
    for _ in 0..80 {
        match conn.recv(&mut tmp) {
            Ok((0, _)) => break,
            Ok((n, _)) => acc.extend_from_slice(&tmp[..n]),
            Err(kest_proto::Error::WouldBlock) => {
                if !acc.is_empty() {
                    break;
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(_) => break,
        }
    }
}

fn drain_frames(buf: &mut Vec<u8>) -> Vec<(WireHeader, Vec<u8>)> {
    let mut out = Vec::new();
    while let Ok(Some(len)) = peek_frame_len(buf) {
        let frame: Vec<u8> = buf.drain(..len).collect();
        if let Ok(hdr) = WireHeader::decode(&frame) {
            out.push((hdr, frame));
        }
    }
    out
}

fn run() -> kest_proto::Result<()> {
    let sock_path =
        env::var("WAYLAND_SOCKET_PATH").unwrap_or_else(|_| String::from("/run/wayland-0"));
    let conn = WaylandClientConn::connect(&sock_path)?;
    let mut rx = Vec::new();
    let mut fds = VecDeque::new();

    // 1. Request registry + sync.
    let mut enc = WireEncoder::new();
    enc.message(1, wl_display::req::GET_REGISTRY, |w| {
        w.put_new_id(2);
        Ok(())
    })?;
    enc.message(1, wl_display::req::SYNC, |w| {
        w.put_new_id(3);
        Ok(())
    })?;
    let (bytes, _) = enc.take();
    let _ = conn.send(&bytes, &[])?;

    let mut globals = Vec::new();
    let mut sync_done = false;
    for _ in 0..40 {
        recv_some(&conn, &mut rx);
        for (hdr, frame) in drain_frames(&mut rx) {
            if hdr.object_id == 2 && hdr.opcode == wl_registry::evt::GLOBAL {
                let mut dec = WireDecoder::exact(&frame, &mut fds)?;
                let name = dec.read_u32()?;
                let iface = dec.read_string()?;
                let ver = dec.read_u32()?;
                globals.push((name, iface, ver));
            } else if hdr.object_id == 3 && hdr.opcode == wl_callback::evt::DONE {
                sync_done = true;
            }
        }
        if sync_done {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }

    let lookup = |iface: &str| -> kest_proto::Result<(u32, u32)> {
        globals
            .iter()
            .find(|(_, i, _)| i == iface)
            .map(|(n, _, v)| (*n, *v))
            .ok_or(kest_proto::Error::NotFound)
    };

    // 2. Bind wl_compositor(10), wl_shm(11), xdg_wm_base(12) and create xdg_toplevel.
    let mut enc = WireEncoder::new();
    for (iface, id) in [
        ("wl_compositor", 10u32),
        ("wl_shm", 11),
        ("xdg_wm_base", 12),
    ] {
        let (name, ver) = lookup(iface)?;
        enc.message(2, wl_registry::req::BIND, |w| {
            w.put_u32(name);
            w.put_string(iface)?;
            w.put_u32(ver);
            w.put_new_id(id);
            Ok(())
        })?;
    }
    enc.message(10, wl_compositor::req::CREATE_SURFACE, |w| {
        w.put_new_id(20);
        Ok(())
    })?;
    enc.message(12, xdg_wm_base::req::GET_XDG_SURFACE, |w| {
        w.put_new_id(21);
        w.put_object(20);
        Ok(())
    })?;
    enc.message(21, xdg_surface::req::GET_TOPLEVEL, |w| {
        w.put_new_id(22);
        Ok(())
    })?;
    enc.message(22, xdg_toplevel::req::SET_TITLE, |w| {
        w.put_string("Kest Wayland App")
    })?;
    enc.message(22, xdg_toplevel::req::SET_APP_ID, |w| {
        w.put_string("org.kest.wl-client")
    })?;
    enc.message(20, wl_surface::req::COMMIT, |_| Ok(()))?;
    let (bytes, _) = enc.take();
    let _ = conn.send(&bytes, &[])?;

    // 3. Wait for xdg_surface.configure serial.
    let mut serial = None;
    for _ in 0..40 {
        recv_some(&conn, &mut rx);
        for (hdr, frame) in drain_frames(&mut rx) {
            if hdr.object_id == 21 && hdr.opcode == xdg_surface::evt::CONFIGURE {
                let mut dec = WireDecoder::exact(&frame, &mut fds)?;
                serial = Some(dec.read_u32()?);
            }
        }
        if serial.is_some() {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    let serial = serial.ok_or(kest_proto::Error::TimedOut)?;

    // 4. Create real memfd with vivid teal-green #00C896 pixels and send over SCM_RIGHTS.
    let stride = WIDTH * 4;
    let mut pixels = Vec::with_capacity((stride * HEIGHT) as usize);
    for _ in 0..(WIDTH * HEIGHT) {
        pixels.extend_from_slice(&PIXEL_BGRA);
    }
    let memfd = create_memfd("kest-wl-app", &pixels)?;

    let mut enc = WireEncoder::new();
    enc.message(11, wl_shm::req::CREATE_POOL, |w| {
        w.put_new_id(30);
        w.put_i32(pixels.len() as i32);
        Ok(())
    })?;
    let (pool_bytes, _) = enc.take();
    let _ = conn.send(&pool_bytes, &[memfd.as_raw_fd()])?;

    let mut enc = WireEncoder::new();
    enc.message(30, wl_shm_pool::req::CREATE_BUFFER, |w| {
        w.put_new_id(31);
        w.put_i32(0);
        w.put_i32(WIDTH as i32);
        w.put_i32(HEIGHT as i32);
        w.put_i32(stride as i32);
        w.put_u32(wl_shm::format::ARGB8888);
        Ok(())
    })?;
    enc.message(21, xdg_surface::req::ACK_CONFIGURE, |w| {
        w.put_u32(serial);
        Ok(())
    })?;
    enc.message(20, wl_surface::req::ATTACH, |w| {
        w.put_object(31);
        w.put_i32(0);
        w.put_i32(0);
        Ok(())
    })?;
    enc.message(20, wl_surface::req::DAMAGE_BUFFER, |w| {
        w.put_i32(0);
        w.put_i32(0);
        w.put_i32(WIDTH as i32);
        w.put_i32(HEIGHT as i32);
        Ok(())
    })?;
    enc.message(20, wl_surface::req::COMMIT, |_| Ok(()))?;
    let (commit_bytes, _) = enc.take();
    let _ = conn.send(&commit_bytes, &[])?;

    // Keep connection alive briefly so compositor snapshots & composites our buffer.
    thread::sleep(Duration::from_millis(600));
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("kest-wl-client error: {err:?}");
            ExitCode::from(1)
        }
    }
}

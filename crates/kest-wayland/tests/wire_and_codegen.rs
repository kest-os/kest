//! Wire codec, spec codegen, and audited SHM pool validation tests.

use std::collections::VecDeque;
use std::io::Read;
use std::os::fd::AsRawFd;

use kest_proto::Error;
use kest_wayland::ffi::{create_memfd, create_memfd_sized, create_xkb_keymap_memfd, truncate_fd};
use kest_wayland::protocol::{
    ArgType, GLOBAL_INTERFACES, INTERFACES, PROTOCOLS, find_event, find_global, find_interface,
    find_protocol, find_request, wl_compositor, wl_data_device, wl_display, wl_pointer,
    wl_registry, wl_seat, wl_shm, wl_surface, wl_touch, wp_fractional_scale_v1, xdg_surface,
    xdg_toplevel, zwp_linux_buffer_params_v1, zwp_linux_dmabuf_v1, zwp_pointer_constraints_v1,
    zwp_text_input_v3, zxdg_toplevel_decoration_v1,
};
use kest_wayland::{
    MAX_ENCODER_BYTES, MAX_ENCODER_FDS, MAX_SHM_POOL_BYTES, MAX_WIRE_MSG_BYTES, Rect, Region,
    ShmBufferSpec, ShmFormat, ShmPool, SimShmPool, WIRE_HEADER_LEN, WireDecoder, WireEncoder,
    WireFd, WireHeader, WlFixed, XdgSurfaceState, peek_frame_len,
};

#[test]
fn codegen_covers_all_ten_desktop_protocols() {
    assert_eq!(PROTOCOLS.len(), 7);
    for proto in [
        "wayland",
        "xdg_shell",
        "linux_dmabuf_v1",
        "fractional_scale_v1",
        "xdg_decoration_unstable_v1",
        "pointer_constraints_unstable_v1",
        "text_input_unstable_v3",
    ] {
        assert!(find_protocol(proto).is_some(), "missing protocol {proto}");
    }

    // All 10 desktop protocols named in ARCHITECTURE.md must be present and advertised.
    for global in [
        "wl_compositor",
        "wl_shm",
        "zwp_linux_dmabuf_v1",
        "xdg_wm_base",
        "wl_seat",
        "wl_data_device_manager",
        "wp_fractional_scale_manager_v1",
        "zxdg_decoration_manager_v1",
        "zwp_pointer_constraints_v1",
        "zwp_text_input_manager_v3",
    ] {
        assert!(
            find_interface(global).is_some(),
            "missing interface {global}"
        );
        assert!(
            GLOBAL_INTERFACES.iter().any(|g| g.interface == global),
            "missing advertised global {global}"
        );
    }

    assert!(INTERFACES.len() >= 30);
    assert!(find_global(1).is_some());
    assert!(find_global(999).is_none());

    // Spot-check generated opcodes and argument specs against the Wayland specification.
    assert_eq!(wl_display::req::SYNC, 0);
    assert_eq!(wl_display::req::GET_REGISTRY, 1);
    assert_eq!(wl_display::evt::ERROR, 0);
    assert_eq!(wl_display::evt::DELETE_ID, 1);
    assert_eq!(wl_registry::req::BIND, 0);
    assert_eq!(wl_compositor::req::CREATE_SURFACE, 0);
    assert_eq!(wl_shm::req::CREATE_POOL, 0);
    assert_eq!(wl_surface::req::ATTACH, 1);
    assert_eq!(wl_surface::req::COMMIT, 6);
    assert_eq!(wl_surface::req::DAMAGE_BUFFER, 9);
    assert_eq!(wl_seat::req::GET_POINTER, 0);
    assert_eq!(wl_seat::req::GET_KEYBOARD, 1);
    assert_eq!(wl_data_device::req::SET_SELECTION, 1);
    assert_eq!(xdg_surface::req::ACK_CONFIGURE, 4);
    assert_eq!(xdg_toplevel::req::SET_TITLE, 2);
    assert_eq!(xdg_toplevel::evt::CONFIGURE, 0);
    assert_eq!(zwp_linux_buffer_params_v1::req::ADD, 1);
    assert_eq!(wp_fractional_scale_v1::evt::PREFERRED_SCALE, 0);
    assert_eq!(zxdg_toplevel_decoration_v1::req::SET_MODE, 1);
    assert_eq!(zwp_pointer_constraints_v1::req::LOCK_POINTER, 1);
    assert_eq!(zwp_text_input_v3::req::COMMIT, 7);

    let create_pool = find_request("wl_shm", wl_shm::req::CREATE_POOL).unwrap();
    assert_eq!(create_pool.name, "create_pool");
    assert_eq!(create_pool.since, 1);
    assert_eq!(create_pool.fd_count, 1);
    assert_eq!(create_pool.args.len(), 3);
    assert_eq!(create_pool.args[0].arg_type, ArgType::NewId);
    assert_eq!(create_pool.args[1].arg_type, ArgType::Fd);
    assert_eq!(create_pool.args[2].arg_type, ArgType::Int);

    // Verify I3/I4/M2 metadata: `since`, `wl_pointer` events 6..=10, `wl_touch`, dmabuf v3.
    let offset_req = find_request("wl_surface", wl_surface::req::OFFSET).unwrap();
    assert_eq!(offset_req.since, 5);
    assert_eq!(wl_pointer::evt::AXIS_SOURCE, 6);
    assert_eq!(wl_pointer::evt::AXIS_STOP, 7);
    assert_eq!(wl_pointer::evt::AXIS_DISCRETE, 8);
    assert_eq!(wl_pointer::evt::AXIS_VALUE120, 9);
    assert_eq!(wl_pointer::evt::AXIS_RELATIVE_DIRECTION, 10);
    assert!(find_interface(wl_touch::NAME).is_some());
    assert_eq!(zwp_linux_dmabuf_v1::VERSION, 3);
    assert_eq!(
        GLOBAL_INTERFACES
            .iter()
            .find(|g| g.interface == zwp_linux_dmabuf_v1::NAME)
            .unwrap()
            .version,
        3
    );

    let err_evt = find_event("wl_display", wl_display::evt::ERROR).unwrap();
    assert_eq!(err_evt.name, "error");
    assert_eq!(err_evt.args[2].arg_type, ArgType::String);
}

#[test]
fn wl_fixed_roundtrip_and_bounds() {
    assert_eq!(WlFixed::from_i32(0).to_i32_trunc(), 0);
    assert_eq!(WlFixed::from_i32(42).to_i32_trunc(), 42);
    assert_eq!(WlFixed::from_i32(-17).to_i32_trunc(), -17);
    assert_eq!(WlFixed::from_f64(12.5).raw(), 12 * 256 + 128);
    assert!((WlFixed::from_f64(-3.25).to_f64() - (-3.25)).abs() < 1e-6);
    assert_eq!(WlFixed::from_i32(i32::MAX).raw(), i32::MAX);
    assert_eq!(WlFixed::from_i32(i32::MIN).raw(), i32::MIN);
}

#[test]
fn wire_roundtrip_all_types_and_padding() {
    for slen in 0..=9 {
        for alen in 0..=9 {
            let s: String = (0..slen).map(|i| (b'a' + (i as u8 % 26)) as char).collect();
            let arr: Vec<u8> = (0..alen).map(|i| (i as u8).wrapping_mul(17)).collect();
            let u32s = vec![10u32, 20, 30];

            let mut enc = WireEncoder::new();
            enc.message(42, 7, |w| {
                w.put_i32(-123456);
                w.put_u32(0xDEAD_BEEF);
                w.put_fixed(WlFixed::from_f64(99.75));
                w.put_string(&s)?;
                w.put_opt_string(None)?;
                w.put_opt_string(Some(&s))?;
                w.put_array(&arr)?;
                w.put_u32_array(&u32s)?;
                w.put_fd(WireFd::Sim(77))
            })
            .unwrap();

            let (bytes, fds) = enc.take();
            assert!(bytes.len().is_multiple_of(4));
            assert_eq!(peek_frame_len(&bytes).unwrap(), Some(bytes.len()));
            assert_eq!(peek_frame_len(&bytes[..bytes.len() - 1]).unwrap(), None);

            let mut fd_q: VecDeque<WireFd> = fds.into_iter().collect();
            let mut dec = WireDecoder::exact(&bytes, &mut fd_q).unwrap();
            assert_eq!(dec.header().object_id, 42);
            assert_eq!(dec.header().opcode, 7);
            assert_eq!(dec.read_i32().unwrap(), -123456);
            assert_eq!(dec.read_u32().unwrap(), 0xDEAD_BEEF);
            assert_eq!(dec.read_fixed().unwrap(), WlFixed::from_f64(99.75));
            assert_eq!(dec.read_string().unwrap(), s);
            assert_eq!(dec.read_opt_string().unwrap(), None);
            assert_eq!(dec.read_opt_string().unwrap(), Some(s));
            assert_eq!(dec.read_array().unwrap(), arr);
            assert_eq!(dec.read_u32_array().unwrap(), u32s);
            assert!(matches!(dec.read_fd().unwrap(), WireFd::Sim(77)));
            dec.finish().unwrap();
        }
    }
}

#[test]
fn wire_rejects_malformed_frames_and_invalid_strings() {
    let mut empty_fds = VecDeque::new();

    // Too short header.
    assert_eq!(WireHeader::decode(&[0u8; 4]), Err(Error::CorruptFrame));

    // Size < 8.
    let mut bad_small = [0u8; 8];
    bad_small[4..8].copy_from_slice(&(4u32 << 16).to_le_bytes());
    assert_eq!(WireHeader::decode(&bad_small), Err(Error::CorruptFrame));

    // Non-4-byte-aligned size (10).
    let mut bad_align = [0u8; 12];
    bad_align[4..8].copy_from_slice(&(10u32 << 16).to_le_bytes());
    assert_eq!(WireHeader::decode(&bad_align), Err(Error::CorruptFrame));
    assert_eq!(peek_frame_len(&bad_align), Err(Error::CorruptFrame));

    // Oversized size (65535 > MAX_WIRE_MSG_BYTES).
    let mut bad_big = [0u8; 8];
    bad_big[4..8].copy_from_slice(&(0xFFFFu32 << 16).to_le_bytes());
    assert_eq!(WireHeader::decode(&bad_big), Err(Error::CorruptFrame));
    assert_eq!(
        WireHeader {
            object_id: 1,
            opcode: 0,
            size: (MAX_WIRE_MSG_BYTES + 4) as u16
        }
        .encode(),
        Err(Error::InvalidInput)
    );

    // Truncated body.
    let mut trunc = [0u8; 12];
    trunc[4..8].copy_from_slice(&(16u32 << 16).to_le_bytes());
    assert!(WireDecoder::new(&trunc, &mut empty_fds).is_err());

    // Trailing bytes rejected by `exact` and `finish`.
    let mut enc = WireEncoder::new();
    enc.message(1, 0, |w| {
        w.put_u32(9);
        Ok(())
    })
    .unwrap();
    let (mut bytes, _) = enc.take();
    bytes.extend_from_slice(&[0u8; 4]);
    assert!(WireDecoder::exact(&bytes, &mut empty_fds).is_err());

    let mut enc2 = WireEncoder::new();
    enc2.message(1, 0, |w| {
        w.put_u32(1);
        w.put_u32(2);
        Ok(())
    })
    .unwrap();
    let (b2, _) = enc2.take();
    let mut dec = WireDecoder::exact(&b2, &mut empty_fds).unwrap();
    assert_eq!(dec.read_u32().unwrap(), 1);
    assert_eq!(dec.finish(), Err(Error::CorruptFrame));

    // Missing NUL terminator in string.
    let mut no_nul = vec![0u8; WIRE_HEADER_LEN + 8];
    no_nul[0..4].copy_from_slice(&1u32.to_le_bytes());
    no_nul[4..8].copy_from_slice(&(16u32 << 16).to_le_bytes());
    no_nul[8..12].copy_from_slice(&3u32.to_le_bytes());
    no_nul[12..16].copy_from_slice(b"abc!");
    let mut dec = WireDecoder::exact(&no_nul, &mut empty_fds).unwrap();
    assert_eq!(dec.read_string(), Err(Error::CorruptFrame));

    // Invalid UTF-8 bytes in string.
    let mut bad_utf8 = vec![0u8; WIRE_HEADER_LEN + 8];
    bad_utf8[0..4].copy_from_slice(&1u32.to_le_bytes());
    bad_utf8[4..8].copy_from_slice(&(16u32 << 16).to_le_bytes());
    bad_utf8[8..12].copy_from_slice(&3u32.to_le_bytes());
    bad_utf8[12..16].copy_from_slice(&[0xFF, 0xFE, 0x00, 0x00]);
    let mut dec = WireDecoder::exact(&bad_utf8, &mut empty_fds).unwrap();
    assert_eq!(dec.read_string(), Err(Error::CorruptFrame));

    // Interior NUL byte in string.
    let mut inner_nul = vec![0u8; WIRE_HEADER_LEN + 8];
    inner_nul[0..4].copy_from_slice(&1u32.to_le_bytes());
    inner_nul[4..8].copy_from_slice(&(16u32 << 16).to_le_bytes());
    inner_nul[8..12].copy_from_slice(&4u32.to_le_bytes());
    inner_nul[12..16].copy_from_slice(&[b'a', 0, b'b', 0]);
    let mut dec = WireDecoder::exact(&inner_nul, &mut empty_fds).unwrap();
    assert_eq!(dec.read_string(), Err(Error::CorruptFrame));

    // Missing fd.
    let mut fd_msg = vec![0u8; WIRE_HEADER_LEN];
    fd_msg[4..8].copy_from_slice(&(8u32 << 16).to_le_bytes());
    let mut dec = WireDecoder::exact(&fd_msg, &mut empty_fds).unwrap();
    assert!(dec.read_fd().is_err());
}

#[test]
fn shm_pool_rejects_undersized_backing_and_stride_overflows() {
    // Real memfd: undersized backing file MUST be rejected before mmap (prevents SIGBUS).
    let tiny_fd = create_memfd_sized("kest-tiny", 32).unwrap();
    assert_eq!(
        ShmPool::from_fd(tiny_fd, 64).unwrap_err(),
        Error::InvalidInput
    );

    // Zero size and oversized pool rejected.
    let fd_zero = create_memfd_sized("kest-zero", 64).unwrap();
    assert_eq!(
        ShmPool::from_fd(fd_zero, 0).unwrap_err(),
        Error::InvalidInput
    );
    let fd_huge = create_memfd_sized("kest-huge", 64).unwrap();
    assert_eq!(
        ShmPool::from_fd(fd_huge, MAX_SHM_POOL_BYTES + 1).unwrap_err(),
        Error::InvalidInput
    );

    // Valid memfd with 2x2 padded rows (stride = 12, offset = 4) and resize verification.
    let mut backing = vec![0u8; 64];
    // Row 0 at offset 4: px(0,0) = [1,2,3,4], px(1,0) = [5,6,7,8]
    backing[4..12].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    // Row 1 at offset 4 + 12 = 16: px(0,1) = [9,10,11,12], px(1,1) = [13,14,15,16]
    backing[16..24].copy_from_slice(&[9, 10, 11, 12, 13, 14, 15, 16]);

    let fd = create_memfd("kest-valid", &backing).unwrap();
    let mut pool = ShmPool::from_fd(fd, 32).unwrap();
    assert_eq!(pool.len(), 32);

    // Grow within backing size succeeds; shrink fails; grow past backing fails without breaking pool.
    pool.resize(64).unwrap();
    assert_eq!(pool.len(), 64);
    assert_eq!(pool.resize(32), Err(Error::InvalidInput));
    assert_eq!(pool.resize(128), Err(Error::InvalidInput));
    assert_eq!(pool.len(), 64);

    let argb_spec = ShmBufferSpec {
        offset: 4,
        width: 2,
        height: 2,
        stride: 12,
        format: ShmFormat::Argb8888,
    };
    let px = pool.read_buffer_argb8888(&argb_spec).unwrap();
    assert_eq!(
        px,
        vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]
    );

    let xrgb_spec = ShmBufferSpec {
        format: ShmFormat::Xrgb8888,
        ..argb_spec
    };
    let xpx = pool.read_buffer_argb8888(&xrgb_spec).unwrap();
    assert_eq!(
        xpx,
        vec![
            1, 2, 3, 0xFF, 5, 6, 7, 0xFF, 9, 10, 11, 0xFF, 13, 14, 15, 0xFF
        ]
    );

    // Overflow and out-of-bounds specs rejected on both ShmPool and SimShmPool.
    let bad_specs = [
        ShmBufferSpec {
            offset: 0,
            width: 0,
            height: 2,
            stride: 8,
            format: ShmFormat::Argb8888,
        },
        ShmBufferSpec {
            offset: 0,
            width: 4,
            height: 2,
            stride: 12, // < 4 * 4
            format: ShmFormat::Argb8888,
        },
        ShmBufferSpec {
            offset: u32::MAX,
            width: 2,
            height: 2,
            stride: 8,
            format: ShmFormat::Argb8888,
        },
        ShmBufferSpec {
            offset: 0,
            width: 2,
            height: 2,
            stride: u32::MAX,
            format: ShmFormat::Argb8888,
        },
        ShmBufferSpec {
            offset: 60,
            width: 2,
            height: 2,
            stride: 8,
            format: ShmFormat::Argb8888,
        },
    ];
    let sim = SimShmPool::map_declared(backing, 64).unwrap();
    for spec in bad_specs {
        assert_eq!(pool.read_buffer_argb8888(&spec), Err(Error::InvalidInput));
        assert_eq!(sim.read_buffer_argb8888(&spec), Err(Error::InvalidInput));
    }
    assert_eq!(sim.read_buffer_argb8888(&argb_spec).unwrap(), px);
}

#[test]
fn c1_shm_pool_concurrent_truncation_returns_error_no_sigbus() {
    let fd = create_memfd("kest-trunc", &[0xAB; 64]).unwrap();
    let pool = ShmPool::from_fd(fd, 64).unwrap();
    let spec = ShmBufferSpec {
        offset: 0,
        width: 4,
        height: 4,
        stride: 16,
        format: ShmFormat::Argb8888,
    };
    assert_eq!(pool.read_buffer_argb8888(&spec).unwrap().len(), 64);

    // Simulate concurrent client truncation after pool creation: pread64 must return Err(Io), never SIGBUS!
    truncate_fd(pool.as_raw_fd(), 4).unwrap();
    assert_eq!(pool.read_buffer_argb8888(&spec), Err(Error::Io));
}

#[test]
fn i2_wire_encoder_batches_per_message_fds_for_10_messages() {
    let mut enc = WireEncoder::new();
    for i in 0..10u32 {
        enc.message(10, 0, |w| {
            w.put_u32(i);
            w.put_fd(WireFd::Sim(i))
        })
        .unwrap();
    }
    let msgs = enc.take_messages();
    assert_eq!(msgs.len(), 10);
    for m in &msgs {
        assert_eq!(m.fds.len(), 1);
    }

    // A single message exceeding MAX_WIRE_FDS (8) is still rejected atomically.
    let mut enc2 = WireEncoder::new();
    assert_eq!(
        enc2.message(10, 0, |w| {
            for i in 0..9u32 {
                w.put_fd(WireFd::Sim(i))?;
            }
            Ok(())
        }),
        Err(Error::InvalidInput)
    );
    assert!(enc2.is_empty());
}

#[test]
fn i8_region_subtract_exact_2d_splits() {
    let mut r = Region::default();
    r.add(Rect::new(0, 0, 10, 10));
    r.subtract(Rect::new(0, 0, 5, 10));
    assert_eq!(r.rects, vec![Rect::new(5, 0, 5, 10)]);

    // Center punch splits into 4 exact non-overlapping strips with total area 100 - 36 = 64.
    let mut r2 = Region::default();
    r2.add(Rect::new(0, 0, 10, 10));
    r2.subtract(Rect::new(2, 2, 6, 6));
    assert_eq!(r2.rects.len(), 4);
    let area: i32 = r2.rects.iter().map(|b| b.width * b.height).sum();
    assert_eq!(area, 64);
}

#[test]
fn m3_xdg_surface_preserves_unacked_initial_configure_serial() {
    let mut xs = XdgSurfaceState::new(11, 10);
    for s in 1..=75u32 {
        xs.push_configure_serial(s);
    }
    assert!(
        xs.ack_configure(1),
        "initial configure serial must not be evicted"
    );
    assert!(!xs.needs_configure);
}

#[test]
fn i8_region_subtract_33_disjoint_rects_produces_exact_66_fragments() {
    let mut r = Region::default();
    for i in 0..33i32 {
        r.add(Rect::new(i * 20, 0, 10, 30));
    }
    r.subtract(Rect::new(0, 10, 1000, 10));
    assert_eq!(r.rects.len(), 66);
    let area: i32 = r.rects.iter().map(|b| b.width * b.height).sum();
    assert_eq!(area, 33 * 10 * 20);
    for b in &r.rects {
        let y2 = b.y + b.height;
        assert!(
            y2 <= 10 || b.y >= 20,
            "fragment {b:?} must not intersect removed strip y=10..20"
        );
    }
}

#[test]
fn i2_wire_encoder_enforces_aggregate_byte_and_fd_bounds() {
    // Aggregate FD cap (MAX_ENCODER_FDS = 256).
    let mut enc = WireEncoder::new();
    for i in 0..(MAX_ENCODER_FDS as u32) {
        enc.message(1, 0, |w| w.put_fd(WireFd::Sim(i))).unwrap();
    }
    assert_eq!(enc.fd_count(), MAX_ENCODER_FDS);
    assert_eq!(
        enc.message(1, 0, |w| w.put_fd(WireFd::Sim(999))),
        Err(Error::Unavailable)
    );

    // Aggregate byte cap (MAX_ENCODER_BYTES = 2 MiB).
    let mut enc_b = WireEncoder::new();
    let payload = vec![0x5Au8; 16_000];
    let mut queued = 0usize;
    loop {
        match enc_b.message(1, 0, |w| w.put_array(&payload)) {
            Ok(()) => queued += 1,
            Err(Error::Unavailable) => break,
            Err(e) => panic!("unexpected error: {e:?}"),
        }
    }
    assert!(queued > 0 && enc_b.byte_len() <= MAX_ENCODER_BYTES);
}

#[test]
fn i9_xkb_keymap_memfd_contains_us_layout_and_kc38() {
    let (fd, size) = create_xkb_keymap_memfd().unwrap();
    let mut file = std::fs::File::from(fd);
    let mut raw = Vec::new();
    file.read_to_end(&mut raw).unwrap();
    assert_eq!(raw.len(), size as usize);
    assert_eq!(raw.last(), Some(&0), "XKB keymap must be NUL-terminated");
    let text = core::str::from_utf8(&raw[..raw.len() - 1]).unwrap();
    assert!(text.contains("name[group1]=\"English (US)\""));
    assert!(text.contains("<AC01>=38"));
    assert!(text.contains("key <AC01>{[a,A]}"));
}

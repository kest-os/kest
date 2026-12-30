//! Linux `x86_64` DRM/KMS ioctl & struct ABI verification, fake-KMS scanout/flip/GEM tests,
//! EGL config selection, and GPU backend probe safety tests.

use core::mem::{align_of, size_of};
use std::cell::RefCell;
use std::rc::Rc;

use kest_gfx::drm::{
    DRM_EVENT_FLIP_COMPLETE, DRM_EVENT_VBLANK, DRM_IOCTL_GEM_CLOSE, DRM_IOCTL_MODE_ADDFB2,
    DRM_IOCTL_MODE_CREATE_DUMB, DRM_IOCTL_MODE_DESTROY_DUMB, DRM_IOCTL_MODE_DIRTYFB,
    DRM_IOCTL_MODE_GETCONNECTOR, DRM_IOCTL_MODE_GETCRTC, DRM_IOCTL_MODE_GETENCODER,
    DRM_IOCTL_MODE_GETRESOURCES, DRM_IOCTL_MODE_MAP_DUMB, DRM_IOCTL_MODE_PAGE_FLIP,
    DRM_IOCTL_MODE_RMFB, DRM_IOCTL_MODE_SETCRTC, DRM_IOCTL_PRIME_FD_TO_HANDLE,
    DRM_MODE_PAGE_FLIP_EVENT, DrmClipRect, DrmEvent, DrmEventVblank, DrmGemClose, DrmModeCardRes,
    DrmModeCreateDumb, DrmModeCrtc, DrmModeCrtcPageFlip, DrmModeDestroyDumb, DrmModeFbCmd2,
    DrmModeFbDirtyCmd, DrmModeGetConnector, DrmModeGetEncoder, DrmModeMapDumb, DrmModeModeInfo,
    DrmOps, DrmOutput, DrmPrimeHandle, EBUSY, ENOSYS, FBIOGET_FSCREENINFO, FBIOGET_VSCREENINFO,
    GemHandle, MAX_DIRTYFB_CLIPS, build_dirty_clips, select_crtc_from_mask,
};
use kest_gfx::ffi::{
    GLYPH_ATLAS_FRAGMENT_SHADER, GbmGlesBackend, ROUNDED_RECT_FRAGMENT_SHADER,
    SHADOW_FRAGMENT_SHADER, TEXTURE_QUAD_FRAGMENT_SHADER, select_egl_config_for_visual,
    shader_sources_valid,
};
use kest_gfx::vulkan::VulkanBackend;
use kest_gfx::{
    Color, DRM_FORMAT_ARGB8888, DRM_FORMAT_MOD_LINEAR, DRM_FORMAT_XRGB8888, DmabufDesc, DrawList,
    Framebuffer, Rect, TextureStore, probe_gpu_capabilities, render_damaged,
};
use kest_proto::{Error, Result};

#[test]
fn drm_x86_64_ioctl_request_numbers_match_linux_uapi() {
    assert_eq!(DRM_IOCTL_GEM_CLOSE, 0x4008_6409);
    assert_eq!(DRM_IOCTL_MODE_GETRESOURCES, 0xc040_64a0);
    assert_eq!(DRM_IOCTL_MODE_GETCRTC, 0xc068_64a1);
    assert_eq!(DRM_IOCTL_MODE_SETCRTC, 0xc068_64a2);
    assert_eq!(DRM_IOCTL_MODE_GETENCODER, 0xc014_64a6);
    assert_eq!(DRM_IOCTL_MODE_GETCONNECTOR, 0xc050_64a7);
    assert_eq!(DRM_IOCTL_MODE_RMFB, 0xc004_64af);
    assert_eq!(DRM_IOCTL_MODE_PAGE_FLIP, 0xc018_64b0);
    assert_eq!(DRM_IOCTL_MODE_DIRTYFB, 0xc018_64b1);
    assert_eq!(DRM_IOCTL_MODE_CREATE_DUMB, 0xc020_64b2);
    assert_eq!(DRM_IOCTL_MODE_MAP_DUMB, 0xc010_64b3);
    assert_eq!(DRM_IOCTL_MODE_DESTROY_DUMB, 0xc004_64b4);
    assert_eq!(DRM_IOCTL_MODE_ADDFB2, 0xc068_64b8);
    assert_eq!(DRM_IOCTL_PRIME_FD_TO_HANDLE, 0xc00c_642e);

    assert_eq!(DRM_EVENT_VBLANK, 0x1);
    assert_eq!(DRM_EVENT_FLIP_COMPLETE, 0x2);
    assert_eq!(FBIOGET_VSCREENINFO, 0x4600);
    assert_eq!(FBIOGET_FSCREENINFO, 0x4602);
}

#[test]
fn drm_x86_64_struct_sizes_and_alignments_match_linux_uapi() {
    assert_eq!(
        (size_of::<DrmGemClose>(), align_of::<DrmGemClose>()),
        (8, 4)
    );
    assert_eq!((size_of::<DrmEvent>(), align_of::<DrmEvent>()), (8, 4));
    assert_eq!(
        (size_of::<DrmEventVblank>(), align_of::<DrmEventVblank>()),
        (32, 8)
    );
    assert_eq!(
        (size_of::<DrmModeCardRes>(), align_of::<DrmModeCardRes>()),
        (64, 8)
    );
    assert_eq!(
        (
            size_of::<DrmModeGetConnector>(),
            align_of::<DrmModeGetConnector>()
        ),
        (80, 8)
    );
    assert_eq!(
        (size_of::<DrmModeModeInfo>(), align_of::<DrmModeModeInfo>()),
        (68, 4)
    );
    assert_eq!(
        (
            size_of::<DrmModeGetEncoder>(),
            align_of::<DrmModeGetEncoder>()
        ),
        (20, 4)
    );
    assert_eq!(
        (size_of::<DrmModeCrtc>(), align_of::<DrmModeCrtc>()),
        (104, 8)
    );
    assert_eq!(
        (
            size_of::<DrmModeCreateDumb>(),
            align_of::<DrmModeCreateDumb>()
        ),
        (32, 8)
    );
    assert_eq!(
        (size_of::<DrmModeMapDumb>(), align_of::<DrmModeMapDumb>()),
        (16, 8)
    );
    assert_eq!(
        (
            size_of::<DrmModeDestroyDumb>(),
            align_of::<DrmModeDestroyDumb>()
        ),
        (4, 4)
    );
    assert_eq!(
        (size_of::<DrmModeFbCmd2>(), align_of::<DrmModeFbCmd2>()),
        (104, 8)
    );
    assert_eq!(
        (
            size_of::<DrmModeCrtcPageFlip>(),
            align_of::<DrmModeCrtcPageFlip>()
        ),
        (24, 8)
    );
    assert_eq!(
        (
            size_of::<DrmModeFbDirtyCmd>(),
            align_of::<DrmModeFbDirtyCmd>()
        ),
        (24, 8)
    );
    assert_eq!(
        (size_of::<DrmClipRect>(), align_of::<DrmClipRect>()),
        (8, 2)
    );
    assert_eq!(
        (size_of::<DrmPrimeHandle>(), align_of::<DrmPrimeHandle>()),
        (12, 4)
    );
}

#[test]
fn dmabuf_fourcc_and_descriptor_validation() {
    assert_eq!(DRM_FORMAT_XRGB8888, 0x3432_5258);
    assert_eq!(DRM_FORMAT_ARGB8888, 0x3432_5241);

    let valid = DmabufDesc {
        fd: 3,
        width: 1920,
        height: 1080,
        stride: 1920 * 4,
        offset: 0,
        fourcc: DRM_FORMAT_XRGB8888,
        modifier: DRM_FORMAT_MOD_LINEAR,
    };
    assert_eq!(valid.validate(), Ok(()));

    let bad_fd = DmabufDesc { fd: -1, ..valid };
    assert_eq!(bad_fd.validate(), Err(Error::InvalidInput));

    let bad_stride = DmabufDesc {
        stride: 100,
        ..valid
    };
    assert_eq!(bad_stride.validate(), Err(Error::InvalidInput));

    let bad_fourcc = DmabufDesc { fourcc: 0, ..valid };
    assert_eq!(bad_fourcc.validate(), Err(Error::InvalidInput));
}

#[derive(Default)]
struct FakeKmsState {
    pitch: u32,
    buffers: [Vec<u8>; 2],
    active_fb: u32,
    set_crtc_calls: usize,
    page_flip_calls: usize,
    wait_flip_calls: usize,
    flip_flags: Vec<u32>,
    inject_ebusy_once: bool,
    fail_write_once: bool,
    writes_to_active_fb: usize,
    dirty_errno: Option<i32>,
    dirty_calls: usize,
    closed_handles: Vec<u32>,
    teardown_called: bool,
}

struct FakeKmsOps {
    state: Rc<RefCell<FakeKmsState>>,
}

impl FakeKmsOps {
    fn new(width: u32, height: u32) -> (Self, Rc<RefCell<FakeKmsState>>) {
        let pitch = width * 4;
        let len = (pitch * height) as usize;
        let st = Rc::new(RefCell::new(FakeKmsState {
            pitch,
            // Initialize both scanout buffers with distinct poison bytes so any uncopied pixel fails!
            buffers: [vec![0xAA; len], vec![0x55; len]],
            ..Default::default()
        }));
        (
            Self {
                state: Rc::clone(&st),
            },
            st,
        )
    }
}

impl DrmOps for FakeKmsOps {
    fn raw_fd(&self) -> i32 {
        99
    }

    fn buffer_fb_id(&self, idx: usize) -> u32 {
        100 + idx as u32
    }

    fn buffer_pitch(&self, _idx: usize) -> u32 {
        self.state.borrow().pitch
    }

    fn write_buffer(&mut self, idx: usize, dst_offset: usize, data: &[u8]) -> Result<()> {
        let mut st = self.state.borrow_mut();
        if st.active_fb == 100 + idx as u32 {
            st.writes_to_active_fb += 1;
        }
        if st.fail_write_once {
            st.fail_write_once = false;
            return Err(Error::Io);
        }
        st.buffers[idx][dst_offset..dst_offset + data.len()].copy_from_slice(data);
        Ok(())
    }

    fn set_crtc(
        &mut self,
        _crtc_id: u32,
        _connector_id: u32,
        fb_id: u32,
        _mode: &DrmModeModeInfo,
    ) -> Result<()> {
        let mut st = self.state.borrow_mut();
        st.set_crtc_calls += 1;
        st.active_fb = fb_id;
        Ok(())
    }

    fn page_flip(
        &mut self,
        _crtc_id: u32,
        fb_id: u32,
        flags: u32,
        _user_data: u64,
    ) -> core::result::Result<(), i32> {
        let mut st = self.state.borrow_mut();
        if st.inject_ebusy_once {
            st.inject_ebusy_once = false;
            return Err(EBUSY);
        }
        st.page_flip_calls += 1;
        st.flip_flags.push(flags);
        st.active_fb = fb_id;
        Ok(())
    }

    fn wait_flip_complete(&mut self, _timeout_ms: i32) -> Result<bool> {
        self.state.borrow_mut().wait_flip_calls += 1;
        Ok(true)
    }

    fn dirty_fb(&mut self, _fb_id: u32, _clips: &[DrmClipRect]) -> core::result::Result<(), i32> {
        let mut st = self.state.borrow_mut();
        st.dirty_calls += 1;
        if let Some(err) = st.dirty_errno {
            return Err(err);
        }
        Ok(())
    }

    fn prime_fd_to_handle(&mut self, dmabuf_fd: i32) -> Result<u32> {
        Ok((dmabuf_fd as u32) + 40)
    }

    fn gem_close(&mut self, handle: u32) -> Result<()> {
        self.state.borrow_mut().closed_handles.push(handle);
        Ok(())
    }

    fn teardown(&mut self, _restore_crtc: Option<(u32, DrmModeCrtc)>) {
        self.state.borrow_mut().teardown_called = true;
    }
}

#[test]
fn fake_kms_per_buffer_damage_and_flip_sync() {
    let (w, h) = (64u32, 64u32);
    let (ops, st) = FakeKmsOps::new(w, h);
    let mode = DrmModeModeInfo {
        hdisplay: w as u16,
        vdisplay: h as u16,
        vrefresh: 60,
        ..Default::default()
    };
    let mut out = DrmOutput::from_ops(ops, 1, 2, mode);

    let mut fb = Framebuffer::new(w, h).unwrap();
    let textures = TextureStore::new();

    // 5 consecutive frames (0..=4) mutating distinct quadrants with partial damage only.
    let rects = [
        Rect::new(0, 0, 64, 64),   // Frame 0: initial full background
        Rect::new(4, 4, 20, 20),   // Frame 1: top-left red box
        Rect::new(36, 4, 20, 20),  // Frame 2: top-right green box
        Rect::new(4, 36, 20, 20),  // Frame 3: bottom-left blue box (+ EBUSY test!)
        Rect::new(36, 36, 20, 20), // Frame 4: bottom-right amber box
    ];
    let colors = [
        Color::rgb(20, 24, 32),
        Color::rgb(220, 40, 40),
        Color::rgb(40, 210, 60),
        Color::rgb(40, 80, 230),
        Color::rgb(240, 190, 30),
    ];

    let mut list = DrawList::new();
    for frame in 0..5usize {
        if frame == 0 {
            list.clear(colors[0]).unwrap();
        } else {
            list.fill_rect(rects[frame], colors[frame]).unwrap();
        }
        if frame == 3 {
            // Inject transient EBUSY on frame 3: must wait_flip_complete + retry, NOT SETCRTC!
            st.borrow_mut().inject_ebusy_once = true;
        }
        let dmg = [rects[frame]];
        render_damaged(&mut fb, &list, &textures, &dmg).unwrap();
        out.present(&fb, &dmg).unwrap();

        let state = st.borrow();
        let active_idx = (state.active_fb - 100) as usize;
        assert_eq!(
            state.buffers[active_idx],
            fb.as_bytes(),
            "frame {frame}: scanout buffer diverged from reference framebuffer"
        );
    }

    let state = st.borrow();
    assert_eq!(
        state.set_crtc_calls, 1,
        "only frame 0 should use SETCRTC; transient EBUSY must retry PAGE_FLIP"
    );
    assert_eq!(state.page_flip_calls, 4);
    assert!(
        state
            .flip_flags
            .iter()
            .all(|&f| f == DRM_MODE_PAGE_FLIP_EVENT)
    );
    // Frames 2, 3, 4 each waited before back-buffer write + 1 extra wait on EBUSY retry = 4 waits.
    assert_eq!(state.wait_flip_calls, 4);
    drop(state);

    // Minor #1 & B1: DIRTYFB ignores ENOSYS, propagates real EIO (5), and still advances
    // front_idx before DIRTYFB so the subsequent frame never writes into the live scanout buffer.
    st.borrow_mut().dirty_errno = Some(ENOSYS);
    out.present(&fb, &[Rect::new(0, 0, 8, 8)]).unwrap();
    st.borrow_mut().dirty_errno = Some(5); // EIO
    let r_eio = Rect::new(10, 10, 8, 8);
    list.fill_rect(r_eio, Color::rgb(180, 50, 220)).unwrap();
    render_damaged(&mut fb, &list, &textures, &[r_eio]).unwrap();
    assert_eq!(out.present(&fb, &[r_eio]), Err(Error::Io));

    // Next present after DIRTYFB EIO must target the OTHER buffer (0 writes to live scanout).
    st.borrow_mut().dirty_errno = None;
    let r_after_eio = Rect::new(22, 10, 8, 8);
    list.fill_rect(r_after_eio, Color::rgb(60, 220, 190))
        .unwrap();
    render_damaged(&mut fb, &list, &textures, &[r_after_eio]).unwrap();
    out.present(&fb, &[r_after_eio]).unwrap();
    {
        let state = st.borrow();
        let active_idx = (state.active_fb - 100) as usize;
        assert_eq!(
            state.writes_to_active_fb, 0,
            "present() must never write into the buffer currently scanning out"
        );
        assert_eq!(state.buffers[active_idx], fb.as_bytes());
    }

    // B2: A failed write_buffer leaves pending_damage/init intact so resubmitting keeps 0 wrong px.
    let r_fail = Rect::new(12, 48, 8, 8);
    list.fill_rect(r_fail, Color::rgb(255, 110, 40)).unwrap();
    render_damaged(&mut fb, &list, &textures, &[r_fail]).unwrap();
    st.borrow_mut().fail_write_once = true;
    assert_eq!(out.present(&fb, &[r_fail]), Err(Error::Io));
    // Resubmit the failed frame and verify the active buffer immediately (catches early clear!).
    out.present(&fb, &[r_fail]).unwrap();
    {
        let state = st.borrow();
        let active_idx = (state.active_fb - 100) as usize;
        assert_eq!(state.writes_to_active_fb, 0);
        assert_eq!(state.buffers[active_idx], fb.as_bytes());
    }
    let r_follow = Rect::new(48, 12, 8, 8);
    list.fill_rect(r_follow, Color::rgb(120, 255, 90)).unwrap();
    render_damaged(&mut fb, &list, &textures, &[r_follow]).unwrap();
    out.present(&fb, &[r_follow]).unwrap();
    {
        let state = st.borrow();
        let active_idx = (state.active_fb - 100) as usize;
        assert_eq!(state.writes_to_active_fb, 0);
        assert_eq!(state.buffers[active_idx], fb.as_bytes());
    }

    // Minor #1: >256 clips collapse cleanly into 1 bounding clip.
    let many: Vec<Rect> = (0..300)
        .map(|i| Rect::new((i % 20) * 2, (i / 20) * 2, 2, 2))
        .collect();
    let collapsed = build_dirty_clips(&many, Rect::new(0, 0, 64, 64));
    assert_eq!(collapsed.len(), 1);
    assert!(collapsed.len() <= MAX_DIRTYFB_CLIPS);
}

#[test]
fn fake_kms_gem_handle_refcount_and_drop_cleanup() {
    let (ops, st) = FakeKmsOps::new(32, 32);
    let mode = DrmModeModeInfo {
        hdisplay: 32,
        vdisplay: 32,
        vrefresh: 60,
        ..Default::default()
    };
    let mut out = DrmOutput::from_ops(ops, 1, 2, mode);

    let desc_a = DmabufDesc {
        fd: 2,
        width: 32,
        height: 32,
        stride: 128,
        offset: 0,
        fourcc: DRM_FORMAT_XRGB8888,
        modifier: DRM_FORMAT_MOD_LINEAR,
    };
    let desc_b = DmabufDesc { fd: 7, ..desc_a };

    let h1 = out.import_dmabuf(&desc_a).unwrap();
    let h2 = out.import_dmabuf(&desc_a).unwrap();
    assert_eq!(h1, GemHandle(42));
    assert_eq!(h2, GemHandle(42));

    // First close decrements refcount 2 -> 1 without closing kernel GEM handle.
    out.close_dmabuf(h1).unwrap();
    assert!(st.borrow().closed_handles.is_empty());

    // Second close hits refcount 0 and closes handle once.
    out.close_dmabuf(h2).unwrap();
    assert_eq!(st.borrow().closed_handles, vec![42]);

    // Double close rejected.
    assert_eq!(out.close_dmabuf(h2), Err(Error::NotFound));

    // Remaining imported handle is closed automatically on Drop.
    let h_drop = out.import_dmabuf(&desc_b).unwrap();
    assert_eq!(h_drop, GemHandle(47));
    drop(out);
    assert_eq!(st.borrow().closed_handles, vec![42, 47]);
    assert!(st.borrow().teardown_called);
}

#[test]
fn egl_config_selection_and_crtc_mask_helpers() {
    // I2: Skip Mesa 10-bit XR30 (0x30335258) and AR24, select exact XR24 (0x34325258).
    let configs = [101usize, 102, 103];
    let visuals = |cfg: usize| match cfg {
        101 => Some(0x3033_5258), // XR30
        102 => Some(DRM_FORMAT_ARGB8888),
        103 => Some(DRM_FORMAT_XRGB8888),
        _ => None,
    };
    assert_eq!(
        select_egl_config_for_visual(&configs, DRM_FORMAT_XRGB8888, visuals),
        Some(103)
    );
    assert_eq!(
        select_egl_config_for_visual(&[101usize, 102], DRM_FORMAT_XRGB8888, visuals),
        None
    );

    // Minor #3: Skip already-used CRTC 10 and pick unused compatible CRTC 20 via bitmask 0b11.
    assert_eq!(
        select_crtc_from_mask(0, 0b11, &[10, 20, 30], &[10]),
        Some(20)
    );
    // Bitmask 0b100 selects only index 2 (CRTC 30).
    assert_eq!(
        select_crtc_from_mask(0, 0b100, &[10, 20, 30], &[]),
        Some(30)
    );
    // Bitmask 0 matches nothing; all compatible CRTCs busy returns None (never steals).
    assert_eq!(select_crtc_from_mask(0, 0, &[10, 20], &[]), None);
    assert_eq!(select_crtc_from_mask(0, 0b11, &[10, 20], &[10, 20]), None);
}

#[test]
fn gpu_probes_strict_and_premultiplied_shaders() {
    assert!(shader_sources_valid());
    // All 4 fragment shaders output premultiplied alpha for GL_ONE / GL_ONE_MINUS_SRC_ALPHA.
    assert!(ROUNDED_RECT_FRAGMENT_SHADER.contains("u_fill_color.rgb * fa"));
    assert!(SHADOW_FRAGMENT_SHADER.contains("u_color.rgb * a"));
    assert!(TEXTURE_QUAD_FRAGMENT_SHADER.contains("texel * factor"));
    assert!(GLYPH_ATLAS_FRAGMENT_SHADER.contains("u_color.rgb * a"));

    // Minor #12: strictly allow Ok(caps) or Err(Error::Unavailable) — never arbitrary errors.
    match GbmGlesBackend::probe() {
        Ok(caps) => {
            assert!(caps.has_gbm && caps.has_egl && caps.has_glesv2 && caps.shader_sources_valid);
        }
        Err(Error::Unavailable) => {}
        Err(other) => panic!("unexpected GbmGlesBackend::probe error: {other:?}"),
    }

    match VulkanBackend::probe() {
        Ok(vk) => {
            let _ = vk.supports_dmabuf();
        }
        Err(Error::Unavailable) => {}
        Err(other) => panic!("unexpected VulkanBackend::probe error: {other:?}"),
    }

    let _report = probe_gpu_capabilities();
}

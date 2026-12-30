//! Direct Linux `x86_64` DRM/KMS modesetting, double-buffered dumb scanout with per-buffer
//! damage tracking & flip-event synchronization, refcounted GEM handles, and `/dev/fb0` fallback.
//!
//! Allowlisted `unsafe` module in `tools/kest/budgets.toml`. Uses raw `x86_64` Linux syscalls
//! (`openat`, `ioctl`, `mmap`, `munmap`, `poll`, `read`, `close`) with zero `libc`/`rustix`/`nix`.

use core::arch::asm;
use core::mem::size_of;
use core::ptr;
use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs::OpenOptions;
use std::io::{Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;

use kest_pal::{DisplayMode, DisplayOutput};
use kest_proto::{Error, Result};

use crate::damage::DamageTracker;
use crate::raster::Framebuffer;
use crate::types::{DRM_FORMAT_XRGB8888, DmabufDesc, Rect};

// Raw Linux x86_64 syscall numbers.
const SYS_READ: usize = 0;
const SYS_CLOSE: usize = 3;
const SYS_POLL: usize = 7;
const SYS_MMAP: usize = 9;
const SYS_MUNMAP: usize = 11;
const SYS_IOCTL: usize = 16;
const SYS_OPENAT: usize = 257;

const AT_FDCWD: usize = (-100isize) as usize;
const O_RDWR: usize = 2;
const O_CLOEXEC: usize = 0o200_0000;
const PROT_READ: usize = 1;
const PROT_WRITE: usize = 2;
const MAP_SHARED: usize = 1;
const POLLIN: i16 = 0x0001;

pub const EINTR: i32 = 4;
pub const EAGAIN: i32 = 11;
pub const EBUSY: i32 = 16;
pub const EINVAL: i32 = 22;
pub const ENOSYS: i32 = 38;
pub const EOPNOTSUPP: i32 = 95;

/// Upper bound on a single DRM dumb scanout buffer allocation (256 MiB).
pub const MAX_DUMB_BUFFER_BYTES: usize = 256 * 1024 * 1024;
/// Maximum number of clips passed to `DRM_IOCTL_MODE_DIRTYFB` before collapsing to 1 bounding clip.
pub const MAX_DIRTYFB_CLIPS: usize = 256;
/// Default timeout in milliseconds when waiting for a pending `DRM_EVENT_FLIP_COMPLETE`.
const FLIP_WAIT_TIMEOUT_MS: i32 = 1_000;

/// Encode a Linux `_IOW('d', nr, size)` ioctl request number.
pub const fn drm_iow(nr: u32, size: usize) -> u64 {
    let dir: u64 = 1; // _IOC_WRITE
    let ty: u64 = b'd' as u64;
    (dir << 30) | ((size as u64) << 16) | (ty << 8) | (nr as u64)
}

/// Encode a Linux `_IOWR('d', nr, size)` ioctl request number.
pub const fn drm_iowr(nr: u32, size: usize) -> u64 {
    let dir: u64 = 3; // _IOC_READ | _IOC_WRITE
    let ty: u64 = b'd' as u64;
    (dir << 30) | ((size as u64) << 16) | (ty << 8) | (nr as u64)
}

/// DRM connector connection state (`DRM_MODE_CONNECTED`).
pub const DRM_MODE_CONNECTED: u32 = 1;
/// DRM mode flag indicating monitor's preferred native mode.
pub const DRM_MODE_TYPE_PREFERRED: u32 = 1 << 3;
/// DRM page-flip flag requesting a vblank flip-completion event.
pub const DRM_MODE_PAGE_FLIP_EVENT: u32 = 0x1;
/// DRM `ADDFB2` flag enabling format modifiers.
pub const DRM_MODE_FB_MODIFIERS: u32 = 1 << 1;
/// DRM event type for vblank.
pub const DRM_EVENT_VBLANK: u32 = 0x1;
/// DRM event type for page-flip completion.
pub const DRM_EVENT_FLIP_COMPLETE: u32 = 0x2;
/// Length of mode name buffer (`DRM_DISPLAY_MODE_LEN`).
pub const DRM_DISPLAY_MODE_LEN: usize = 32;

/// Linux `FBIOGET_VSCREENINFO` ioctl request number.
pub const FBIOGET_VSCREENINFO: u64 = 0x4600;
/// Linux `FBIOGET_FSCREENINFO` ioctl request number.
pub const FBIOGET_FSCREENINFO: u64 = 0x4602;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct DrmGemClose {
    pub handle: u32,
    pub pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct DrmEvent {
    pub r#type: u32,
    pub length: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct DrmEventVblank {
    pub base: DrmEvent,
    pub user_data: u64,
    pub tv_sec: u32,
    pub tv_usec: u32,
    pub sequence: u32,
    pub crtc_id: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct DrmModeCardRes {
    pub fb_id_ptr: u64,
    pub crtc_id_ptr: u64,
    pub connector_id_ptr: u64,
    pub encoder_id_ptr: u64,
    pub count_fbs: u32,
    pub count_crtcs: u32,
    pub count_connectors: u32,
    pub count_encoders: u32,
    pub min_width: u32,
    pub max_width: u32,
    pub min_height: u32,
    pub max_height: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct DrmModeModeInfo {
    pub clock: u32,
    pub hdisplay: u16,
    pub hsync_start: u16,
    pub hsync_end: u16,
    pub htotal: u16,
    pub hskew: u16,
    pub vdisplay: u16,
    pub vsync_start: u16,
    pub vsync_end: u16,
    pub vtotal: u16,
    pub vscan: u16,
    pub vrefresh: u32,
    pub flags: u32,
    pub r#type: u32,
    pub name: [u8; DRM_DISPLAY_MODE_LEN],
}

impl Default for DrmModeModeInfo {
    fn default() -> Self {
        Self {
            clock: 0,
            hdisplay: 0,
            hsync_start: 0,
            hsync_end: 0,
            htotal: 0,
            hskew: 0,
            vdisplay: 0,
            vsync_start: 0,
            vsync_end: 0,
            vtotal: 0,
            vscan: 0,
            vrefresh: 0,
            flags: 0,
            r#type: 0,
            name: [0u8; DRM_DISPLAY_MODE_LEN],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct DrmModeGetConnector {
    pub encoders_ptr: u64,
    pub modes_ptr: u64,
    pub props_ptr: u64,
    pub prop_values_ptr: u64,
    pub count_modes: u32,
    pub count_props: u32,
    pub count_encoders: u32,
    pub encoder_id: u32,
    pub connector_id: u32,
    pub connector_type: u32,
    pub connector_type_id: u32,
    pub connection: u32,
    pub mm_width: u32,
    pub mm_height: u32,
    pub subpixel: u32,
    pub pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct DrmModeGetEncoder {
    pub encoder_id: u32,
    pub encoder_type: u32,
    pub crtc_id: u32,
    pub possible_crtcs: u32,
    pub possible_clones: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct DrmModeCrtc {
    pub set_connectors_ptr: u64,
    pub count_connectors: u32,
    pub crtc_id: u32,
    pub fb_id: u32,
    pub x: u32,
    pub y: u32,
    pub gamma_size: u32,
    pub mode_valid: u32,
    pub mode: DrmModeModeInfo,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct DrmModeCreateDumb {
    pub height: u32,
    pub width: u32,
    pub bpp: u32,
    pub flags: u32,
    pub handle: u32,
    pub pitch: u32,
    pub size: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct DrmModeMapDumb {
    pub handle: u32,
    pub pad: u32,
    pub offset: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct DrmModeDestroyDumb {
    pub handle: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct DrmModeFbCmd2 {
    pub fb_id: u32,
    pub width: u32,
    pub height: u32,
    pub pixel_format: u32,
    pub flags: u32,
    pub handles: [u32; 4],
    pub pitches: [u32; 4],
    pub offsets: [u32; 4],
    pub modifier: [u64; 4],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct DrmModeCrtcPageFlip {
    pub crtc_id: u32,
    pub fb_id: u32,
    pub flags: u32,
    pub reserved: u32,
    pub user_data: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct DrmClipRect {
    pub x1: u16,
    pub y1: u16,
    pub x2: u16,
    pub y2: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct DrmModeFbDirtyCmd {
    pub fb_id: u32,
    pub flags: u32,
    pub color: u32,
    pub num_clips: u32,
    pub clips_ptr: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct DrmPrimeHandle {
    pub handle: u32,
    pub flags: u32,
    pub fd: i32,
}

// Verified Linux x86_64 DRM ioctl request numbers.
pub const DRM_IOCTL_GEM_CLOSE: u64 = drm_iow(0x09, size_of::<DrmGemClose>());
pub const DRM_IOCTL_PRIME_FD_TO_HANDLE: u64 = drm_iowr(0x2E, size_of::<DrmPrimeHandle>());
pub const DRM_IOCTL_MODE_GETRESOURCES: u64 = drm_iowr(0xA0, size_of::<DrmModeCardRes>());
pub const DRM_IOCTL_MODE_GETCRTC: u64 = drm_iowr(0xA1, size_of::<DrmModeCrtc>());
pub const DRM_IOCTL_MODE_SETCRTC: u64 = drm_iowr(0xA2, size_of::<DrmModeCrtc>());
pub const DRM_IOCTL_MODE_GETENCODER: u64 = drm_iowr(0xA6, size_of::<DrmModeGetEncoder>());
pub const DRM_IOCTL_MODE_GETCONNECTOR: u64 = drm_iowr(0xA7, size_of::<DrmModeGetConnector>());
pub const DRM_IOCTL_MODE_RMFB: u64 = drm_iowr(0xAF, size_of::<u32>());
pub const DRM_IOCTL_MODE_PAGE_FLIP: u64 = drm_iowr(0xB0, size_of::<DrmModeCrtcPageFlip>());
pub const DRM_IOCTL_MODE_DIRTYFB: u64 = drm_iowr(0xB1, size_of::<DrmModeFbDirtyCmd>());
pub const DRM_IOCTL_MODE_CREATE_DUMB: u64 = drm_iowr(0xB2, size_of::<DrmModeCreateDumb>());
pub const DRM_IOCTL_MODE_MAP_DUMB: u64 = drm_iowr(0xB3, size_of::<DrmModeMapDumb>());
pub const DRM_IOCTL_MODE_DESTROY_DUMB: u64 = drm_iowr(0xB4, size_of::<DrmModeDestroyDumb>());
pub const DRM_IOCTL_MODE_ADDFB2: u64 = drm_iowr(0xB8, size_of::<DrmModeFbCmd2>());

const _: () = {
    assert!(size_of::<DrmGemClose>() == 8);
    assert!(size_of::<DrmEvent>() == 8);
    assert!(size_of::<DrmEventVblank>() == 32);
    assert!(size_of::<PollFd>() == 8);
    assert!(size_of::<DrmModeCardRes>() == 64);
    assert!(size_of::<DrmModeGetConnector>() == 80);
    assert!(size_of::<DrmModeModeInfo>() == 68);
    assert!(size_of::<DrmModeGetEncoder>() == 20);
    assert!(size_of::<DrmModeCrtc>() == 104);
    assert!(size_of::<DrmModeCreateDumb>() == 32);
    assert!(size_of::<DrmModeMapDumb>() == 16);
    assert!(size_of::<DrmModeDestroyDumb>() == 4);
    assert!(size_of::<DrmModeFbCmd2>() == 104);
    assert!(size_of::<DrmModeCrtcPageFlip>() == 24);
    assert!(size_of::<DrmModeFbDirtyCmd>() == 24);
    assert!(size_of::<DrmClipRect>() == 8);
    assert!(size_of::<DrmPrimeHandle>() == 12);
};

// SAFETY: Caller supplies a valid Linux x86_64 syscall number and ABI-conforming arguments.
unsafe fn raw_syscall6(
    nr: usize,
    a1: usize,
    a2: usize,
    a3: usize,
    a4: usize,
    a5: usize,
    a6: usize,
) -> isize {
    let ret: isize;
    // SAFETY: Linux x86_64 syscall ABI (`rax`=nr/ret, `rdi..r9`=args, clobbers `rcx`/`r11`).
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") nr => ret,
            in("rdi") a1,
            in("rsi") a2,
            in("rdx") a3,
            in("r10") a4,
            in("r8") a5,
            in("r9") a6,
            out("rcx") _,
            out("r11") _,
            options(nostack),
        );
    }
    ret
}

fn decode_sys(ret: isize) -> core::result::Result<usize, i32> {
    if (-4095..=-1).contains(&ret) {
        Err((-ret) as i32)
    } else {
        Ok(ret as usize)
    }
}

fn map_errno(errno: i32) -> Error {
    match errno {
        2 => Error::NotFound,
        1 | 13 => Error::PermissionDenied,
        EAGAIN | EBUSY => Error::WouldBlock,
        EINVAL | 9 | 6 => Error::InvalidInput,
        ENOSYS | EOPNOTSUPP | 19 => Error::Unavailable,
        _ => Error::Io,
    }
}

fn sys_open_rw(path: &str) -> Result<i32> {
    let cpath = CString::new(path).map_err(|_| Error::InvalidInput)?;
    loop {
        // SAFETY: `cpath` is a valid NUL-terminated string pointer for `openat(2)`.
        let ret = unsafe {
            raw_syscall6(
                SYS_OPENAT,
                AT_FDCWD,
                cpath.as_ptr() as usize,
                O_RDWR | O_CLOEXEC,
                0,
                0,
                0,
            )
        };
        match decode_sys(ret) {
            Err(EINTR) => continue,
            Err(e) => return Err(map_errno(e)),
            Ok(fd) => return Ok(fd as i32),
        }
    }
}

fn sys_close(fd: i32) {
    if fd >= 0 {
        // SAFETY: `close(2)` safely closes an owned file descriptor.
        let _ = unsafe { raw_syscall6(SYS_CLOSE, fd as usize, 0, 0, 0, 0, 0) };
    }
}

// SAFETY: `T` must match the exact kernel UAPI struct layout expected by ioctl request `req`.
unsafe fn sys_ioctl_raw<T>(fd: i32, req: u64, arg: &mut T) -> core::result::Result<(), i32> {
    loop {
        // SAFETY: Caller guarantees `arg` has the exact kernel ABI layout for `req`.
        let ret = unsafe {
            raw_syscall6(
                SYS_IOCTL,
                fd as usize,
                req as usize,
                (arg as *mut T) as usize,
                0,
                0,
                0,
            )
        };
        match decode_sys(ret) {
            Err(EINTR) => continue,
            Err(e) => return Err(e),
            Ok(_) => return Ok(()),
        }
    }
}

// SAFETY: `T` must match the exact kernel UAPI struct layout expected by ioctl request `req`.
unsafe fn sys_ioctl<T>(fd: i32, req: u64, arg: &mut T) -> Result<()> {
    // SAFETY: Caller upholds the `sys_ioctl_raw` UAPI struct invariant for `req`.
    unsafe { sys_ioctl_raw(fd, req, arg) }.map_err(map_errno)
}

fn sys_poll_in(fd: i32, timeout_ms: i32) -> Result<bool> {
    let mut pfd = PollFd {
        fd,
        events: POLLIN,
        revents: 0,
    };
    loop {
        // SAFETY: `pfd` is a valid initialized `struct pollfd` array of length 1.
        let ret = unsafe {
            raw_syscall6(
                SYS_POLL,
                (&mut pfd as *mut PollFd) as usize,
                1,
                timeout_ms as isize as usize,
                0,
                0,
                0,
            )
        };
        match decode_sys(ret) {
            Err(EINTR) => continue,
            Err(e) => return Err(map_errno(e)),
            Ok(0) => return Ok(false),
            Ok(_) => return Ok((pfd.revents & POLLIN) != 0),
        }
    }
}

fn sys_read(fd: i32, buf: &mut [u8]) -> Result<usize> {
    loop {
        // SAFETY: `buf` is a valid writable byte slice of length `buf.len()`.
        let ret = unsafe {
            raw_syscall6(
                SYS_READ,
                fd as usize,
                buf.as_mut_ptr() as usize,
                buf.len(),
                0,
                0,
                0,
            )
        };
        match decode_sys(ret) {
            Err(EINTR) => continue,
            Err(e) => return Err(map_errno(e)),
            Ok(n) => return Ok(n),
        }
    }
}

fn sys_mmap(fd: i32, len: usize, offset: u64) -> Result<*mut u8> {
    if len == 0 {
        return Err(Error::InvalidInput);
    }
    // SAFETY: Valid `mmap(2)` syscall with `MAP_SHARED` over a DRM dumb buffer fd.
    let ret = unsafe {
        raw_syscall6(
            SYS_MMAP,
            0,
            len,
            PROT_READ | PROT_WRITE,
            MAP_SHARED,
            fd as usize,
            offset as usize,
        )
    };
    let addr = decode_sys(ret).map_err(map_errno)?;
    if addr == 0 {
        return Err(Error::Io);
    }
    Ok(addr as *mut u8)
}

fn sys_munmap(ptr: *mut u8, len: usize) {
    if !ptr.is_null() && len > 0 {
        // SAFETY: `ptr` and `len` were obtained from a matching `sys_mmap` call.
        let _ = unsafe { raw_syscall6(SYS_MUNMAP, ptr as usize, len, 0, 0, 0, 0) };
    }
}

/// Owned, refcounted GEM buffer handle returned by [`DrmOutput::import_dmabuf`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GemHandle(pub u32);

/// Narrow kernel-facing DRM/KMS scanout seam (real Linux ioctls vs Tier 1 `FakeKmsOps`).
pub trait DrmOps {
    fn raw_fd(&self) -> i32;
    fn buffer_fb_id(&self, idx: usize) -> u32;
    fn buffer_pitch(&self, idx: usize) -> u32;
    fn write_buffer(&mut self, idx: usize, dst_offset: usize, data: &[u8]) -> Result<()>;
    fn set_crtc(
        &mut self,
        crtc_id: u32,
        connector_id: u32,
        fb_id: u32,
        mode: &DrmModeModeInfo,
    ) -> Result<()>;
    fn page_flip(
        &mut self,
        crtc_id: u32,
        fb_id: u32,
        flags: u32,
        user_data: u64,
    ) -> core::result::Result<(), i32>;
    fn wait_flip_complete(&mut self, timeout_ms: i32) -> Result<bool>;
    fn dirty_fb(&mut self, fb_id: u32, clips: &[DrmClipRect]) -> core::result::Result<(), i32>;
    fn prime_fd_to_handle(&mut self, dmabuf_fd: i32) -> Result<u32>;
    fn gem_close(&mut self, handle: u32) -> Result<()>;
    fn teardown(&mut self, restore_crtc: Option<(u32, DrmModeCrtc)>);
}

/// Owned DRM dumb scanout buffer (`handle`, `fb_id`, `mmap`ped virtual slice).
struct DumbBuffer {
    handle: u32,
    fb_id: u32,
    pitch: u32,
    size: usize,
    map_ptr: *mut u8,
}

impl DumbBuffer {
    fn create(fd: i32, width: u32, height: u32) -> Result<Self> {
        let min_pitch = width.checked_mul(4).ok_or(Error::InvalidInput)?;
        let mut create = DrmModeCreateDumb {
            height,
            width,
            bpp: 32,
            ..Default::default()
        };
        // SAFETY: `DrmModeCreateDumb` matches `DRM_IOCTL_MODE_CREATE_DUMB` UAPI.
        unsafe { sys_ioctl(fd, DRM_IOCTL_MODE_CREATE_DUMB, &mut create)? };
        let handle = create.handle;
        let pitch = create.pitch;
        let size_ok = usize::try_from(create.size).ok().filter(|&sz| {
            let min_size = (pitch as usize).checked_mul(height as usize);
            pitch >= min_pitch && min_size.is_some_and(|m| sz >= m) && sz <= MAX_DUMB_BUFFER_BYTES
        });
        let Some(size) = size_ok else {
            let mut destroy = DrmModeDestroyDumb { handle };
            // SAFETY: `DrmModeDestroyDumb` matches `DRM_IOCTL_MODE_DESTROY_DUMB` UAPI.
            let _ = unsafe { sys_ioctl(fd, DRM_IOCTL_MODE_DESTROY_DUMB, &mut destroy) };
            return Err(Error::InvalidInput);
        };

        let mut fb_cmd = DrmModeFbCmd2 {
            width,
            height,
            pixel_format: DRM_FORMAT_XRGB8888,
            handles: [handle, 0, 0, 0],
            pitches: [pitch, 0, 0, 0],
            ..Default::default()
        };
        // SAFETY: `DrmModeFbCmd2` matches `DRM_IOCTL_MODE_ADDFB2` UAPI.
        if let Err(err) = unsafe { sys_ioctl(fd, DRM_IOCTL_MODE_ADDFB2, &mut fb_cmd) } {
            let mut destroy = DrmModeDestroyDumb { handle };
            // SAFETY: `DrmModeDestroyDumb` matches `DRM_IOCTL_MODE_DESTROY_DUMB` UAPI.
            let _ = unsafe { sys_ioctl(fd, DRM_IOCTL_MODE_DESTROY_DUMB, &mut destroy) };
            return Err(err);
        }
        let fb_id = fb_cmd.fb_id;

        let mut map_req = DrmModeMapDumb {
            handle,
            ..Default::default()
        };
        // SAFETY: `DrmModeMapDumb` matches `DRM_IOCTL_MODE_MAP_DUMB` UAPI.
        if let Err(err) = unsafe { sys_ioctl(fd, DRM_IOCTL_MODE_MAP_DUMB, &mut map_req) } {
            let mut rm = fb_id;
            // SAFETY: `u32` fb_id matches `DRM_IOCTL_MODE_RMFB` UAPI.
            let _ = unsafe { sys_ioctl(fd, DRM_IOCTL_MODE_RMFB, &mut rm) };
            let mut destroy = DrmModeDestroyDumb { handle };
            // SAFETY: `DrmModeDestroyDumb` matches `DRM_IOCTL_MODE_DESTROY_DUMB` UAPI.
            let _ = unsafe { sys_ioctl(fd, DRM_IOCTL_MODE_DESTROY_DUMB, &mut destroy) };
            return Err(err);
        }

        let map_ptr = match sys_mmap(fd, size, map_req.offset) {
            Ok(p) => p,
            Err(err) => {
                let mut rm = fb_id;
                // SAFETY: `u32` fb_id matches `DRM_IOCTL_MODE_RMFB` UAPI.
                let _ = unsafe { sys_ioctl(fd, DRM_IOCTL_MODE_RMFB, &mut rm) };
                let mut destroy = DrmModeDestroyDumb { handle };
                // SAFETY: `DrmModeDestroyDumb` matches `DRM_IOCTL_MODE_DESTROY_DUMB` UAPI.
                let _ = unsafe { sys_ioctl(fd, DRM_IOCTL_MODE_DESTROY_DUMB, &mut destroy) };
                return Err(err);
            }
        };

        Ok(Self {
            handle,
            fb_id,
            pitch,
            size,
            map_ptr,
        })
    }

    fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: `map_ptr` is a valid non-null read/write mapping of `self.size` bytes.
        unsafe { core::slice::from_raw_parts_mut(self.map_ptr, self.size) }
    }

    fn destroy(&mut self, fd: i32) {
        if !self.map_ptr.is_null() {
            sys_munmap(self.map_ptr, self.size);
            self.map_ptr = ptr::null_mut();
        }
        if self.fb_id != 0 {
            let mut rm = self.fb_id;
            // SAFETY: `u32` fb_id matches `DRM_IOCTL_MODE_RMFB` UAPI.
            let _ = unsafe { sys_ioctl(fd, DRM_IOCTL_MODE_RMFB, &mut rm) };
            self.fb_id = 0;
        }
        if self.handle != 0 {
            let mut d = DrmModeDestroyDumb {
                handle: self.handle,
            };
            // SAFETY: `DrmModeDestroyDumb` matches `DRM_IOCTL_MODE_DESTROY_DUMB` UAPI.
            let _ = unsafe { sys_ioctl(fd, DRM_IOCTL_MODE_DESTROY_DUMB, &mut d) };
            self.handle = 0;
        }
    }
}

/// Real Linux DRM/KMS implementation of [`DrmOps`].
pub struct RealDrmOps {
    fd: i32,
    buffers: [DumbBuffer; 2],
}

impl DrmOps for RealDrmOps {
    fn raw_fd(&self) -> i32 {
        self.fd
    }

    fn buffer_fb_id(&self, idx: usize) -> u32 {
        self.buffers[idx].fb_id
    }

    fn buffer_pitch(&self, idx: usize) -> u32 {
        self.buffers[idx].pitch
    }

    fn write_buffer(&mut self, idx: usize, dst_offset: usize, data: &[u8]) -> Result<()> {
        let dst = self.buffers[idx].as_mut_slice();
        let end = dst_offset
            .checked_add(data.len())
            .ok_or(Error::InvalidInput)?;
        if end > dst.len() {
            return Err(Error::InvalidInput);
        }
        dst[dst_offset..end].copy_from_slice(data);
        Ok(())
    }

    fn set_crtc(
        &mut self,
        crtc_id: u32,
        connector_id: u32,
        fb_id: u32,
        mode: &DrmModeModeInfo,
    ) -> Result<()> {
        let mut crtc = DrmModeCrtc {
            set_connectors_ptr: (&connector_id as *const u32) as u64,
            count_connectors: 1,
            crtc_id,
            fb_id,
            x: 0,
            y: 0,
            gamma_size: 0,
            mode_valid: 1,
            mode: *mode,
        };
        // SAFETY: `DrmModeCrtc` matches `DRM_IOCTL_MODE_SETCRTC` UAPI and `connector_id` outlives call.
        unsafe { sys_ioctl(self.fd, DRM_IOCTL_MODE_SETCRTC, &mut crtc) }
    }

    fn page_flip(
        &mut self,
        crtc_id: u32,
        fb_id: u32,
        flags: u32,
        user_data: u64,
    ) -> core::result::Result<(), i32> {
        let mut flip = DrmModeCrtcPageFlip {
            crtc_id,
            fb_id,
            flags,
            reserved: 0,
            user_data,
        };
        // SAFETY: `DrmModeCrtcPageFlip` matches `DRM_IOCTL_MODE_PAGE_FLIP` UAPI.
        unsafe { sys_ioctl_raw(self.fd, DRM_IOCTL_MODE_PAGE_FLIP, &mut flip) }
    }

    fn wait_flip_complete(&mut self, timeout_ms: i32) -> Result<bool> {
        let mut buf = [0u8; 1024];
        loop {
            if !sys_poll_in(self.fd, timeout_ms)? {
                return Ok(false);
            }
            let n = sys_read(self.fd, &mut buf)?;
            if n < size_of::<DrmEvent>() {
                continue;
            }
            let mut off = 0usize;
            while off + size_of::<DrmEvent>() <= n {
                let ev_type =
                    u32::from_ne_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]);
                let ev_len =
                    u32::from_ne_bytes([buf[off + 4], buf[off + 5], buf[off + 6], buf[off + 7]])
                        as usize;
                if ev_len < size_of::<DrmEvent>() || off + ev_len > n {
                    break;
                }
                if ev_type == DRM_EVENT_FLIP_COMPLETE {
                    return Ok(true);
                }
                off += ev_len;
            }
        }
    }

    fn dirty_fb(&mut self, fb_id: u32, clips: &[DrmClipRect]) -> core::result::Result<(), i32> {
        let mut dirty = DrmModeFbDirtyCmd {
            fb_id,
            flags: 0,
            color: 0,
            num_clips: clips.len() as u32,
            clips_ptr: clips.as_ptr() as u64,
        };
        // SAFETY: `DrmModeFbDirtyCmd` matches `DRM_IOCTL_MODE_DIRTYFB` UAPI and `clips` outlives call.
        unsafe { sys_ioctl_raw(self.fd, DRM_IOCTL_MODE_DIRTYFB, &mut dirty) }
    }

    fn prime_fd_to_handle(&mut self, dmabuf_fd: i32) -> Result<u32> {
        let mut req = DrmPrimeHandle {
            handle: 0,
            flags: 0,
            fd: dmabuf_fd,
        };
        // SAFETY: `DrmPrimeHandle` matches `DRM_IOCTL_PRIME_FD_TO_HANDLE` UAPI.
        unsafe { sys_ioctl(self.fd, DRM_IOCTL_PRIME_FD_TO_HANDLE, &mut req)? };
        Ok(req.handle)
    }

    fn gem_close(&mut self, handle: u32) -> Result<()> {
        let mut req = DrmGemClose { handle, pad: 0 };
        // SAFETY: `DrmGemClose` matches `DRM_IOCTL_GEM_CLOSE` UAPI.
        unsafe { sys_ioctl(self.fd, DRM_IOCTL_GEM_CLOSE, &mut req) }
    }

    fn teardown(&mut self, restore_crtc: Option<(u32, DrmModeCrtc)>) {
        if let Some((conn_id, mut restore)) = restore_crtc {
            restore.set_connectors_ptr = (&conn_id as *const u32) as u64;
            restore.count_connectors = 1;
            // SAFETY: `DrmModeCrtc` matches `DRM_IOCTL_MODE_SETCRTC` UAPI.
            let _ = unsafe { sys_ioctl(self.fd, DRM_IOCTL_MODE_SETCRTC, &mut restore) };
        }
        for buf in &mut self.buffers {
            buf.destroy(self.fd);
        }
        sys_close(self.fd);
        self.fd = -1;
    }
}

/// Double-buffered Linux DRM/KMS scanout output with per-buffer damage accumulation,
/// flip-event synchronization, and refcounted imported GEM handles.
pub struct DrmOutput<O: DrmOps = RealDrmOps> {
    ops: O,
    connector_id: u32,
    crtc_id: u32,
    mode: DrmModeModeInfo,
    saved_crtc: Option<DrmModeCrtc>,
    front_idx: usize,
    buffer_initialized: [bool; 2],
    pending_damage: [DamageTracker; 2],
    modeset_done: bool,
    page_flip_supported: bool,
    flip_pending: bool,
    flip_seq: u64,
    imported_handles: BTreeMap<u32, usize>,
}

impl DrmOutput<RealDrmOps> {
    /// Open `/dev/dri/card0`, probe the first connected connector & preferred mode, and allocate
    /// double-buffered `XRGB8888` dumb scanout buffers.
    pub fn open_default() -> Result<Self> {
        Self::open_path("/dev/dri/card0")
    }

    /// Open a specific DRM card node (e.g. `"/dev/dri/card0"`).
    pub fn open_path(path: &str) -> Result<Self> {
        let fd = sys_open_rw(path)?;
        match Self::init_with_fd(fd) {
            Ok(out) => Ok(out),
            Err(err) => {
                sys_close(fd);
                Err(err)
            }
        }
    }

    fn init_with_fd(fd: i32) -> Result<Self> {
        let mut res = DrmModeCardRes::default();
        // SAFETY: `DrmModeCardRes` matches `DRM_IOCTL_MODE_GETRESOURCES` UAPI.
        unsafe { sys_ioctl(fd, DRM_IOCTL_MODE_GETRESOURCES, &mut res)? };
        if res.count_connectors == 0 || res.count_crtcs == 0 {
            return Err(Error::Unavailable);
        }

        let mut crtcs = vec![0u32; res.count_crtcs as usize];
        let mut connectors = vec![0u32; res.count_connectors as usize];
        let mut encoders = vec![0u32; res.count_encoders.max(1) as usize];
        let mut fbs = vec![0u32; res.count_fbs.max(1) as usize];
        res.crtc_id_ptr = crtcs.as_mut_ptr() as u64;
        res.connector_id_ptr = connectors.as_mut_ptr() as u64;
        res.encoder_id_ptr = encoders.as_mut_ptr() as u64;
        res.fb_id_ptr = fbs.as_mut_ptr() as u64;
        // SAFETY: `DrmModeCardRes` pointers reference live Vec allocations of declared counts.
        unsafe { sys_ioctl(fd, DRM_IOCTL_MODE_GETRESOURCES, &mut res)? };

        // Record CRTCs already bound to other active connectors so we avoid stealing them.
        let mut used_crtcs: Vec<u32> = Vec::new();
        for &enc_id in &encoders {
            if enc_id == 0 {
                continue;
            }
            let mut enc = DrmModeGetEncoder {
                encoder_id: enc_id,
                ..Default::default()
            };
            // SAFETY: `DrmModeGetEncoder` matches `DRM_IOCTL_MODE_GETENCODER` UAPI.
            if unsafe { sys_ioctl(fd, DRM_IOCTL_MODE_GETENCODER, &mut enc) }.is_ok()
                && enc.crtc_id != 0
                && !used_crtcs.contains(&enc.crtc_id)
            {
                used_crtcs.push(enc.crtc_id);
            }
        }

        let mut selected: Option<(u32, u32, DrmModeModeInfo)> = None;
        for &conn_id in &connectors {
            let mut conn = DrmModeGetConnector {
                connector_id: conn_id,
                ..Default::default()
            };
            // SAFETY: `DrmModeGetConnector` matches `DRM_IOCTL_MODE_GETCONNECTOR` UAPI.
            if unsafe { sys_ioctl(fd, DRM_IOCTL_MODE_GETCONNECTOR, &mut conn) }.is_err() {
                continue;
            }
            if conn.connection != DRM_MODE_CONNECTED || conn.count_modes == 0 {
                continue;
            }
            let mut modes = vec![DrmModeModeInfo::default(); conn.count_modes as usize];
            let mut conn_encs = vec![0u32; conn.count_encoders.max(1) as usize];
            let mut props = vec![0u32; conn.count_props.max(1) as usize];
            let mut prop_vals = vec![0u64; conn.count_props.max(1) as usize];
            conn.modes_ptr = modes.as_mut_ptr() as u64;
            conn.encoders_ptr = conn_encs.as_mut_ptr() as u64;
            conn.props_ptr = props.as_mut_ptr() as u64;
            conn.prop_values_ptr = prop_vals.as_mut_ptr() as u64;
            // SAFETY: `DrmModeGetConnector` pointers reference live Vecs of declared counts.
            if unsafe { sys_ioctl(fd, DRM_IOCTL_MODE_GETCONNECTOR, &mut conn) }.is_err() {
                continue;
            }

            let mode = modes
                .iter()
                .copied()
                .find(|m| (m.r#type & DRM_MODE_TYPE_PREFERRED) != 0)
                .unwrap_or(modes[0]);
            if mode.hdisplay == 0 || mode.vdisplay == 0 {
                continue;
            }

            let Ok(crtc_id) = resolve_crtc(fd, conn.encoder_id, &conn_encs, &crtcs, &used_crtcs)
            else {
                continue;
            };
            selected = Some((conn_id, crtc_id, mode));
            break;
        }

        let (connector_id, crtc_id, mode) = selected.ok_or(Error::Unavailable)?;

        let mut saved_crtc = DrmModeCrtc {
            crtc_id,
            ..Default::default()
        };
        // SAFETY: `DrmModeCrtc` matches `DRM_IOCTL_MODE_GETCRTC` UAPI.
        let saved = unsafe { sys_ioctl(fd, DRM_IOCTL_MODE_GETCRTC, &mut saved_crtc) }
            .ok()
            .filter(|()| saved_crtc.mode_valid != 0)
            .map(|()| saved_crtc);

        let w = u32::from(mode.hdisplay);
        let h = u32::from(mode.vdisplay);
        let buf0 = DumbBuffer::create(fd, w, h)?;
        let buf1 = match DumbBuffer::create(fd, w, h) {
            Ok(b) => b,
            Err(err) => {
                let mut b0 = buf0;
                b0.destroy(fd);
                return Err(err);
            }
        };

        let mut out = Self::from_ops(
            RealDrmOps {
                fd,
                buffers: [buf0, buf1],
            },
            connector_id,
            crtc_id,
            mode,
        );
        out.saved_crtc = saved;
        Ok(out)
    }
}

impl<O: DrmOps> DrmOutput<O> {
    /// Construct a [`DrmOutput`] over an explicit [`DrmOps`] implementation (used by real init
    /// and Tier 1 fake-KMS simulation tests).
    pub fn from_ops(ops: O, connector_id: u32, crtc_id: u32, mode: DrmModeModeInfo) -> Self {
        let w = u32::from(mode.hdisplay);
        let h = u32::from(mode.vdisplay);
        let mut d0 = DamageTracker::new(w, h);
        let mut d1 = DamageTracker::new(w, h);
        d0.clear();
        d1.clear();
        Self {
            ops,
            connector_id,
            crtc_id,
            mode,
            saved_crtc: None,
            front_idx: 0,
            buffer_initialized: [false, false],
            pending_damage: [d0, d1],
            modeset_done: false,
            page_flip_supported: true,
            flip_pending: false,
            flip_seq: 1,
            imported_handles: BTreeMap::new(),
        }
    }

    /// Borrow the underlying [`DrmOps`] implementation (for inspection in tests).
    #[inline]
    pub const fn ops(&self) -> &O {
        &self.ops
    }

    /// Raw DRM device file descriptor (for optional GBM/EGL initialization).
    #[inline]
    pub fn raw_fd(&self) -> i32 {
        self.ops.raw_fd()
    }

    #[inline]
    pub const fn width(&self) -> u32 {
        self.mode.hdisplay as u32
    }

    #[inline]
    pub const fn height(&self) -> u32 {
        self.mode.vdisplay as u32
    }

    /// Verify DRM master modesetting capability by submitting an initial scanout of `fb`.
    pub fn verify_master(&mut self, fb: &Framebuffer) -> Result<()> {
        self.present(fb, &[])
    }

    /// Describe this output using `kest-pal`'s [`DisplayOutput`] domain type.
    pub fn display_output(&self) -> DisplayOutput {
        DisplayOutput {
            id: self.connector_id,
            name: format!("DRM-{}", self.connector_id),
            connected: true,
            current_mode: DisplayMode {
                width: self.width(),
                height: self.height(),
                refresh_mhz: self.mode.vrefresh.saturating_mul(1000),
            },
            scale_percent: 100,
        }
    }

    /// Import a Linux DMA-BUF fd into a refcounted GEM handle via `DRM_IOCTL_PRIME_FD_TO_HANDLE`.
    ///
    /// Release with [`Self::close_dmabuf`]; any remaining handles are closed on `Drop`.
    pub fn import_dmabuf(&mut self, desc: &DmabufDesc) -> Result<GemHandle> {
        desc.validate()?;
        let raw = self.ops.prime_fd_to_handle(desc.fd)?;
        *self.imported_handles.entry(raw).or_insert(0) += 1;
        Ok(GemHandle(raw))
    }

    /// Decrement the reference count of an imported [`GemHandle`], invoking `DRM_IOCTL_GEM_CLOSE`
    /// once the final reference is released.
    pub fn close_dmabuf(&mut self, handle: GemHandle) -> Result<()> {
        let Some(count) = self.imported_handles.get_mut(&handle.0) else {
            return Err(Error::NotFound);
        };
        if *count > 1 {
            *count -= 1;
            return Ok(());
        }
        self.imported_handles.remove(&handle.0);
        self.ops.gem_close(handle.0)
    }

    /// Copy per-buffer accumulated damaged regions into the back buffer, synchronize with any
    /// in-flight page flip via `DRM_EVENT_FLIP_COMPLETE`, and present via `SETCRTC` / `PAGE_FLIP`
    /// + `DIRTYFB`.
    pub fn present(&mut self, fb: &Framebuffer, damage: &[Rect]) -> Result<()> {
        if self.flip_pending {
            if !self.ops.wait_flip_complete(FLIP_WAIT_TIMEOUT_MS)? {
                return Err(Error::TimedOut);
            }
            self.flip_pending = false;
        }

        let back_idx = 1 - self.front_idx;
        let copy_w = self.width().min(fb.width());
        let copy_h = self.height().min(fb.height());
        let full_bounds = Rect::new(0, 0, copy_w, copy_h);
        let src_stride = fb.stride() as usize;
        let dst_pitch = self.ops.buffer_pitch(back_idx) as usize;
        let src = fb.as_bytes();

        let normalized_in = if damage.is_empty() {
            Vec::new()
        } else {
            DamageTracker::normalize_disjoint(full_bounds, damage)
        };

        let needs_full_copy =
            !self.buffer_initialized[back_idx] || !self.modeset_done || damage.is_empty();
        let copy_rects: Vec<Rect> = if needs_full_copy {
            if full_bounds.is_empty() {
                Vec::new()
            } else {
                vec![full_bounds]
            }
        } else {
            let mut combined = self.pending_damage[back_idx].damage_rects();
            combined.extend_from_slice(&normalized_in);
            DamageTracker::normalize_disjoint(full_bounds, &combined)
        };

        // Copy required rectangles into the back buffer.
        for &r in &copy_rects {
            let Some(clipped) = r.intersect(full_bounds) else {
                continue;
            };
            let x0 = clipped.x as usize;
            let row_bytes = (clipped.width as usize) * 4;
            for y in (clipped.y as usize)..(clipped.y as usize + clipped.height as usize) {
                let s0 = y * src_stride + x0 * 4;
                let d0 = y * dst_pitch + x0 * 4;
                if s0 + row_bytes <= src.len() {
                    self.ops
                        .write_buffer(back_idx, d0, &src[s0..s0 + row_bytes])?;
                }
            }
        }

        // Only update damage/initialization state after all back-buffer writes succeed.
        self.pending_damage[back_idx].clear();
        if needs_full_copy {
            self.buffer_initialized[back_idx] = true;
        }

        let was_modeset_done = self.modeset_done;
        let fb_id = self.ops.buffer_fb_id(back_idx);
        if !self.modeset_done {
            self.ops
                .set_crtc(self.crtc_id, self.connector_id, fb_id, &self.mode)?;
            self.modeset_done = true;
        } else if self.page_flip_supported {
            let mut retried_busy = false;
            loop {
                match self.ops.page_flip(
                    self.crtc_id,
                    fb_id,
                    DRM_MODE_PAGE_FLIP_EVENT,
                    self.flip_seq,
                ) {
                    Ok(()) => {
                        self.flip_pending = true;
                        self.flip_seq = self.flip_seq.wrapping_add(1);
                        break;
                    }
                    Err(EBUSY) if !retried_busy => {
                        retried_busy = true;
                        if !self.ops.wait_flip_complete(FLIP_WAIT_TIMEOUT_MS)? {
                            return Err(Error::TimedOut);
                        }
                    }
                    Err(EBUSY) => return Err(Error::WouldBlock),
                    Err(EINVAL | ENOSYS | EOPNOTSUPP) => {
                        self.page_flip_supported = false;
                        self.ops
                            .set_crtc(self.crtc_id, self.connector_id, fb_id, &self.mode)?;
                        break;
                    }
                    Err(other) => return Err(map_errno(other)),
                }
            }
        } else {
            self.ops
                .set_crtc(self.crtc_id, self.connector_id, fb_id, &self.mode)?;
        }

        // Flip/modeset succeeded: advance front_idx and record mutated regions for the old front
        // buffer BEFORE DIRTYFB so a DIRTYFB error can never make the next frame write live scanout.
        let old_front = self.front_idx;
        if damage.is_empty() || !was_modeset_done {
            self.pending_damage[old_front].invalidate_all();
        } else {
            self.pending_damage[old_front].add_rects(&normalized_in);
        }
        self.front_idx = back_idx;

        // Notify virtual/command-stream displays of damaged clips; cap at MAX_DIRTYFB_CLIPS.
        let clips = build_dirty_clips(&copy_rects, full_bounds);
        if !clips.is_empty() {
            match self.ops.dirty_fb(fb_id, &clips) {
                Ok(()) | Err(ENOSYS | EOPNOTSUPP | EINVAL) => {}
                Err(other) => return Err(map_errno(other)),
            }
        }

        Ok(())
    }
}

impl<O: DrmOps> Drop for DrmOutput<O> {
    fn drop(&mut self) {
        let handles: Vec<u32> = self.imported_handles.keys().copied().collect();
        self.imported_handles.clear();
        for handle in handles {
            let _ = self.ops.gem_close(handle);
        }
        let restore = if self.modeset_done {
            self.saved_crtc.map(|c| (self.connector_id, c))
        } else {
            None
        };
        self.ops.teardown(restore);
    }
}

/// Convert damaged rects into `DrmClipRect`s, collapsing to 1 bounding clip when exceeding 256.
pub fn build_dirty_clips(rects: &[Rect], bounds: Rect) -> Vec<DrmClipRect> {
    let mut clips: Vec<DrmClipRect> = Vec::with_capacity(rects.len().min(MAX_DIRTYFB_CLIPS));
    let mut bbox: Option<Rect> = None;
    for &r in rects {
        let Some(c) = r.intersect(bounds) else {
            continue;
        };
        bbox = Some(match bbox {
            Some(prev) => prev.union(c),
            None => c,
        });
        if clips.len() <= MAX_DIRTYFB_CLIPS {
            clips.push(rect_to_clip(c));
        }
    }
    if clips.len() > MAX_DIRTYFB_CLIPS
        && let Some(b) = bbox
    {
        return vec![rect_to_clip(b)];
    }
    clips
}

#[inline]
fn rect_to_clip(r: Rect) -> DrmClipRect {
    DrmClipRect {
        x1: r.x.clamp(0, i32::from(u16::MAX)) as u16,
        y1: r.y.clamp(0, i32::from(u16::MAX)) as u16,
        x2: r.right().clamp(0, i64::from(u16::MAX)) as u16,
        y2: r.bottom().clamp(0, i64::from(u16::MAX)) as u16,
    }
}

/// Pure CRTC selection helper enforcing `possible_crtcs` bitmask and never stealing used CRTCs.
pub fn select_crtc_from_mask(
    current_crtc: u32,
    possible_crtcs_mask: u32,
    crtcs: &[u32],
    used_crtcs: &[u32],
) -> Option<u32> {
    if current_crtc != 0 && crtcs.contains(&current_crtc) {
        return Some(current_crtc);
    }
    for (idx, &crtc_id) in crtcs.iter().enumerate() {
        if idx < 32 && (possible_crtcs_mask & (1u32 << idx)) != 0 && !used_crtcs.contains(&crtc_id)
        {
            return Some(crtc_id);
        }
    }
    None
}

fn resolve_crtc(
    fd: i32,
    current_enc: u32,
    encs: &[u32],
    crtcs: &[u32],
    used_crtcs: &[u32],
) -> Result<u32> {
    if current_enc != 0 {
        let mut enc = DrmModeGetEncoder {
            encoder_id: current_enc,
            ..Default::default()
        };
        // SAFETY: `DrmModeGetEncoder` matches `DRM_IOCTL_MODE_GETENCODER` UAPI.
        if unsafe { sys_ioctl(fd, DRM_IOCTL_MODE_GETENCODER, &mut enc) }.is_ok()
            && let Some(c) =
                select_crtc_from_mask(enc.crtc_id, enc.possible_crtcs, crtcs, used_crtcs)
        {
            return Ok(c);
        }
    }
    for &enc_id in encs {
        if enc_id == 0 {
            continue;
        }
        let mut enc = DrmModeGetEncoder {
            encoder_id: enc_id,
            ..Default::default()
        };
        // SAFETY: `DrmModeGetEncoder` matches `DRM_IOCTL_MODE_GETENCODER` UAPI.
        if unsafe { sys_ioctl(fd, DRM_IOCTL_MODE_GETENCODER, &mut enc) }.is_err() {
            continue;
        }
        if let Some(c) = select_crtc_from_mask(0, enc.possible_crtcs, crtcs, used_crtcs) {
            return Ok(c);
        }
    }
    Err(Error::Unavailable)
}

/// Safe fallback framebuffer output writing `XRGB8888` rows to `/dev/fb0`.
pub struct FbdevOutput {
    file: std::fs::File,
    width: u32,
    height: u32,
    line_length: u32,
}

impl FbdevOutput {
    /// Open `/dev/fb0` and query screen geometry via `FBIOGET_VSCREENINFO` / `FBIOGET_FSCREENINFO`.
    pub fn open_default() -> Result<Self> {
        Self::open_path("/dev/fb0")
    }

    /// Open a specific fbdev node (e.g. `"/dev/fb0"`).
    pub fn open_path(path: &str) -> Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .map_err(|_| Error::Unavailable)?;
        let fd = file.as_raw_fd();
        let mut var_info = [0u32; 40]; // sizeof(fb_var_screeninfo) == 160
        let mut fix_info = [0u8; 80]; // sizeof(fb_fix_screeninfo) == 80
        // SAFETY: `var_info` has exact 160-byte size/align of `fb_var_screeninfo`.
        unsafe { sys_ioctl(fd, FBIOGET_VSCREENINFO, &mut var_info)? };
        // SAFETY: `fix_info` has exact 80-byte size of `fb_fix_screeninfo`.
        unsafe { sys_ioctl(fd, FBIOGET_FSCREENINFO, &mut fix_info)? };

        let width = var_info[0];
        let height = var_info[1];
        let bpp = var_info[6];
        let line_length =
            u32::from_ne_bytes([fix_info[48], fix_info[49], fix_info[50], fix_info[51]]);
        if width == 0 || height == 0 || bpp != 32 || line_length < width.saturating_mul(4) {
            return Err(Error::Unavailable);
        }
        Ok(Self {
            file,
            width,
            height,
            line_length,
        })
    }

    #[inline]
    pub const fn width(&self) -> u32 {
        self.width
    }

    #[inline]
    pub const fn height(&self) -> u32 {
        self.height
    }

    /// Write `fb` scanlines to `/dev/fb0`.
    pub fn present(&mut self, fb: &Framebuffer) -> Result<()> {
        let copy_w = self.width.min(fb.width()) as usize;
        let copy_h = self.height.min(fb.height()) as usize;
        let row_bytes = copy_w * 4;
        let src_stride = fb.stride() as usize;
        let dst_stride = self.line_length as u64;
        let src = fb.as_bytes();

        for y in 0..copy_h {
            self.file
                .seek(SeekFrom::Start((y as u64) * dst_stride))
                .map_err(|_| Error::Io)?;
            let s0 = y * src_stride;
            self.file
                .write_all(&src[s0..s0 + row_bytes])
                .map_err(|_| Error::Io)?;
        }
        Ok(())
    }
}

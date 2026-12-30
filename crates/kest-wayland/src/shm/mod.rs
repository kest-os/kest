//! Audited safe Wayland shared-memory pool (`fstat` + `pread64`) and `SimShmPool`.
//!
//! Uses `pread64` snapshots into owned Rust buffers instead of `mmap` slices so concurrent
//! client writes or truncation never cause Rust aliasing UB or `SIGBUS`.
//! Allowlisted for `unsafe` in `tools/kest/budgets.toml`; every `unsafe` has an adjacent
//! `// SAFETY:` proof comment and uses direct `x86_64` Linux syscalls.

use core::arch::asm;
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::{Arc, Mutex};

use kest_proto::{Error, Result};

pub const MAX_SHM_POOL_BYTES: usize = 256 * 1024 * 1024;
pub const MAX_BUFFER_DIM: u32 = 16_384;

const EINTR: i32 = 4;
const S_IFMT: u32 = 0xf000;
const S_IFREG: u32 = 0x8000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ShmFormat {
    Argb8888,
    Xrgb8888,
}

impl ShmFormat {
    pub const fn from_wl(raw: u32) -> Option<Self> {
        match raw {
            0 => Some(Self::Argb8888),
            1 => Some(Self::Xrgb8888),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShmBufferSpec {
    pub offset: u32,
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub format: ShmFormat,
}

impl ShmBufferSpec {
    pub fn validate(&self, pool_len: usize) -> Result<usize> {
        let ok_dim = (1..=MAX_BUFFER_DIM).contains(&self.width)
            && (1..=MAX_BUFFER_DIM).contains(&self.height);
        if !ok_dim {
            return Err(Error::InvalidInput);
        }
        let min_stride = self.width.checked_mul(4).ok_or(Error::InvalidInput)?;
        let end = (self.stride as usize)
            .checked_mul(self.height as usize)
            .and_then(|n| n.checked_add(self.offset as usize))
            .ok_or(Error::InvalidInput)?;
        if self.stride < min_stride || end > pool_len {
            return Err(Error::InvalidInput);
        }
        Ok(end)
    }
}

// SAFETY: Caller supplies a valid Linux x86_64 syscall number and ABI-conforming arguments.
unsafe fn raw_sys4(nr: usize, a1: usize, a2: usize, a3: usize, a4: usize) -> isize {
    let ret: isize;
    // SAFETY: Linux x86_64 syscall ABI (`rax`=nr/ret, `rdi..r10`=args, clobbers `rcx`/`r11`).
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") nr => ret,
            in("rdi") a1, in("rsi") a2, in("rdx") a3, in("r10") a4,
            out("rcx") _, out("r11") _, options(nostack),
        );
    }
    ret
}

fn decode_raw(ret: isize) -> core::result::Result<usize, i32> {
    if (-4095..=-1).contains(&ret) {
        Err((-ret) as i32)
    } else {
        Ok(ret as usize)
    }
}

fn map_errno(errno: i32) -> Error {
    match errno {
        1 | 13 => Error::PermissionDenied,
        2 => Error::NotFound,
        9 | 22 => Error::InvalidInput,
        11 => Error::WouldBlock,
        _ => Error::Io,
    }
}

fn verify_backing_size(fd: i32, required: usize) -> Result<()> {
    let mut buf = [0u8; 144];
    let ptr = buf.as_mut_ptr() as usize;
    // SAFETY: `buf` is a 144-byte stack buffer matching `x86_64` kernel `struct stat` for `fstat(2)` (5).
    decode_raw(unsafe { raw_sys4(5, fd as usize, ptr, 0, 0) }).map_err(map_errno)?;
    let mode = u32::from_ne_bytes(buf[24..28].try_into().unwrap());
    let size = i64::from_ne_bytes(buf[48..56].try_into().unwrap());
    if (mode & S_IFMT) != S_IFREG || size < 0 || (size as u64) < required as u64 {
        return Err(Error::InvalidInput);
    }
    Ok(())
}

fn pread_exact(fd: i32, dst: &mut [u8], mut offset: usize) -> Result<()> {
    let mut done = 0usize;
    while done < dst.len() {
        let (ptr, rem) = (dst[done..].as_mut_ptr() as usize, dst.len() - done);
        let n = loop {
            // SAFETY: `dst[done..]` is valid writable owned memory of `rem` bytes for `pread64(2)` (17).
            match decode_raw(unsafe { raw_sys4(17, fd as usize, ptr, rem, offset) }) {
                Err(EINTR) => continue,
                other => break other.map_err(map_errno)?,
            }
        };
        if n == 0 {
            return Err(Error::Io);
        }
        done += n;
        offset = offset.checked_add(n).ok_or(Error::InvalidInput)?;
    }
    Ok(())
}

fn normalize_xrgb(buf: &mut [u8], format: ShmFormat) {
    if format == ShmFormat::Xrgb8888 {
        for px in buf.as_chunks_mut::<4>().0 {
            px[3] = 0xFF;
        }
    }
}

/// Kernel fd-backed Wayland SHM pool using `fstat` + `pread64` (zero `mmap`, no `SIGBUS`).
#[derive(Debug)]
pub struct ShmPool {
    fd: OwnedFd,
    declared_size: usize,
}

impl AsRawFd for ShmPool {
    fn as_raw_fd(&self) -> i32 {
        self.fd.as_raw_fd()
    }
}

impl ShmPool {
    pub fn from_fd(fd: OwnedFd, size: usize) -> Result<Self> {
        if size == 0 || size > MAX_SHM_POOL_BYTES {
            return Err(Error::InvalidInput);
        }
        verify_backing_size(fd.as_raw_fd(), size)?;
        Ok(Self {
            fd,
            declared_size: size,
        })
    }

    pub const fn len(&self) -> usize {
        self.declared_size
    }
    pub const fn is_empty(&self) -> bool {
        self.declared_size == 0
    }

    pub fn resize(&mut self, new_size: usize) -> Result<()> {
        if new_size < self.declared_size || new_size == 0 || new_size > MAX_SHM_POOL_BYTES {
            return Err(Error::InvalidInput);
        }
        if new_size > self.declared_size {
            verify_backing_size(self.fd.as_raw_fd(), new_size)?;
            self.declared_size = new_size;
        }
        Ok(())
    }

    pub fn read_buffer_argb8888(&self, spec: &ShmBufferSpec) -> Result<Vec<u8>> {
        let _ = spec.validate(self.declared_size)?;
        let (row_bytes, stride, base, raw_fd) = (
            (spec.width as usize) * 4,
            spec.stride as usize,
            spec.offset as usize,
            self.fd.as_raw_fd(),
        );
        let mut out = vec![0u8; row_bytes * (spec.height as usize)];
        for y in 0..(spec.height as usize) {
            pread_exact(
                raw_fd,
                &mut out[y * row_bytes..(y + 1) * row_bytes],
                base + y * stride,
            )?;
        }
        normalize_xrgb(&mut out, spec.format);
        Ok(out)
    }
}

/// Deterministic in-memory SHM pool for Tier 1 `SimPal` simulation tests (zero syscalls).
#[derive(Clone, Debug)]
pub struct SimShmPool {
    backing: Vec<u8>,
    declared_size: usize,
}

impl SimShmPool {
    pub fn new(backing: Vec<u8>) -> Self {
        let declared_size = backing.len();
        Self {
            backing,
            declared_size,
        }
    }
    pub fn map_declared(backing: Vec<u8>, size: usize) -> Result<Self> {
        if size == 0 || size > MAX_SHM_POOL_BYTES || backing.len() < size {
            return Err(Error::InvalidInput);
        }
        Ok(Self {
            backing,
            declared_size: size,
        })
    }
    pub const fn len(&self) -> usize {
        self.declared_size
    }
    pub const fn is_empty(&self) -> bool {
        self.declared_size == 0
    }

    pub fn map_size(&mut self, size: usize) -> Result<()> {
        if size == 0 || size > MAX_SHM_POOL_BYTES || self.backing.len() < size {
            return Err(Error::InvalidInput);
        }
        self.declared_size = size;
        Ok(())
    }
    pub fn resize(&mut self, new_size: usize) -> Result<()> {
        if new_size < self.declared_size {
            return Err(Error::InvalidInput);
        }
        self.map_size(new_size)
    }
    pub fn read_buffer_argb8888(&self, spec: &ShmBufferSpec) -> Result<Vec<u8>> {
        let end = spec.validate(self.declared_size)?;
        if self.backing.len() < end {
            return Err(Error::Io);
        }
        let row_bytes = (spec.width as usize) * 4;
        let mut out = vec![0u8; row_bytes * (spec.height as usize)];
        let (base, stride) = (spec.offset as usize, spec.stride as usize);
        for y in 0..(spec.height as usize) {
            out[y * row_bytes..(y + 1) * row_bytes]
                .copy_from_slice(&self.backing[base + y * stride..base + y * stride + row_bytes]);
        }
        normalize_xrgb(&mut out, spec.format);
        Ok(out)
    }
}

#[derive(Debug)]
pub enum ShmBacking {
    Os(ShmPool),
    Sim(SimShmPool),
}

impl ShmBacking {
    pub fn len(&self) -> usize {
        match self {
            Self::Os(p) => p.len(),
            Self::Sim(p) => p.len(),
        }
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    pub fn resize(&mut self, new_size: usize) -> Result<()> {
        match self {
            Self::Os(p) => p.resize(new_size),
            Self::Sim(p) => p.resize(new_size),
        }
    }
    pub fn read_buffer_argb8888(&self, spec: &ShmBufferSpec) -> Result<Vec<u8>> {
        match self {
            Self::Os(p) => p.read_buffer_argb8888(spec),
            Self::Sim(p) => p.read_buffer_argb8888(spec),
        }
    }
}

/// Reference-counted SHM pool shared between `wl_shm_pool`, live `wl_buffer`s, and committed surfaces.
#[derive(Clone, Debug)]
pub struct SharedShmPool(Arc<Mutex<ShmBacking>>);

impl SharedShmPool {
    pub fn new(backing: ShmBacking) -> Self {
        Self(Arc::new(Mutex::new(backing)))
    }
    pub fn len(&self) -> usize {
        self.0.lock().map_or(0, |g| g.len())
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    pub fn resize(&self, new_size: usize) -> Result<()> {
        self.0.lock().map_err(|_| Error::Internal)?.resize(new_size)
    }
    pub fn read_buffer_argb8888(&self, spec: &ShmBufferSpec) -> Result<Vec<u8>> {
        self.0
            .lock()
            .map_err(|_| Error::Internal)?
            .read_buffer_argb8888(spec)
    }
}

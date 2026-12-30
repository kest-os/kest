//! Direct `x86_64` Linux syscalls and kernel sandbox primitives (zero third-party crates).
//!
//! Sole module in `kest-pal` permitted to contain `unsafe` code; every `unsafe` occurrence
//! carries an adjacent `// SAFETY:` justification enforced by `./kest check`.

use core::arch::asm;
use core::mem::size_of;
use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::process::Command;

use kest_proto::{CapabilityKind, Error, Result};

use crate::types::SandboxPolicy;

type RawRes<T> = core::result::Result<T, i32>;

pub(crate) const EPERM: i32 = 1;
pub(crate) const ENOENT: i32 = 2;
pub(crate) const ESRCH: i32 = 3;
const EINTR: i32 = 4;
pub(crate) const ECHILD: i32 = 10;
const ENOSYS: i32 = 38;
const EOPNOTSUPP: i32 = 95;

pub(crate) const AT_FDCWD: i32 = -100;
pub(crate) const O_RDONLY: u64 = 0;
pub(crate) const O_WRONLY: u64 = 1;
pub(crate) const O_CREAT: u64 = 0o100;
pub(crate) const O_EXCL: u64 = 0o200;
pub(crate) const O_TRUNC: u64 = 0o1000;
pub(crate) const O_NONBLOCK: u64 = 0o4000;
pub(crate) const O_DIRECTORY: u64 = 0o200000;
pub(crate) const O_NOFOLLOW: u64 = 0o400000;
pub(crate) const O_CLOEXEC: u64 = 0o2000000;
pub(crate) const O_PATH: u64 = 0o10000000;
pub(crate) const S_IFMT: u32 = 0xf000;
pub(crate) const S_IFDIR: u32 = 0x4000;
pub(crate) const S_IFREG: u32 = 0x8000;
const S_IFLNK: u32 = 0xa000;
pub(crate) const UMOUNT_NOFOLLOW: i32 = 8;
const RESOLVE_NO_SYMLINKS: u64 = 0x04;
const RESOLVE_BENEATH: u64 = 0x08;

pub(crate) const EPOLL_CLOEXEC: i32 = 0o2000000;
pub(crate) const EPOLL_CTL_ADD: i32 = 1;
pub(crate) const EPOLL_CTL_DEL: i32 = 2;
pub(crate) const EPOLL_CTL_MOD: i32 = 3;
pub(crate) const EPOLLIN: u32 = 0x001;
pub(crate) const EPOLLOUT: u32 = 0x004;
pub(crate) const EPOLLERR: u32 = 0x008;
pub(crate) const EPOLLHUP: u32 = 0x010;
pub(crate) const EPOLLRDHUP: u32 = 0x2000;
pub(crate) const CLOCK_MONOTONIC: i32 = 1;
pub(crate) const TFD_CLOEXEC: i32 = 0o2000000;
pub(crate) const TFD_NONBLOCK: i32 = 0o4000;
pub(crate) const TFD_TIMER_ABSTIME: i32 = 1;
pub(crate) const LINUX_REBOOT_CMD_RESTART: usize = 0x0123_4567;
pub(crate) const LINUX_REBOOT_CMD_POWER_OFF: usize = 0x4321_fedc;

const CLONE_NEWUTS: u64 = 0x0400_0000;
const CLONE_NEWIPC: u64 = 0x0800_0000;
const CLONE_NEWUSER: u64 = 0x1000_0000;
const CLONE_NEWNET: u64 = 0x4000_0000;
const CLONE_NEW_ALL: u32 = 0x7e02_0000;

const LL_EXEC: u64 = 1 << 0;
const LL_WRITE_FILE: u64 = 1 << 1;
const LL_READ_FILE: u64 = 1 << 2;
const LL_READ_DIR: u64 = 1 << 3;
const LL_FS_V3: u64 = ((1 << 13) - 1) | (1 << 13) | (1 << 14); // v1 | REFER | TRUNCATE
const LL_WRITE_DIR: u64 = 0x77be;
const MAX_BPF: usize = 80;

// Privileged, escape, io_uring, new-mount-API, cross-process, and keyring syscalls (EPERM).
const BLOCKED_SYSCALLS: [u32; 42] = [
    165, 166, 272, 308, 101, 321, 246, 320, 169, 175, 313, 176, 298, 161, 155, 167, 168, 103, 163,
    172, 173, 304, 323, 425, 426, 427, 428, 429, 430, 431, 432, 433, 442, 457, 458, 467, 310, 311,
    438, 248, 249, 250,
];

#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
pub(crate) struct EpollEvent {
    pub events: u32,
    pub data: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(crate) struct Timespec {
    pub tv_sec: i64,
    pub tv_nsec: i64,
}

#[repr(C)]
pub(crate) struct Itimerspec {
    pub it_interval: Timespec,
    pub it_value: Timespec,
}

#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

#[repr(C)]
struct LandlockRulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
    scoped: u64,
}

#[repr(C, packed)]
struct LandlockPathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SockFilter {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

const _: () = {
    assert!(size_of::<EpollEvent>() == 12 && size_of::<Timespec>() == 16);
    assert!(size_of::<Itimerspec>() == 32 && size_of::<OpenHow>() == 24);
    assert!(size_of::<LandlockRulesetAttr>() == 24 && size_of::<LandlockPathBeneathAttr>() == 12);
    assert!(size_of::<SockFilter>() == 8 && size_of::<SockFprog>() == 16);
};

// SAFETY: Caller supplies a valid Linux x86_64 syscall number and ABI-conforming arguments.
unsafe fn raw_sys(nr: usize, a1: usize, a2: usize, a3: usize, a4: usize, a5: usize) -> isize {
    let ret: isize;
    // SAFETY: Linux x86_64 syscall ABI (`rax`=nr/ret, `rdi..r8`=args, clobbers `rcx`/`r11`).
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") nr => ret,
            in("rdi") a1, in("rsi") a2, in("rdx") a3, in("r10") a4, in("r8") a5,
            out("rcx") _, out("r11") _, options(nostack),
        );
    }
    ret
}

fn decode_raw(ret: isize) -> RawRes<usize> {
    if (-4095..=-1).contains(&ret) {
        Err((-ret) as i32)
    } else {
        Ok(ret as usize)
    }
}

fn raw_unit(ret: isize) -> Result<()> {
    decode_raw(ret).map(|_| ()).map_err(map_errno)
}

fn raw_fd(ret: isize) -> Result<OwnedFd> {
    decode_raw(ret)
        .map(|fd| own_fd(fd as i32))
        .map_err(map_errno)
}

fn retry_eintr(mut f: impl FnMut() -> isize) -> RawRes<usize> {
    loop {
        match decode_raw(f()) {
            Err(EINTR) => continue,
            other => return other,
        }
    }
}

pub(crate) fn map_errno(errno: i32) -> Error {
    match errno {
        ENOENT | ESRCH => Error::NotFound,
        EPERM | 13 | 40 | 18 | 30 => Error::PermissionDenied, // EPERM|EACCES|ELOOP|EXDEV|EROFS
        17 => Error::AlreadyExists,                           // EEXIST
        22 | 21 | 20 | 36 | 9 | 6 => Error::InvalidInput, // EINVAL|EISDIR|ENOTDIR|ENAMETOOLONG|EBADF|ENXIO
        110 => Error::TimedOut,                           // ETIMEDOUT
        32 | 104 | 107 => Error::BrokenPipe,              // EPIPE|ECONNRESET|ENOTCONN
        11 => Error::WouldBlock,                          // EAGAIN
        ENOSYS | EOPNOTSUPP => Error::Unavailable,
        _ => Error::Io,
    }
}

fn cstr(s: &str) -> Result<CString> {
    CString::new(s).map_err(|_| Error::InvalidInput)
}

fn own_fd(fd: i32) -> OwnedFd {
    // SAFETY: Caller hands over sole ownership of a freshly created/opened valid OS fd.
    unsafe { OwnedFd::from_raw_fd(fd) }
}

pub(crate) fn getpid() -> u32 {
    // SAFETY: `getpid(2)` (39) takes no arguments and never fails.
    (unsafe { raw_sys(39, 0, 0, 0, 0, 0) }) as u32
}

fn close_raw(fd: i32) {
    // SAFETY: `close(2)` (3) takes an integer fd only.
    let _ = unsafe { raw_sys(3, fd as usize, 0, 0, 0, 0) };
}

fn dup2_raw(oldfd: i32, newfd: i32) -> RawRes<i32> {
    let (a, b) = (oldfd as usize, newfd as usize);
    // SAFETY: `dup2(2)` (33) takes scalar fds only and is async-signal-safe.
    retry_eintr(|| unsafe { raw_sys(33, a, b, 0, 0, 0) }).map(|v| v as i32)
}

fn fcntl_set_cloexec_raw(fd: i32, cloexec: bool) -> RawRes<()> {
    let f = fd as usize;
    // SAFETY: `fcntl(F_GETFD)` (72, 1) takes scalar args only and is async-signal-safe.
    let cur = decode_raw(unsafe { raw_sys(72, f, 1, 0, 0, 0) })?;
    let next = if cloexec { cur | 1 } else { cur & !1 };
    // SAFETY: `fcntl(F_SETFD)` (72, 2) takes scalar args only and is async-signal-safe.
    decode_raw(unsafe { raw_sys(72, f, 2, next, 0, 0) }).map(|_| ())
}

fn openat_cptr_raw(dirfd: i32, path_ptr: *const u8, flags: u64, mode: u64) -> RawRes<i32> {
    let (d, p, fl, md) = (
        dirfd as usize,
        path_ptr as usize,
        flags as usize,
        mode as usize,
    );
    // SAFETY: Caller guarantees `path_ptr` points to a NUL-terminated path alive across `openat`.
    retry_eintr(|| unsafe { raw_sys(257, d, p, fl, md, 0) }).map(|fd| fd as i32)
}

fn write_all_raw(fd: i32, data: &[u8]) -> RawRes<()> {
    let mut off = 0;
    while off < data.len() {
        let (p, n) = (data[off..].as_ptr() as usize, data.len() - off);
        // SAFETY: `data[off..]` is valid readable memory of length `n`; async-signal-safe.
        let written = retry_eintr(|| unsafe { raw_sys(1, fd as usize, p, n, 0, 0) })?;
        if written == 0 {
            return Err(32); // EPIPE
        }
        off += written;
    }
    Ok(())
}

fn openat2_raw(dirfd: i32, path: &CString, flags: u64, mode: u64, resolve: u64) -> RawRes<i32> {
    let how = OpenHow {
        flags,
        mode: if (flags & O_CREAT) != 0 { mode } else { 0 },
        resolve,
    };
    let (d, p, hp) = (
        dirfd as usize,
        path.as_ptr() as usize,
        (&how as *const OpenHow) as usize,
    );
    // SAFETY: `path` is NUL-terminated and `how` is a valid stack `OpenHow` of exact size.
    retry_eintr(|| unsafe { raw_sys(437, d, p, hp, size_of::<OpenHow>(), 0) }).map(|fd| fd as i32)
}

pub(crate) fn open_dir_abs(path: &str) -> Result<OwnedFd> {
    let c = cstr(path)?;
    openat_cptr_raw(
        AT_FDCWD,
        c.as_ptr().cast(),
        O_RDONLY | O_DIRECTORY | O_CLOEXEC,
        0,
    )
    .map(own_fd)
    .map_err(map_errno)
}

pub(crate) fn openat_nofollow(dirfd: i32, name: &str, flags: u64, mode: u64) -> Result<OwnedFd> {
    if name.is_empty() || name.contains('/') || name == "." || name == ".." {
        return Err(Error::InvalidInput);
    }
    open_beneath(dirfd, name, flags, mode)
}

/// Open `rel_path` strictly beneath `root_fd` with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS`
/// (falling back to component-wise `openat(..., O_NOFOLLOW | O_CLOEXEC)` only if `ENOSYS`).
pub(crate) fn open_beneath(root_fd: i32, rel_path: &str, flags: u64, mode: u64) -> Result<OwnedFd> {
    let target = if rel_path.is_empty() { "." } else { rel_path };
    let (cpath, f) = (cstr(target)?, flags | O_CLOEXEC);
    match openat2_raw(
        root_fd,
        &cpath,
        f,
        mode,
        RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS,
    ) {
        Ok(fd) => Ok(own_fd(fd)),
        Err(ENOSYS) => open_beneath_fallback(root_fd, target, f, mode),
        Err(e) => Err(map_errno(e)),
    }
}

fn open_beneath_fallback(root_fd: i32, target: &str, flags: u64, mode: u64) -> Result<OwnedFd> {
    let parts: Vec<&str> = target
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    if parts.is_empty() {
        return openat_cptr_raw(
            root_fd,
            cstr(".")?.as_ptr().cast(),
            flags | O_NOFOLLOW,
            mode,
        )
        .map(own_fd)
        .map_err(map_errno);
    }
    let mut owned: Option<OwnedFd> = None;
    for (idx, seg) in parts.iter().enumerate() {
        if *seg == ".." {
            return Err(Error::InvalidInput);
        }
        let cur = owned.as_ref().map_or(root_fd, AsRawFd::as_raw_fd);
        let last = idx + 1 == parts.len();
        let (fl, md) = if last {
            (flags | O_NOFOLLOW, mode)
        } else {
            (O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC, 0)
        };
        let next = openat_cptr_raw(cur, cstr(seg)?.as_ptr().cast(), fl, md)
            .map(own_fd)
            .map_err(map_errno)?;
        if last {
            if (flags & O_PATH) != 0 && (fstat_mode(next.as_raw_fd())? & S_IFMT) == S_IFLNK {
                return Err(Error::PermissionDenied);
            }
            return Ok(next);
        }
        owned = Some(next);
    }
    Err(Error::Internal)
}

pub(crate) fn fstat_mode(fd: i32) -> Result<u32> {
    let mut buf = [0u8; 144];
    let bp = buf.as_mut_ptr() as usize;
    // SAFETY: `buf` is a 144-byte stack buffer matching `sizeof(struct stat)` for `fstat(2)` (5).
    raw_unit(unsafe { raw_sys(5, fd as usize, bp, 0, 0, 0) })?;
    Ok(u32::from_ne_bytes([buf[24], buf[25], buf[26], buf[27]]))
}

/// Count non-`.`/`..` entries in an already-open directory fd (`lseek(0)` + `getdents64`).
/// Works even after Landlock blocks `/proc` because it operates solely on the held fd.
pub(crate) fn count_dir_entries(fd: i32) -> Result<usize> {
    // SAFETY: `lseek(2)` (8) with SEEK_SET=0 takes scalar args only.
    raw_unit(unsafe { raw_sys(8, fd as usize, 0, 0, 0, 0) })?;
    let (mut buf, mut count) = ([0u8; 1024], 0usize);
    loop {
        let (bp, blen) = (buf.as_mut_ptr() as usize, buf.len());
        // SAFETY: `buf` is valid writable storage for `getdents64(2)` (217).
        let raw = unsafe { raw_sys(217, fd as usize, bp, blen, 0, 0) };
        let n = decode_raw(raw).map_err(map_errno)?;
        if n == 0 {
            return Ok(count);
        }
        let mut pos = 0;
        while pos + 19 < n {
            let reclen = u16::from_ne_bytes([buf[pos + 16], buf[pos + 17]]) as usize;
            if reclen < 20 || pos + reclen > n {
                return Err(Error::Io);
            }
            let raw_name = &buf[pos + 19..pos + reclen];
            let name = &raw_name[..raw_name
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(raw_name.len())];
            if name != b"." && name != b".." {
                count += 1;
                if count > 1 {
                    return Ok(count);
                }
            }
            pos += reclen;
        }
    }
}

pub(crate) fn decode_seccomp_tsync(ret: isize) -> RawRes<()> {
    if ret == 0 {
        Ok(())
    } else if ret > 0 {
        // SECCOMP_FILTER_FLAG_TSYNC returns the conflicting thread's positive TID without installing.
        Err(EPERM)
    } else {
        decode_raw(ret).map(|_| ())
    }
}

fn dir_path_sys(nr: usize, dirfd: i32, name: &str, arg: usize) -> Result<()> {
    let c = cstr(name)?;
    let (d, p) = (dirfd as usize, c.as_ptr() as usize);
    // SAFETY: `c` is NUL-terminated and alive across `mkdirat`(258)/`unlinkat`(263).
    raw_unit(unsafe { raw_sys(nr, d, p, arg, 0, 0) })
}

pub(crate) fn mkdirat(dirfd: i32, name: &str, mode: u32) -> Result<()> {
    dir_path_sys(258, dirfd, name, mode as usize)
}

pub(crate) fn unlinkat(dirfd: i32, name: &str, flags: i32) -> Result<()> {
    dir_path_sys(263, dirfd, name, flags as usize)
}

pub(crate) fn renameat(olddirfd: i32, old: &str, newdirfd: i32, new: &str) -> Result<()> {
    let (co, cn) = (cstr(old)?, cstr(new)?);
    let (od, op, nd, np) = (
        olddirfd as usize,
        co.as_ptr() as usize,
        newdirfd as usize,
        cn.as_ptr() as usize,
    );
    // SAFETY: `co` and `cn` are NUL-terminated and alive across `renameat(2)` (264).
    raw_unit(unsafe { raw_sys(264, od, op, nd, np, 0) })
}

pub(crate) fn fsync_fd(fd: i32) -> Result<()> {
    // SAFETY: `fsync(2)` (74) takes an integer file descriptor only.
    retry_eintr(|| unsafe { raw_sys(74, fd as usize, 0, 0, 0, 0) })
        .map(|_| ())
        .map_err(map_errno)
}

fn getsockopt_i32(fd: i32, optname: usize) -> RawRes<i32> {
    let (mut val, mut len) = (0i32, size_of::<i32>() as u32);
    let (vp, lp) = (
        (&mut val as *mut i32) as usize,
        (&mut len as *mut u32) as usize,
    );
    // SAFETY: `val` and `len` are valid writable stack locations for `getsockopt(2)` (55, SOL_SOCKET=1).
    decode_raw(unsafe { raw_sys(55, fd as usize, 1, optname, vp, lp) })?;
    Ok(val)
}

pub(crate) fn verify_unix_stream_fd(fd: i32) -> Result<()> {
    if fd < 0 {
        return Err(Error::InvalidInput);
    }
    // SO_DOMAIN=39 (AF_UNIX=1), SO_TYPE=3 (SOCK_STREAM=1)
    let dom = getsockopt_i32(fd, 39).map_err(|_| Error::InvalidInput)?;
    let ty = getsockopt_i32(fd, 3).map_err(|_| Error::InvalidInput)?;
    if dom != 1 || ty != 1 {
        return Err(Error::InvalidInput);
    }
    Ok(())
}

pub(crate) fn adopt_owned_unix_stream(fd: OwnedFd) -> Result<UnixStream> {
    let raw = fd.as_raw_fd();
    verify_unix_stream_fd(raw)?;
    fcntl_set_cloexec_raw(raw, true).map_err(map_errno)?;
    // SAFETY: Sole ownership transferred from `OwnedFd`; verified `AF_UNIX`/`SOCK_STREAM` above.
    let stream = unsafe { UnixStream::from_raw_fd(fd.into_raw_fd()) };
    stream
        .set_nonblocking(true)
        .map_err(|e| e.raw_os_error().map_or(Error::InvalidInput, map_errno))?;
    Ok(stream)
}

pub(crate) fn claim_inherited_unix_stream(raw_fd: i32) -> Result<UnixStream> {
    verify_unix_stream_fd(raw_fd)?;
    adopt_owned_unix_stream(own_fd(raw_fd))
}

pub(crate) fn syncfs(fd: i32) -> Result<()> {
    // SAFETY: `syncfs(2)` (306) takes an integer file descriptor only.
    raw_unit(unsafe { raw_sys(306, fd as usize, 0, 0, 0, 0) })
}

pub(crate) fn sync_all_fs() {
    // SAFETY: `sync(2)` (162) takes no arguments.
    let _ = unsafe { raw_sys(162, 0, 0, 0, 0, 0) };
}

pub(crate) fn mount(
    source: &str,
    target: &str,
    fstype: &str,
    flags: u64,
    data: &str,
) -> Result<()> {
    let (c_src, c_tgt) = (cstr(source)?, cstr(target)?);
    let c_fs = (!fstype.is_empty()).then(|| cstr(fstype)).transpose()?;
    let c_data = (!data.is_empty()).then(|| cstr(data)).transpose()?;
    let (sp, tp) = (c_src.as_ptr() as usize, c_tgt.as_ptr() as usize);
    let fp = c_fs.as_ref().map_or(0, |s| s.as_ptr() as usize);
    let dp = c_data.as_ref().map_or(0, |s| s.as_ptr() as usize);
    // SAFETY: All non-null pointers refer to NUL-terminated `CString`s alive across `mount(2)` (165).
    raw_unit(unsafe { raw_sys(165, sp, tp, fp, flags as usize, dp) })
}

pub(crate) fn umount2(target: &str, flags: i32) -> Result<()> {
    let c_tgt = cstr(target)?;
    // SAFETY: `c_tgt` is NUL-terminated and alive across `umount2(2)` (166).
    raw_unit(unsafe { raw_sys(166, c_tgt.as_ptr() as usize, flags as usize, 0, 0, 0) })
}

pub(crate) fn reboot(cmd: usize) -> Result<()> {
    // SAFETY: `reboot(2)` (169) with standard magic values and null arg pointer touches no user memory.
    raw_unit(unsafe { raw_sys(169, 0xfee1_dead, 672_274_793, cmd, 0, 0) })
}

pub(crate) fn kill(pid: i32, sig: i32) -> Result<()> {
    if pid <= 0 {
        return Err(Error::InvalidInput);
    }
    // SAFETY: `kill(2)` (62) takes scalar pid and signal only.
    raw_unit(unsafe { raw_sys(62, pid as usize, sig as usize, 0, 0, 0) })
}

pub(crate) fn wait4_nohang(pid: i32) -> Result<Option<(u32, i32)>> {
    let mut wstatus: i32 = 0;
    let (p, wp) = (pid as isize as usize, (&mut wstatus as *mut i32) as usize);
    // SAFETY: `wstatus` is valid writable stack storage; rusage pointer is NULL (`wait4` 61, WNOHANG=1).
    match retry_eintr(|| unsafe { raw_sys(61, p, wp, 1, 0, 0) }) {
        Ok(0) | Err(ECHILD) => Ok(None),
        Ok(reaped) => Ok(Some((reaped as u32, wstatus))),
        Err(e) => Err(map_errno(e)),
    }
}

pub(crate) fn epoll_create1(flags: i32) -> Result<OwnedFd> {
    // SAFETY: `epoll_create1(2)` (291) takes scalar flags only.
    raw_fd(unsafe { raw_sys(291, flags as usize, 0, 0, 0, 0) })
}

pub(crate) fn epoll_ctl(epfd: i32, op: i32, fd: i32, event: Option<&EpollEvent>) -> Result<()> {
    let ptr = event.map_or(0, |e| (e as *const EpollEvent) as usize);
    // SAFETY: When `event` is `Some`, `ptr` points to a valid `EpollEvent` for `epoll_ctl(2)` (233).
    raw_unit(unsafe { raw_sys(233, epfd as usize, op as usize, fd as usize, ptr, 0) })
}

pub(crate) fn epoll_wait(epfd: i32, events: &mut [EpollEvent], timeout_ms: i32) -> Result<usize> {
    let (p, n, to) = (
        events.as_mut_ptr() as usize,
        events.len().min(i32::MAX as usize),
        timeout_ms as isize as usize,
    );
    // SAFETY: `events` provides writable storage for `n` `EpollEvent` entries (`epoll_wait` 232).
    match decode_raw(unsafe { raw_sys(232, epfd as usize, p, n, to, 0) }) {
        Ok(cnt) => Ok(cnt),
        Err(EINTR) => Ok(0),
        Err(e) => Err(map_errno(e)),
    }
}

pub(crate) fn timerfd_create(clockid: i32, flags: i32) -> Result<OwnedFd> {
    // SAFETY: `timerfd_create(2)` (283) takes scalar arguments only.
    raw_fd(unsafe { raw_sys(283, clockid as usize, flags as usize, 0, 0, 0) })
}

pub(crate) fn timerfd_settime(fd: i32, flags: i32, new_val: &Itimerspec) -> Result<()> {
    let np = (new_val as *const Itimerspec) as usize;
    // SAFETY: `new_val` points to a valid `Itimerspec`; old_value pointer is NULL (`timerfd_settime` 286).
    raw_unit(unsafe { raw_sys(286, fd as usize, flags as usize, np, 0, 0) })
}

pub(crate) fn pidfd_open_raw(pid: u32, flags: u32) -> RawRes<OwnedFd> {
    // SAFETY: `pidfd_open(2)` (434) takes scalar arguments only.
    decode_raw(unsafe { raw_sys(434, pid as usize, flags as usize, 0, 0, 0) })
        .map(|fd| own_fd(fd as i32))
}

fn access_for_grant(kind: CapabilityKind, read_only: bool, is_dir: bool) -> u64 {
    let dir_r = if is_dir { LL_READ_DIR } else { 0 };
    match kind {
        CapabilityKind::ReadPath => LL_READ_FILE | dir_r,
        CapabilityKind::WritePath if read_only => LL_READ_FILE | dir_r,
        CapabilityKind::WritePath if is_dir => LL_WRITE_DIR,
        CapabilityKind::WritePath => LL_READ_FILE | LL_WRITE_FILE | (1 << 14),
        CapabilityKind::ProcessSpawn => LL_EXEC | LL_READ_FILE | dir_r,
        _ => 0,
    }
}

fn build_seccomp_program(allow_network: bool) -> ([SockFilter; MAX_BPF], usize) {
    struct Bpf([SockFilter; MAX_BPF], usize);
    impl Bpf {
        fn raw(&mut self, code: u16, jt: u8, jf: u8, k: u32) {
            self.0[self.1] = SockFilter { code, jt, jf, k };
            self.1 += 1;
        }
        fn jmp(&mut self, code: u16, t: Option<usize>, f: Option<usize>, k: u32) {
            let jt = t.map_or(0, |d| u8::try_from(d - self.1 - 1).expect("bpf jt"));
            let jf = f.map_or(0, |d| u8::try_from(d - self.1 - 1).expect("bpf jf"));
            self.raw(code, jt, jf, k);
        }
    }
    let ret_allow = 4 + 1 + 1 + BLOCKED_SYSCALLS.len() + 3 + if allow_network { 0 } else { 5 };
    let (ret_eperm, ret_enosys) = (ret_allow + 1, ret_allow + 2);
    assert!(ret_enosys < MAX_BPF);
    let mut b = Bpf([SockFilter::default(); MAX_BPF], 0);
    b.raw(0x20, 0, 0, 4); // LD_W_ABS arch
    b.raw(0x15, 1, 0, 0xC000_003E); // JEQ AUDIT_ARCH_X86_64
    b.raw(0x06, 0, 0, 0x8000_0000); // RET KILL_PROCESS
    b.raw(0x20, 0, 0, 0); // LD_W_ABS nr
    b.jmp(0x35, Some(ret_eperm), None, 0x4000_0000); // JGE x32 -> EPERM
    b.jmp(0x15, Some(ret_enosys), None, 435); // JEQ clone3 -> ENOSYS
    for &nr in &BLOCKED_SYSCALLS {
        b.jmp(0x15, Some(ret_eperm), None, nr);
    }
    b.raw(0x15, 0, 2, 56); // JEQ clone
    b.raw(0x20, 0, 0, 16); // LD_W_ABS args[0] low
    b.jmp(0x45, Some(ret_eperm), Some(ret_allow), CLONE_NEW_ALL); // JSET CLONE_NEW*
    if !allow_network {
        b.jmp(0x15, None, Some(ret_allow), 41); // JEQ socket
        b.raw(0x20, 0, 0, 16); // args[0] low
        b.jmp(0x15, None, Some(ret_eperm), 1); // AF_UNIX
        b.raw(0x20, 0, 0, 20); // args[0] high
        b.jmp(0x15, Some(ret_allow), Some(ret_eperm), 0);
    }
    assert_eq!(b.1, ret_allow);
    b.raw(0x06, 0, 0, 0x7fff_0000); // RET ALLOW
    b.raw(0x06, 0, 0, 0x0005_0000 | (EPERM as u32)); // RET EPERM
    b.raw(0x06, 0, 0, 0x0005_0000 | (ENOSYS as u32)); // RET ENOSYS
    (b.0, b.1)
}

struct IdMap([u8; 32], usize);
impl IdMap {
    fn new(host_id: u32) -> Self {
        let (mut buf, s) = ([0u8; 32], format!("0 {host_id} 1\n"));
        buf[..s.len()].copy_from_slice(s.as_bytes());
        Self(buf, s.len())
    }
    fn as_bytes(&self) -> &[u8] {
        &self.0[..self.1]
    }
}

fn write_proc_self_raw(path_nul: &[u8], data: &[u8]) -> RawRes<()> {
    let fd = openat_cptr_raw(AT_FDCWD, path_nul.as_ptr(), O_WRONLY | O_CLOEXEC, 0)?;
    let res = write_all_raw(fd, data);
    close_raw(fd);
    res
}

struct PreparedRule {
    fd: OwnedFd,
    allowed_access: u64,
}

/// Pre-opened, heap-free-on-apply kernel sandbox state (Landlock ABI >= 3 + seccomp-BPF + namespaces).
pub(crate) struct PreparedSandbox {
    abi: u32,
    handled_fs: u64,
    rules: Vec<PreparedRule>,
    unshare_flags: u64,
    write_userns_maps: bool,
    uid_map: IdMap,
    gid_map: IdMap,
    bpf: [SockFilter; MAX_BPF],
    bpf_len: usize,
}

impl PreparedSandbox {
    pub(crate) fn prepare(policy: &SandboxPolicy, already_sandboxed: bool) -> Result<Self> {
        policy.validate()?;
        // SAFETY: Landlock ABI probe (`landlock_create_ruleset` 444, flags=VERSION=1).
        let abi = decode_raw(unsafe { raw_sys(444, 0, 0, 1, 0, 0) }).map_err(map_errno)? as u32;
        if abi < 3 {
            return Err(Error::Unavailable);
        }
        let handled_fs = LL_FS_V3 | if abi >= 5 { 1 << 15 } else { 0 };
        let allow_net = policy.has_any_grant(CapabilityKind::NetClient)
            || policy.has_any_grant(CapabilityKind::NetBind);
        // SAFETY: `geteuid(2)` (107) and `getegid(2)` (108) take no arguments and never fail.
        let (euid, egid) = unsafe {
            (
                raw_sys(107, 0, 0, 0, 0, 0) as u32,
                raw_sys(108, 0, 0, 0, 0, 0) as u32,
            )
        };
        let base_ns = CLONE_NEWIPC | CLONE_NEWUTS | if allow_net { 0 } else { CLONE_NEWNET };
        let (unshare_flags, write_userns_maps) = match (already_sandboxed, euid) {
            (true, _) => (0, false),
            (false, 0) => (base_ns, false),
            (false, _) => (CLONE_NEWUSER | base_ns, true),
        };
        let (bpf, bpf_len) = build_seccomp_program(allow_net);
        let mut rules = Vec::new();
        for g in &policy.grants {
            if !matches!(
                g.kind,
                CapabilityKind::ReadPath | CapabilityKind::WritePath | CapabilityKind::ProcessSpawn
            ) {
                continue;
            }
            let cpath = cstr(if g.scope == "*" {
                "/"
            } else {
                g.scope.as_str()
            })?;
            let raw =
                match openat2_raw(AT_FDCWD, &cpath, O_PATH | O_CLOEXEC, 0, RESOLVE_NO_SYMLINKS) {
                    Err(ENOSYS) => openat_cptr_raw(
                        AT_FDCWD,
                        cpath.as_ptr().cast(),
                        O_PATH | O_NOFOLLOW | O_CLOEXEC,
                        0,
                    ),
                    other => other,
                };
            let fd = match raw {
                Ok(fd) => own_fd(fd),
                Err(ENOENT) => continue,
                Err(e) => return Err(map_errno(e)),
            };
            let mode = fstat_mode(fd.as_raw_fd())?;
            if (mode & S_IFMT) == S_IFLNK {
                return Err(Error::PermissionDenied);
            }
            let allowed_access =
                access_for_grant(g.kind, g.read_only, (mode & S_IFMT) == S_IFDIR) & handled_fs;
            if allowed_access != 0 {
                rules.push(PreparedRule { fd, allowed_access });
            }
        }
        Ok(Self {
            abi,
            handled_fs,
            rules,
            unshare_flags,
            write_userns_maps,
            uid_map: IdMap::new(euid),
            gid_map: IdMap::new(egid),
            bpf,
            bpf_len,
        })
    }

    /// Apply namespaces, userns uid/gid maps, `NO_NEW_PRIVS`, Landlock, and seccomp(`TSYNC`).
    /// Returns `Err((mutated_kernel_state, errno))`; strictly async-signal-safe (zero heap allocs).
    pub(crate) fn apply_async_signal_safe(&self) -> core::result::Result<(), (bool, i32)> {
        let mut mutated = false;
        if self.unshare_flags != 0 {
            let f = self.unshare_flags as usize;
            // SAFETY: `unshare(2)` (272) takes a scalar bitmask only and is async-signal-safe.
            decode_raw(unsafe { raw_sys(272, f, 0, 0, 0, 0) }).map_err(|e| (false, e))?;
            mutated = true;
            if self.write_userns_maps {
                write_proc_self_raw(b"/proc/self/setgroups\0", b"deny").map_err(|e| (true, e))?;
                write_proc_self_raw(b"/proc/self/uid_map\0", self.uid_map.as_bytes())
                    .map_err(|e| (true, e))?;
                write_proc_self_raw(b"/proc/self/gid_map\0", self.gid_map.as_bytes())
                    .map_err(|e| (true, e))?;
            }
        }
        // SAFETY: `prctl(PR_SET_NO_NEW_PRIVS=38, 1)` (157) takes scalars only and is async-signal-safe.
        decode_raw(unsafe { raw_sys(157, 38, 1, 0, 0, 0) }).map_err(|e| (mutated, e))?;
        mutated = true;

        let attr = LandlockRulesetAttr {
            handled_access_fs: self.handled_fs,
            handled_access_net: 0,
            scoped: if self.abi >= 6 { 0x3 } else { 0 },
        };
        let sz = if self.abi >= 6 {
            size_of::<LandlockRulesetAttr>()
        } else {
            size_of::<u64>()
        };
        let ap = (&attr as *const LandlockRulesetAttr) as usize;
        // SAFETY: `attr` is a valid stack `LandlockRulesetAttr` alive across `landlock_create_ruleset` (444).
        let raw_rfd = unsafe { raw_sys(444, ap, sz, 0, 0, 0) };
        let rfd = decode_raw(raw_rfd).map_err(|e| (mutated, e))? as i32;

        for rule in &self.rules {
            let pa = LandlockPathBeneathAttr {
                allowed_access: rule.allowed_access,
                parent_fd: rule.fd.as_raw_fd(),
            };
            let pp = (&pa as *const LandlockPathBeneathAttr) as usize;
            // SAFETY: `pa` is packed `LandlockPathBeneathAttr` alive across `landlock_add_rule` (445, PATH_BENEATH=1).
            if let Err(e) = decode_raw(unsafe { raw_sys(445, rfd as usize, 1, pp, 0, 0) }) {
                close_raw(rfd);
                return Err((mutated, e));
            }
        }
        // SAFETY: `landlock_restrict_self(2)` (446) takes scalar fd and flags only; async-signal-safe.
        let r = unsafe { raw_sys(446, rfd as usize, 0, 0, 0, 0) };
        close_raw(rfd);
        decode_raw(r).map_err(|e| (mutated, e))?;

        let prog = SockFprog {
            len: self.bpf_len as u16,
            filter: self.bpf.as_ptr(),
        };
        let sp = (&prog as *const SockFprog) as usize;
        // SAFETY: `prog` references `self.bpf` across `seccomp(SET_MODE_FILTER=1, TSYNC=1)` (317).
        let sr = unsafe { raw_sys(317, 1, 1, sp, 0, 0) };
        decode_seccomp_tsync(sr).map_err(|e| (true, e))?;
        Ok(())
    }

    pub(crate) fn apply_current_process(&self) -> core::result::Result<(), (bool, Error)> {
        self.apply_async_signal_safe()
            .map_err(|(m, e)| (m, map_errno(e)))
    }
}

pub(crate) fn configure_child_pre_exec(
    cmd: &mut Command,
    ipc_fd: Option<i32>,
    sandbox: Option<PreparedSandbox>,
) {
    // SAFETY: Closure executes strictly async-signal-safe syscalls with zero heap allocation.
    unsafe {
        cmd.pre_exec(move || {
            if let Some(ref sb) = sandbox {
                sb.apply_async_signal_safe()
                    .map_err(|(_, e)| io::Error::from_raw_os_error(e))?;
            }
            if let Some(src_fd) = ipc_fd {
                if src_fd != 3 {
                    dup2_raw(src_fd, 3).map_err(io::Error::from_raw_os_error)?;
                }
                fcntl_set_cloexec_raw(3, false).map_err(io::Error::from_raw_os_error)?;
            }
            Ok(())
        });
    }
}

#[cfg(test)]
mod tests {
    use super::{EPERM, decode_seccomp_tsync};

    #[test]
    fn seccomp_tsync_rejects_positive_tid_return() {
        assert_eq!(decode_seccomp_tsync(0), Ok(()));
        assert_eq!(decode_seccomp_tsync(4242), Err(EPERM));
        assert_eq!(decode_seccomp_tsync(-22), Err(22));
    }
}

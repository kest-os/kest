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
pub(crate) const EBUSY: i32 = 16;
const ENOSYS: i32 = 38;
const EOPNOTSUPP: i32 = 95;

pub(crate) const AT_FDCWD: i32 = -100;
pub(crate) const O_RDONLY: u64 = 0;
pub(crate) const O_WRONLY: u64 = 1;
pub(crate) const O_RDWR: u64 = 2;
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
pub(crate) const S_IFBLK: u32 = 0x6000;
pub(crate) const S_IFREG: u32 = 0x8000;
const S_IFLNK: u32 = 0xa000;
const RESOLVE_NO_SYMLINKS: u64 = 0x04;
const RESOLVE_BENEATH: u64 = 0x08;

pub(crate) const EPOLL_CTL_ADD: i32 = 1;
pub(crate) const EPOLL_CTL_DEL: i32 = 2;
pub(crate) const EPOLL_CTL_MOD: i32 = 3;
pub(crate) const EPOLLIN: u32 = 0x001;
pub(crate) const EPOLLOUT: u32 = 0x004;
pub(crate) const EPOLLERR: u32 = 0x008;
pub(crate) const EPOLLHUP: u32 = 0x010;
pub(crate) const EPOLLRDHUP: u32 = 0x2000;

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
const MAX_BPF: usize = 128;

// Privileged, escape, io_uring, new-mount-API, cross-process, and keyring syscalls (EPERM).
const BLOCKED_SYSCALLS: [u32; 42] = [
    165, 166, 272, 308, 101, 321, 246, 320, 169, 175, 313, 176, 298, 161, 155, 167, 168, 103, 163,
    172, 173, 304, 323, 425, 426, 427, 428, 429, 430, 431, 432, 433, 442, 457, 458, 467, 310, 311,
    438, 248, 249, 250,
];

// File-metadata mutation syscalls blocked (EPERM) when policy has no writable WritePath grant:
// chmod/fchmod/chown/fchown/lchown/utime/setxattr/lsetxattr/fsetxattr/removexattr/lremovexattr/
// fremovexattr/utimes/fchownat/futimesat/fchmodat/utimensat/fchmodat2/setxattrat/removexattrat/
// file_setattr.
const RO_METADATA_SYSCALLS: [u32; 21] = [
    90, 91, 92, 93, 94, 132, 188, 189, 190, 197, 198, 199, 235, 260, 261, 268, 280, 452, 463, 466,
    469,
];

#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
pub(crate) struct EpollEvent {
    pub events: u32,
    pub data: u64,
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

#[repr(C)]
struct CapUserHeader {
    version: u32,
    pid: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CapUserData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

const _: () = {
    assert!(size_of::<EpollEvent>() == 12 && size_of::<OpenHow>() == 24);
    assert!(size_of::<LandlockRulesetAttr>() == 24 && size_of::<LandlockPathBeneathAttr>() == 12);
    assert!(size_of::<SockFilter>() == 8 && size_of::<SockFprog>() == 16);
    assert!(size_of::<CapUserHeader>() == 8 && size_of::<[CapUserData; 2]>() == 24);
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

fn map_fd(res: RawRes<i32>) -> Result<OwnedFd> {
    res.map(own_fd).map_err(map_errno)
}

pub(crate) fn getpid() -> u32 {
    // SAFETY: `getpid(2)` (39) takes no arguments and never fails.
    (unsafe { raw_sys(39, 0, 0, 0, 0, 0) }) as u32
}

pub(crate) fn geteuid_egid() -> (u32, u32) {
    // SAFETY: `geteuid(2)` (107) and `getegid(2)` (108) take no arguments and never fail.
    unsafe {
        (
            raw_sys(107, 0, 0, 0, 0, 0) as u32,
            raw_sys(108, 0, 0, 0, 0, 0) as u32,
        )
    }
}

/// Validate `spec.uid`/`spec.gid` against current `(euid, egid)` before `fork()`.
pub(crate) fn validate_spawn_ids(
    euid: u32,
    egid: u32,
    sandboxed: bool,
    uid: Option<u32>,
    gid: Option<u32>,
) -> Result<Option<(u32, u32)>> {
    if uid == Some(u32::MAX) || gid == Some(u32::MAX) {
        return Err(Error::InvalidInput);
    }
    if euid == 0 {
        match (sandboxed, uid, gid) {
            (true, Some(u), Some(g)) if u != 0 && g != 0 => Ok(Some((u, g))),
            (true, _, _) => Err(Error::PermissionDenied),
            (false, None, None) | (false, Some(0), Some(0)) => Ok(None),
            (false, u, g) => Ok(Some((u.unwrap_or(euid), g.unwrap_or(egid)))),
        }
    } else if uid.is_some_and(|u| u != euid) || gid.is_some_and(|g| g != egid) {
        Err(Error::PermissionDenied)
    } else {
        Ok(None)
    }
}

fn clear_caps_raw() -> RawRes<()> {
    let mut hdr = CapUserHeader {
        version: 0x2008_0522,
        pid: 0,
    };
    let data = [CapUserData::default(); 2];
    let hp = (&mut hdr as *mut CapUserHeader) as usize;
    // SAFETY: `hdr` and `data` match Linux v3 `capset(2)` (126) ABI and live across the syscall.
    decode_raw(unsafe { raw_sys(126, hp, data.as_ptr() as usize, 0, 0, 0) }).map(|_| ())
}

fn drop_ids_async_signal_safe(uid: u32, gid: u32) -> RawRes<()> {
    let (u, g) = (uid as usize, gid as usize);
    // SAFETY: `setgroups(0, NULL)` (116) takes scalar count=0 and NULL pointer; async-signal-safe.
    decode_raw(unsafe { raw_sys(116, 0, 0, 0, 0, 0) })?;
    // SAFETY: `setresgid(2)` (119) takes scalar gids only; async-signal-safe.
    decode_raw(unsafe { raw_sys(119, g, g, g, 0, 0) })?;
    // SAFETY: `setresuid(2)` (117) takes scalar uids only; async-signal-safe.
    decode_raw(unsafe { raw_sys(117, u, u, u, 0, 0) })?;
    if uid != 0 {
        clear_caps_raw()?;
    }
    Ok(())
}

fn close_raw(fd: i32) {
    // SAFETY: `close(2)` (3) takes an integer fd only.
    let _ = unsafe { raw_sys(3, fd as usize, 0, 0, 0, 0) };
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

fn write_proc_self_raw(path_nul: &[u8], data: &[u8]) -> RawRes<()> {
    let fd = openat_cptr_raw(AT_FDCWD, path_nul.as_ptr(), O_WRONLY | O_CLOEXEC, 0)?;
    let mut off = 0;
    let res = loop {
        if off >= data.len() {
            break Ok(());
        }
        let (p, n) = (data[off..].as_ptr() as usize, data.len() - off);
        // SAFETY: `data[off..]` is valid readable memory of length `n`; async-signal-safe.
        match retry_eintr(|| unsafe { raw_sys(1, fd as usize, p, n, 0, 0) }) {
            Ok(0) => break Err(32), // EPIPE
            Ok(w) => off += w,
            Err(e) => break Err(e),
        }
    };
    close_raw(fd);
    res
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

pub(crate) fn open_abs(path: &str, flags: u64) -> Result<OwnedFd> {
    let c = cstr(path)?;
    map_fd(openat_cptr_raw(
        AT_FDCWD,
        c.as_ptr().cast(),
        flags | O_CLOEXEC,
        0,
    ))
}

pub(crate) fn read_nonblock_raw(fd: i32, buf: &mut [u8]) -> RawRes<usize> {
    let (bp, bl) = (buf.as_mut_ptr() as usize, buf.len());
    // SAFETY: `buf` is valid writable storage of `bl` bytes for `read(2)` (0).
    retry_eintr(|| unsafe { raw_sys(0, fd as usize, bp, bl, 0, 0) })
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
        let dot = cstr(".")?;
        return map_fd(openat_cptr_raw(
            root_fd,
            dot.as_ptr().cast(),
            flags | O_NOFOLLOW,
            mode,
        ));
    }
    let dir_fl = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
    let mut owned: Option<OwnedFd> = None;
    for (idx, &seg) in parts.iter().enumerate() {
        if seg == ".." {
            return Err(Error::InvalidInput);
        }
        let cur = owned.as_ref().map_or(root_fd, AsRawFd::as_raw_fd);
        let last = idx + 1 == parts.len();
        let (fl, md) = if last {
            (flags | O_NOFOLLOW, mode)
        } else {
            (dir_fl, 0)
        };
        let next = map_fd(openat_cptr_raw(cur, cstr(seg)?.as_ptr().cast(), fl, md))?;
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

pub(crate) fn fstat_mode_and_size(fd: i32) -> Result<(u32, u64)> {
    let mut buf = [0u8; 144];
    // SAFETY: `buf` is a 144-byte stack buffer matching `sizeof(struct stat)` for `fstat(2)` (5).
    raw_unit(unsafe { raw_sys(5, fd as usize, buf.as_mut_ptr() as usize, 0, 0, 0) })?;
    let mode = u32::from_ne_bytes([buf[24], buf[25], buf[26], buf[27]]);
    let raw_size = i64::from_ne_bytes([
        buf[48], buf[49], buf[50], buf[51], buf[52], buf[53], buf[54], buf[55],
    ]);
    let size = u64::try_from(raw_size).map_err(|_| Error::Io)?;
    Ok((mode, size))
}

pub(crate) fn fstat_mode(fd: i32) -> Result<u32> {
    Ok(fstat_mode_and_size(fd)?.0)
}

/// Count non-`.`/`..` entries in an already-open directory fd (`lseek(0)` + `getdents64`).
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
            let end = raw_name
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(raw_name.len());
            if &raw_name[..end] != b"." && &raw_name[..end] != b".." {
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

pub(crate) fn fchownat_nofollow(dirfd: i32, name: &str, uid: u32, gid: u32) -> Result<()> {
    let c = cstr(name)?;
    let (d, p, u, g) = (
        dirfd as usize,
        c.as_ptr() as usize,
        uid as usize,
        gid as usize,
    );
    // SAFETY: `c` is NUL-terminated for `fchownat(2)` (260, AT_SYMLINK_NOFOLLOW=0x100).
    raw_unit(unsafe { raw_sys(260, d, p, u, g, 0x100) })
}

pub(crate) fn set_interface_up(name: &str, up: bool) -> Result<()> {
    if name.is_empty() || name.len() >= 16 || name.as_bytes().contains(&0) {
        return Err(Error::InvalidInput);
    }
    // SAFETY: `socket(AF_INET=2, SOCK_DGRAM|SOCK_CLOEXEC, 0)` (41) takes scalar args.
    let sock = raw_fd(unsafe { raw_sys(41, 2, 2 | 0o2000000, 0, 0, 0) })?;
    let mut ifr = [0u8; 40];
    ifr[..name.len()].copy_from_slice(name.as_bytes());
    let (fd, ptr) = (sock.as_raw_fd() as usize, ifr.as_mut_ptr() as usize);
    // SAFETY: `ifr` is a valid 40-byte `struct ifreq` for `SIOCGIFFLAGS`(0x8913).
    raw_unit(unsafe { raw_sys(16, fd, 0x8913, ptr, 0, 0) })?;
    let cur = i16::from_ne_bytes([ifr[16], ifr[17]]);
    ifr[16..18].copy_from_slice(&(if up { cur | 1 } else { cur & !1 }).to_ne_bytes());
    // SAFETY: `ifr` holds updated flags for `ioctl(SIOCSIFFLAGS=0x8914)` (16).
    raw_unit(unsafe { raw_sys(16, fd, 0x8914, ptr, 0, 0) })
}

pub(crate) fn rtnetlink_exchange(req: &[u8]) -> Result<Vec<u8>> {
    if !(16..=65_536).contains(&req.len()) {
        return Err(Error::InvalidInput);
    }
    // SAFETY: `socket(AF_NETLINK=16, SOCK_RAW|SOCK_CLOEXEC, NETLINK_ROUTE=0)` (41) uses scalar args.
    let sock = raw_fd(unsafe { raw_sys(41, 16, 3 | 0o2000000, 0, 0, 0) })?;
    let (fd, sa) = (
        sock.as_raw_fd() as usize,
        [16u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    );
    // SAFETY: `sa` is a valid 12-byte `sockaddr_nl` (`AF_NETLINK`) for `bind(2)` (49).
    raw_unit(unsafe { raw_sys(49, fd, sa.as_ptr() as usize, 12, 0, 0) })?;
    let (rp, rl) = (req.as_ptr() as usize, req.len());
    // SAFETY: `req` is valid for `rl` bytes across `sendto(2)` (44).
    let _ = retry_eintr(|| unsafe { raw_sys(44, fd, rp, rl, 0, 0) }).map_err(map_errno)?;
    let (mut out, mut buf) = (Vec::new(), [0u8; 8192]);
    for _ in 0..32 {
        let bp = buf.as_mut_ptr() as usize;
        // SAFETY: `buf` is valid writable memory for 8192 bytes across `recvfrom(2)` (45).
        let n = retry_eintr(|| unsafe { raw_sys(45, fd, bp, 8192, 0, 0) }).map_err(map_errno)?;
        let n = n as usize;
        if n < 16 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
        let (mut off, mut done) = (0usize, false);
        while off + 16 <= n {
            let b = &buf[off..off + 8];
            let mlen = u32::from_ne_bytes([b[0], b[1], b[2], b[3]]) as usize;
            done |= matches!(u16::from_ne_bytes([b[4], b[5]]), 2 | 3) || (b[6] & 2) == 0;
            off = if mlen < 16 {
                n
            } else {
                off + ((mlen + 3) & !3)
            };
        }
        if done {
            break;
        }
    }
    Ok(out)
}

pub(crate) fn renameat(olddirfd: i32, old: &str, newdirfd: i32, new: &str) -> Result<()> {
    let (co, cn) = (cstr(old)?, cstr(new)?);
    let (od, nd) = (olddirfd as usize, newdirfd as usize);
    // SAFETY: `co` and `cn` are NUL-terminated and alive across `renameat(2)` (264).
    raw_unit(unsafe { raw_sys(264, od, co.as_ptr() as usize, nd, cn.as_ptr() as usize, 0) })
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
    // SO_DOMAIN=39 (AF_UNIX=1), SO_TYPE=3 (SOCK_STREAM=1)
    if fd >= 0 && getsockopt_i32(fd, 39) == Ok(1) && getsockopt_i32(fd, 3) == Ok(1) {
        Ok(())
    } else {
        Err(Error::InvalidInput)
    }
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

pub(crate) fn mount_raw(src: &str, tgt: &str, fs: &str, fl: u64, data: &str) -> RawRes<()> {
    let cs = |s: &str| CString::new(s).map_err(|_| 22);
    let (c_src, c_tgt) = (cs(src)?, cs(tgt)?);
    let c_fs = (!fs.is_empty()).then(|| cs(fs)).transpose()?;
    let c_dt = (!data.is_empty()).then(|| cs(data)).transpose()?;
    let (sp, tp) = (c_src.as_ptr() as usize, c_tgt.as_ptr() as usize);
    let fp = c_fs.as_ref().map_or(0, |s| s.as_ptr() as usize);
    let dp = c_dt.as_ref().map_or(0, |s| s.as_ptr() as usize);
    // SAFETY: All non-null pointers refer to NUL-terminated `CString`s alive across `mount(2)` (165).
    decode_raw(unsafe { raw_sys(165, sp, tp, fp, fl as usize, dp) }).map(|_| ())
}

pub(crate) fn mount(src: &str, tgt: &str, fs: &str, fl: u64, data: &str) -> Result<()> {
    mount_raw(src, tgt, fs, fl, data).map_err(map_errno)
}

pub(crate) fn umount_nofollow(target: &str) -> Result<()> {
    let c_tgt = cstr(target)?;
    // SAFETY: `c_tgt` is NUL-terminated and alive across `umount2(2)` (166, UMOUNT_NOFOLLOW=8).
    raw_unit(unsafe { raw_sys(166, c_tgt.as_ptr() as usize, 8, 0, 0, 0) })
}

pub(crate) fn reboot_machine(restart: bool) -> Result<()> {
    let cmd = if restart { 0x0123_4567 } else { 0x4321_fedc };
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

pub(crate) fn epoll_create_cloexec() -> Result<OwnedFd> {
    // SAFETY: `epoll_create1(EPOLL_CLOEXEC)` (291) takes scalar flags only.
    raw_fd(unsafe { raw_sys(291, 0o2000000, 0, 0, 0, 0) })
}

pub(crate) fn epoll_ctl(epfd: i32, op: i32, fd: i32, event: Option<&EpollEvent>) -> Result<()> {
    let ptr = event.map_or(0, |e| (e as *const EpollEvent) as usize);
    // SAFETY: When `event` is `Some`, `ptr` points to a valid `EpollEvent` for `epoll_ctl(2)` (233).
    raw_unit(unsafe { raw_sys(233, epfd as usize, op as usize, fd as usize, ptr, 0) })
}

pub(crate) fn epoll_wait(epfd: i32, events: &mut [EpollEvent], timeout_ms: i32) -> Result<usize> {
    let (p, n) = (
        events.as_mut_ptr() as usize,
        events.len().min(i32::MAX as usize),
    );
    let to = timeout_ms as isize as usize;
    // SAFETY: `events` provides writable storage for `n` `EpollEvent` entries (`epoll_wait` 232).
    match decode_raw(unsafe { raw_sys(232, epfd as usize, p, n, to, 0) }) {
        Ok(cnt) => Ok(cnt),
        Err(EINTR) => Ok(0),
        Err(e) => Err(map_errno(e)),
    }
}

pub(crate) fn create_timerfd_ns(rem_ns: u64) -> Result<OwnedFd> {
    // SAFETY: `timerfd_create(CLOCK_MONOTONIC=1, TFD_CLOEXEC|TFD_NONBLOCK)` (283) takes scalars only.
    let tfd = raw_fd(unsafe { raw_sys(283, 1, 0o2004000, 0, 0, 0) })?;
    let (flags, spec): (usize, [i64; 4]) = if rem_ns == 0 {
        (1, [0, 0, 0, 1]) // TFD_TIMER_ABSTIME at 1ns (already expired)
    } else {
        (
            0,
            [
                0,
                0,
                (rem_ns / 1_000_000_000) as i64,
                (rem_ns % 1_000_000_000) as i64,
            ],
        )
    };
    let (fd, sp) = (tfd.as_raw_fd() as usize, spec.as_ptr() as usize);
    // SAFETY: `spec` is `[i64; 4]` (32 bytes) matching `struct itimerspec` for `timerfd_settime` (286).
    raw_unit(unsafe { raw_sys(286, fd, flags, sp, 0, 0) })?;
    Ok(tfd)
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

fn build_seccomp_program(
    allow_network: bool,
    allow_metadata_write: bool,
) -> ([SockFilter; MAX_BPF], usize) {
    let meta: &[u32] = if allow_metadata_write {
        &[]
    } else {
        &RO_METADATA_SYSCALLS
    };
    let ret_allow = 6
        + BLOCKED_SYSCALLS.len()
        + meta.len()
        + if allow_metadata_write { 0 } else { 5 }
        + 3
        + if allow_network { 0 } else { 5 };
    let (ret_eperm, ret_enosys) = (ret_allow + 1, ret_allow + 2);
    assert!(ret_enosys < MAX_BPF);
    let (mut buf, mut n) = ([SockFilter::default(); MAX_BPF], 0usize);
    macro_rules! raw {
        ($c:expr, $jt:expr, $jf:expr, $k:expr) => {{
            buf[n] = SockFilter {
                code: $c,
                jt: $jt,
                jf: $jf,
                k: $k,
            };
            n += 1;
        }};
    }
    macro_rules! off {
        ($dst:expr) => {
            u8::try_from($dst - n - 1).expect("bpf jmp")
        };
    }
    raw!(0x20, 0, 0, 4); // LD_W_ABS arch
    raw!(0x15, 1, 0, 0xC000_003E); // JEQ AUDIT_ARCH_X86_64
    raw!(0x06, 0, 0, 0x8000_0000); // RET KILL_PROCESS
    raw!(0x20, 0, 0, 0); // LD_W_ABS nr
    raw!(0x35, off!(ret_eperm), 0, 0x4000_0000); // JGE x32 -> EPERM
    raw!(0x15, off!(ret_enosys), 0, 435); // JEQ clone3 -> ENOSYS
    for &nr in BLOCKED_SYSCALLS.iter().chain(meta) {
        raw!(0x15, off!(ret_eperm), 0, nr);
    }
    if !allow_metadata_write {
        // Block inode-flag ioctls (FS_IOC_SETFLAGS, FS_IOC_FSSETXATTR, FS_IOC32_SETFLAGS) -> EPERM.
        raw!(0x15, 0, 4, 16); // JEQ ioctl; skip 4 -> clone if not ioctl
        raw!(0x20, 0, 0, 24); // LD_W_ABS args[1] low (ioctl cmd)
        raw!(0x15, off!(ret_eperm), 0, 0x4008_6602);
        raw!(0x15, off!(ret_eperm), 0, 0x401c_5820);
        raw!(0x15, off!(ret_eperm), off!(ret_allow), 0x4004_6602);
    }
    raw!(0x15, 0, 2, 56); // JEQ clone
    raw!(0x20, 0, 0, 16); // LD_W_ABS args[0] low
    raw!(0x45, off!(ret_eperm), off!(ret_allow), CLONE_NEW_ALL);
    if !allow_network {
        raw!(0x15, 0, off!(ret_allow), 41); // JEQ socket
        raw!(0x20, 0, 0, 16); // args[0] low
        raw!(0x15, 0, off!(ret_eperm), 1); // AF_UNIX
        raw!(0x20, 0, 0, 20); // args[0] high
        raw!(0x15, off!(ret_allow), off!(ret_eperm), 0);
    }
    assert_eq!(n, ret_allow);
    raw!(0x06, 0, 0, 0x7fff_0000); // RET ALLOW
    raw!(0x06, 0, 0, 0x0005_0000 | (EPERM as u32)); // RET EPERM
    raw!(0x06, 0, 0, 0x0005_0000 | (ENOSYS as u32)); // RET ENOSYS
    (buf, n)
}

fn fmt_id_map(host_id: u32) -> ([u8; 32], usize) {
    let (mut buf, s) = ([0u8; 32], format!("0 {host_id} 1\n"));
    buf[..s.len()].copy_from_slice(s.as_bytes());
    (buf, s.len())
}

/// Pre-opened, heap-free-on-apply kernel sandbox state (Landlock ABI >= 3 + seccomp-BPF + namespaces).
pub(crate) struct PreparedSandbox {
    abi: u32,
    handled_fs: u64,
    rules: Vec<(OwnedFd, u64)>,
    unshare_flags: u64,
    write_userns_maps: bool,
    drop_ids: Option<(u32, u32)>,
    uid_map: ([u8; 32], usize),
    gid_map: ([u8; 32], usize),
    bpf: [SockFilter; MAX_BPF],
    bpf_len: usize,
}

impl PreparedSandbox {
    pub(crate) fn prepare(
        policy: &SandboxPolicy,
        already_sandboxed: bool,
        drop_ids: Option<(u32, u32)>,
    ) -> Result<Self> {
        policy.validate()?;
        // SAFETY: Landlock ABI probe (`landlock_create_ruleset` 444, flags=VERSION=1).
        let abi = decode_raw(unsafe { raw_sys(444, 0, 0, 1, 0, 0) }).map_err(map_errno)? as u32;
        if abi < 3 {
            return Err(Error::Unavailable);
        }
        let handled_fs = LL_FS_V3 | if abi >= 5 { 1 << 15 } else { 0 };
        let allow_net = policy.has_any_grant(CapabilityKind::NetClient)
            || policy.has_any_grant(CapabilityKind::NetBind);
        let (euid, egid) = geteuid_egid();
        let base_ns = CLONE_NEWIPC | CLONE_NEWUTS | if allow_net { 0 } else { CLONE_NEWNET };
        let (unshare_flags, write_userns_maps) = match (already_sandboxed, euid) {
            (true, _) => (0, false),
            (false, 0) => (base_ns, false),
            (false, _) => (CLONE_NEWUSER | base_ns, true),
        };
        let (bpf, bpf_len) = build_seccomp_program(allow_net, policy.has_writable_path());
        let mut rules = Vec::new();
        for g in &policy.grants {
            if access_for_grant(g.kind, g.read_only, true) == 0 {
                continue;
            }
            let cpath = cstr(if g.scope == "*" { "/" } else { &g.scope })?;
            let p_fl = O_PATH | O_CLOEXEC;
            let raw = match openat2_raw(AT_FDCWD, &cpath, p_fl, 0, RESOLVE_NO_SYMLINKS) {
                Err(ENOSYS) => {
                    openat_cptr_raw(AT_FDCWD, cpath.as_ptr().cast(), p_fl | O_NOFOLLOW, 0)
                }
                other => other,
            };
            let fd = match raw {
                Ok(fd) => own_fd(fd),
                Err(ENOENT) => continue,
                Err(e) => return Err(map_errno(e)),
            };
            let mode = fstat_mode(fd.as_raw_fd())? & S_IFMT;
            if mode == S_IFLNK {
                return Err(Error::PermissionDenied);
            }
            let access = access_for_grant(g.kind, g.read_only, mode == S_IFDIR) & handled_fs;
            if access != 0 {
                rules.push((fd, access));
            }
        }
        Ok(Self {
            abi,
            handled_fs,
            rules,
            unshare_flags,
            write_userns_maps,
            drop_ids,
            uid_map: fmt_id_map(euid),
            gid_map: fmt_id_map(egid),
            bpf,
            bpf_len,
        })
    }

    /// Apply namespaces, userns maps, optional uid/gid+cap drop, `NO_NEW_PRIVS`, Landlock, and seccomp(`TSYNC`).
    pub(crate) fn apply_async_signal_safe(&self) -> core::result::Result<(), (bool, i32)> {
        let mut mutated = false;
        if self.unshare_flags != 0 {
            let f = self.unshare_flags as usize;
            // SAFETY: `unshare(2)` (272) takes a scalar bitmask only and is async-signal-safe.
            decode_raw(unsafe { raw_sys(272, f, 0, 0, 0, 0) }).map_err(|e| (false, e))?;
            mutated = true;
            if self.write_userns_maps {
                let maps: [(&[u8], &[u8]); 3] = [
                    (b"/proc/self/setgroups\0", b"deny"),
                    (b"/proc/self/uid_map\0", &self.uid_map.0[..self.uid_map.1]),
                    (b"/proc/self/gid_map\0", &self.gid_map.0[..self.gid_map.1]),
                ];
                for (p, d) in maps {
                    write_proc_self_raw(p, d).map_err(|e| (true, e))?;
                }
            }
        }
        if let Some((uid, gid)) = self.drop_ids {
            drop_ids_async_signal_safe(uid, gid).map_err(|e| (true, e))?;
            mutated = true;
        }
        // SAFETY: `prctl(PR_SET_NO_NEW_PRIVS=38, 1)` (157) takes scalars only and is async-signal-safe.
        decode_raw(unsafe { raw_sys(157, 38, 1, 0, 0, 0) }).map_err(|e| (mutated, e))?;
        mutated = true;
        let scoped = if self.abi >= 6 { 0x3 } else { 0 };
        let attr = LandlockRulesetAttr {
            handled_access_fs: self.handled_fs,
            handled_access_net: 0,
            scoped,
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
        for (fd, allowed_access) in &self.rules {
            let pa = LandlockPathBeneathAttr {
                allowed_access: *allowed_access,
                parent_fd: fd.as_raw_fd(),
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
        decode_seccomp_tsync(unsafe { raw_sys(317, 1, 1, sp, 0, 0) }).map_err(|e| (true, e))
    }
}

pub(crate) fn configure_child_pre_exec(
    cmd: &mut Command,
    ipc_fd: Option<i32>,
    sandbox: Option<PreparedSandbox>,
    drop_ids: Option<(u32, u32)>,
) {
    // SAFETY: Closure executes strictly async-signal-safe syscalls with zero heap allocation.
    unsafe {
        cmd.pre_exec(move || {
            let ioe = io::Error::from_raw_os_error;
            if let Some(ref sb) = sandbox {
                sb.apply_async_signal_safe().map_err(|(_, e)| ioe(e))?;
            } else if let Some((uid, gid)) = drop_ids {
                drop_ids_async_signal_safe(uid, gid).map_err(ioe)?;
            }
            if let Some(src_fd) = ipc_fd {
                if src_fd != 3 {
                    // SAFETY: `dup2(2)` (33) takes scalar fds only and is async-signal-safe.
                    retry_eintr(|| raw_sys(33, src_fd as usize, 3, 0, 0, 0)).map_err(ioe)?;
                }
                fcntl_set_cloexec_raw(3, false).map_err(ioe)?;
            }
            Ok(())
        });
    }
}

const BPF_ATTR_SIZE: usize = 168;

fn put_u32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn put_u64(buf: &mut [u8], off: usize, v: u64) {
    buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

fn put_name16(buf: &mut [u8], off: usize, name: &str) {
    let bytes = name.as_bytes();
    let n = bytes.len().min(15);
    buf[off..off + n].copy_from_slice(&bytes[..n]);
}

/// Load a `BPF_PROG_TYPE_STRUCT_OPS` eBPF program via `bpf(BPF_PROG_LOAD)` (`__NR_bpf = 321`).
pub(crate) fn bpf_prog_load_struct_ops(
    name: &str,
    insns: &[[u8; 8]],
    attach_btf_id: u32,
    member_idx: u32,
    flags: u32,
) -> Result<OwnedFd> {
    let count = u32::try_from(insns.len()).map_err(|_| Error::InvalidInput)?;
    let license = b"GPL\0";
    let mut attr = [0u8; BPF_ATTR_SIZE];
    put_u32(&mut attr, 0, 27); // BPF_PROG_TYPE_STRUCT_OPS
    put_u32(&mut attr, 4, count);
    put_u64(&mut attr, 8, insns.as_ptr() as u64);
    put_u64(&mut attr, 16, license.as_ptr() as u64);
    put_u32(&mut attr, 44, flags);
    put_name16(&mut attr, 48, name);
    put_u32(&mut attr, 68, member_idx);
    put_u32(&mut attr, 108, attach_btf_id);
    // SAFETY: `attr`, `insns` (`count` 8-byte instructions), and NUL-terminated `license` all
    // outlive the `bpf(BPF_PROG_LOAD = 5)` syscall; `BPF_PROG_LOAD` returns a new owned fd >= 0.
    let raw = decode_raw(unsafe { raw_sys(321, 5, attr.as_mut_ptr() as usize, attr.len(), 0, 0) })
        .map_err(map_errno)? as i32;
    // SAFETY: Kernel `BPF_PROG_LOAD` returned a fresh non-negative owned file descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

/// Load a user BTF blob via `bpf(BPF_BTF_LOAD = 18)` returning a new owned BTF fd.
pub(crate) fn bpf_btf_load(blob: &[u8]) -> Result<OwnedFd> {
    let len = u32::try_from(blob.len()).map_err(|_| Error::InvalidInput)?;
    let mut attr = [0u8; BPF_ATTR_SIZE];
    put_u64(&mut attr, 0, blob.as_ptr() as u64);
    put_u32(&mut attr, 16, len);
    // SAFETY: `attr` and `blob` (`len` bytes) are valid for reads during `bpf(BPF_BTF_LOAD = 18)`.
    let raw = decode_raw(unsafe { raw_sys(321, 18, attr.as_mut_ptr() as usize, attr.len(), 0, 0) })
        .map_err(map_errno)? as i32;
    // SAFETY: Kernel `BPF_BTF_LOAD` returned a fresh non-negative owned file descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

/// Create a `BPF_MAP_TYPE_STRUCT_OPS` map with `BPF_F_LINK` via `bpf(BPF_MAP_CREATE = 0)`.
pub(crate) fn bpf_struct_ops_map_create(
    name: &str,
    value_size: u32,
    user_btf_fd: &OwnedFd,
    wrapper_btf_id: u32,
) -> Result<OwnedFd> {
    let mut attr = [0u8; BPF_ATTR_SIZE];
    put_u32(&mut attr, 0, 26); // BPF_MAP_TYPE_STRUCT_OPS
    put_u32(&mut attr, 4, 4); // key_size = sizeof(u32)
    put_u32(&mut attr, 8, value_size);
    put_u32(&mut attr, 12, 1); // max_entries = 1
    put_u32(&mut attr, 16, 8192); // BPF_F_LINK
    put_name16(&mut attr, 28, name);
    put_u32(&mut attr, 48, user_btf_fd.as_raw_fd() as u32);
    put_u32(&mut attr, 60, wrapper_btf_id);
    // SAFETY: `attr` contains only scalar fields/fd and outlives `bpf(BPF_MAP_CREATE = 0)`.
    let raw = decode_raw(unsafe { raw_sys(321, 0, attr.as_mut_ptr() as usize, attr.len(), 0, 0) })
        .map_err(map_errno)? as i32;
    // SAFETY: Kernel `BPF_MAP_CREATE` returned a fresh non-negative owned file descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

/// Update key `0` of a `u32`-keyed BPF map via `bpf(BPF_MAP_UPDATE_ELEM = 2)`.
pub(crate) fn bpf_map_update_u32(map_fd: &OwnedFd, key: u32, value: &[u8]) -> Result<()> {
    let mut attr = [0u8; BPF_ATTR_SIZE];
    put_u32(&mut attr, 0, map_fd.as_raw_fd() as u32);
    put_u64(&mut attr, 8, (&raw const key) as u64);
    put_u64(&mut attr, 16, value.as_ptr() as u64);
    // SAFETY: `attr`, `&key` (4 bytes), and `value` (map `value_size` bytes) all outlive the
    // `bpf(BPF_MAP_UPDATE_ELEM = 2)` syscall and are only read by the kernel.
    decode_raw(unsafe { raw_sys(321, 2, attr.as_mut_ptr() as usize, attr.len(), 0, 0) })
        .map_err(map_errno)?;
    Ok(())
}

/// Attach a `BPF_MAP_TYPE_STRUCT_OPS` map via `bpf(BPF_LINK_CREATE = 28)` (`BPF_STRUCT_OPS = 44`).
pub(crate) fn bpf_link_create_struct_ops(map_fd: &OwnedFd) -> Result<OwnedFd> {
    let mut attr = [0u8; BPF_ATTR_SIZE];
    put_u32(&mut attr, 0, map_fd.as_raw_fd() as u32);
    put_u32(&mut attr, 8, 44); // BPF_STRUCT_OPS
    // SAFETY: `attr` contains only scalar fields/fd and outlives `bpf(BPF_LINK_CREATE = 28)`.
    let raw = decode_raw(unsafe { raw_sys(321, 28, attr.as_mut_ptr() as usize, attr.len(), 0, 0) })
        .map_err(map_errno)? as i32;
    // SAFETY: Kernel `BPF_LINK_CREATE` returned a fresh non-negative owned file descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

/// Query block device size in bytes via Linux `ioctl(fd, BLKGETSIZE64, &mut u64)`.
pub(crate) fn ioctl_blkgetsize64(fd: i32) -> Result<u64> {
    const BLKGETSIZE64: usize = 0x8008_1272;
    let mut size: u64 = 0;
    // SAFETY: `ioctl(2)` (16) with `BLKGETSIZE64` writes one `u64` into `&mut size`.
    decode_raw(unsafe {
        raw_sys(
            16,
            fd as usize,
            BLKGETSIZE64,
            (&raw mut size) as usize,
            0,
            0,
        )
    })
    .map_err(map_errno)?;
    Ok(size)
}

/// Ask Linux kernel to re-read partition table via `ioctl(fd, BLKRRPART, 0)`.
pub(crate) fn ioctl_blkrrpart(fd: i32) -> Result<()> {
    const BLKRRPART: usize = 0x125f;
    // SAFETY: `ioctl(2)` (16) with `BLKRRPART` takes no pointer argument (0).
    decode_raw(unsafe { raw_sys(16, fd as usize, BLKRRPART, 0, 0, 0) }).map_err(map_errno)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seccomp_tsync_bpf_capset_and_spawn_id_validation() {
        assert_eq!(decode_seccomp_tsync(0), Ok(()));
        assert_eq!(decode_seccomp_tsync(4242), Err(EPERM));
        assert_eq!(decode_seccomp_tsync(-22), Err(22));
        assert_eq!(clear_caps_raw(), Ok(()));
        for n in [false, true] {
            assert!(build_seccomp_program(n, false).1 > build_seccomp_program(n, true).1);
        }
        let (d, inv, n) = (Err(Error::PermissionDenied), Err(Error::InvalidInput), None);
        let (s0, s8, s9, sn, sm) = (Some(0), Some(8), Some(9), Some(65534), Some(u32::MAX));
        let chk = |e, g, s, u, gi, r| assert_eq!(validate_spawn_ids(e, g, s, u, gi), r);
        chk(0, 0, true, n, n, d);
        chk(0, 0, true, s0, sn, d);
        chk(0, 0, true, sn, s0, d);
        chk(9, 9, true, s8, s9, d);
        chk(9, 9, false, s0, s0, d);
        chk(0, 0, true, sm, sn, inv);
        chk(0, 0, true, sn, sm, inv);
        chk(0, 0, false, sm, n, inv);
        chk(0, 0, false, n, sm, inv);
        chk(0, 0, true, s9, s9, Ok(Some((9, 9))));
        chk(0, 0, false, n, n, Ok(None));
        chk(9, 9, true, n, n, Ok(None));
        chk(9, 9, true, s9, s9, Ok(None));
    }
}

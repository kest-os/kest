//! Audited Linux `x86_64` PTY backend (raw `asm!` syscalls, zero `libc`) and deterministic `SimPty`.
//!
//! Sole module in `kest-term` permitted to contain `unsafe` code; every `unsafe` occurrence
//! carries an adjacent `// SAFETY:` justification verified by `./kest check`.

use core::arch::asm;
use core::mem::{align_of, size_of};
use std::collections::VecDeque;
use std::ffi::CString;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use kest_proto::{Error, Result};

/// Linux UAPI `TIOCGWINSZ`, `TIOCSWINSZ`, `TIOCSCTTY`, `TIOCGPTN`, `TIOCSPTLCK`.
pub const TIOCGWINSZ: usize = 0x5413;
pub const TIOCSWINSZ: usize = 0x5414;
pub const TIOCSCTTY: usize = 0x540E;
pub const TIOCGPTN: usize = 0x8004_5430;
pub const TIOCSPTLCK: usize = 0x4004_5431;

/// Linux UAPI `struct winsize` (exact 8-byte C ABI layout).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Winsize {
    pub ws_row: u16,
    pub ws_col: u16,
    pub ws_xpixel: u16,
    pub ws_ypixel: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct KernelSigaction {
    sa_handler: usize,
    sa_flags: usize,
    sa_restorer: usize,
    sa_mask: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Rlimit {
    rlim_cur: u64,
    rlim_max: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Timespec {
    tv_sec: i64,
    tv_nsec: i64,
}

const _: () = {
    assert!(size_of::<Winsize>() == 8 && align_of::<Winsize>() == 2);
    assert!(size_of::<KernelSigaction>() == 32);
    assert!(size_of::<Rlimit>() == 16);
    assert!(size_of::<Timespec>() == 16);
};

/// Decode a Linux `wait4(2)` status word into a terminal exit code, returning `None` for
/// non-terminal stop/continue statuses (`WIFSTOPPED` / `WIFCONTINUED`).
#[inline]
pub const fn decode_wait_status(wstatus: i32) -> Option<i32> {
    let low = wstatus & 0x7F;
    if low == 0 {
        Some((wstatus >> 8) & 0xFF)
    } else if low != 0x7F && wstatus != 0xFFFF {
        Some(128 + low)
    } else {
        None
    }
}

/// Abstract PTY backend implemented by both [`SimPty`] (deterministic tests) and [`LinuxPty`].
pub trait PtyBackend {
    /// Non-blocking read of child output bytes (`Ok(0)` on EOF, `Err(WouldBlock)` if empty).
    fn read(&mut self, buf: &mut [u8]) -> Result<usize>;

    /// Non-blocking write of host input bytes (`&[]` returns `Ok(0)`; `LinuxPty` returns
    /// `Err(Error::BrokenPipe)` when the kernel reports `EIO`/`EPIPE`, while `SimPty` returns
    /// `Err(Error::BrokenPipe)` once the simulated slave is marked closed).
    fn write(&mut self, data: &[u8]) -> Result<usize>;

    /// Update terminal window dimensions (`cols`, `rows`).
    fn resize(&mut self, cols: u16, rows: u16) -> Result<()>;

    /// Poll whether the child process has terminated, returning its exit code once reaped.
    fn child_exited(&mut self) -> Result<Option<i32>>;
}

/// Deterministic in-memory PTY for Tier 1 simulation and unit/integration testing.
#[derive(Clone, Debug)]
pub struct SimPty {
    pty_to_host: VecDeque<u8>,
    host_to_pty: Vec<u8>,
    cols: u16,
    rows: u16,
    resize_history: Vec<(u16, u16)>,
    exit_status: Option<i32>,
    eof: bool,
}

impl SimPty {
    pub fn new(cols: u16, rows: u16) -> Self {
        Self {
            pty_to_host: VecDeque::new(),
            host_to_pty: Vec::new(),
            cols: cols.max(1),
            rows: rows.max(1),
            resize_history: Vec::new(),
            exit_status: None,
            eof: false,
        }
    }

    pub fn push_child_output(&mut self, data: &[u8]) {
        self.pty_to_host.extend(data.iter().copied());
    }

    pub fn take_host_writes(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.host_to_pty)
    }

    pub fn host_writes(&self) -> &[u8] {
        &self.host_to_pty
    }

    pub fn set_exit_status(&mut self, code: i32) {
        self.exit_status = Some(code);
        self.eof = true;
    }

    pub fn close_child_side(&mut self) {
        self.eof = true;
    }

    pub const fn size(&self) -> (u16, u16) {
        (self.cols, self.rows)
    }

    pub fn resize_history(&self) -> &[(u16, u16)] {
        &self.resize_history
    }
}

impl PtyBackend for SimPty {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.pty_to_host.is_empty() {
            return if self.eof {
                Ok(0)
            } else {
                Err(Error::WouldBlock)
            };
        }
        let mut count = 0;
        while count < buf.len()
            && let Some(b) = self.pty_to_host.pop_front()
        {
            buf[count] = b;
            count += 1;
        }
        Ok(count)
    }

    fn write(&mut self, data: &[u8]) -> Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        if self.eof {
            return Err(Error::BrokenPipe);
        }
        self.host_to_pty.extend_from_slice(data);
        Ok(data.len())
    }

    fn resize(&mut self, cols: u16, rows: u16) -> Result<()> {
        if cols == 0 || rows == 0 {
            return Err(Error::InvalidInput);
        }
        self.cols = cols;
        self.rows = rows;
        self.resize_history.push((cols, rows));
        Ok(())
    }

    fn child_exited(&mut self) -> Result<Option<i32>> {
        Ok(self.exit_status)
    }
}

// Audited Linux x86_64 raw syscall layer (zero libc/rustix/nix, zero /proc|/sys).

type RawRes<T> = core::result::Result<T, i32>;

const SYS_READ: usize = 0;
const SYS_WRITE: usize = 1;
const SYS_CLOSE: usize = 3;
const SYS_RT_SIGACTION: usize = 13;
const SYS_RT_SIGPROCMASK: usize = 14;
const SYS_IOCTL: usize = 16;
const SYS_DUP2: usize = 33;
const SYS_NANOSLEEP: usize = 35;
const SYS_CLONE: usize = 56;
const SYS_EXECVE: usize = 59;
const SYS_WAIT4: usize = 61;
const SYS_KILL: usize = 62;
const SYS_FCNTL: usize = 72;
const SYS_GETRLIMIT: usize = 97;
const SYS_SETSID: usize = 112;
const SYS_EXIT_GROUP: usize = 231;
const SYS_OPENAT: usize = 257;
const SYS_PIPE2: usize = 293;
const SYS_CLOSE_RANGE: usize = 436;

const AT_FDCWD: usize = (-100isize) as usize;
const O_RDWR: usize = 0o2;
const O_NOCTTY: usize = 0o400;
const O_NONBLOCK: usize = 0o4000;
const O_CLOEXEC: usize = 0o2000000;
const F_DUPFD_CLOEXEC: usize = 1030;
const RLIMIT_NOFILE: usize = 7;
const SIG_SETMASK: usize = 2;

const SIGHUP: i32 = 1;
const SIGKILL: i32 = 9;
const SIGCHLD: usize = 17;
const WNOHANG: usize = 1;

const EINTR: i32 = 4;
const EIO: i32 = 5;
const ECHILD: i32 = 10;
const EAGAIN: i32 = 11;
const EINVAL: i32 = 22;
const EPIPE: i32 = 32;
const ENOSYS: i32 = 38;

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

fn retry_eintr(mut f: impl FnMut() -> isize) -> RawRes<usize> {
    loop {
        match decode_raw(f()) {
            Err(EINTR) => continue,
            other => return other,
        }
    }
}

fn map_errno(errno: i32) -> Error {
    match errno {
        2 | 3 => Error::NotFound,
        1 | 13 => Error::PermissionDenied,
        17 => Error::AlreadyExists,
        22 | 9 | 20 | 21 | 36 => Error::InvalidInput,
        EAGAIN => Error::WouldBlock,
        EPIPE | 104 => Error::BrokenPipe,
        ENOSYS => Error::Unavailable,
        _ => Error::Io,
    }
}

fn own_fd(fd: i32) -> OwnedFd {
    // SAFETY: Caller transfers sole ownership of a freshly opened valid OS file descriptor.
    unsafe { OwnedFd::from_raw_fd(fd) }
}

fn close_raw(fd: i32) {
    // SAFETY: `close(2)` takes a scalar file descriptor and performs no memory dereference.
    let _ = unsafe { raw_sys(SYS_CLOSE, fd as usize, 0, 0, 0, 0) };
}

fn fcntl_dupfd_cloexec_raw(fd: i32, min_fd: i32) -> RawRes<i32> {
    // SAFETY: `fcntl(F_DUPFD_CLOEXEC)` takes scalar fd and min_fd arguments only; async-signal-safe.
    decode_raw(unsafe {
        raw_sys(
            SYS_FCNTL,
            fd as usize,
            F_DUPFD_CLOEXEC,
            min_fd as usize,
            0,
            0,
        )
    })
    .map(|n| n as i32)
}

fn relocate_owned_above_stdio(fd: OwnedFd) -> Result<OwnedFd> {
    if fd.as_raw_fd() > 2 {
        return Ok(fd);
    }
    let relocated = fcntl_dupfd_cloexec_raw(fd.as_raw_fd(), 3).map_err(map_errno)?;
    drop(fd);
    Ok(own_fd(relocated))
}

fn openat_raw(path_nul: *const u8, flags: usize) -> RawRes<i32> {
    let p = path_nul as usize;
    // SAFETY: Caller guarantees `path_nul` is a valid NUL-terminated path alive across `openat`.
    retry_eintr(|| unsafe { raw_sys(SYS_OPENAT, AT_FDCWD, p, flags, 0, 0) }).map(|fd| fd as i32)
}

fn read_raw(fd: i32, buf: &mut [u8]) -> RawRes<usize> {
    let (bp, bl) = (buf.as_mut_ptr() as usize, buf.len());
    // SAFETY: `buf` is valid writable storage of `bl` bytes for `read(2)`.
    retry_eintr(|| unsafe { raw_sys(SYS_READ, fd as usize, bp, bl, 0, 0) })
}

fn write_raw(fd: i32, data: &[u8]) -> RawRes<usize> {
    let (dp, dl) = (data.as_ptr() as usize, data.len());
    // SAFETY: `data` is valid readable memory of `dl` bytes for `write(2)`.
    retry_eintr(|| unsafe { raw_sys(SYS_WRITE, fd as usize, dp, dl, 0, 0) })
}

fn ioctl_ptr_raw(fd: i32, req: usize, arg: usize) -> RawRes<usize> {
    // SAFETY: Caller guarantees `arg` matches the Linux UAPI pointer/scalar expected by `req`.
    retry_eintr(|| unsafe { raw_sys(SYS_IOCTL, fd as usize, req, arg, 0, 0) })
}

fn pipe2_cloexec() -> Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0i32; 2];
    let p = fds.as_mut_ptr() as usize;
    // SAFETY: `fds` is a valid 2-element `i32` array for `pipe2(2)` with `O_CLOEXEC`.
    decode_raw(unsafe { raw_sys(SYS_PIPE2, p, O_CLOEXEC, 0, 0, 0) }).map_err(map_errno)?;
    Ok((own_fd(fds[0]), own_fd(fds[1])))
}

fn kill_raw(pid: i32, sig: i32) -> RawRes<()> {
    let p = pid as isize as usize;
    // SAFETY: `kill(2)` takes scalar pid/pgid and signal number only.
    decode_raw(unsafe { raw_sys(SYS_KILL, p, sig as usize, 0, 0, 0) }).map(|_| ())
}

fn wait4_raw(pid: i32, flags: usize) -> RawRes<Option<(i32, i32)>> {
    let mut wstatus: i32 = 0;
    let (p, wp) = (pid as isize as usize, (&mut wstatus as *mut i32) as usize);
    // SAFETY: `wstatus` is valid writable stack storage; `rusage` pointer is NULL (`0`).
    match retry_eintr(|| unsafe { raw_sys(SYS_WAIT4, p, wp, flags, 0, 0) }) {
        Ok(0) => Ok(None),
        Ok(reaped) => Ok(Some((reaped as i32, wstatus))),
        Err(e) => Err(e),
    }
}

fn nanosleep_ms(ms: u32) {
    let ts = Timespec {
        tv_sec: i64::from(ms / 1000),
        tv_nsec: i64::from(ms % 1000) * 1_000_000,
    };
    let tp = (&ts as *const Timespec) as usize;
    // SAFETY: `ts` is a valid 16-byte stack `struct timespec`; `rem` pointer is NULL (`0`).
    let _ = unsafe { raw_sys(SYS_NANOSLEEP, tp, 0, 0, 0, 0) };
}

fn wait_reaped_nohang(pid: i32) -> bool {
    match wait4_raw(pid, WNOHANG) {
        Ok(Some((_, st))) => decode_wait_status(st).is_some(),
        Err(ECHILD) => true,
        _ => false,
    }
}

fn poll_reap_bounded(pid: i32, retries: usize) -> bool {
    for _ in 0..retries {
        if wait_reaped_nohang(pid) {
            return true;
        }
        nanosleep_ms(1);
    }
    wait_reaped_nohang(pid)
}

fn close_fds_above_stdio_raw(keep_fd: i32) -> RawRes<()> {
    let mut need_fallback = false;
    if keep_fd > 3 {
        // SAFETY: `close_range(2)` takes scalar fd bounds and flags=0; async-signal-safe.
        match decode_raw(unsafe { raw_sys(SYS_CLOSE_RANGE, 3, (keep_fd - 1) as usize, 0, 0, 0) }) {
            Ok(_) => {}
            Err(ENOSYS) => need_fallback = true,
            Err(e) => return Err(e),
        }
    }
    if !need_fallback && let Some(next_fd) = (keep_fd as u32).checked_add(1) {
        // SAFETY: `close_range(2)` takes scalar fd bounds and flags=0; async-signal-safe.
        match decode_raw(unsafe {
            raw_sys(
                SYS_CLOSE_RANGE,
                next_fd as usize,
                u32::MAX as usize,
                0,
                0,
                0,
            )
        }) {
            Ok(_) => {}
            Err(ENOSYS) => need_fallback = true,
            Err(e) => return Err(e),
        }
    }
    if need_fallback {
        let mut rl = Rlimit::default();
        let rp = (&mut rl as *mut Rlimit) as usize;
        // SAFETY: `rl` is valid 16-byte stack `struct rlimit` for `getrlimit(RLIMIT_NOFILE)`.
        decode_raw(unsafe { raw_sys(SYS_GETRLIMIT, RLIMIT_NOFILE, rp, 0, 0, 0) })?;
        let max_fd = rl.rlim_cur.min(i32::MAX as u64) as i32;
        for fd in 3..max_fd {
            if fd != keep_fd {
                close_raw(fd);
            }
        }
    }
    Ok(())
}

fn reset_child_signals_raw() -> RawRes<()> {
    let empty_mask: u64 = 0;
    let mp = (&empty_mask as *const u64) as usize;
    // SAFETY: `rt_sigprocmask(SIG_SETMASK=2, &0, NULL, 8)` unblocks all signals; async-signal-safe.
    decode_raw(unsafe { raw_sys(SYS_RT_SIGPROCMASK, SIG_SETMASK, mp, 0, 8, 0) })?;
    let dfl = KernelSigaction::default();
    let ap = (&dfl as *const KernelSigaction) as usize;
    for sig in 1usize..=64 {
        if matches!(sig, 9 | 19 | 32 | 33) {
            continue;
        }
        // SAFETY: `rt_sigaction(sig, &SIG_DFL, NULL, 8)` resets disposition; async-signal-safe.
        match decode_raw(unsafe { raw_sys(SYS_RT_SIGACTION, sig, ap, 0, 8, 0) }) {
            Ok(_) | Err(EINVAL) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn read_pty_fd(fd: i32, buf: &mut [u8]) -> Result<usize> {
    if buf.is_empty() {
        return Ok(0);
    }
    match read_raw(fd, buf) {
        Ok(n) => Ok(n),
        Err(EAGAIN) => Err(Error::WouldBlock),
        // Linux PTY master returns EIO when the last slave descriptor closes (EOF).
        Err(EIO) => Ok(0),
        Err(e) => Err(map_errno(e)),
    }
}

fn write_pty_fd(fd: i32, data: &[u8]) -> Result<usize> {
    if data.is_empty() {
        return Ok(0);
    }
    match write_raw(fd, data) {
        Ok(n) => Ok(n),
        Err(EAGAIN) => Err(Error::WouldBlock),
        Err(EIO | EPIPE) => Err(Error::BrokenPipe),
        Err(e) => Err(map_errno(e)),
    }
}

fn get_winsize(fd: i32) -> Result<Winsize> {
    let mut ws = Winsize::default();
    ioctl_ptr_raw(fd, TIOCGWINSZ, (&mut ws as *mut Winsize) as usize).map_err(map_errno)?;
    Ok(ws)
}

fn set_winsize(fd: i32, cols: u16, rows: u16) -> Result<()> {
    if cols == 0 || rows == 0 {
        return Err(Error::InvalidInput);
    }
    let ws = Winsize {
        ws_row: rows,
        ws_col: cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    ioctl_ptr_raw(fd, TIOCSWINSZ, (&ws as *const Winsize) as usize).map_err(map_errno)?;
    Ok(())
}

fn format_pts_path(ptn: u32) -> [u8; 32] {
    let mut buf = [0u8; 32];
    let s = format!("/dev/pts/{ptn}");
    buf[..s.len()].copy_from_slice(s.as_bytes());
    buf
}

fn open_ptmx_configured(cols: u16, rows: u16) -> Result<(OwnedFd, u32)> {
    if cols == 0 || rows == 0 {
        return Err(Error::InvalidInput);
    }
    let raw = openat_raw(
        c"/dev/ptmx".as_ptr().cast(),
        O_RDWR | O_NOCTTY | O_CLOEXEC | O_NONBLOCK,
    )
    .map_err(map_errno)?;
    let master = own_fd(raw);
    let unlock: i32 = 0;
    ioctl_ptr_raw(raw, TIOCSPTLCK, (&unlock as *const i32) as usize).map_err(map_errno)?;
    let mut ptn: u32 = 0;
    ioctl_ptr_raw(raw, TIOCGPTN, (&mut ptn as *mut u32) as usize).map_err(map_errno)?;
    set_winsize(raw, cols, rows)?;
    Ok((master, ptn))
}

fn child_fail(err_write_fd: i32, errno: i32) -> ! {
    let _ = write_raw(err_write_fd, &errno.to_ne_bytes());
    close_raw(err_write_fd);
    loop {
        // SAFETY: `exit_group(127)` terminates only the forked child immediately; async-signal-safe.
        let _ = unsafe { raw_sys(SYS_EXIT_GROUP, 127, 0, 0, 0, 0) };
    }
}

/// Owned slave-side PTY descriptor returned by [`LinuxPty::open_pair`] for loopback testing.
#[derive(Debug)]
pub struct SlaveFd {
    fd: OwnedFd,
}

impl SlaveFd {
    pub fn as_raw_fd(&self) -> i32 {
        self.fd.as_raw_fd()
    }
    pub fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        read_pty_fd(self.fd.as_raw_fd(), buf)
    }
    pub fn write(&mut self, data: &[u8]) -> Result<usize> {
        write_pty_fd(self.fd.as_raw_fd(), data)
    }
    pub fn winsize(&self) -> Result<Winsize> {
        get_winsize(self.fd.as_raw_fd())
    }
}

/// Real Linux PTY master backed by `/dev/ptmx` + `/dev/pts/<n>` and raw `x86_64` syscalls.
#[derive(Debug)]
pub struct LinuxPty {
    master: OwnedFd,
    child_pid: Option<i32>,
    exit_status: Option<i32>,
    cols: u16,
    rows: u16,
    ptn: u32,
}

impl LinuxPty {
    /// Open a configured `(LinuxPty, SlaveFd)` pair without spawning a child process.
    pub fn open_pair(cols: u16, rows: u16) -> Result<(Self, SlaveFd)> {
        let (master, ptn) = open_ptmx_configured(cols, rows)?;
        let slave_path = format_pts_path(ptn);
        let slave_raw = openat_raw(
            slave_path.as_ptr(),
            O_RDWR | O_NOCTTY | O_CLOEXEC | O_NONBLOCK,
        )
        .map_err(map_errno)?;
        Ok((
            Self {
                master,
                child_pid: None,
                exit_status: None,
                cols,
                rows,
                ptn,
            },
            SlaveFd {
                fd: own_fd(slave_raw),
            },
        ))
    }

    /// Spawn `program` with `args` and `env` attached to a fresh controlling Linux PTY.
    ///
    /// Automatically supplies `TERM=xterm-256color` when `env` does not specify `TERM`,
    /// relocates internal fds out of `0..=2`, resets child signals to `SIG_DFL` with an
    /// unblocked mask, and closes inherited fds above stdio before `execve`.
    pub fn spawn(
        program: &str,
        args: &[&str],
        env: &[(&str, &str)],
        cols: u16,
        rows: u16,
    ) -> Result<Self> {
        if program.is_empty() {
            return Err(Error::InvalidInput);
        }
        // Prepare all C strings and pointer arrays BEFORE clone so child does zero allocations.
        let prog_c = CString::new(program).map_err(|_| Error::InvalidInput)?;
        let mut argv_c = Vec::with_capacity(args.len() + 1);
        argv_c.push(prog_c.clone());
        for &arg in args {
            argv_c.push(CString::new(arg).map_err(|_| Error::InvalidInput)?);
        }
        let mut argv_ptrs: Vec<*const u8> =
            argv_c.iter().map(|s| s.as_ptr().cast::<u8>()).collect();
        argv_ptrs.push(core::ptr::null());

        let mut has_term = false;
        let mut env_c = Vec::with_capacity(env.len() + 1);
        for &(k, v) in env {
            if k.is_empty() || k.contains('=') || k.as_bytes().contains(&0) {
                return Err(Error::InvalidInput);
            }
            has_term |= k == "TERM";
            env_c.push(CString::new(format!("{k}={v}")).map_err(|_| Error::InvalidInput)?);
        }
        if !has_term {
            env_c.push(CString::new("TERM=xterm-256color").map_err(|_| Error::InvalidInput)?);
        }
        let mut env_ptrs: Vec<*const u8> = env_c.iter().map(|s| s.as_ptr().cast::<u8>()).collect();
        env_ptrs.push(core::ptr::null());

        let (master, ptn) = open_ptmx_configured(cols, rows)?;
        let master = relocate_owned_above_stdio(master)?;
        let slave_path = format_pts_path(ptn);
        let (err_read, err_write) = pipe2_cloexec()?;
        // Guarantee `err_write` never occupies fds 0..=2 so child `dup2` cannot clobber it.
        let err_write = relocate_owned_above_stdio(err_write)?;
        let (master_raw, err_r_raw, err_w_raw) = (
            master.as_raw_fd(),
            err_read.as_raw_fd(),
            err_write.as_raw_fd(),
        );

        // SAFETY: `clone(SIGCHLD, 0, 0, 0, 0)` forks a new child process; child runs strictly
        // async-signal-safe raw syscalls with pre-allocated pointers before `execve`/`exit_group`.
        let pid = decode_raw(unsafe { raw_sys(SYS_CLONE, SIGCHLD, 0, 0, 0, 0) })
            .map_err(map_errno)? as i32;

        if pid == 0 {
            close_raw(err_r_raw);
            close_raw(master_raw);
            if let Err(e) = reset_child_signals_raw() {
                child_fail(err_w_raw, e);
            }
            // SAFETY: `setsid(2)` takes no arguments and creates a new session; async-signal-safe.
            if let Err(e) = decode_raw(unsafe { raw_sys(SYS_SETSID, 0, 0, 0, 0, 0) }) {
                child_fail(err_w_raw, e);
            }
            let mut slave_fd = match openat_raw(slave_path.as_ptr(), O_RDWR) {
                Ok(fd) => fd,
                Err(e) => child_fail(err_w_raw, e),
            };
            // Relocate `slave_fd` above 0..=2 before dup2 so dup2(0/1/2) never closes it early.
            if slave_fd <= 2 {
                let relocated = match fcntl_dupfd_cloexec_raw(slave_fd, 3) {
                    Ok(fd) => fd,
                    Err(e) => child_fail(err_w_raw, e),
                };
                close_raw(slave_fd);
                slave_fd = relocated;
            }
            if let Err(e) = ioctl_ptr_raw(slave_fd, TIOCSCTTY, 0) {
                child_fail(err_w_raw, e);
            }
            for target_fd in 0usize..=2 {
                // SAFETY: `dup2(2)` takes scalar file descriptors only; async-signal-safe.
                if let Err(e) = retry_eintr(|| unsafe {
                    raw_sys(SYS_DUP2, slave_fd as usize, target_fd, 0, 0, 0)
                }) {
                    child_fail(err_w_raw, e);
                }
            }
            close_raw(slave_fd);
            if let Err(e) = close_fds_above_stdio_raw(err_w_raw) {
                child_fail(err_w_raw, e);
            }
            // SAFETY: `prog_c`, `argv_ptrs`, and `env_ptrs` are pre-built NUL-terminated arrays
            // living on this stack frame; `execve(2)` replaces the process image on success.
            let err = match decode_raw(unsafe {
                raw_sys(
                    SYS_EXECVE,
                    prog_c.as_ptr() as usize,
                    argv_ptrs.as_ptr() as usize,
                    env_ptrs.as_ptr() as usize,
                    0,
                    0,
                )
            }) {
                Ok(_) => EIO,
                Err(e) => e,
            };
            child_fail(err_w_raw, err);
        }

        drop(err_write);
        let mut err_bytes = [0u8; 4];
        let mut read_total = 0usize;
        while read_total < 4 {
            match read_raw(err_r_raw, &mut err_bytes[read_total..]) {
                Ok(0) => break,
                Ok(n) => read_total += n,
                Err(e) => {
                    drop(err_read);
                    let _ = kill_raw(pid, SIGKILL);
                    let _ = poll_reap_bounded(pid, 25);
                    return Err(map_errno(e));
                }
            }
        }
        drop(err_read);
        if read_total == 4 {
            let _ = poll_reap_bounded(pid, 25);
            return Err(map_errno(i32::from_ne_bytes(err_bytes)));
        }

        Ok(Self {
            master,
            child_pid: Some(pid),
            exit_status: None,
            cols,
            rows,
            ptn,
        })
    }

    pub fn master_raw_fd(&self) -> i32 {
        self.master.as_raw_fd()
    }
    pub const fn child_pid(&self) -> Option<u32> {
        match self.child_pid {
            Some(pid) if pid > 0 => Some(pid as u32),
            _ => None,
        }
    }
    pub const fn ptn(&self) -> u32 {
        self.ptn
    }
    pub const fn size(&self) -> (u16, u16) {
        (self.cols, self.rows)
    }
    pub fn winsize(&self) -> Result<Winsize> {
        get_winsize(self.master.as_raw_fd())
    }
}

impl PtyBackend for LinuxPty {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        read_pty_fd(self.master.as_raw_fd(), buf)
    }

    fn write(&mut self, data: &[u8]) -> Result<usize> {
        write_pty_fd(self.master.as_raw_fd(), data)
    }

    fn resize(&mut self, cols: u16, rows: u16) -> Result<()> {
        set_winsize(self.master.as_raw_fd(), cols, rows)?;
        self.cols = cols;
        self.rows = rows;
        Ok(())
    }

    fn child_exited(&mut self) -> Result<Option<i32>> {
        if let Some(code) = self.exit_status {
            return Ok(Some(code));
        }
        let Some(pid) = self.child_pid else {
            return Ok(None);
        };
        match wait4_raw(pid, WNOHANG) {
            Ok(None) => Ok(None),
            Ok(Some((_, wstatus))) => {
                if let Some(code) = decode_wait_status(wstatus) {
                    self.exit_status = Some(code);
                    self.child_pid = None;
                    Ok(Some(code))
                } else {
                    // WIFSTOPPED / WIFCONTINUED: child has not exited; retain `child_pid`.
                    Ok(None)
                }
            }
            Err(ECHILD) => {
                self.child_pid = None;
                Ok(self.exit_status)
            }
            Err(e) => Err(map_errno(e)),
        }
    }
}

impl Drop for LinuxPty {
    fn drop(&mut self) {
        if let Some(pid) = self.child_pid.take() {
            if wait_reaped_nohang(pid) {
                return;
            }
            let _ = kill_raw(-pid, SIGHUP);
            let _ = kill_raw(pid, SIGHUP);
            if poll_reap_bounded(pid, 5) {
                return;
            }
            let _ = kill_raw(-pid, SIGKILL);
            let _ = kill_raw(pid, SIGKILL);
            let _ = poll_reap_bounded(pid, 20);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_pty_spawn_reports_error_when_stdio_fds_0_1_2_truly_closed() {
        const F_GETFD: usize = 1;
        const EBADF: i32 = 9;
        if std::env::var_os("KEST_CLOSED_STDIO_IN_PROC").is_some() {
            // Close fds 0, 1, 2 AFTER Rust std::rt startup so sanitize_standard_fds cannot reopen them.
            close_raw(0);
            close_raw(1);
            close_raw(2);
            for fd in 0usize..=2 {
                // SAFETY: `fcntl(fd, F_GETFD, 0)` only queries descriptor status.
                if decode_raw(unsafe { raw_sys(SYS_FCNTL, fd, F_GETFD, 0, 0, 0) }) != Err(EBADF) {
                    std::process::exit(3);
                }
            }
            let res = LinuxPty::spawn("/nonexistent-kest-binary-xyz", &[], &[], 80, 24);
            let code = if res.err() == Some(Error::NotFound) {
                0
            } else {
                2
            };
            std::process::exit(code);
        }

        let exe = std::env::current_exe().expect("current_exe");
        let status = std::process::Command::new(exe)
            .args([
                "--exact",
                "pty::tests::linux_pty_spawn_reports_error_when_stdio_fds_0_1_2_truly_closed",
                "--nocapture",
            ])
            .env("KEST_CLOSED_STDIO_IN_PROC", "1")
            .status()
            .expect("run in-process closed-stdio probe");
        assert!(
            status.success(),
            "closed-stdio probe failed with status {status:?}"
        );
    }
}

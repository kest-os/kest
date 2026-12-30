//! Audited Linux Unix-socket `SCM_RIGHTS` transport, `memfd_create`, and inode `stat` helpers.
//!
//! Allowlisted for `unsafe` in `tools/kest/budgets.toml`; every `unsafe` occurrence has an
//! adjacent `// SAFETY:` proof comment and uses direct `x86_64` Linux syscalls.

use core::arch::asm;
use core::mem::size_of;
use std::ffi::CString;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use kest_proto::{Error, Result};

/// Maximum ancillary file descriptors accepted or sent in a single `sendmsg`/`recvmsg`.
pub const MAX_FDS_PER_MSG: usize = 8;

const EINTR: i32 = 4;
const EAGAIN: i32 = 11;
const SOL_SOCKET: i32 = 1;
const SCM_RIGHTS: i32 = 1;
const MSG_CTRUNC: i32 = 0x08;
const MSG_DONTWAIT: usize = 0x40;
const MSG_NOSIGNAL: usize = 0x4000;
const MSG_CMSG_CLOEXEC: usize = 0x4000_0000;
const MFD_CLOEXEC: usize = 0x0001;

const S_IFMT: u32 = 0xf000;
const S_IFREG: u32 = 0x8000;

const MINIMAL_XKB_KEYMAP: &[u8] = b"\
xkb_keymap {\n\
xkb_keycodes \"evdev\" { minimum=8; maximum=255; <ESC>=9; <AE01>=10; <AE02>=11; <AE03>=12; <AE04>=13; <AE05>=14; <AE06>=15; <AE07>=16; <AE08>=17; <AE09>=18; <AE10>=19; <AE11>=20; <AE12>=21; <BKSP>=22; <TAB>=23; <AD01>=24; <AD02>=25; <AD03>=26; <AD04>=27; <AD05>=28; <AD06>=29; <AD07>=30; <AD08>=31; <AD09>=32; <AD10>=33; <AD11>=34; <AD12>=35; <RTRN>=36; <LCTL>=37; <AC01>=38; <AC02>=39; <AC03>=40; <AC04>=41; <AC05>=42; <AC06>=43; <AC07>=44; <AC08>=45; <AC09>=46; <AC10>=47; <AC11>=48; <TLDE>=49; <LFSH>=50; <BKSL>=51; <AB01>=52; <AB02>=53; <AB03>=54; <AB04>=55; <AB05>=56; <AB06>=57; <AB07>=58; <AB08>=59; <AB09>=60; <AB10>=61; <RTSH>=62; <LALT>=64; <SPCE>=65; <CAPS>=66; <UP>=111; <LEFT>=113; <RGHT>=114; <DOWN>=116; <DELE>=119; };\n\
xkb_types \"basic\" { virtual_modifiers NumLock,Alt; type \"ONE_LEVEL\" { modifiers=none; level_name[Level1]=\"Any\"; }; type \"TWO_LEVEL\" { modifiers=Shift; map[Shift]=Level2; level_name[Level1]=\"Base\"; level_name[Level2]=\"Shift\"; }; type \"ALPHABETIC\" { modifiers=Shift+Lock; map[Shift]=Level2; map[Lock]=Level2; level_name[Level1]=\"Base\"; level_name[Level2]=\"Caps\"; }; };\n\
xkb_compatibility \"basic\" { interpret Shift_L+AnyOf(all) { action=SetMods(modifiers=Shift); }; interpret Shift_R+AnyOf(all) { action=SetMods(modifiers=Shift); }; interpret Control_L+AnyOf(all) { action=SetMods(modifiers=Control); }; interpret Alt_L+AnyOf(all) { action=SetMods(modifiers=Mod1); }; interpret Caps_Lock+AnyOf(all) { action=LockMods(modifiers=Lock); }; interpret Any+AnyOf(all) { action=SetMods(modifiers=modMapMods); }; };\n\
xkb_symbols \"us\" { name[group1]=\"English (US)\"; key <ESC>{[Escape]}; key <AE01>{[1,exclam]}; key <AE02>{[2,at]}; key <AE03>{[3,numbersign]}; key <AE04>{[4,dollar]}; key <AE05>{[5,percent]}; key <AE06>{[6,asciicircum]}; key <AE07>{[7,ampersand]}; key <AE08>{[8,asterisk]}; key <AE09>{[9,parenleft]}; key <AE10>{[0,parenright]}; key <AE11>{[minus,underscore]}; key <AE12>{[equal,plus]}; key <BKSP>{[BackSpace]}; key <TAB>{[Tab,ISO_Left_Tab]}; key <AD01>{[q,Q]}; key <AD02>{[w,W]}; key <AD03>{[e,E]}; key <AD04>{[r,R]}; key <AD05>{[t,T]}; key <AD06>{[y,Y]}; key <AD07>{[u,U]}; key <AD08>{[i,I]}; key <AD09>{[o,O]}; key <AD10>{[p,P]}; key <AD11>{[bracketleft,braceleft]}; key <AD12>{[bracketright,braceright]}; key <RTRN>{[Return]}; key <LCTL>{[Control_L]}; key <AC01>{[a,A]}; key <AC02>{[s,S]}; key <AC03>{[d,D]}; key <AC04>{[f,F]}; key <AC05>{[g,G]}; key <AC06>{[h,H]}; key <AC07>{[j,J]}; key <AC08>{[k,K]}; key <AC09>{[l,L]}; key <AC10>{[semicolon,colon]}; key <AC11>{[apostrophe,quotedbl]}; key <TLDE>{[grave,asciitilde]}; key <LFSH>{[Shift_L]}; key <BKSL>{[backslash,bar]}; key <AB01>{[z,Z]}; key <AB02>{[x,X]}; key <AB03>{[c,C]}; key <AB04>{[v,V]}; key <AB05>{[b,B]}; key <AB06>{[n,N]}; key <AB07>{[m,M]}; key <AB08>{[comma,less]}; key <AB09>{[period,greater]}; key <AB10>{[slash,question]}; key <RTSH>{[Shift_R]}; key <LALT>{[Alt_L]}; key <SPCE>{[space]}; key <CAPS>{[Caps_Lock]}; key <UP>{[Up]}; key <LEFT>{[Left]}; key <RGHT>{[Right]}; key <DOWN>{[Down]}; key <DELE>{[Delete]}; modifier_map Shift{<LFSH>,<RTSH>}; modifier_map Lock{<CAPS>}; modifier_map Control{<LCTL>}; modifier_map Mod1{<LALT>}; };\n\
};\n\0";

#[repr(C)]
struct IoVec {
    iov_base: *mut u8,
    iov_len: usize,
}

#[repr(C)]
struct MsgHdr {
    msg_name: *mut u8,
    msg_namelen: u32,
    _pad0: u32,
    msg_iov: *mut IoVec,
    msg_iovlen: usize,
    msg_control: *mut u8,
    msg_controllen: usize,
    msg_flags: i32,
    _pad1: i32,
}

impl MsgHdr {
    fn new(iov: &mut IoVec, ctrl: *mut u8, ctrl_len: usize) -> Self {
        Self {
            msg_name: core::ptr::null_mut(),
            msg_namelen: 0,
            _pad0: 0,
            msg_iov: iov,
            msg_iovlen: 1,
            msg_control: ctrl,
            msg_controllen: ctrl_len,
            msg_flags: 0,
            _pad1: 0,
        }
    }
}

#[repr(C)]
struct CMsgHdr {
    cmsg_len: usize,
    cmsg_level: i32,
    cmsg_type: i32,
}

const _: () = {
    assert!(size_of::<IoVec>() == 16);
    assert!(size_of::<MsgHdr>() == 56);
    assert!(size_of::<CMsgHdr>() == 16);
};

const fn cmsg_align(len: usize) -> usize {
    (len + 7) & !7
}
const fn cmsg_len(payload: usize) -> usize {
    size_of::<CMsgHdr>() + payload
}
const fn cmsg_space(payload: usize) -> usize {
    cmsg_align(size_of::<CMsgHdr>()) + cmsg_align(payload)
}

const CTRL_BUF_LEN: usize = cmsg_space(MAX_FDS_PER_MSG * size_of::<RawFd>());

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

fn decode_raw(ret: isize) -> core::result::Result<usize, i32> {
    if (-4095..=-1).contains(&ret) {
        Err((-ret) as i32)
    } else {
        Ok(ret as usize)
    }
}

fn retry_eintr(mut f: impl FnMut() -> isize) -> core::result::Result<usize, i32> {
    loop {
        match decode_raw(f()) {
            Err(EINTR) => continue,
            other => return other,
        }
    }
}

fn map_errno(errno: i32) -> Error {
    match errno {
        1 | 13 => Error::PermissionDenied,
        2 => Error::NotFound,
        9 | 22 => Error::InvalidInput,
        EAGAIN => Error::WouldBlock,
        32 | 104 | 107 => Error::BrokenPipe,
        _ => Error::Io,
    }
}

fn close_raw(fd: RawFd) {
    // SAFETY: Closing a kernel file descriptor obtained from `recvmsg`.
    let _ = unsafe { raw_sys(3, fd as usize, 0, 0, 0, 0) };
}

/// Query `(st_dev, st_ino)` for `path` without following symlinks (`lstat(2)`, syscall 6).
pub fn lstat_dev_ino(path: &Path) -> Result<(u64, u64)> {
    let cname = CString::new(path.as_os_str().as_bytes()).map_err(|_| Error::InvalidInput)?;
    let mut buf = [0u8; 144];
    let (p, bp) = (cname.as_ptr() as usize, buf.as_mut_ptr() as usize);
    // SAFETY: `cname` is NUL-terminated and `buf` matches 144-byte `x86_64` `struct stat`.
    decode_raw(unsafe { raw_sys(6, p, bp, 0, 0, 0) }).map_err(map_errno)?;
    Ok((
        u64::from_ne_bytes(buf[0..8].try_into().unwrap()),
        u64::from_ne_bytes(buf[8..16].try_into().unwrap()),
    ))
}

/// Return known backing size via `fstat(2)` (syscall 5): `Some(st_size)` for regular files or
/// sized kernel buffers (e.g. dma-buf), `None` for unsized non-regular descriptors.
pub fn fstat_backing_size(fd: RawFd) -> Result<Option<u64>> {
    let mut buf = [0u8; 144];
    let bp = buf.as_mut_ptr() as usize;
    // SAFETY: `buf` matches 144-byte `x86_64` `struct stat` for `fstat(2)` (5).
    decode_raw(unsafe { raw_sys(5, fd as usize, bp, 0, 0, 0) }).map_err(map_errno)?;
    let mode = u32::from_ne_bytes(buf[24..28].try_into().unwrap());
    let size = i64::from_ne_bytes(buf[48..56].try_into().unwrap());
    if (mode & S_IFMT) == S_IFREG {
        (size >= 0)
            .then_some(Some(size as u64))
            .ok_or(Error::InvalidInput)
    } else {
        Ok((size > 0).then_some(size as u64))
    }
}

/// Non-blockingly send `data` and up to [`MAX_FDS_PER_MSG`] `SCM_RIGHTS` fds over a Unix socket.
pub fn send_msg_with_fds(sock_fd: RawFd, data: &[u8], fds: &[RawFd]) -> Result<usize> {
    if data.is_empty() && fds.is_empty() {
        return Ok(0);
    }
    if fds.len() > MAX_FDS_PER_MSG {
        return Err(Error::InvalidInput);
    }
    let mut iov = IoVec {
        iov_base: data.as_ptr() as *mut u8,
        iov_len: data.len(),
    };
    let mut ctrl = [0u64; CTRL_BUF_LEN / 8];
    let (ctrl_ptr, ctrl_len) = if fds.is_empty() {
        (core::ptr::null_mut(), 0)
    } else {
        let payload_bytes = core::mem::size_of_val(fds);
        let hdr = CMsgHdr {
            cmsg_len: cmsg_len(payload_bytes),
            cmsg_level: SOL_SOCKET,
            cmsg_type: SCM_RIGHTS,
        };
        let base = ctrl.as_mut_ptr().cast::<u8>();
        // SAFETY: `ctrl` is 8-byte aligned and has `CTRL_BUF_LEN >= cmsg_space(payload_bytes)`.
        unsafe {
            core::ptr::write(base.cast::<CMsgHdr>(), hdr);
            let data_ptr = base.add(size_of::<CMsgHdr>());
            for (idx, &fd) in fds.iter().enumerate() {
                core::ptr::copy_nonoverlapping(
                    fd.to_ne_bytes().as_ptr(),
                    data_ptr.add(idx * size_of::<RawFd>()),
                    size_of::<RawFd>(),
                );
            }
        }
        (base, cmsg_space(payload_bytes))
    };

    let msg = MsgHdr::new(&mut iov, ctrl_ptr, ctrl_len);
    let flags = MSG_DONTWAIT | MSG_NOSIGNAL;
    let msg_ptr = (&msg as *const MsgHdr) as usize;
    // SAFETY: `msg`, `iov`, `data`, and `ctrl` remain alive and valid for `sendmsg(2)` (46).
    retry_eintr(|| unsafe { raw_sys(46, sock_fd as usize, msg_ptr, flags, 0, 0) })
        .map_err(map_errno)
}

/// Non-blockingly receive bytes and `SCM_RIGHTS` fds (`MSG_CMSG_CLOEXEC`) from a Unix socket.
pub fn recv_msg_with_fds(sock_fd: RawFd, buf: &mut [u8]) -> Result<(usize, Vec<OwnedFd>)> {
    if buf.is_empty() {
        return Err(Error::InvalidInput);
    }
    let mut iov = IoVec {
        iov_base: buf.as_mut_ptr(),
        iov_len: buf.len(),
    };
    let mut ctrl = [0u64; CTRL_BUF_LEN / 8];
    let mut msg = MsgHdr::new(&mut iov, ctrl.as_mut_ptr().cast::<u8>(), CTRL_BUF_LEN);
    let flags = MSG_DONTWAIT | MSG_CMSG_CLOEXEC;
    let msg_ptr = (&mut msg as *mut MsgHdr) as usize;
    // SAFETY: `msg`, `iov`, `buf`, and `ctrl` are valid writable buffers for `recvmsg(2)` (47).
    let n = retry_eintr(|| unsafe { raw_sys(47, sock_fd as usize, msg_ptr, flags, 0, 0) })
        .map_err(map_errno)?;

    let mut fds = Vec::new();
    let ctrl_len = msg.msg_controllen.min(CTRL_BUF_LEN);
    let ctrl_bytes = {
        let base = ctrl.as_ptr().cast::<u8>();
        // SAFETY: `ctrl` holds `CTRL_BUF_LEN` initialized bytes written by kernel up to `ctrl_len`.
        unsafe { core::slice::from_raw_parts(base, ctrl_len) }
    };

    let mut offset = 0usize;
    let mut parse_err = (msg.msg_flags & MSG_CTRUNC) != 0;
    while offset + size_of::<CMsgHdr>() <= ctrl_bytes.len() {
        let ptr = ctrl_bytes.as_ptr();
        // SAFETY: `offset + size_of::<CMsgHdr>() <= ctrl_bytes.len()` is checked by the loop guard.
        let hdr = unsafe { ptr.add(offset).cast::<CMsgHdr>().read_unaligned() };
        if hdr.cmsg_len < size_of::<CMsgHdr>() || offset + hdr.cmsg_len > ctrl_bytes.len() {
            parse_err = true;
            break;
        }
        if hdr.cmsg_level == SOL_SOCKET && hdr.cmsg_type == SCM_RIGHTS {
            let payload = &ctrl_bytes[offset + size_of::<CMsgHdr>()..offset + hdr.cmsg_len];
            if !payload.len().is_multiple_of(size_of::<RawFd>()) {
                parse_err = true;
                break;
            }
            for chunk in payload.as_chunks::<{ size_of::<RawFd>() }>().0 {
                let raw_fd = RawFd::from_ne_bytes(*chunk);
                if raw_fd < 0 {
                    parse_err = true;
                    continue;
                }
                if fds.len() >= MAX_FDS_PER_MSG {
                    close_raw(raw_fd);
                    parse_err = true;
                    continue;
                }
                // SAFETY: Kernel transferred sole ownership of `raw_fd` with `MSG_CMSG_CLOEXEC`.
                fds.push(unsafe { OwnedFd::from_raw_fd(raw_fd) });
            }
        }
        let step = cmsg_align(hdr.cmsg_len);
        if step == 0 {
            parse_err = true;
            break;
        }
        offset = offset.saturating_add(step);
    }

    if parse_err {
        drop(fds);
        return Err(Error::CorruptFrame);
    }
    Ok((n, fds))
}

/// Create an anonymous `MFD_CLOEXEC` memory file sized to `size` zero bytes.
pub fn create_memfd_sized(name: &str, size: usize) -> Result<OwnedFd> {
    let cname = CString::new(name).map_err(|_| Error::InvalidInput)?;
    // SAFETY: `cname` is a valid NUL-terminated string for `memfd_create(2)` (319).
    let raw_fd = decode_raw(unsafe { raw_sys(319, cname.as_ptr() as usize, MFD_CLOEXEC, 0, 0, 0) })
        .map_err(map_errno)? as RawFd;
    // SAFETY: Kernel just created a fresh exclusive file descriptor `raw_fd`.
    let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    if size > 0 {
        let fd_num = owned.as_raw_fd() as usize;
        // SAFETY: `ftruncate(2)` (77) takes scalar fd and non-negative length.
        retry_eintr(|| unsafe { raw_sys(77, fd_num, size, 0, 0, 0) }).map_err(map_errno)?;
    }
    Ok(owned)
}

/// Truncate an open file descriptor to `size` bytes (`ftruncate(2)`).
pub fn truncate_fd(fd: RawFd, size: usize) -> Result<()> {
    // SAFETY: `ftruncate(2)` (77) takes scalar fd and non-negative length.
    retry_eintr(|| unsafe { raw_sys(77, fd as usize, size, 0, 0, 0) })
        .map(|_| ())
        .map_err(map_errno)
}

/// Create an anonymous `MFD_CLOEXEC` memory file populated with `data`.
pub fn create_memfd(name: &str, data: &[u8]) -> Result<OwnedFd> {
    let owned = create_memfd_sized(name, data.len())?;
    let fd_num = owned.as_raw_fd() as usize;
    let mut written = 0usize;
    while written < data.len() {
        let ptr = data[written..].as_ptr() as usize;
        let rem = data.len() - written;
        // SAFETY: `data[written..]` is valid readable memory of `rem` bytes for `pwrite64(2)` (18).
        let n = retry_eintr(|| unsafe { raw_sys(18, fd_num, ptr, rem, written, 0) })
            .map_err(map_errno)?;
        if n == 0 {
            return Err(Error::Io);
        }
        written += n;
    }
    Ok(owned)
}

/// Create a minimal valid XKB v1 keymap memfd for `wl_keyboard.keymap`.
pub fn create_xkb_keymap_memfd() -> Result<(OwnedFd, u32)> {
    let fd = create_memfd("kest-xkb-keymap", MINIMAL_XKB_KEYMAP)?;
    Ok((fd, MINIMAL_XKB_KEYMAP.len() as u32))
}

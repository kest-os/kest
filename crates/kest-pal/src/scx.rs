//! Pure-safe, zero-dependency Linux 6.18 `sched_ext` (`kest_scx`) BPF assembler and loader.
//!
//! Dynamically parses `/sys/kernel/btf/vmlinux` to resolve `bpf_struct_ops_sched_ext_ops`,
//! `sched_ext_ops` member indices/offsets, and `scx_bpf_*` kfunc BTF IDs, then assembles
//! and attaches Kest's interactive-first dual-DSQ `sched_ext` scheduler via `sys_bpf`:
//! - `KEST_DSQ_INTERACTIVE` (id=1, 2 ms slice, preemptive kick): woken / interactive tasks
//! - `KEST_DSQ_BATCH`       (id=2, 20 ms slice): CPU-bound preempted background tasks

use std::fs;
use std::os::fd::{AsRawFd, OwnedFd};

use kest_proto::{Error, Result};

use crate::syscall as sys;

const BTF_MAGIC: u16 = 0xEB9F;
const BPF_F_SLEEPABLE: u32 = 16;

const KEST_DSQ_INTERACTIVE: i32 = 1;
const KEST_DSQ_BATCH: i32 = 2;
const KEST_INTERACTIVE_SLICE_NS: i32 = 2_000_000;
const KEST_BATCH_SLICE_NS: i32 = 20_000_000;
const SCX_DSQ_LOCAL: u64 = 0x8000_0000_0000_0002;
const SCX_ENQ_WAKEUP: i32 = 1;
const SCX_KICK_PREEMPT: i32 = 2;
const SCX_WATCHDOG_MS: u32 = 5_000;
const MAX_WRAPPER_SIZE: u32 = 65_536;

/// Dynamically resolved Linux kernel BTF layout for `sched_ext` (`kest_scx`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BtfIndex {
    pub wrapper_btf_id: u32,
    pub wrapper_size: u32,
    pub wrapper_data_off: u32,
    pub scx_ops_btf_id: u32,
    pub idx_init: u32,
    pub off_init: u32,
    pub idx_select_cpu: u32,
    pub off_select_cpu: u32,
    pub idx_enqueue: u32,
    pub off_enqueue: u32,
    pub idx_dispatch: u32,
    pub off_dispatch: u32,
    pub off_name: u32,
    pub off_timeout_ms: u32,
    pub kf_create_dsq: u32,
    pub kf_select_cpu_dfl: u32,
    pub kf_dsq_insert: u32,
    pub kf_dsq_move_to_local: u32,
    pub kf_task_cpu: u32,
    pub kf_kick_cpu: u32,
}

fn read_u16_le(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(off..off + 2)?.try_into().ok()?))
}

fn read_u32_le(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(off..off + 4)?.try_into().ok()?))
}

fn btf_str(strings: &[u8], off: u32) -> &str {
    let start = off as usize;
    if start >= strings.len() {
        return "";
    }
    let tail = &strings[start..];
    let len = tail.iter().position(|&c| c == 0).unwrap_or(tail.len());
    std::str::from_utf8(&tail[..len]).unwrap_or("")
}

impl BtfIndex {
    /// Parse a Linux BTF blob (e.g. `/sys/kernel/btf/vmlinux`) and resolve all `sched_ext` IDs.
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() < 24 || read_u16_le(data, 0) != Some(BTF_MAGIC) || data[2] != 1 {
            return Err(Error::CorruptFrame);
        }
        let hdr_len = read_u32_le(data, 4).ok_or(Error::CorruptFrame)? as usize;
        if hdr_len < 24 {
            return Err(Error::CorruptFrame);
        }
        let type_off = read_u32_le(data, 8).ok_or(Error::CorruptFrame)? as usize;
        let type_len = read_u32_le(data, 12).ok_or(Error::CorruptFrame)? as usize;
        let str_off = read_u32_le(data, 16).ok_or(Error::CorruptFrame)? as usize;
        let str_len = read_u32_le(data, 20).ok_or(Error::CorruptFrame)? as usize;
        let t_start = hdr_len.checked_add(type_off).ok_or(Error::CorruptFrame)?;
        let t_end = t_start.checked_add(type_len).ok_or(Error::CorruptFrame)?;
        let s_start = hdr_len.checked_add(str_off).ok_or(Error::CorruptFrame)?;
        let s_end = s_start.checked_add(str_len).ok_or(Error::CorruptFrame)?;
        if t_end > data.len() || s_end > data.len() {
            return Err(Error::CorruptFrame);
        }
        let strings = &data[s_start..s_end];

        let mut out = Self {
            wrapper_btf_id: 0,
            wrapper_size: 0,
            wrapper_data_off: u32::MAX,
            scx_ops_btf_id: 0,
            idx_init: u32::MAX,
            off_init: u32::MAX,
            idx_select_cpu: u32::MAX,
            off_select_cpu: u32::MAX,
            idx_enqueue: u32::MAX,
            off_enqueue: u32::MAX,
            idx_dispatch: u32::MAX,
            off_dispatch: u32::MAX,
            off_name: u32::MAX,
            off_timeout_ms: u32::MAX,
            kf_create_dsq: 0,
            kf_select_cpu_dfl: 0,
            kf_dsq_insert: 0,
            kf_dsq_move_to_local: 0,
            kf_task_cpu: 0,
            kf_kick_cpu: 0,
        };

        let mut pos = t_start;
        let mut tid: u32 = 1;
        while pos < t_end {
            if pos.checked_add(12).is_none_or(|e| e > t_end) {
                return Err(Error::CorruptFrame);
            }
            let name_off = read_u32_le(data, pos).ok_or(Error::CorruptFrame)?;
            let info = read_u32_le(data, pos + 4).ok_or(Error::CorruptFrame)?;
            let size_type = read_u32_le(data, pos + 8).ok_or(Error::CorruptFrame)?;
            pos += 12;
            let kflag = (info >> 31) != 0;
            let kind = (info >> 24) & 0x1F;
            let vlen = (info & 0xFFFF) as usize;
            let name = btf_str(strings, name_off);

            let extra = match kind {
                1 | 14 | 17 => 4,
                3 => 12,
                4 | 5 => {
                    let bytes = vlen.checked_mul(12).ok_or(Error::CorruptFrame)?;
                    if pos.checked_add(bytes).is_none_or(|e| e > t_end) {
                        return Err(Error::CorruptFrame);
                    }
                    let decode_off = |raw: u32| -> Option<u32> {
                        if kflag && (raw >> 24) != 0 {
                            return None;
                        }
                        let bit_off = if kflag { raw & 0x00FF_FFFF } else { raw };
                        (bit_off % 8 == 0).then_some(bit_off / 8)
                    };
                    if kind == 4 && name == "bpf_struct_ops_sched_ext_ops" {
                        out.wrapper_btf_id = tid;
                        out.wrapper_size = size_type;
                        for i in 0..vlen {
                            let mo = pos + i * 12;
                            let mn = btf_str(strings, read_u32_le(data, mo).unwrap_or(u32::MAX));
                            if mn == "data" {
                                out.wrapper_data_off =
                                    decode_off(read_u32_le(data, mo + 8).unwrap_or(0))
                                        .ok_or(Error::CorruptFrame)?;
                            }
                        }
                    } else if kind == 4 && name == "sched_ext_ops" {
                        out.scx_ops_btf_id = tid;
                        for i in 0..vlen {
                            let mo = pos + i * 12;
                            let mn = btf_str(strings, read_u32_le(data, mo).unwrap_or(u32::MAX));
                            let idx = i as u32;
                            let raw_off = read_u32_le(data, mo + 8).unwrap_or(0);
                            match mn {
                                "init" => {
                                    out.idx_init = idx;
                                    out.off_init =
                                        decode_off(raw_off).ok_or(Error::CorruptFrame)?;
                                }
                                "select_cpu" => {
                                    out.idx_select_cpu = idx;
                                    out.off_select_cpu =
                                        decode_off(raw_off).ok_or(Error::CorruptFrame)?;
                                }
                                "enqueue" => {
                                    out.idx_enqueue = idx;
                                    out.off_enqueue =
                                        decode_off(raw_off).ok_or(Error::CorruptFrame)?;
                                }
                                "dispatch" => {
                                    out.idx_dispatch = idx;
                                    out.off_dispatch =
                                        decode_off(raw_off).ok_or(Error::CorruptFrame)?;
                                }
                                "name" => {
                                    out.off_name =
                                        decode_off(raw_off).ok_or(Error::CorruptFrame)?;
                                }
                                "timeout_ms" => {
                                    out.off_timeout_ms =
                                        decode_off(raw_off).ok_or(Error::CorruptFrame)?;
                                }
                                _ => {}
                            }
                        }
                    }
                    bytes
                }
                6 | 13 => vlen.checked_mul(8).ok_or(Error::CorruptFrame)?,
                12 => {
                    match name {
                        "scx_bpf_create_dsq" => out.kf_create_dsq = tid,
                        "scx_bpf_select_cpu_dfl" => out.kf_select_cpu_dfl = tid,
                        "scx_bpf_dsq_insert" => out.kf_dsq_insert = tid,
                        "scx_bpf_dsq_move_to_local" => out.kf_dsq_move_to_local = tid,
                        "scx_bpf_task_cpu" => out.kf_task_cpu = tid,
                        "scx_bpf_kick_cpu" => out.kf_kick_cpu = tid,
                        _ => {}
                    }
                    0
                }
                15 | 19 => vlen.checked_mul(12).ok_or(Error::CorruptFrame)?,
                2 | 7 | 8 | 9 | 10 | 11 | 16 | 18 => 0,
                _ => return Err(Error::CorruptFrame),
            };
            pos = pos.checked_add(extra).ok_or(Error::CorruptFrame)?;
            if pos > t_end {
                return Err(Error::CorruptFrame);
            }
            tid = tid.wrapping_add(1);
        }

        if out.wrapper_btf_id == 0
            || out.scx_ops_btf_id == 0
            || out.wrapper_data_off == u32::MAX
            || out.idx_init == u32::MAX
            || out.idx_select_cpu == u32::MAX
            || out.idx_enqueue == u32::MAX
            || out.idx_dispatch == u32::MAX
            || out.off_name == u32::MAX
            || out.kf_create_dsq == 0
            || out.kf_select_cpu_dfl == 0
            || out.kf_dsq_insert == 0
            || out.kf_dsq_move_to_local == 0
            || out.kf_task_cpu == 0
            || out.kf_kick_cpu == 0
        {
            return Err(Error::Unavailable);
        }
        if out.wrapper_size == 0 || out.wrapper_size > MAX_WRAPPER_SIZE {
            return Err(Error::CorruptFrame);
        }
        let fits = |rel: u32, width: usize| -> bool {
            (out.wrapper_data_off as usize)
                .checked_add(rel as usize)
                .and_then(|o| o.checked_add(width))
                .is_some_and(|e| e <= out.wrapper_size as usize)
        };
        if !fits(out.off_init, 8)
            || !fits(out.off_select_cpu, 8)
            || !fits(out.off_enqueue, 8)
            || !fits(out.off_dispatch, 8)
            || !fits(out.off_name, 9)
            || (out.off_timeout_ms != u32::MAX && !fits(out.off_timeout_ms, 4))
        {
            return Err(Error::CorruptFrame);
        }
        Ok(out)
    }
}

#[inline]
const fn insn(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> [u8; 8] {
    let [o0, o1] = off.to_le_bytes();
    let [i0, i1, i2, i3] = imm.to_le_bytes();
    [code, (src << 4) | (dst & 0x0F), o0, o1, i0, i1, i2, i3]
}

#[inline]
const fn kfunc(btf_id: u32) -> [u8; 8] {
    insn(0x85, 0, 2, 0, btf_id as i32)
}

fn push_ld_imm64(out: &mut Vec<[u8; 8]>, dst: u8, val: u64) {
    out.push(insn(0x18, dst, 0, 0, val as i32));
    out.push(insn(0x00, 0, 0, 0, (val >> 32) as i32));
}

/// Assemble the 4 `kest_scx` eBPF programs (`init`, `select_cpu`, `enqueue`, `dispatch`).
pub fn assemble_kest_scx(btf: &BtfIndex) -> [Vec<[u8; 8]>; 4] {
    // 0. kest_init(): create KEST_DSQ_INTERACTIVE (1) and KEST_DSQ_BATCH (2).
    // Note: `scx_bpf_create_dsq` returns `s32` in `w0` (zero-extended into `r0` by x86_64 JIT),
    // so check `(s32)w0 < 0` using `BPF_JMP32 | BPF_JSLT | BPF_K` (0xc6).
    let init = vec![
        insn(0xb7, 1, 0, 0, KEST_DSQ_INTERACTIVE),
        insn(0xb7, 2, 0, 0, -1),
        kfunc(btf.kf_create_dsq),
        insn(0xc6, 0, 0, 3, 0), // if (s32)w0 < 0 -> exit
        insn(0xb7, 1, 0, 0, KEST_DSQ_BATCH),
        insn(0xb7, 2, 0, 0, -1),
        kfunc(btf.kf_create_dsq),
        insn(0x95, 0, 0, 0, 0),
    ];

    // 1. kest_select_cpu(p, prev_cpu, wake_flags): direct local dispatch if idle CPU exists.
    let mut select_cpu = vec![
        insn(0x79, 6, 1, 0, 0),   // r6 = p
        insn(0x79, 2, 1, 8, 0),   // r2 = prev_cpu
        insn(0x79, 3, 1, 16, 0),  // r3 = wake_flags
        insn(0xb7, 4, 0, 0, 0),   // r4 = 0
        insn(0x7b, 10, 4, -8, 0), // *(u64*)(fp - 8) = 0 (&is_idle)
        insn(0xbf, 1, 6, 0, 0),   // r1 = p
        insn(0xbf, 4, 10, 0, 0),  // r4 = fp
        insn(0x07, 4, 0, 0, -8),  // r4 = fp - 8
        kfunc(btf.kf_select_cpu_dfl),
        insn(0xbf, 7, 0, 0, 0),   // r7 = cpu
        insn(0x71, 1, 10, -8, 0), // r1 = *(u8*)(fp - 8)
        insn(0x15, 1, 0, 6, 0),   // if is_idle == 0 -> return r7
        insn(0xbf, 1, 6, 0, 0),   // r1 = p
    ];
    push_ld_imm64(&mut select_cpu, 2, SCX_DSQ_LOCAL);
    select_cpu.extend_from_slice(&[
        insn(0xb7, 3, 0, 0, KEST_INTERACTIVE_SLICE_NS),
        insn(0xb7, 4, 0, 0, 0),
        kfunc(btf.kf_dsq_insert),
        insn(0xbf, 0, 7, 0, 0), // r0 = cpu
        insn(0x95, 0, 0, 0, 0),
    ]);

    // 2. kest_enqueue(p, enq_flags): woken tasks -> interactive DSQ + preemptive kick;
    //    preempted CPU hogs -> batch DSQ.
    let enqueue = vec![
        insn(0x79, 6, 1, 0, 0), // r6 = p
        insn(0x79, 7, 1, 8, 0), // r7 = enq_flags
        insn(0xbf, 1, 7, 0, 0),
        insn(0x57, 1, 0, 0, SCX_ENQ_WAKEUP),
        insn(0x15, 1, 0, 11, 0), // if !(enq_flags & WAKEUP) -> batch [16]
        insn(0xbf, 1, 6, 0, 0),
        insn(0xb7, 2, 0, 0, KEST_DSQ_INTERACTIVE),
        insn(0xb7, 3, 0, 0, KEST_INTERACTIVE_SLICE_NS),
        insn(0xbf, 4, 7, 0, 0),
        kfunc(btf.kf_dsq_insert),
        insn(0xbf, 1, 6, 0, 0),
        kfunc(btf.kf_task_cpu),
        insn(0xbf, 1, 0, 0, 0),
        insn(0xb7, 2, 0, 0, SCX_KICK_PREEMPT),
        kfunc(btf.kf_kick_cpu),
        insn(0x05, 0, 0, 5, 0), // ja -> return 0 [21]
        insn(0xbf, 1, 6, 0, 0), // [16] batch path
        insn(0xb7, 2, 0, 0, KEST_DSQ_BATCH),
        insn(0xb7, 3, 0, 0, KEST_BATCH_SLICE_NS),
        insn(0xbf, 4, 7, 0, 0),
        kfunc(btf.kf_dsq_insert),
        insn(0xb7, 0, 0, 0, 0), // [21]
        insn(0x95, 0, 0, 0, 0),
    ];

    // 3. kest_dispatch(cpu, prev): drain interactive DSQ first, then batch DSQ.
    // Mask `r0 & 0xff` since `scx_bpf_dsq_move_to_local` returns `bool` in `al` (SysV ABI).
    let dispatch = vec![
        insn(0xb7, 1, 0, 0, KEST_DSQ_INTERACTIVE),
        kfunc(btf.kf_dsq_move_to_local),
        insn(0x57, 0, 0, 0, 0xff),
        insn(0x55, 0, 0, 2, 0), // if moved -> return 0
        insn(0xb7, 1, 0, 0, KEST_DSQ_BATCH),
        kfunc(btf.kf_dsq_move_to_local),
        insn(0xb7, 0, 0, 0, 0),
        insn(0x95, 0, 0, 0, 0),
    ];

    [init, select_cpu, enqueue, dispatch]
}

fn put_u32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn put_u64(buf: &mut [u8], off: usize, v: u64) {
    buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

fn load_minimal_btf() -> Result<OwnedFd> {
    // Minimal valid BTF blob: 24-byte header + 16-byte `BTF_KIND_INT` ("u32") + 5-byte string table.
    let mut blob = [0u8; 45];
    blob[0..2].copy_from_slice(&BTF_MAGIC.to_le_bytes());
    blob[2] = 1;
    put_u32(&mut blob, 4, 24);
    put_u32(&mut blob, 12, 16);
    put_u32(&mut blob, 16, 16);
    put_u32(&mut blob, 20, 5);
    put_u32(&mut blob, 24, 1);
    put_u32(&mut blob, 28, 1 << 24);
    put_u32(&mut blob, 32, 4);
    put_u32(&mut blob, 36, 32);
    blob[40..45].copy_from_slice(b"\0u32\0");
    sys::bpf_btf_load(&blob)
}

/// RAII handle holding the live `sched_ext` `BPF_STRUCT_OPS` link open.
/// Dropping this handle cleanly detaches `kest_scx` and returns scheduling to EEVDF.
pub(crate) struct ScxHandle {
    _link_fd: OwnedFd,
    _map_fd: OwnedFd,
    _btf_fd: OwnedFd,
    _prog_fds: [OwnedFd; 4],
}

/// Parse `/sys/kernel/btf/vmlinux`, load `kest_scx` eBPF callbacks, and attach to `sched_ext`.
pub(crate) fn attach_kest_scx() -> Result<ScxHandle> {
    let btf_bytes = fs::read("/sys/kernel/btf/vmlinux").map_err(|_| Error::Unavailable)?;
    let btf = BtfIndex::parse(&btf_bytes)?;
    let progs = assemble_kest_scx(&btf);

    let init_fd = sys::bpf_prog_load_struct_ops(
        "kest_init",
        &progs[0],
        btf.scx_ops_btf_id,
        btf.idx_init,
        BPF_F_SLEEPABLE,
    )?;
    let select_fd = sys::bpf_prog_load_struct_ops(
        "kest_sel_cpu",
        &progs[1],
        btf.scx_ops_btf_id,
        btf.idx_select_cpu,
        0,
    )?;
    let enqueue_fd = sys::bpf_prog_load_struct_ops(
        "kest_enqueue",
        &progs[2],
        btf.scx_ops_btf_id,
        btf.idx_enqueue,
        0,
    )?;
    let dispatch_fd = sys::bpf_prog_load_struct_ops(
        "kest_dispatch",
        &progs[3],
        btf.scx_ops_btf_id,
        btf.idx_dispatch,
        0,
    )?;

    let user_btf_fd = load_minimal_btf()?;
    let map_fd = sys::bpf_struct_ops_map_create(
        "kest_scx",
        btf.wrapper_size,
        &user_btf_fd,
        btf.wrapper_btf_id,
    )?;

    let mut val = vec![0u8; btf.wrapper_size as usize];
    let base = btf.wrapper_data_off as usize;
    put_u64(
        &mut val,
        base + btf.off_init as usize,
        init_fd.as_raw_fd() as u64,
    );
    put_u64(
        &mut val,
        base + btf.off_select_cpu as usize,
        select_fd.as_raw_fd() as u64,
    );
    put_u64(
        &mut val,
        base + btf.off_enqueue as usize,
        enqueue_fd.as_raw_fd() as u64,
    );
    put_u64(
        &mut val,
        base + btf.off_dispatch as usize,
        dispatch_fd.as_raw_fd() as u64,
    );
    if btf.off_timeout_ms != u32::MAX {
        put_u32(
            &mut val,
            base + btf.off_timeout_ms as usize,
            SCX_WATCHDOG_MS,
        );
    }
    let noff = base + btf.off_name as usize;
    val[noff..noff + 9].copy_from_slice(b"kest_scx\0");

    sys::bpf_map_update_u32(&map_fd, 0, &val)?;
    let link_fd = sys::bpf_link_create_struct_ops(&map_fd)?;

    Ok(ScxHandle {
        _link_fd: link_fd,
        _map_fd: map_fd,
        _btf_fd: user_btf_fd,
        _prog_fds: [init_fd, select_fd, enqueue_fd, dispatch_fd],
    })
}

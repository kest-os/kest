//! Kest OS PID 1 supervisor, early mount orchestration, structured log ring, and shell.

#![forbid(unsafe_code)]

pub mod bench;
pub mod boot;
pub mod core_mode;
pub mod log;
pub mod scene;
pub mod shell;
pub mod supervisor;

use std::cell::{Cell, RefCell};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, Read, Write};
use std::path::Path;
use std::sync::mpsc;
use std::thread;

use crate::scene::{INPUT_EVENT_BYTES, SceneMode};

pub use boot::{
    BootConfig, BootMode, BootSummary, DEFAULT_FLUSH_INTERVAL_NS, DEFAULT_INIT_PROGRAM,
    DEFAULT_SHUTDOWN_GRACE_NS, InitRuntime, SANDBOX_PROBE_ALLOWED_DIR, clean_shutdown, early_boot,
    poll_power_button, prepare_shutdown, register_default_sandbox_profile,
};
pub use core_mode::{
    INIT_CONTROL_SOCKET, handle_control_request, run_core_console, run_core_pid1,
    sync_scheduler_policy,
};
pub use log::{
    DEFAULT_LOG_CAPACITY, LogEntry, LogLevel, LogRing, MAX_LOG_CAPACITY, MAX_LOG_COMPONENT_BYTES,
    MAX_LOG_MSG_BYTES,
};
pub use shell::{
    ShellAction, handle_command, handle_pid1_command, run_pid1_main_loop, run_pid1_session,
    run_sandbox_probe_child, run_session,
};
pub use supervisor::{
    DEFAULT_BACKOFF_INITIAL_NS, DEFAULT_BACKOFF_MAX_NS, DEFAULT_CRASH_WINDOW_NS,
    DEFAULT_MAX_CRASHES_IN_WINDOW, RestartPolicy, ServiceRuntimeStatus, ServiceSnapshot,
    ServiceSpec, Supervisor, SupervisorEvent,
};

/// Readiness marker printed on PID 1 startup before accepting commands.
pub const READY_BANNER: &str = "KEST_INIT_READY";

/// Maximum accepted command line length in bytes (excluding trailing `\n`).
pub const MAX_LINE_BYTES: usize = 1024;

/// Bytes flushed from `/dev/hwrng` before reading 16 output bytes so any 64-byte
/// `virtio-rng` buffer prefetched before a VM snapshot is discarded.
const HWRNG_FLUSH_BYTES: usize = 128;

/// Host/guest device abstraction for Phase 0 scene/entropy/input commands without `unsafe`.
pub trait SystemEnv {
    fn read_hwrng_entropy(&self, out: &mut [u8; 16]) -> io::Result<()>;
    fn write_urandom_seed(&self, bytes: &[u8]) -> io::Result<()>;
    fn path_readable(&self, path: &str) -> io::Result<()>;
    fn read_release(&self) -> io::Result<String>;
    fn write_framebuffer(&self, bytes: &[u8]) -> io::Result<()>;
    fn scene_mode(&self) -> SceneMode;
    fn set_scene_mode(&self, mode: SceneMode);
    fn arm_input(&self) -> io::Result<usize>;
    fn wait_key_press(&self) -> io::Result<u16>;
    fn write_dsp(&self, pcm_u8: &[u8]) -> io::Result<()>;
}

/// Real Linux boot environment backed by initramfs device nodes, `/dev/fb0`, `/dev/input/event*`, and `/dev/dsp`.
#[derive(Debug, Default)]
pub struct LinuxBootEnv {
    mode: Cell<SceneMode>,
    input: RefCell<Option<(mpsc::Receiver<u16>, usize)>>,
}

fn write_dev(path: &str, bytes: &[u8]) -> io::Result<()> {
    let mut f = OpenOptions::new().write(true).open(path)?;
    f.write_all(bytes)?;
    f.flush()
}

impl SystemEnv for LinuxBootEnv {
    fn read_hwrng_entropy(&self, out: &mut [u8; 16]) -> io::Result<()> {
        let mut f = File::open("/dev/hwrng")?;
        let mut discard = [0u8; HWRNG_FLUSH_BYTES];
        f.read_exact(&mut discard)?;
        f.read_exact(out)
    }

    fn write_urandom_seed(&self, bytes: &[u8]) -> io::Result<()> {
        write_dev("/dev/urandom", bytes)
    }

    fn path_readable(&self, path: &str) -> io::Result<()> {
        File::open(Path::new(path)).map(|_| ())
    }

    fn read_release(&self) -> io::Result<String> {
        let s = fs::read_to_string("/etc/kest-release")?;
        let t = s.trim();
        if t.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "empty release file",
            ));
        }
        Ok(t.to_owned())
    }

    fn write_framebuffer(&self, bytes: &[u8]) -> io::Result<()> {
        write_dev("/dev/fb0", bytes)
    }

    fn scene_mode(&self) -> SceneMode {
        self.mode.get()
    }

    fn set_scene_mode(&self, mode: SceneMode) {
        self.mode.set(mode);
    }

    fn arm_input(&self) -> io::Result<usize> {
        if let Some((_, count)) = self.input.borrow().as_ref() {
            return Ok(*count);
        }
        let files: Vec<File> = (0..4)
            .filter_map(|i| File::open(format!("/dev/input/event{i}")).ok())
            .collect();
        if files.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "no /dev/input/event*",
            ));
        }
        let count = files.len();
        let (tx, rx) = mpsc::channel::<u16>();
        for mut file in files {
            let tx_c = tx.clone();
            thread::spawn(move || {
                let mut raw = [0u8; INPUT_EVENT_BYTES];
                while file.read_exact(&mut raw).is_ok() {
                    if let Some(code) = scene::extract_key_press(&raw)
                        && tx_c.send(code).is_err()
                    {
                        break;
                    }
                }
            });
        }
        *self.input.borrow_mut() = Some((rx, count));
        Ok(count)
    }

    fn wait_key_press(&self) -> io::Result<u16> {
        let _ = self.arm_input()?;
        let guard = self.input.borrow();
        let (rx, _) = guard
            .as_ref()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "input not armed"))?;
        rx.recv()
            .map_err(|_| io::Error::new(io::ErrorKind::UnexpectedEof, "evdev closed"))
    }

    fn write_dsp(&self, pcm_u8: &[u8]) -> io::Result<()> {
        write_dev("/dev/dsp", pcm_u8)
    }
}

/// Encode raw bytes as lowercase hexadecimal.
pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decode an even-length, non-empty hexadecimal string into bytes.
pub fn decode_hex(hex: &str) -> Result<Vec<u8>, &'static str> {
    let (pairs, rem) = hex.as_bytes().as_chunks::<2>();
    if pairs.is_empty() || !rem.is_empty() {
        return Err("seed must be non-empty even-length hex");
    }
    let mut out = Vec::with_capacity(pairs.len());
    for pair in pairs {
        let hi = hex_nibble(pair[0]).ok_or("invalid hex character in seed")?;
        let lo = hex_nibble(pair[1]).ok_or("invalid hex character in seed")?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub(crate) enum ReadFrame {
    Eof,
    TooLong,
    Line,
}

fn discard_until_newline<R: BufRead>(reader: &mut R) -> io::Result<()> {
    loop {
        let buf = reader.fill_buf()?;
        if buf.is_empty() {
            return Ok(());
        }
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            reader.consume(pos + 1);
            return Ok(());
        }
        let len = buf.len();
        reader.consume(len);
    }
}

pub(crate) fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_bytes: usize,
) -> io::Result<ReadFrame> {
    buf.clear();
    let limit = (max_bytes + 1) as u64;
    let n = reader.take(limit).read_until(b'\n', buf)?;
    if n == 0 {
        return Ok(ReadFrame::Eof);
    }
    if buf.ends_with(b"\n") {
        buf.pop();
        if buf.ends_with(b"\r") {
            buf.pop();
        }
        if buf.len() > max_bytes {
            return Ok(ReadFrame::TooLong);
        }
        return Ok(ReadFrame::Line);
    }
    if buf.len() > max_bytes {
        discard_until_newline(reader)?;
        return Ok(ReadFrame::TooLong);
    }
    Ok(ReadFrame::Eof)
}

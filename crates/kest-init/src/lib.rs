#![forbid(unsafe_code)]

pub mod scene;

use std::cell::{Cell, RefCell};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, Read, Write};
use std::path::Path;
use std::sync::mpsc;
use std::thread;

use crate::scene::{
    DSP_SAMPLE_RATE, INPUT_EVENT_BYTES, MAX_TONE_HZ, MAX_TONE_MS, MIN_TONE_HZ, MIN_TONE_MS,
    SceneMode,
};

/// Readiness marker printed on PID 1 startup before accepting commands.
pub const READY_BANNER: &str = "KEST_INIT_READY";

/// Maximum accepted command line length in bytes (excluding trailing `\n`).
/// Sized safely below Linux `n_tty` canonical `N_TTY_BUF_SIZE` (4096 bytes) so
/// oversized lines are framed and rejected cleanly in Phase 0 without raw termios.
pub const MAX_LINE_BYTES: usize = 1024;

/// Bytes flushed from `/dev/hwrng` before reading 16 output bytes so any 64-byte
/// `virtio-rng` buffer prefetched before a VM snapshot is discarded and the returned
/// bytes come from a fresh post-restore host `virtio-rng-pci` request.
const HWRNG_FLUSH_BYTES: usize = 128;

const URANDOM_PATH: &str = "/dev/urandom";
const HWRNG_PATH: &str = "/dev/hwrng";
const INIT_PATH: &str = "/init";
const RELEASE_PATH: &str = "/etc/kest-release";
const FB0_PATH: &str = "/dev/fb0";
const DSP_PATH: &str = "/dev/dsp";
const INPUT_EVENT_PATHS: [&str; 4] = [
    "/dev/input/event0",
    "/dev/input/event1",
    "/dev/input/event2",
    "/dev/input/event3",
];

/// Host/guest filesystem abstraction for testable command handling without `unsafe`.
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
#[derive(Debug)]
pub struct LinuxBootEnv {
    mode: Cell<SceneMode>,
    input: RefCell<Option<(mpsc::Receiver<u16>, usize)>>,
}

impl Default for LinuxBootEnv {
    fn default() -> Self {
        Self {
            mode: Cell::new(SceneMode::Default),
            input: RefCell::new(None),
        }
    }
}

impl SystemEnv for LinuxBootEnv {
    fn read_hwrng_entropy(&self, out: &mut [u8; 16]) -> io::Result<()> {
        let mut f = File::open(HWRNG_PATH)?;
        let mut discard = [0u8; HWRNG_FLUSH_BYTES];
        f.read_exact(&mut discard)?;
        f.read_exact(out)
    }

    fn write_urandom_seed(&self, bytes: &[u8]) -> io::Result<()> {
        let mut f = OpenOptions::new().write(true).open(URANDOM_PATH)?;
        f.write_all(bytes)
    }

    fn path_readable(&self, path: &str) -> io::Result<()> {
        let _ = File::open(Path::new(path))?;
        Ok(())
    }

    fn read_release(&self) -> io::Result<String> {
        let raw = fs::read_to_string(RELEASE_PATH)?;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "empty release file",
            ));
        }
        Ok(trimmed.to_owned())
    }

    fn write_framebuffer(&self, bytes: &[u8]) -> io::Result<()> {
        let mut f = OpenOptions::new().write(true).open(FB0_PATH)?;
        f.write_all(bytes)?;
        f.flush()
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

        let mut files = Vec::new();
        for path in INPUT_EVENT_PATHS {
            if let Ok(file) = File::open(path) {
                files.push(file);
            }
        }
        if files.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "no readable /dev/input/event* devices",
            ));
        }

        let count = files.len();
        let (tx, rx) = mpsc::channel::<u16>();
        for mut file in files {
            let tx_clone = tx.clone();
            thread::spawn(move || {
                let mut raw = [0u8; INPUT_EVENT_BYTES];
                while file.read_exact(&mut raw).is_ok() {
                    if let Some(code) = scene::extract_key_press(&raw)
                        && tx_clone.send(code).is_err()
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
        let Some((rx, _)) = guard.as_ref() else {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "input listener not armed",
            ));
        };
        rx.recv()
            .map_err(|_| io::Error::new(io::ErrorKind::UnexpectedEof, "evdev input channel closed"))
    }

    fn write_dsp(&self, pcm_u8: &[u8]) -> io::Result<()> {
        let mut f = OpenOptions::new().write(true).open(DSP_PATH)?;
        f.write_all(pcm_u8)?;
        f.flush()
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

/// Process a single command line. Returns `None` for blank lines.
pub fn handle_command<E: SystemEnv>(env: &E, raw_line: &str) -> Option<String> {
    let line = raw_line.trim_end_matches(['\r', '\n']);
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }

    if trimmed == "PING" {
        return Some("PONG".to_owned());
    }

    if let Some(rest) = line.strip_prefix("ECHO ") {
        return Some(format!("ECHO {rest}"));
    }
    if trimmed == "ECHO" {
        return Some("ECHO ".to_owned());
    }

    if trimmed == "ENTROPY" {
        let mut buf = [0u8; 16];
        return match env.read_hwrng_entropy(&mut buf) {
            Ok(()) => Some(format!("ENTROPY {}", encode_hex(&buf))),
            Err(err) => Some(format!("ERR entropy: {err}")),
        };
    }

    if let Some(hex_arg) = trimmed.strip_prefix("SEED ") {
        let hex_clean = hex_arg.trim();
        return match decode_hex(hex_clean) {
            Ok(seed_bytes) => match env.write_urandom_seed(&seed_bytes) {
                Ok(()) => Some(format!("SEED_OK {hex_clean}")),
                Err(err) => Some(format!("ERR seed: {err}")),
            },
            Err(msg) => Some(format!("ERR seed: {msg}")),
        };
    }

    if trimmed == "CHECK_FS" {
        for required in [INIT_PATH, URANDOM_PATH, HWRNG_PATH, RELEASE_PATH] {
            if let Err(err) = env.path_readable(required) {
                return Some(format!("FS_ERR {required}: {err}"));
            }
        }
        return match env.read_release() {
            Ok(release) => Some(format!("FS_OK {release}")),
            Err(err) => Some(format!("FS_ERR {RELEASE_PATH}: {err}")),
        };
    }

    if let Some(mode_arg) = trimmed.strip_prefix("SCENE_RENDER ") {
        let mode_str = mode_arg.trim();
        let Some(mode) = SceneMode::parse(mode_str) else {
            return Some(format!("ERR scene: unknown mode {mode_str}"));
        };
        let fb = scene::render_pattern(mode, None);
        return match env.write_framebuffer(&fb) {
            Ok(()) => {
                env.set_scene_mode(mode);
                Some(format!("SCENE_OK {}", mode.as_str()))
            }
            Err(err) => Some(format!("ERR scene: {err}")),
        };
    }

    if trimmed == "ARM_INPUT" {
        return match env.arm_input() {
            Ok(count) => Some(format!("INPUT_OK {count}")),
            Err(err) => Some(format!("ERR input: {err}")),
        };
    }

    if trimmed == "WAIT_KEY" {
        return match env.wait_key_press() {
            Ok(keycode) => {
                let fb = scene::render_pattern(env.scene_mode(), Some(keycode));
                match env.write_framebuffer(&fb) {
                    Ok(()) => Some(format!("KEY_OK {keycode}")),
                    Err(err) => Some(format!("ERR key: {err}")),
                }
            }
            Err(err) => Some(format!("ERR key: {err}")),
        };
    }

    if let Some(rest) = trimmed.strip_prefix("PLAY_TONE ") {
        let parts: Vec<&str> = rest.split_whitespace().collect();
        if parts.len() != 2 {
            return Some("ERR tone: usage PLAY_TONE <hz> <ms>".to_owned());
        }
        let hz = match parts[0].parse::<u32>() {
            Ok(v) if (MIN_TONE_HZ..=MAX_TONE_HZ).contains(&v) => v,
            _ => {
                return Some(format!(
                    "ERR tone: hz must be in {MIN_TONE_HZ}..={MAX_TONE_HZ}"
                ));
            }
        };
        let ms = match parts[1].parse::<u32>() {
            Ok(v) if (MIN_TONE_MS..=MAX_TONE_MS).contains(&v) => v,
            _ => {
                return Some(format!(
                    "ERR tone: ms must be in {MIN_TONE_MS}..={MAX_TONE_MS}"
                ));
            }
        };
        let pcm = scene::synthesize_sine_u8(hz, ms, DSP_SAMPLE_RATE);
        return match env.write_dsp(&pcm) {
            Ok(()) => Some(format!("TONE_OK {hz} {ms}")),
            Err(err) => Some(format!("ERR tone: {err}")),
        };
    }

    if trimmed == "PANIC" {
        panic!("planted PID 1 panic for crash verification");
    }

    Some(format!("ERR unknown command: {trimmed}"))
}

enum ReadFrame {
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

fn read_bounded_line<R: BufRead>(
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
    // Unterminated bytes at EOF: ignore cleanly rather than executing a truncated command.
    Ok(ReadFrame::Eof)
}

/// Emit `KEST_INIT_READY` and serve bounded line-oriented commands until EOF.
pub fn run_session<R: BufRead, W: Write, E: SystemEnv>(
    reader: &mut R,
    writer: &mut W,
    env: &E,
) -> io::Result<()> {
    writeln!(writer, "{READY_BANNER}")?;
    writer.flush()?;

    let mut raw = Vec::new();
    loop {
        match read_bounded_line(reader, &mut raw, MAX_LINE_BYTES)? {
            ReadFrame::Eof => break,
            ReadFrame::TooLong => {
                writeln!(writer, "ERR line too long")?;
                writer.flush()?;
            }
            ReadFrame::Line => match std::str::from_utf8(&raw) {
                Ok(line) => {
                    if let Some(reply) = handle_command(env, line) {
                        writeln!(writer, "{reply}")?;
                        writer.flush()?;
                    }
                }
                Err(_) => {
                    writeln!(writer, "ERR invalid utf-8")?;
                    writer.flush()?;
                }
            },
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    struct FakeEnv {
        hwrng: [u8; 16],
        hwrng_ok: bool,
        seed_write_ok: bool,
        missing_path: Option<String>,
        release: String,
        written_seeds: RefCell<Vec<Vec<u8>>>,
        mode: Cell<SceneMode>,
        fb_writes: RefCell<Vec<Vec<u8>>>,
        fb_ok: bool,
        input_armed: Cell<bool>,
        input_ok: bool,
        next_key: Option<u16>,
        dsp_writes: RefCell<Vec<Vec<u8>>>,
        dsp_ok: bool,
    }

    impl Default for FakeEnv {
        fn default() -> Self {
            Self {
                hwrng: [
                    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76,
                    0x54, 0x32, 0x10,
                ],
                hwrng_ok: true,
                seed_write_ok: true,
                missing_path: None,
                release: "kest-0.1.0-test".to_owned(),
                written_seeds: RefCell::new(Vec::new()),
                mode: Cell::new(SceneMode::Default),
                fb_writes: RefCell::new(Vec::new()),
                fb_ok: true,
                input_armed: Cell::new(false),
                input_ok: true,
                next_key: Some(30),
                dsp_writes: RefCell::new(Vec::new()),
                dsp_ok: true,
            }
        }
    }

    impl SystemEnv for FakeEnv {
        fn read_hwrng_entropy(&self, out: &mut [u8; 16]) -> io::Result<()> {
            if !self.hwrng_ok {
                return Err(io::Error::new(io::ErrorKind::NotFound, "missing hwrng"));
            }
            out.copy_from_slice(&self.hwrng);
            Ok(())
        }

        fn write_urandom_seed(&self, bytes: &[u8]) -> io::Result<()> {
            if !self.seed_write_ok {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "urandom read-only",
                ));
            }
            self.written_seeds.borrow_mut().push(bytes.to_vec());
            Ok(())
        }

        fn path_readable(&self, path: &str) -> io::Result<()> {
            if self.missing_path.as_deref() == Some(path) {
                return Err(io::Error::new(io::ErrorKind::NotFound, "not found"));
            }
            Ok(())
        }

        fn read_release(&self) -> io::Result<String> {
            Ok(self.release.clone())
        }

        fn write_framebuffer(&self, bytes: &[u8]) -> io::Result<()> {
            if !self.fb_ok {
                return Err(io::Error::new(io::ErrorKind::NotFound, "missing fb0"));
            }
            self.fb_writes.borrow_mut().push(bytes.to_vec());
            Ok(())
        }

        fn scene_mode(&self) -> SceneMode {
            self.mode.get()
        }

        fn set_scene_mode(&self, mode: SceneMode) {
            self.mode.set(mode);
        }

        fn arm_input(&self) -> io::Result<usize> {
            if !self.input_ok {
                return Err(io::Error::new(io::ErrorKind::NotFound, "no evdev"));
            }
            self.input_armed.set(true);
            Ok(1)
        }

        fn wait_key_press(&self) -> io::Result<u16> {
            let _ = self.arm_input()?;
            self.next_key
                .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "no key"))
        }

        fn write_dsp(&self, pcm_u8: &[u8]) -> io::Result<()> {
            if !self.dsp_ok {
                return Err(io::Error::new(io::ErrorKind::NotFound, "missing dsp"));
            }
            self.dsp_writes.borrow_mut().push(pcm_u8.to_vec());
            Ok(())
        }
    }

    #[test]
    fn ready_ping_echo_fs_session() {
        let env = FakeEnv::default();
        let input = b"PING\r\nECHO hello kest world\n\nCHECK_FS\nUNKNOWN\n";
        let mut reader = Cursor::new(&input[..]);
        let mut out = Vec::new();
        run_session(&mut reader, &mut out, &env).expect("session ok");
        let lines: Vec<&str> = std::str::from_utf8(&out).unwrap().lines().collect();
        assert_eq!(
            lines,
            vec![
                "KEST_INIT_READY",
                "PONG",
                "ECHO hello kest world",
                "FS_OK kest-0.1.0-test",
                "ERR unknown command: UNKNOWN",
            ]
        );
    }

    #[test]
    fn entropy_returns_unmodified_hwrng_bytes() {
        let env = FakeEnv::default();
        assert_eq!(
            handle_command(&env, "ENTROPY").as_deref(),
            Some("ENTROPY 0123456789abcdeffedcba9876543210")
        );
    }

    #[test]
    fn entropy_fails_loudly_if_hwrng_missing() {
        let env = FakeEnv {
            hwrng_ok: false,
            ..FakeEnv::default()
        };
        let reply = handle_command(&env, "ENTROPY").unwrap();
        assert!(reply.starts_with("ERR entropy:"), "got {reply}");
    }

    #[test]
    fn seed_writes_urandom_and_fails_loudly_on_error() {
        let env = FakeEnv::default();
        assert_eq!(
            handle_command(&env, "SEED deadbeef").as_deref(),
            Some("SEED_OK deadbeef")
        );
        assert_eq!(
            env.written_seeds.borrow().as_slice(),
            &[vec![0xde, 0xad, 0xbe, 0xef]]
        );

        let failing_env = FakeEnv {
            seed_write_ok: false,
            ..FakeEnv::default()
        };
        let reply = handle_command(&failing_env, "SEED deadbeef").unwrap();
        assert!(reply.starts_with("ERR seed:"), "got {reply}");
    }

    #[test]
    fn seed_rejects_invalid_hex() {
        let env = FakeEnv::default();
        assert!(
            handle_command(&env, "SEED abc")
                .unwrap()
                .starts_with("ERR seed:")
        );
        assert!(
            handle_command(&env, "SEED zzzz")
                .unwrap()
                .starts_with("ERR seed:")
        );
    }

    #[test]
    fn check_fs_reports_missing_file() {
        let env = FakeEnv {
            missing_path: Some("/dev/hwrng".to_owned()),
            ..FakeEnv::default()
        };
        let reply = handle_command(&env, "CHECK_FS").unwrap();
        assert!(reply.starts_with("FS_ERR /dev/hwrng:"), "got {reply}");
    }

    #[test]
    fn scene_render_input_and_tone_commands() {
        let env = FakeEnv::default();
        assert_eq!(
            handle_command(&env, "SCENE_RENDER default").as_deref(),
            Some("SCENE_OK default")
        );
        assert_eq!(
            handle_command(&env, "ARM_INPUT").as_deref(),
            Some("INPUT_OK 1")
        );
        assert!(env.input_armed.get());
        assert_eq!(
            handle_command(&env, "WAIT_KEY").as_deref(),
            Some("KEY_OK 30")
        );
        assert_eq!(env.fb_writes.borrow().len(), 2);
        assert_eq!(env.fb_writes.borrow()[0].len(), scene::FRAMEBUFFER_BYTES);
        assert_ne!(env.fb_writes.borrow()[0], env.fb_writes.borrow()[1]);

        assert_eq!(
            handle_command(&env, "PLAY_TONE 440 400").as_deref(),
            Some("TONE_OK 440 400")
        );
        assert_eq!(env.dsp_writes.borrow().len(), 1);
        assert_eq!(env.dsp_writes.borrow()[0].len(), 3200);
    }

    #[test]
    fn scene_and_tone_validate_arguments_and_errors() {
        let env = FakeEnv::default();
        assert!(
            handle_command(&env, "SCENE_RENDER bogus")
                .unwrap()
                .starts_with("ERR scene:")
        );
        assert!(
            handle_command(&env, "PLAY_TONE 10 500")
                .unwrap()
                .starts_with("ERR tone:")
        );
        assert!(
            handle_command(&env, "PLAY_TONE 440 10")
                .unwrap()
                .starts_with("ERR tone:")
        );
        assert!(
            handle_command(&env, "PLAY_TONE 440")
                .unwrap()
                .starts_with("ERR tone:")
        );

        let broken = FakeEnv {
            fb_ok: false,
            input_ok: false,
            dsp_ok: false,
            ..FakeEnv::default()
        };
        assert!(
            handle_command(&broken, "SCENE_RENDER default")
                .unwrap()
                .starts_with("ERR scene:")
        );
        assert!(
            handle_command(&broken, "ARM_INPUT")
                .unwrap()
                .starts_with("ERR input:")
        );
        assert!(
            handle_command(&broken, "WAIT_KEY")
                .unwrap()
                .starts_with("ERR key:")
        );
        assert!(
            handle_command(&broken, "PLAY_TONE 440 200")
                .unwrap()
                .starts_with("ERR tone:")
        );
    }

    #[test]
    fn invalid_utf8_recovers_and_serves_subsequent_commands() {
        let env = FakeEnv::default();
        let input = b"PING\n\xff\xfe\nPING\n";
        let mut reader = Cursor::new(&input[..]);
        let mut out = Vec::new();
        run_session(&mut reader, &mut out, &env).expect("session ok");
        let lines: Vec<&str> = std::str::from_utf8(&out).unwrap().lines().collect();
        assert_eq!(
            lines,
            vec!["KEST_INIT_READY", "PONG", "ERR invalid utf-8", "PONG"]
        );
    }

    #[test]
    fn oversized_line_recovers_and_serves_subsequent_commands() {
        let env = FakeEnv::default();
        let mut input = Vec::new();
        input.extend_from_slice(b"PING\n");
        input.extend(std::iter::repeat_n(b'A', MAX_LINE_BYTES + 256));
        input.extend_from_slice(b"\nPING\n");
        let mut reader = Cursor::new(input);
        let mut out = Vec::new();
        run_session(&mut reader, &mut out, &env).expect("session ok");
        let lines: Vec<&str> = std::str::from_utf8(&out).unwrap().lines().collect();
        assert_eq!(
            lines,
            vec!["KEST_INIT_READY", "PONG", "ERR line too long", "PONG"]
        );
    }

    #[test]
    fn unterminated_trailing_eof_is_ignored() {
        let env = FakeEnv::default();
        let input = b"PING\nPANIC";
        let mut reader = Cursor::new(&input[..]);
        let mut out = Vec::new();
        run_session(&mut reader, &mut out, &env).expect("session ok");
        let lines: Vec<&str> = std::str::from_utf8(&out).unwrap().lines().collect();
        assert_eq!(lines, vec!["KEST_INIT_READY", "PONG"]);
    }

    #[test]
    #[should_panic(expected = "planted PID 1 panic for crash verification")]
    fn panic_command_triggers_real_panic() {
        let env = FakeEnv::default();
        let _ = handle_command(&env, "PANIC\n");
    }
}

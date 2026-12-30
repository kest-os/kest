//! Phase 0 compatibility tests for `kest-init` commands and bounded framing.

use std::cell::{Cell, RefCell};
use std::io::{self, Cursor};

use kest_init::scene::{self, SceneMode};
use kest_init::{MAX_LINE_BYTES, SystemEnv, handle_command, run_session};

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
                0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54,
                0x32, 0x10,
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

#[test]
fn render_pattern_dimensions_and_quadrant_colors() {
    let fb = scene::render_pattern(SceneMode::Default, None);
    assert_eq!(fb.len(), scene::FRAMEBUFFER_BYTES);

    let sample_px = |x: usize, y: usize| -> [u8; 3] {
        let off = (y * scene::SCENE_WIDTH + x) * scene::BYTES_PER_PIXEL;
        assert_eq!(fb[off + 3], 0x00);
        [fb[off + 2], fb[off + 1], fb[off]]
    };

    assert_eq!(sample_px(64, 64), scene::COLOR_TOP_LEFT);
    assert_eq!(sample_px(560, 64), scene::COLOR_TOP_RIGHT);
    assert_eq!(sample_px(64, 416), scene::COLOR_BOTTOM_LEFT);
    assert_eq!(sample_px(560, 416), scene::COLOR_BOTTOM_RIGHT);
    assert_eq!(sample_px(258, 178), scene::COLOR_BORDER);
    assert_eq!(sample_px(320, 240), [0x20, 0x28, 0x30]);
}

#[test]
fn render_pattern_responds_to_key_and_bug_mode() {
    let after_key = scene::render_pattern(SceneMode::Default, Some(30));
    let center_off = (240 * scene::SCENE_WIDTH + 320) * scene::BYTES_PER_PIXEL;
    assert_eq!(
        [
            after_key[center_off + 2],
            after_key[center_off + 1],
            after_key[center_off]
        ],
        [0x20, 0xC8, 0xD8]
    );

    let buggy = scene::render_pattern(SceneMode::BugPixel, Some(30));
    let bug_off = (64 * scene::SCENE_WIDTH + 64) * scene::BYTES_PER_PIXEL;
    assert_eq!(
        [buggy[bug_off + 2], buggy[bug_off + 1], buggy[bug_off]],
        scene::COLOR_BUG_PATCH
    );
    assert_eq!(
        [
            buggy[center_off + 2],
            buggy[center_off + 1],
            buggy[center_off]
        ],
        [0x20, 0xC8, 0xD8]
    );
}

#[test]
fn evdev_input_event_parser_extracts_key_press_only() {
    let make_ev = |ev_type: u16, code: u16, value: i32| -> [u8; scene::INPUT_EVENT_BYTES] {
        let mut raw = [0u8; scene::INPUT_EVENT_BYTES];
        raw[16..18].copy_from_slice(&ev_type.to_le_bytes());
        raw[18..20].copy_from_slice(&code.to_le_bytes());
        raw[20..24].copy_from_slice(&value.to_le_bytes());
        raw
    };

    assert_eq!(
        scene::extract_key_press(&make_ev(scene::EV_KEY, 30, 1)),
        Some(30)
    );
    assert_eq!(
        scene::extract_key_press(&make_ev(scene::EV_KEY, 30, 0)),
        None
    );
    assert_eq!(
        scene::extract_key_press(&make_ev(scene::EV_KEY, 30, 2)),
        None
    );
    assert_eq!(scene::extract_key_press(&make_ev(0, 0, 0)), None);
}

#[test]
fn sine_wave_u8_has_expected_length_amplitude_and_zero_crossings() {
    let pcm = scene::synthesize_sine_u8(440, 500, scene::DSP_SAMPLE_RATE);
    assert_eq!(pcm.len(), 4000);
    let min_val = *pcm.iter().min().unwrap();
    let max_val = *pcm.iter().max().unwrap();
    assert!(min_val <= 20, "expected low trough, got {min_val}");
    assert!(max_val >= 235, "expected high peak, got {max_val}");

    let crossings = pcm.windows(2).filter(|w| w[0] < 128 && w[1] >= 128).count();
    assert!(
        (215..=225).contains(&crossings),
        "expected ~220 cycles, got {crossings}"
    );
}

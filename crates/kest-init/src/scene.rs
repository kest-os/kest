#![forbid(unsafe_code)]

use std::f64::consts::TAU;

/// Deterministic framebuffer width matching QEMU `-device virtio-gpu-pci,xres=640,yres=480`.
pub const SCENE_WIDTH: usize = 640;
/// Deterministic framebuffer height matching QEMU `-device virtio-gpu-pci,xres=640,yres=480`.
pub const SCENE_HEIGHT: usize = 480;
/// Bytes per pixel for Linux DRM fbdev `XRGB8888` (little-endian `[B, G, R, X]`).
pub const BYTES_PER_PIXEL: usize = 4;
/// Total framebuffer size in bytes (`640 * 480 * 4`).
pub const FRAMEBUFFER_BYTES: usize = SCENE_WIDTH * SCENE_HEIGHT * BYTES_PER_PIXEL;

/// Linux `struct input_event` size on `x86_64` (`timeval` 16B + `type` 2B + `code` 2B + `value` 4B).
pub const INPUT_EVENT_BYTES: usize = 24;
/// Linux evdev event type for key/button events (`EV_KEY`).
pub const EV_KEY: u16 = 1;
/// Linux evdev key press value (0 = release, 1 = press, 2 = autorepeat).
pub const KEY_VALUE_PRESS: i32 = 1;

/// Default Linux OSS `/dev/dsp` sample rate (8000 Hz, mono, unsigned 8-bit PCM).
pub const DSP_SAMPLE_RATE: u32 = 8000;
/// Minimum and maximum tone frequencies accepted by `PLAY_TONE` (below Nyquist 4000 Hz).
pub const MIN_TONE_HZ: u32 = 20;
pub const MAX_TONE_HZ: u32 = 3800;
/// Minimum and maximum tone durations in milliseconds accepted by `PLAY_TONE`.
pub const MIN_TONE_MS: u32 = 50;
pub const MAX_TONE_MS: u32 = 5000;

/// Quadrant RGB colors `(R, G, B)`.
pub const COLOR_TOP_LEFT: [u8; 3] = [0x10, 0x30, 0x80];
pub const COLOR_TOP_RIGHT: [u8; 3] = [0x18, 0x88, 0x48];
pub const COLOR_BOTTOM_LEFT: [u8; 3] = [0xC0, 0x28, 0x38];
pub const COLOR_BOTTOM_RIGHT: [u8; 3] = [0xD8, 0x98, 0x20];
pub const COLOR_BORDER: [u8; 3] = [0xF0, 0xF0, 0xF0];
pub const COLOR_BUG_PATCH: [u8; 3] = [0xFF, 0x00, 0xFF];

/// Supported deterministic visual scene modes.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum SceneMode {
    #[default]
    Default,
    Alt,
    BugPixel,
}

impl SceneMode {
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "default" => Some(Self::Default),
            "alt" => Some(Self::Alt),
            "bug_pixel" => Some(Self::BugPixel),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Alt => "alt",
            Self::BugPixel => "bug_pixel",
        }
    }
}

/// Deterministic RGB color for the centered key-response indicator block.
pub fn indicator_color(mode: SceneMode, keycode: Option<u16>) -> [u8; 3] {
    if let Some(code) = keycode {
        return match code {
            // Linux KEY_A = 30
            30 => [0x20, 0xC8, 0xD8],
            // Linux KEY_ENTER = 28
            28 => [0x60, 0xE0, 0x30],
            // Linux KEY_SPACE = 57
            57 => [0xF0, 0x68, 0x30],
            other => [
                ((u32::from(other) * 73 + 41) & 0xFF) as u8,
                ((u32::from(other) * 151 + 97) & 0xFF) as u8,
                ((u32::from(other) * 211 + 29) & 0xFF) as u8,
            ],
        };
    }
    match mode {
        SceneMode::Default | SceneMode::BugPixel => [0x20, 0x28, 0x30],
        SceneMode::Alt => [0x78, 0x38, 0xB8],
    }
}

/// Compute the deterministic RGB pixel at `(x, y)` for `(mode, keycode)`.
pub fn pixel_rgb(x: usize, y: usize, mode: SceneMode, keycode: Option<u16>) -> [u8; 3] {
    // Planted pixel bug: 64x64 magenta patch in the top-left quadrant (`32..96, 32..96`).
    if mode == SceneMode::BugPixel && (32..96).contains(&x) && (32..96).contains(&y) {
        return COLOR_BUG_PATCH;
    }
    // Centered 128x128 indicator box with an 8px light border (`256..384, 176..304`).
    if (256..384).contains(&x) && (176..304).contains(&y) {
        if (264..376).contains(&x) && (184..296).contains(&y) {
            return indicator_color(mode, keycode);
        }
        return COLOR_BORDER;
    }
    match (x < SCENE_WIDTH / 2, y < SCENE_HEIGHT / 2) {
        (true, true) => COLOR_TOP_LEFT,
        (false, true) => COLOR_TOP_RIGHT,
        (true, false) => COLOR_BOTTOM_LEFT,
        (false, false) => COLOR_BOTTOM_RIGHT,
    }
}

/// Render a full `640x480` XRGB8888 framebuffer (`[B, G, R, 0x00]` per pixel, little-endian).
pub fn render_pattern(mode: SceneMode, keycode: Option<u16>) -> Vec<u8> {
    let mut fb = vec![0u8; FRAMEBUFFER_BYTES];
    for y in 0..SCENE_HEIGHT {
        let row_base = y * SCENE_WIDTH * BYTES_PER_PIXEL;
        for x in 0..SCENE_WIDTH {
            let [r, g, b] = pixel_rgb(x, y, mode, keycode);
            let off = row_base + x * BYTES_PER_PIXEL;
            fb[off] = b;
            fb[off + 1] = g;
            fb[off + 2] = r;
            fb[off + 3] = 0x00;
        }
    }
    fb
}

/// Parse a raw 24-byte x86_64 Linux `struct input_event` into `(ev_type, code, value)`.
pub fn parse_input_event(raw: &[u8; INPUT_EVENT_BYTES]) -> (u16, u16, i32) {
    let ev_type = u16::from_le_bytes([raw[16], raw[17]]);
    let code = u16::from_le_bytes([raw[18], raw[19]]);
    let value = i32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]);
    (ev_type, code, value)
}

/// Extract a pressed keycode if `raw` represents an `EV_KEY` press (`value == 1`).
pub fn extract_key_press(raw: &[u8; INPUT_EVENT_BYTES]) -> Option<u16> {
    let (ev_type, code, value) = parse_input_event(raw);
    if ev_type == EV_KEY && value == KEY_VALUE_PRESS {
        Some(code)
    } else {
        None
    }
}

/// Synthesize an unsigned 8-bit mono PCM sine wave (`AFMT_U8`, center=128, peak=110).
pub fn synthesize_sine_u8(hz: u32, duration_ms: u32, sample_rate: u32) -> Vec<u8> {
    let total_samples = ((u64::from(sample_rate) * u64::from(duration_ms)) / 1000) as usize;
    let mut out = Vec::with_capacity(total_samples);
    let freq = f64::from(hz);
    let sr = f64::from(sample_rate);
    for i in 0..total_samples {
        let phase = TAU * freq * (i as f64) / sr;
        let sample = (128.0 + 110.0 * phase.sin()).round().clamp(0.0, 255.0) as u8;
        out.push(sample);
    }
    out
}

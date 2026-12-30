//! Core audio domain types, volume bounds, and snapshots.

use kest_proto::{Error, Result};

/// Standard PCM sample rate (48 kHz).
pub const DEFAULT_SAMPLE_RATE: u32 = 48_000;
/// Maximum tracked audio devices.
pub const MAX_DEVICES: usize = 32;
/// Maximum simultaneous audio streams.
pub const MAX_STREAMS: usize = 64;
/// Maximum device or stream name length in bytes.
pub const MAX_NAME_LEN: usize = 64;

/// Stable identifier for an audio sink or source.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeviceId(pub u32);

/// Stable identifier for an active audio stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StreamId(pub u32);

/// Audio endpoint direction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DeviceKind {
    Sink,
    Source,
}

/// Supported PCM sample encodings.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SampleFormat {
    U8,
    S16Le,
}

/// Validated PCM stream format.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AudioFormat {
    pub sample_rate: u32,
    pub channels: u8,
    pub format: SampleFormat,
}

impl AudioFormat {
    pub const MONO_48K_S16: Self = Self {
        sample_rate: DEFAULT_SAMPLE_RATE,
        channels: 1,
        format: SampleFormat::S16Le,
    };

    pub const STEREO_48K_S16: Self = Self {
        sample_rate: DEFAULT_SAMPLE_RATE,
        channels: 2,
        format: SampleFormat::S16Le,
    };

    pub fn validate(self) -> Result<()> {
        if !(8_000..=192_000).contains(&self.sample_rate) || !(1..=8).contains(&self.channels) {
            return Err(Error::InvalidInput);
        }
        Ok(())
    }
}

/// Clamped audio volume percentage (`0..=100`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Volume(u8);

impl Volume {
    pub const ZERO: Self = Self(0);
    pub const DEFAULT: Self = Self(75);
    pub const MAX: Self = Self(100);

    #[inline]
    pub const fn new(percent: u8) -> Self {
        if percent > 100 {
            Self(100)
        } else {
            Self(percent)
        }
    }

    #[inline]
    pub const fn percent(self) -> u8 {
        self.0
    }

    #[inline]
    pub const fn adjust(self, delta: i16) -> Self {
        let next = (self.0 as i16).saturating_add(delta);
        if next <= 0 {
            Self::ZERO
        } else if next >= 100 {
            Self::MAX
        } else {
            Self(next as u8)
        }
    }

    /// Scale a signed 16-bit PCM sample by this volume percentage (exact integer math).
    #[inline]
    pub const fn scale_s16(self, sample: i16) -> i16 {
        ((sample as i32 * self.0 as i32) / 100) as i16
    }
}

impl Default for Volume {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Audio endpoint (speaker/headphone sink or microphone source).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AudioDevice {
    pub id: DeviceId,
    pub name: String,
    pub kind: DeviceKind,
    pub format: AudioFormat,
    pub connected: bool,
}

impl AudioDevice {
    pub fn new(
        id: DeviceId,
        name: impl Into<String>,
        kind: DeviceKind,
        format: AudioFormat,
    ) -> Result<Self> {
        let name = name.into();
        validate_audio_name(&name)?;
        format.validate()?;
        Ok(Self {
            id,
            name,
            kind,
            format,
            connected: true,
        })
    }
}

/// Managed audio playback/capture stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AudioStream {
    pub id: StreamId,
    pub app_name: String,
    pub device_id: DeviceId,
    pub volume: Volume,
    pub muted: bool,
}

/// Immutable snapshot of managed audio state.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AudioSnapshot {
    pub master_volume: Volume,
    pub master_muted: bool,
    pub default_sink: Option<DeviceId>,
    pub default_source: Option<DeviceId>,
    pub devices: Vec<AudioDevice>,
    pub streams: Vec<AudioStream>,
}

pub(crate) fn validate_audio_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > MAX_NAME_LEN {
        return Err(Error::InvalidInput);
    }
    if name.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(Error::InvalidInput);
    }
    Ok(())
}

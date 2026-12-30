#![forbid(unsafe_code)]

//! Kest zero-dependency audio control, stream routing, PCM mixer, and
//! deterministic tone verification.

pub mod backend;
pub mod dsp;
pub mod manager;
pub mod types;

pub use backend::{AudioBackend, SimAudioBackend, SimAudioFaults};
pub use dsp::{
    goertzel_magnitude_s16, mix_streams_s16, rms_s16, synthesize_sine_s16, synthesize_sine_u8,
    verify_tone_s16,
};
pub use manager::AudioManager;
pub use types::{
    AudioDevice, AudioFormat, AudioSnapshot, AudioStream, DEFAULT_SAMPLE_RATE, DeviceId,
    DeviceKind, MAX_DEVICES, MAX_STREAMS, SampleFormat, StreamId, Volume,
};

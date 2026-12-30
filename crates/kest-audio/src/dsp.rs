//! Pure-Rust deterministic PCM synthesis, saturating mixing, and Goertzel tone verification.

use core::f64::consts::TAU;
use kest_proto::{Error, Result};

use crate::types::Volume;

/// Synthesize a deterministic mono signed 16-bit sine wave.
pub fn synthesize_sine_s16(
    sample_rate: u32,
    freq_hz: f64,
    duration_ms: u32,
    amplitude: f64,
) -> Result<Vec<i16>> {
    if sample_rate == 0 || !(20.0..=(sample_rate as f64 / 2.0)).contains(&freq_hz) {
        return Err(Error::InvalidInput);
    }
    if duration_ms == 0 || duration_ms > 10_000 || !(0.0..=1.0).contains(&amplitude) {
        return Err(Error::InvalidInput);
    }
    let total_samples = ((u64::from(sample_rate) * u64::from(duration_ms)) / 1000) as usize;
    let peak = amplitude * f64::from(i16::MAX);
    let mut out = Vec::with_capacity(total_samples);
    for i in 0..total_samples {
        let phase = TAU * freq_hz * (i as f64) / f64::from(sample_rate);
        let sample = (phase.sin() * peak)
            .round()
            .clamp(f64::from(i16::MIN), f64::from(i16::MAX));
        out.push(sample as i16);
    }
    Ok(out)
}

/// Synthesize a deterministic mono unsigned 8-bit sine wave (OSS `/dev/dsp` compatible).
pub fn synthesize_sine_u8(
    sample_rate: u32,
    freq_hz: f64,
    duration_ms: u32,
    amplitude: f64,
) -> Result<Vec<u8>> {
    let s16 = synthesize_sine_s16(sample_rate, freq_hz, duration_ms, amplitude)?;
    Ok(s16
        .into_iter()
        .map(|s| ((i32::from(s) >> 8) + 128).clamp(0, 255) as u8)
        .collect())
}

/// Mix multiple mono `i16` streams with per-stream and master volume/mute using saturating math.
pub fn mix_streams_s16(
    streams: &[(&[i16], Volume, bool)],
    master_volume: Volume,
    master_muted: bool,
    frame_len: usize,
) -> Vec<i16> {
    if frame_len == 0 || master_muted || master_volume.percent() == 0 {
        return vec![0i16; frame_len];
    }
    let mut acc = vec![0i32; frame_len];
    for &(samples, vol, muted) in streams {
        if muted || vol.percent() == 0 {
            continue;
        }
        let n = samples.len().min(frame_len);
        for (dst, &src) in acc[..n].iter_mut().zip(&samples[..n]) {
            let scaled = i32::from(vol.scale_s16(src));
            *dst = dst.saturating_add(scaled);
        }
    }
    acc.into_iter()
        .map(|sum| {
            let clamped = sum.clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16;
            master_volume.scale_s16(clamped)
        })
        .collect()
}

/// Root-mean-square energy of a signed 16-bit PCM buffer normalized to `0.0..=1.0`.
pub fn rms_s16(samples: &[i16]) -> f64 {
    if samples.is_empty() {
        return 0.0;
    }
    let sum_sq: f64 = samples
        .iter()
        .map(|&s| {
            let norm = f64::from(s) / f64::from(i16::MAX);
            norm * norm
        })
        .sum();
    (sum_sq / (samples.len() as f64)).sqrt()
}

/// Compute normalized Goertzel DFT magnitude at `target_freq_hz` (`0.0..=1.0`).
pub fn goertzel_magnitude_s16(samples: &[i16], sample_rate: u32, target_freq_hz: f64) -> f64 {
    if samples.is_empty() || sample_rate == 0 || target_freq_hz <= 0.0 {
        return 0.0;
    }
    let n = samples.len() as f64;
    let omega = TAU * target_freq_hz / f64::from(sample_rate);
    let coeff = 2.0 * omega.cos();
    let mut s_prev = 0.0f64;
    let mut s_prev2 = 0.0f64;
    for &sample in samples {
        let x = f64::from(sample) / f64::from(i16::MAX);
        let s = x + coeff * s_prev - s_prev2;
        s_prev2 = s_prev;
        s_prev = s;
    }
    let power = (s_prev2 * s_prev2 + s_prev * s_prev - coeff * s_prev * s_prev2).max(0.0);
    (2.0 * power.sqrt()) / n
}

/// Verify that `samples` strongly contains `expected_freq_hz` over nearby off-target frequencies.
pub fn verify_tone_s16(
    samples: &[i16],
    sample_rate: u32,
    expected_freq_hz: f64,
    min_magnitude: f64,
) -> bool {
    let target = goertzel_magnitude_s16(samples, sample_rate, expected_freq_hz);
    if target < min_magnitude {
        return false;
    }
    let off_low = goertzel_magnitude_s16(samples, sample_rate, (expected_freq_hz * 0.65).max(30.0));
    let off_high = goertzel_magnitude_s16(samples, sample_rate, expected_freq_hz * 1.45);
    target > off_low * 3.0 && target > off_high * 3.0
}

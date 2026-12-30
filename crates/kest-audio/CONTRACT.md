# `kest-audio` Contract

## 1. Responsibility
Provides Kest's zero-dependency audio control, stream routing, saturating PCM mixer, deterministic tone synthesis/frequency verification, and live `kest-state` audio telemetry over an isolated backend seam.

## 2. Public Interface & Invariants
- Public API:
  - Core types (`types`): `DeviceId`, `StreamId`, `DeviceKind`, `SampleFormat`, `AudioFormat`, `Volume`, `AudioDevice`, `AudioStream`, `AudioSnapshot`, `MAX_DEVICES`, `MAX_STREAMS`, `DEFAULT_SAMPLE_RATE`
  - DSP & tone verification (`dsp`): `synthesize_sine_s16`, `synthesize_sine_u8`, `mix_streams_s16`, `rms_s16`, `goertzel_magnitude_s16`, `verify_tone_s16`
  - Backends (`backend`): `AudioBackend`, `SimAudioFaults`, `SimAudioBackend`
  - Manager (`manager`): `AudioManager` (`sync_devices`, `default_sink`, `default_source`, `set_default_sink`, `set_master_volume`, `adjust_master_volume`, `set_master_muted`, `toggle_mute`, `open_stream`, `close_stream`, `set_stream_volume`, `set_stream_muted`, `route_stream`, `render_mix`, `play_test_tone`, `publish_state`, `apply_state_store`, `snapshot`)
- Invariant 1 (Pure safe Rust & PAL purity): `#![forbid(unsafe_code)]`; zero third-party crates; zero `libc`/`rustix`/`nix`, raw syscalls, `/proc`, `/sys`, `std::fs`, or `std::time::Instant` — all persistence and timestamps cross `kest-pal` traits (`Clock`, `Storage`).
- Invariant 2 (Bounded saturating mixing & exact mute): `Volume` is strictly bounded to `0..=100`; `mix_streams_s16` uses saturating integer arithmetic (never wraps on loud multi-stream mixes) and outputs exact zero samples whenever either the stream or master/sink is muted.
- Invariant 3 (Deterministic hotplug & default-sink failover): Removing the active default sink automatically fails over to the lowest-ID remaining sink (or `None` when no sinks exist) and re-routes active streams without leaving dangling `DeviceId` references.
- Invariant 4 (Transactional `kest-state` sync): `AudioManager::publish_state` commits `audio.volume`, `audio.muted`, `audio.default_sink`, `audio.default_source`, and `audio.stream_count` atomically in a single `StateStore` transaction; `apply_state_store` clamps out-of-range values safely.

## 3. Allowed Dependencies & PAL Traits Used
- Internal crates: `kest-proto`, `kest-pal`, `kest-state`
- Third-party crates: none (`0` direct, `0` transitive)
- PAL traits: `Clock`, `Storage`

## 4. Explicit Non-Goals
- Direct Linux ALSA/PipeWire FFI or syscalls (isolated behind `AudioBackend` / `kest-pal`).
- WirePlumber, D-Bus, systemd audio session glue, Bluetooth A2DP codecs (Phase 4), or spatial DSP effects.

## 5. LOC Budget
LOC budget: 1500

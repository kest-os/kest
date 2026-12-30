//! Audio routing, volume/mute control, mixing, and live `kest-state` sync.

use std::collections::BTreeMap;

use kest_pal::{Clock, Storage};
use kest_proto::{Error, Result};
use kest_state::{OwnedStateValue, StateStore};

use crate::backend::AudioBackend;
use crate::dsp::{mix_streams_s16, synthesize_sine_s16};
use crate::types::{
    AudioDevice, AudioSnapshot, AudioStream, DeviceId, DeviceKind, MAX_STREAMS, StreamId, Volume,
    validate_audio_name,
};

/// High-level Kest audio controller.
pub struct AudioManager {
    devices: BTreeMap<DeviceId, AudioDevice>,
    streams: BTreeMap<StreamId, AudioStream>,
    default_sink: Option<DeviceId>,
    default_source: Option<DeviceId>,
    master_volume: Volume,
    master_muted: bool,
    next_stream_id: u32,
}

impl Default for AudioManager {
    fn default() -> Self {
        Self::new()
    }
}

impl AudioManager {
    pub fn new() -> Self {
        Self {
            devices: BTreeMap::new(),
            streams: BTreeMap::new(),
            default_sink: None,
            default_source: None,
            master_volume: Volume::DEFAULT,
            master_muted: false,
            next_stream_id: 1,
        }
    }

    pub const fn master_volume(&self) -> Volume {
        self.master_volume
    }

    pub const fn master_muted(&self) -> bool {
        self.master_muted
    }

    pub const fn default_sink(&self) -> Option<DeviceId> {
        self.default_sink
    }

    pub const fn default_source(&self) -> Option<DeviceId> {
        self.default_source
    }

    /// Synchronize devices from `backend`, failing over defaults & active streams on hot-unplug.
    pub fn sync_devices<B: AudioBackend>(&mut self, backend: &B) -> Result<()> {
        let listed = backend.list_devices()?;
        self.devices.clear();
        for dev in listed {
            if dev.connected {
                self.devices.insert(dev.id, dev);
            }
        }

        // Fail over default sink if absent.
        if self.default_sink.is_none_or(|id| {
            !self
                .devices
                .get(&id)
                .is_some_and(|d| d.kind == DeviceKind::Sink)
        }) {
            self.default_sink = self
                .devices
                .values()
                .find(|d| d.kind == DeviceKind::Sink)
                .map(|d| d.id);
        }

        // Fail over default source if absent.
        if self.default_source.is_none_or(|id| {
            !self
                .devices
                .get(&id)
                .is_some_and(|d| d.kind == DeviceKind::Source)
        }) {
            self.default_source = self
                .devices
                .values()
                .find(|d| d.kind == DeviceKind::Source)
                .map(|d| d.id);
        }

        // Re-route streams whose device vanished to default_sink (or prune if no sink remains).
        let fallback = self.default_sink;
        self.streams.retain(|_, s| {
            if self.devices.contains_key(&s.device_id) {
                true
            } else if let Some(sink) = fallback {
                s.device_id = sink;
                true
            } else {
                false
            }
        });

        Ok(())
    }

    pub fn set_default_sink(&mut self, id: DeviceId) -> Result<()> {
        let dev = self.devices.get(&id).ok_or(Error::NotFound)?;
        if dev.kind != DeviceKind::Sink {
            return Err(Error::InvalidInput);
        }
        self.default_sink = Some(id);
        Ok(())
    }

    pub fn set_master_volume(&mut self, volume: Volume) {
        self.master_volume = volume;
    }

    pub fn adjust_master_volume(&mut self, delta: i16) -> Volume {
        self.master_volume = self.master_volume.adjust(delta);
        self.master_volume
    }

    pub fn set_master_muted(&mut self, muted: bool) {
        self.master_muted = muted;
    }

    pub fn toggle_mute(&mut self) -> bool {
        self.master_muted = !self.master_muted;
        self.master_muted
    }

    pub fn open_stream(&mut self, app_name: impl Into<String>) -> Result<StreamId> {
        let app_name = app_name.into();
        validate_audio_name(&app_name)?;
        if self.streams.len() >= MAX_STREAMS {
            return Err(Error::WouldBlock);
        }
        let sink = self.default_sink.ok_or(Error::Unavailable)?;
        let id = StreamId(self.next_stream_id);
        self.next_stream_id = self.next_stream_id.wrapping_add(1).max(1);
        self.streams.insert(
            id,
            AudioStream {
                id,
                app_name,
                device_id: sink,
                volume: Volume::MAX,
                muted: false,
            },
        );
        Ok(id)
    }

    pub fn close_stream(&mut self, id: StreamId) -> Result<()> {
        self.streams.remove(&id).map(|_| ()).ok_or(Error::NotFound)
    }

    pub fn set_stream_volume(&mut self, id: StreamId, volume: Volume) -> Result<()> {
        let s = self.streams.get_mut(&id).ok_or(Error::NotFound)?;
        s.volume = volume;
        Ok(())
    }

    pub fn set_stream_muted(&mut self, id: StreamId, muted: bool) -> Result<()> {
        let s = self.streams.get_mut(&id).ok_or(Error::NotFound)?;
        s.muted = muted;
        Ok(())
    }

    pub fn route_stream(&mut self, id: StreamId, sink: DeviceId) -> Result<()> {
        let dev = self.devices.get(&sink).ok_or(Error::NotFound)?;
        if dev.kind != DeviceKind::Sink {
            return Err(Error::InvalidInput);
        }
        let s = self.streams.get_mut(&id).ok_or(Error::NotFound)?;
        s.device_id = sink;
        Ok(())
    }

    /// Mix all active streams routed to `sink` and write the mixed frame to `backend`.
    pub fn render_mix<B: AudioBackend>(
        &self,
        backend: &mut B,
        sink: DeviceId,
        stream_buffers: &[(StreamId, &[i16])],
        frame_len: usize,
    ) -> Result<usize> {
        let dev = self.devices.get(&sink).ok_or(Error::NotFound)?;
        if dev.kind != DeviceKind::Sink {
            return Err(Error::InvalidInput);
        }
        let mut inputs: Vec<(&[i16], Volume, bool)> = Vec::new();
        for &(sid, buf) in stream_buffers {
            if let Some(stream) = self.streams.get(&sid)
                && stream.device_id == sink
            {
                inputs.push((buf, stream.volume, stream.muted));
            }
        }
        let mixed = mix_streams_s16(&inputs, self.master_volume, self.master_muted, frame_len);
        backend.write_pcm_s16(sink, &mixed)
    }

    /// Synthesize and play a verification tone on the default sink (respecting master volume/mute).
    pub fn play_test_tone<B: AudioBackend>(
        &self,
        backend: &mut B,
        freq_hz: f64,
        duration_ms: u32,
    ) -> Result<usize> {
        let sink = self.default_sink.ok_or(Error::Unavailable)?;
        let dev = self.devices.get(&sink).ok_or(Error::NotFound)?;
        let raw = synthesize_sine_s16(dev.format.sample_rate, freq_hz, duration_ms, 0.8)?;
        let scaled = mix_streams_s16(
            &[(&raw, Volume::MAX, false)],
            self.master_volume,
            self.master_muted,
            raw.len(),
        );
        backend.write_pcm_s16(sink, &scaled)
    }

    /// Immutable snapshot of current audio state.
    pub fn snapshot(&self) -> AudioSnapshot {
        AudioSnapshot {
            master_volume: self.master_volume,
            master_muted: self.master_muted,
            default_sink: self.default_sink,
            default_source: self.default_source,
            devices: self.devices.values().cloned().collect(),
            streams: self.streams.values().cloned().collect(),
        }
    }

    /// Publish audio state into `kest-state` in a single atomic transaction.
    pub fn publish_state<P: Storage + Clock>(
        &self,
        pal: &mut P,
        store: &mut StateStore,
    ) -> Result<()> {
        let mut tx = store.begin();
        tx.set(
            "audio.volume",
            OwnedStateValue::Int(i64::from(self.master_volume.percent())),
        )?;
        tx.set("audio.muted", OwnedStateValue::Bool(self.master_muted))?;
        tx.set(
            "audio.stream_count",
            OwnedStateValue::Int(self.streams.len() as i64),
        )?;
        match self.default_sink.and_then(|id| self.devices.get(&id)) {
            Some(dev) => {
                tx.set(
                    "audio.default_sink",
                    OwnedStateValue::text(dev.name.clone())?,
                )?;
            }
            None => {
                tx.delete("audio.default_sink")?;
            }
        }
        match self.default_source.and_then(|id| self.devices.get(&id)) {
            Some(dev) => {
                tx.set(
                    "audio.default_source",
                    OwnedStateValue::text(dev.name.clone())?,
                )?;
            }
            None => {
                tx.delete("audio.default_source")?;
            }
        }
        let _ = store.commit(pal, tx)?;
        Ok(())
    }

    /// Apply live volume/mute settings from `kest-state` (clamping out-of-range values).
    pub fn apply_state_store(&mut self, store: &StateStore) {
        if let Some(OwnedStateValue::Int(v)) = store.get("audio.volume") {
            let clamped = (*v).clamp(0, 100) as u8;
            self.master_volume = Volume::new(clamped);
        }
        if let Some(OwnedStateValue::Bool(m)) = store.get("audio.muted") {
            self.master_muted = *m;
        }
    }
}

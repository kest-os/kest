//! Isolated audio backend seam and deterministic simulator.

use std::collections::BTreeMap;

use kest_proto::{Error, Result};

use crate::types::{AudioDevice, DeviceId, DeviceKind, MAX_DEVICES};

/// Isolated audio output/enumeration backend (minimal PipeWire / ALSA / `SimAudioBackend`).
pub trait AudioBackend {
    fn list_devices(&self) -> Result<Vec<AudioDevice>>;
    fn write_pcm_s16(&mut self, device: DeviceId, samples: &[i16]) -> Result<usize>;
}

/// Fault-injection toggles for deterministic audio simulation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SimAudioFaults {
    pub fail_list_devices: bool,
    pub fail_next_writes: u32,
}

/// Deterministic in-memory audio backend capturing rendered PCM frames per sink.
#[derive(Clone, Debug, Default)]
pub struct SimAudioBackend {
    devices: BTreeMap<DeviceId, AudioDevice>,
    captured: BTreeMap<DeviceId, Vec<i16>>,
    pub faults: SimAudioFaults,
}

impl SimAudioBackend {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_device(&mut self, dev: AudioDevice) -> Result<()> {
        if self.devices.len() >= MAX_DEVICES && !self.devices.contains_key(&dev.id) {
            return Err(Error::InvalidInput);
        }
        self.devices.insert(dev.id, dev);
        Ok(())
    }

    pub fn remove_device(&mut self, id: DeviceId) -> Option<AudioDevice> {
        self.devices.remove(&id)
    }

    pub fn captured_samples(&self, id: DeviceId) -> &[i16] {
        self.captured.get(&id).map_or(&[], Vec::as_slice)
    }

    pub fn clear_captured(&mut self, id: DeviceId) {
        if let Some(buf) = self.captured.get_mut(&id) {
            buf.clear();
        }
    }
}

impl AudioBackend for SimAudioBackend {
    fn list_devices(&self) -> Result<Vec<AudioDevice>> {
        if self.faults.fail_list_devices {
            return Err(Error::Io);
        }
        Ok(self.devices.values().cloned().collect())
    }

    fn write_pcm_s16(&mut self, device: DeviceId, samples: &[i16]) -> Result<usize> {
        if self.faults.fail_next_writes > 0 {
            self.faults.fail_next_writes -= 1;
            return Err(Error::Io);
        }
        let dev = self.devices.get(&device).ok_or(Error::NotFound)?;
        if !dev.connected || dev.kind != DeviceKind::Sink {
            return Err(Error::Unavailable);
        }
        self.captured
            .entry(device)
            .or_default()
            .extend_from_slice(samples);
        Ok(samples.len())
    }
}

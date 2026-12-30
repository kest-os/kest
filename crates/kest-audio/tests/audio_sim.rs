#![forbid(unsafe_code)]

use kest_audio::{
    AudioDevice, AudioFormat, AudioManager, DEFAULT_SAMPLE_RATE, DeviceId, DeviceKind,
    SimAudioBackend, SimAudioFaults, Volume, mix_streams_s16, rms_s16, synthesize_sine_s16,
    synthesize_sine_u8, verify_tone_s16,
};
use kest_pal::SimPal;
use kest_proto::Error;
use kest_state::{OwnedStateValue, StateStore};

fn make_sink(id: u32, name: &str) -> AudioDevice {
    AudioDevice::new(
        DeviceId(id),
        name,
        DeviceKind::Sink,
        AudioFormat::MONO_48K_S16,
    )
    .unwrap()
}

fn make_source(id: u32, name: &str) -> AudioDevice {
    AudioDevice::new(
        DeviceId(id),
        name,
        DeviceKind::Source,
        AudioFormat::MONO_48K_S16,
    )
    .unwrap()
}

#[test]
fn volume_bounds_and_saturating_mix_no_wraparound() {
    assert_eq!(Volume::new(150), Volume::MAX);
    assert_eq!(Volume::new(10).adjust(-25), Volume::ZERO);
    assert_eq!(Volume::new(90).adjust(25), Volume::MAX);

    let loud = vec![i16::MAX; 64];
    let mixed = mix_streams_s16(
        &[(&loud, Volume::MAX, false), (&loud, Volume::MAX, false)],
        Volume::MAX,
        false,
        64,
    );
    assert!(mixed.iter().all(|&s| s == i16::MAX));

    // Master mute yields exact silence.
    let muted = mix_streams_s16(&[(&loud, Volume::MAX, false)], Volume::MAX, true, 64);
    assert!(muted.iter().all(|&s| s == 0));
    assert_eq!(rms_s16(&muted), 0.0);
}

#[test]
fn tone_synthesis_and_goertzel_frequency_verification() {
    let tone_440 = synthesize_sine_s16(DEFAULT_SAMPLE_RATE, 440.0, 100, 0.8).unwrap();
    assert!(verify_tone_s16(&tone_440, DEFAULT_SAMPLE_RATE, 440.0, 0.5));
    assert!(!verify_tone_s16(&tone_440, DEFAULT_SAMPLE_RATE, 880.0, 0.5));

    let tone_880_u8 = synthesize_sine_u8(8_000, 880.0, 50, 0.7).unwrap();
    assert_eq!(tone_880_u8.len(), 400);
    assert!(tone_880_u8.iter().any(|&b| b > 160));
    assert!(tone_880_u8.iter().any(|&b| b < 96));

    // Reject invalid frequencies / durations.
    assert_eq!(
        synthesize_sine_s16(DEFAULT_SAMPLE_RATE, 5.0, 100, 0.5),
        Err(Error::InvalidInput)
    );
    assert_eq!(
        synthesize_sine_s16(DEFAULT_SAMPLE_RATE, 440.0, 0, 0.5),
        Err(Error::InvalidInput)
    );
}

#[test]
fn hotplug_default_sink_failover_and_stream_rerouting() {
    let mut backend = SimAudioBackend::new();
    backend
        .add_device(make_sink(1, "Built-in Speakers"))
        .unwrap();
    backend
        .add_device(make_sink(2, "USB-C Headphones"))
        .unwrap();
    backend.add_device(make_source(10, "Internal Mic")).unwrap();

    let mut mgr = AudioManager::new();
    mgr.sync_devices(&backend).unwrap();
    assert_eq!(mgr.default_sink(), Some(DeviceId(1)));
    assert_eq!(mgr.default_source(), Some(DeviceId(10)));

    // Switch default sink to headphones and open a stream.
    mgr.set_default_sink(DeviceId(2)).unwrap();
    let sid = mgr.open_stream("firefox").unwrap();

    // Unplug headphones -> automatic failover to Built-in Speakers & stream re-routed.
    backend.remove_device(DeviceId(2));
    mgr.sync_devices(&backend).unwrap();
    assert_eq!(mgr.default_sink(), Some(DeviceId(1)));
    let snap = mgr.snapshot();
    assert_eq!(snap.streams.len(), 1);
    assert_eq!(snap.streams[0].id, sid);
    assert_eq!(snap.streams[0].device_id, DeviceId(1));

    // Play a 440 Hz tone on the failed-over default sink and verify captured PCM frequency.
    mgr.set_master_volume(Volume::new(80));
    let written = mgr.play_test_tone(&mut backend, 440.0, 100).unwrap();
    assert_eq!(written, 4_800);
    let captured = backend.captured_samples(DeviceId(1));
    assert!(verify_tone_s16(captured, DEFAULT_SAMPLE_RATE, 440.0, 0.4));

    // Mute and play again -> exact silence appended.
    backend.clear_captured(DeviceId(1));
    mgr.set_master_muted(true);
    mgr.play_test_tone(&mut backend, 440.0, 50).unwrap();
    assert_eq!(rms_s16(backend.captured_samples(DeviceId(1))), 0.0);
}

#[test]
fn live_state_store_publish_and_apply_roundtrip() {
    let mut pal = SimPal::new(42);
    let mut store = StateStore::open(&pal, "/data/state/system.kst").unwrap();

    let mut backend = SimAudioBackend::new();
    backend
        .add_device(make_sink(1, "Built-in Speakers"))
        .unwrap();

    let mut mgr = AudioManager::new();
    mgr.sync_devices(&backend).unwrap();
    mgr.set_master_volume(Volume::new(65));
    let _s1 = mgr.open_stream("kest-term").unwrap();
    mgr.publish_state(&mut pal, &mut store).unwrap();

    assert_eq!(store.get("audio.volume"), Some(&OwnedStateValue::Int(65)));
    assert_eq!(
        store.get("audio.muted"),
        Some(&OwnedStateValue::Bool(false))
    );
    assert_eq!(
        store.get("audio.default_sink"),
        Some(&OwnedStateValue::text("Built-in Speakers").unwrap())
    );
    assert_eq!(
        store.get("audio.stream_count"),
        Some(&OwnedStateValue::Int(1))
    );

    // Simulate Quick Settings updating kest-state (including out-of-range clamping).
    let mut tx = store.begin();
    tx.set("audio.volume", OwnedStateValue::Int(140)).unwrap();
    tx.set("audio.muted", OwnedStateValue::Bool(true)).unwrap();
    store.commit(&mut pal, tx).unwrap();

    mgr.apply_state_store(&store);
    assert_eq!(mgr.master_volume(), Volume::MAX);
    assert!(mgr.master_muted());
}

#[test]
fn backend_fault_injection_propagates_io_errors() {
    let mut backend = SimAudioBackend::new();
    backend.add_device(make_sink(1, "Speakers")).unwrap();
    let mut mgr = AudioManager::new();
    mgr.sync_devices(&backend).unwrap();

    backend.faults = SimAudioFaults {
        fail_list_devices: false,
        fail_next_writes: 1,
    };
    assert_eq!(mgr.play_test_tone(&mut backend, 440.0, 50), Err(Error::Io));
    // Next write succeeds cleanly.
    assert!(mgr.play_test_tone(&mut backend, 440.0, 50).is_ok());

    backend.faults.fail_list_devices = true;
    assert_eq!(mgr.sync_devices(&backend), Err(Error::Io));
}

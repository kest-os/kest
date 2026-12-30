//! Pure-Rust FIPS 180-4 SHA-256 test vectors, `KAB1` codec validation, and `AbStore`/`DataStore` unit checks.

use std::collections::BTreeMap;

use kest_pal::{Clock, MountFlags, SimPal, Storage};
use kest_proto::{Error, Result};
use kest_store::{
    AB_MAGIC, AB_RECORD_LEN, AB_VERSION, AbState, AbStore, BootDecision, DataStore, Digest,
    GENERATION_HEADROOM, MAX_FLUSH_INTERVAL_NS, MAX_TRIAL_TRIES, Sha256, Slot, SlotMeta,
    SlotStatus, decode_ab_state, encode_ab_state, mount_system_ro, sha256, sha256_digest,
    slot_image_path,
};

#[test]
fn sha256_nist_fips_180_4_vectors() {
    // 1. Empty string
    assert_eq!(
        sha256_digest(b"").to_hex(),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );

    // 2. "abc"
    assert_eq!(
        sha256_digest(b"abc").to_hex(),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );

    // 3. 448-bit (56-byte) exact padding rollover boundary
    let msg_448 = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    assert_eq!(msg_448.len(), 56);
    assert_eq!(
        sha256_digest(msg_448).to_hex(),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );

    // 4. 896-bit (112-byte) multi-block NIST vector
    let msg_896 = b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
    assert_eq!(msg_896.len(), 112);
    assert_eq!(
        sha256_digest(msg_896).to_hex(),
        "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1"
    );

    // 5. Exact 512-bit (64-byte) block boundary + streaming equivalence across chunk sizes
    for len in [0usize, 1, 55, 56, 57, 63, 64, 65, 127, 128, 129, 255] {
        let data: Vec<u8> = (0..len).map(|i| ((i * 31 + 7) & 0xff) as u8).collect();
        let expected = sha256(&data);
        for chunk_sz in [1usize, 3, 7, 17, 56, 63, 64, 65] {
            let mut h = Sha256::new();
            for chunk in data.chunks(chunk_sz) {
                h.update(chunk);
            }
            assert_eq!(
                h.finalize(),
                expected,
                "streaming mismatch for len={len}, chunk={chunk_sz}"
            );
        }
    }

    // 6. 1,000,000 repetitions of 'a'
    let mut h = Sha256::new();
    let block = [b'a'; 1000];
    for _ in 0..1000 {
        h.update(&block);
    }
    assert_eq!(
        h.finalize_digest().to_hex(),
        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
    );
}

#[test]
fn digest_hex_roundtrip_and_validation() {
    let d = sha256_digest(b"kest-os-store");
    let hex = d.to_hex();
    assert_eq!(hex.len(), 64);
    assert_eq!(Digest::from_hex(&hex).unwrap(), d);
    assert_eq!(format!("{d}"), hex);
    assert!(!d.is_zero());
    assert!(Digest::default().is_zero());

    assert_eq!(
        Digest::from_hex(&hex.to_ascii_uppercase()).unwrap_err(),
        Error::InvalidInput
    );
    assert_eq!(
        Digest::from_hex(&hex[..63]).unwrap_err(),
        Error::InvalidInput
    );
    assert_eq!(
        Digest::from_hex(&format!("{hex}0")).unwrap_err(),
        Error::InvalidInput
    );
    let mut bad = hex.clone();
    bad.replace_range(0..1, "g");
    assert_eq!(Digest::from_hex(&bad).unwrap_err(), Error::InvalidInput);
}

fn sample_meta(status: SlotStatus, version: u64, tries: u8, trial_booted: bool) -> SlotMeta {
    SlotMeta {
        status,
        version,
        image_size: 4096 * version,
        image_sha256: sha256(&format!("img-{version}").into_bytes()),
        verity_root_hash: sha256(&format!("verity-{version}").into_bytes()),
        tries_remaining: tries,
        trial_booted,
    }
}

fn resign_crc(raw: &mut [u8; AB_RECORD_LEN]) {
    let crc = kest_proto::crc32(&raw[..AB_RECORD_LEN - 4]);
    raw[AB_RECORD_LEN - 4..].copy_from_slice(&crc.to_le_bytes());
}

#[test]
fn kab1_codec_roundtrip_and_strict_corruption_rejection() {
    let valid_states = [
        AbState::empty(),
        AbState {
            generation: 1,
            active_healthy: Some(Slot::A),
            pending_trial: None,
            slot_a: sample_meta(SlotStatus::Healthy, 1, 0, false),
            slot_b: SlotMeta::empty(),
        },
        AbState {
            generation: 2,
            active_healthy: Some(Slot::A),
            pending_trial: None,
            slot_a: sample_meta(SlotStatus::Healthy, 1, 0, false),
            slot_b: sample_meta(SlotStatus::Staged, 2, 0, false),
        },
        AbState {
            generation: 3,
            active_healthy: Some(Slot::A),
            pending_trial: Some(Slot::B),
            slot_a: sample_meta(SlotStatus::Healthy, 1, 0, false),
            slot_b: sample_meta(SlotStatus::Trial, 2, MAX_TRIAL_TRIES, false),
        },
        AbState {
            generation: 4,
            active_healthy: Some(Slot::A),
            pending_trial: Some(Slot::B),
            slot_a: sample_meta(SlotStatus::Healthy, 1, 0, false),
            slot_b: sample_meta(SlotStatus::Trial, 2, 0, true),
        },
        AbState {
            generation: 5,
            active_healthy: Some(Slot::A),
            pending_trial: None,
            slot_a: sample_meta(SlotStatus::Healthy, 1, 0, false),
            slot_b: sample_meta(SlotStatus::Bad, 2, 0, false),
        },
        AbState {
            generation: 6,
            active_healthy: Some(Slot::B),
            pending_trial: None,
            slot_a: sample_meta(SlotStatus::Healthy, 1, 0, false),
            slot_b: sample_meta(SlotStatus::Healthy, 3, 0, false),
        },
    ];

    for state in valid_states {
        let encoded = encode_ab_state(&state).unwrap();
        assert_eq!(&encoded[0..4], &AB_MAGIC);
        assert_eq!(u16::from_le_bytes([encoded[4], encoded[5]]), AB_VERSION);
        let decoded = decode_ab_state(&encoded).unwrap();
        assert_eq!(decoded, state);
    }

    // Every single bit flip in a valid record must fail CRC with CorruptFrame.
    let base = encode_ab_state(&valid_states[3]).unwrap();
    for i in 0..AB_RECORD_LEN {
        let mut mutated = base;
        mutated[i] ^= 0x01;
        assert_eq!(
            decode_ab_state(&mutated).unwrap_err(),
            Error::CorruptFrame,
            "byte flip at offset {i} was not rejected"
        );
    }

    // Truncated and trailing bytes must fail with CorruptFrame.
    assert_eq!(
        decode_ab_state(&base[..AB_RECORD_LEN - 1]).unwrap_err(),
        Error::CorruptFrame
    );
    let mut with_trailing = base.to_vec();
    with_trailing.push(0);
    assert_eq!(
        decode_ab_state(&with_trailing).unwrap_err(),
        Error::CorruptFrame
    );

    // Crafted valid-CRC frames violating structural invariants must ALL fail with CorruptFrame.
    type Mutator = fn(&mut [u8; AB_RECORD_LEN]);
    let cases: &[Mutator] = &[
        // Bad magic
        |b| b[0] = b'X',
        // Bad version
        |b| b[4..6].copy_from_slice(&2u16.to_le_bytes()),
        // Non-zero flags
        |b| b[6..8].copy_from_slice(&1u16.to_le_bytes()),
        // Non-zero header reserved byte
        |b| b[18] = 1,
        // Invalid active_healthy enum tag
        |b| b[16] = 3,
        // Invalid pending_trial enum tag
        |b| b[17] = 9,
        // Non-zero slot_a reserved byte
        |b| b[23] = 1,
        // Invalid slot_b trial_booted bool byte (2)
        |b| b[106] = 2,
        // Invalid slot_b status tag
        |b| b[104] = 99,
        // Both slots Trial
        |b| {
            b[20] = 2;
            b[21] = 1;
        },
        // Trial tries_remaining > MAX_TRIAL_TRIES (6)
        |b| b[105] = MAX_TRIAL_TRIES + 1,
        // Unbooted Trial with tries_remaining == 0
        |b| {
            b[105] = 0;
            b[106] = 0;
        },
        // Booted Trial with tries_remaining == MAX_TRIAL_TRIES (impossible after decrement)
        |b| {
            b[105] = MAX_TRIAL_TRIES;
            b[106] = 1;
        },
        // Non-trial slot (Healthy slot_a) with trial_booted == true
        |b| b[22] = 1,
        // Trial with empty image_sha256
        |b| b[104 + 20..104 + 52].fill(0),
        // Trial with empty verity_root_hash
        |b| b[104 + 52..104 + 84].fill(0),
        // Trial with pending_trial cleared
        |b| b[17] = 0,
        // Non-trial slot (Healthy slot_a) with tries_remaining > 0
        |b| b[21] = 1,
        // pending_trial == active_healthy
        |b| b[17] = 1,
        // Populated generation 0
        |b| b[8..16].copy_from_slice(&0u64.to_le_bytes()),
        // active_healthy = None with generation > 0
        |b| b[16] = 0,
    ];

    for (idx, mutate) in cases.iter().enumerate() {
        let mut raw = base;
        mutate(&mut raw);
        resign_crc(&mut raw);
        assert_eq!(
            decode_ab_state(&raw).unwrap_err(),
            Error::CorruptFrame,
            "crafted invariant violation case #{idx} was accepted"
        );
    }
}

/// Wrapper PAL that allows injecting `Error::CorruptFrame` on specific reads.
struct ReadFaultPal {
    inner: SimPal,
    overrides: BTreeMap<String, Result<Vec<u8>>>,
}

impl ReadFaultPal {
    fn new(seed: u64) -> Self {
        Self {
            inner: SimPal::new(seed),
            overrides: BTreeMap::new(),
        }
    }
}

impl Clock for ReadFaultPal {
    fn now_monotonic_ns(&self) -> u64 {
        self.inner.now_monotonic_ns()
    }
    fn now_wall_ns(&self) -> u64 {
        self.inner.now_wall_ns()
    }
    fn sleep_ns(&mut self, duration_ns: u64) {
        self.inner.sleep_ns(duration_ns);
    }
}

impl Storage for ReadFaultPal {
    fn read_file(&self, path: &str) -> Result<Vec<u8>> {
        if let Some(res) = self.overrides.get(path) {
            return res.clone();
        }
        self.inner.read_file(path)
    }
    fn write_file(&mut self, path: &str, data: &[u8]) -> Result<()> {
        self.inner.write_file(path, data)
    }
    fn sync_file(&mut self, path: &str) -> Result<()> {
        self.inner.sync_file(path)
    }
    fn sync_fs(&mut self, path: &str) -> Result<()> {
        self.inner.sync_fs(path)
    }
    fn write_atomic(&mut self, path: &str, data: &[u8]) -> Result<()> {
        self.inner.write_atomic(path, data)
    }
    fn remove_file(&mut self, path: &str) -> Result<()> {
        self.inner.remove_file(path)
    }
    fn exists(&self, path: &str) -> Result<bool> {
        self.inner.exists(path)
    }
    fn list_dir(&self, prefix: &str) -> Result<Vec<String>> {
        self.inner.list_dir(prefix)
    }
    fn canonical_location(&self, path: &str) -> Result<String> {
        self.inner.canonical_location(path)
    }
    fn mount(
        &mut self,
        source: &str,
        target: &str,
        fstype: &str,
        flags: MountFlags,
        data: &str,
    ) -> Result<()> {
        self.inner.mount(source, target, fstype, flags, data)
    }
    fn umount(&mut self, target: &str) -> Result<()> {
        self.inner.umount(target)
    }
}

#[test]
fn ab_store_corruption_recovery_conflict_and_invalid_transitions() {
    const META: &str = "/data/state/ab_meta";
    const IMG_PREFIX: &str = "/data/store/sys_img";

    let mut pal = ReadFaultPal::new(77);
    let mut store = AbStore::open(&pal, META, IMG_PREFIX).unwrap();

    // Uninitialized store rejects staging/activating/selecting/marking healthy.
    let v1_bytes = b"kest-base-image-v1";
    let v1_hash = sha256(v1_bytes);
    let v1_verity = sha256(b"verity-v1");
    assert_eq!(
        store
            .stage_update(&mut pal, v1_bytes, v1_hash, v1_verity, 1)
            .unwrap_err(),
        Error::InvalidInput
    );
    assert_eq!(
        store.activate_trial(&mut pal, 2).unwrap_err(),
        Error::InvalidInput
    );
    assert_eq!(
        store.select_boot_slot(&mut pal).unwrap_err(),
        Error::InvalidInput
    );
    assert_eq!(
        store.mark_boot_healthy(&mut pal, Slot::A).unwrap_err(),
        Error::InvalidInput
    );

    // Bootstrap healthy slot A; second init fails with AlreadyExists.
    store
        .init_healthy(
            &mut pal,
            Slot::A,
            1,
            v1_bytes.len() as u64,
            v1_hash,
            v1_verity,
        )
        .unwrap();
    assert_eq!(store.generation(), 1);
    assert_eq!(store.active_healthy(), Some(Slot::A));
    assert_eq!(
        store
            .init_healthy(
                &mut pal,
                Slot::B,
                1,
                v1_bytes.len() as u64,
                v1_hash,
                v1_verity,
            )
            .unwrap_err(),
        Error::AlreadyExists
    );

    // Empty image or mismatched SHA-256 rejected with CorruptFrame.
    let v2_bytes = b"kest-base-image-v2";
    let v2_hash = sha256(v2_bytes);
    let v2_verity = sha256(b"verity-v2");
    assert_eq!(
        store
            .stage_update(&mut pal, b"", v2_hash, v2_verity, 2)
            .unwrap_err(),
        Error::CorruptFrame
    );
    assert_eq!(
        store
            .stage_update(&mut pal, v2_bytes, v1_hash, v2_verity, 2)
            .unwrap_err(),
        Error::CorruptFrame
    );

    // Valid stage targets slot B (never overwrites active healthy slot A).
    assert_eq!(
        store
            .stage_update(&mut pal, v2_bytes, v2_hash, v2_verity, 2)
            .unwrap(),
        Slot::B
    );
    assert_eq!(store.generation(), 2);
    assert_eq!(
        pal.read_file(&slot_image_path(IMG_PREFIX, Slot::B).unwrap())
            .unwrap(),
        v2_bytes
    );

    // Invalid max_tries rejected.
    assert_eq!(
        store.activate_trial(&mut pal, 0).unwrap_err(),
        Error::InvalidInput
    );
    assert_eq!(
        store.activate_trial(&mut pal, 6).unwrap_err(),
        Error::InvalidInput
    );
    assert_eq!(
        store.mark_boot_healthy(&mut pal, Slot::B).unwrap_err(),
        Error::InvalidInput
    );

    // Activate trial with 2 tries; staging while trial is active is rejected.
    assert_eq!(store.activate_trial(&mut pal, 2).unwrap(), Slot::B);
    assert_eq!(
        store
            .stage_update(&mut pal, v2_bytes, v2_hash, v2_verity, 3)
            .unwrap_err(),
        Error::AlreadyExists
    );

    // Trial promotion BEFORE select_boot_slot has ever selected the trial MUST be rejected!
    assert_eq!(
        store.mark_boot_healthy(&mut pal, Slot::B).unwrap_err(),
        Error::InvalidInput
    );

    // Simulate 2 crashed trial boots followed by automatic rollback on 3rd boot.
    assert_eq!(
        store.select_boot_slot(&mut pal).unwrap(),
        BootDecision::Trial {
            slot: Slot::B,
            tries_remaining: 1,
        }
    );
    assert!(store.slot_meta(Slot::B).trial_booted);
    assert_eq!(
        store.select_boot_slot(&mut pal).unwrap(),
        BootDecision::Trial {
            slot: Slot::B,
            tries_remaining: 0,
        }
    );
    assert_eq!(
        store.select_boot_slot(&mut pal).unwrap(),
        BootDecision::RolledBack {
            failed: Slot::B,
            fallback: Slot::A,
        }
    );
    assert_eq!(store.slot_meta(Slot::B).status, SlotStatus::Bad);
    assert!(!store.slot_meta(Slot::B).trial_booted);
    assert_eq!(store.pending_trial(), None);
    assert_eq!(
        store.mark_boot_healthy(&mut pal, Slot::B).unwrap_err(),
        Error::InvalidInput
    );
    assert_eq!(
        store.select_boot_slot(&mut pal).unwrap(),
        BootDecision::Healthy(Slot::A)
    );
    store.mark_boot_healthy(&mut pal, Slot::A).unwrap();

    // Verify mount_system_ro mounts erofs strictly with RO | NO_SUID | NO_DEV.
    store
        .mount_system_ro(&mut pal, "/dev/vda2", "/system")
        .unwrap();
    let mnt = pal.inner.mounts().get("/system").unwrap();
    assert_eq!(mnt.source, "/dev/vda2");
    assert_eq!(mnt.fstype, "erofs");
    assert_eq!(
        mnt.flags,
        MountFlags::READ_ONLY | MountFlags::NO_SUID | MountFlags::NO_DEV
    );
    assert_eq!(
        mount_system_ro(&mut pal, "", "/system").unwrap_err(),
        Error::InvalidInput
    );

    // Single-slot corruption fallback (corrupt bytes + PAL CorruptFrame).
    let (slot_a, slot_b) = (
        store.meta_slot_paths().0.to_owned(),
        store.meta_slot_paths().1.to_owned(),
    );
    let expected_gen = store.generation();
    drop(store);

    // Corrupt slot A via PAL CorruptFrame -> falls back to slot B.
    pal.overrides
        .insert(slot_a.clone(), Err(Error::CorruptFrame));
    let fallback = AbStore::open(&pal, META, IMG_PREFIX).unwrap();
    assert!(fallback.generation() <= expected_gen);
    assert_eq!(fallback.active_healthy(), Some(Slot::A));
    drop(fallback);
    pal.overrides.clear();

    // Generation headroom check: activate_trial MUST fail when generation > u64::MAX - 16.
    let near_max_state = AbState {
        generation: u64::MAX - GENERATION_HEADROOM + 1,
        active_healthy: Some(Slot::A),
        pending_trial: None,
        slot_a: sample_meta(SlotStatus::Healthy, 1, 0, false),
        slot_b: sample_meta(SlotStatus::Staged, 2, 0, false),
    };
    let near_max_raw = encode_ab_state(&near_max_state).unwrap();
    pal.write_atomic(&slot_a, &near_max_raw).unwrap();
    pal.write_atomic(&slot_b, &near_max_raw).unwrap();
    let mut near_max_store = AbStore::open(&pal, META, IMG_PREFIX).unwrap();
    assert_eq!(
        near_max_store.activate_trial(&mut pal, 1).unwrap_err(),
        Error::InvalidInput
    );
    drop(near_max_store);

    // Equal-generation conflict between A and B -> CorruptFrame!
    let state_1 = AbState {
        generation: 10,
        active_healthy: Some(Slot::A),
        pending_trial: None,
        slot_a: sample_meta(SlotStatus::Healthy, 1, 0, false),
        slot_b: SlotMeta::empty(),
    };
    let state_2 = AbState {
        generation: 10,
        active_healthy: Some(Slot::B),
        pending_trial: None,
        slot_a: SlotMeta::empty(),
        slot_b: sample_meta(SlotStatus::Healthy, 2, 0, false),
    };
    pal.write_atomic(&slot_a, &encode_ab_state(&state_1).unwrap())
        .unwrap();
    pal.write_atomic(&slot_b, &encode_ab_state(&state_2).unwrap())
        .unwrap();
    assert_eq!(
        AbStore::open(&pal, META, IMG_PREFIX).err(),
        Some(Error::CorruptFrame)
    );

    // Total corruption (both slots corrupt) -> CorruptFrame!
    pal.write_atomic(&slot_a, b"garbage-a").unwrap();
    pal.write_atomic(&slot_b, b"garbage-b").unwrap();
    assert_eq!(
        AbStore::open(&pal, META, IMG_PREFIX).err(),
        Some(Error::CorruptFrame)
    );
}

#[test]
fn data_store_validation_and_dedup_bitrot() {
    let mut pal = SimPal::new(11);
    assert_eq!(
        DataStore::open(&pal, "/data", 0).err(),
        Some(Error::InvalidInput)
    );
    assert_eq!(
        DataStore::open(&pal, "/data", MAX_FLUSH_INTERVAL_NS + 1).err(),
        Some(Error::InvalidInput)
    );
    assert_eq!(
        DataStore::open(&pal, "relative/data", MAX_FLUSH_INTERVAL_NS).err(),
        Some(Error::InvalidInput)
    );
    assert_eq!(
        DataStore::open(&pal, "/data/../etc", MAX_FLUSH_INTERVAL_NS).err(),
        Some(Error::InvalidInput)
    );

    let mut ds = DataStore::open_default(&pal).unwrap();

    // Reject path traversal, leading slash, empty segments, and NUL bytes.
    for bad in [
        "",
        "/etc/passwd",
        "../escape",
        "dir/../escape",
        "dir//file",
        "dir/./file",
        "dir/",
        "bad\0name",
    ] {
        assert_eq!(
            ds.write_home_atomic(&mut pal, bad, b"x").unwrap_err(),
            Error::InvalidInput,
            "expected InvalidInput for rel_path={bad:?}"
        );
        assert_eq!(
            ds.write_home_buffered(&mut pal, bad, b"x").unwrap_err(),
            Error::InvalidInput
        );
        assert_eq!(ds.read_home(&pal, bad).unwrap_err(), Error::InvalidInput);
        assert_eq!(
            ds.remove_home(&mut pal, bad).unwrap_err(),
            Error::InvalidInput
        );
    }

    // Content-addressed blob deduplication (read + sync_file, zero rewrite) & bitrot detection.
    let payload = b"immutable-app-layer-payload";
    let digest = ds.put_blob(&mut pal, payload).unwrap();
    let trace_before_dedup = pal.trace_len();
    assert_eq!(ds.put_blob(&mut pal, payload).unwrap(), digest);
    let trace = pal.trace();
    let dedup_events: Vec<&str> = trace[trace_before_dedup..].iter().map(|e| e.tag).collect();
    assert_eq!(dedup_events, vec!["fs.read", "fs.sync"]);
    assert_eq!(ds.get_blob_verified(&pal, digest).unwrap(), payload);

    // Inject silent bitrot into stored blob -> get_blob_verified returns CorruptFrame.
    let blob_path = ds.blob_path(&digest);
    pal.write_atomic(&blob_path, b"corrupted-app-layer-payload")
        .unwrap();
    assert_eq!(
        ds.get_blob_verified(&pal, digest).unwrap_err(),
        Error::CorruptFrame
    );

    // Re-putting valid bytes self-heals the bitrotted blob.
    assert_eq!(ds.put_blob(&mut pal, payload).unwrap(), digest);
    assert_eq!(ds.get_blob_verified(&pal, digest).unwrap(), payload);
}

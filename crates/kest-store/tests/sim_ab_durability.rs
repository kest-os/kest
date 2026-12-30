//! Tier 1 deterministic simulation tests (10k+ power cuts), adversarial durability regression
//! tests (C1, C2, I1-I5), and `LinuxPal` integration tests for `kest-store`.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::time::Instant;

use kest_pal::{Clock, FaultConfig, LinuxPal, MountFlags, SimPal, SimRng, Storage};
use kest_proto::{Error, Result};
use kest_store::{
    AbState, AbStore, BootDecision, DataStore, MAX_FLUSH_INTERVAL_NS, Slot, SlotMeta, SlotStatus,
    encode_ab_state, sha256, slot_image_path,
};

fn resolve_seed() -> u64 {
    std::env::var("SEED")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(42)
}

fn assert_expected_fault(err: Error, ctx: &str) {
    assert!(
        matches!(err, Error::PowerCut | Error::Io),
        "unexpected non-fault error during {ctx}: {err:?}"
    );
}

fn make_image(version: u64, rng: &mut SimRng) -> (Vec<u8>, [u8; 32], [u8; 32]) {
    let len = 96 + (rng.range_u64(160) as usize);
    let mut bytes = Vec::with_capacity(len);
    bytes.extend_from_slice(&version.to_le_bytes());
    while bytes.len() < len {
        bytes.extend_from_slice(&rng.next_u64().to_le_bytes());
    }
    bytes.truncate(len);
    let img_hash = sha256(&bytes);
    let mut verity_in = Vec::with_capacity(40);
    verity_in.extend_from_slice(b"verity:");
    verity_in.extend_from_slice(&img_hash);
    let verity_hash = sha256(&verity_in);
    (bytes, img_hash, verity_hash)
}

fn assert_slot_images_consistent(pal: &SimPal, store: &AbStore) {
    let healthy = store
        .active_healthy()
        .expect("active_healthy must always remain set after bootstrap");
    assert_eq!(store.slot_meta(healthy).status, SlotStatus::Healthy);

    for slot in [Slot::A, Slot::B] {
        let meta = store.slot_meta(slot);
        match meta.status {
            SlotStatus::Empty | SlotStatus::Bad => {}
            SlotStatus::Staged | SlotStatus::Trial | SlotStatus::Healthy => {
                let path = store.image_slot_path(slot);
                let raw = pal.read_file(path).unwrap_or_else(|e| {
                    panic!("missing image for {slot:?} ({:?}): {e:?}", meta.status)
                });
                assert_eq!(raw.len() as u64, meta.image_size);
                assert_eq!(sha256(&raw), meta.image_sha256);
            }
        }
    }
}

#[test]
fn sim_ab_and_data_power_cut_10k() {
    const META_PATH: &str = "/data/state/ab_meta";
    const IMG_PREFIX: &str = "/data/store/base_image";
    const DATA_ROOT: &str = "/data";

    let started = Instant::now();
    let seed = resolve_seed();
    let mut pal = SimPal::new(seed);
    let mut driver = SimRng::new(seed ^ 0x55AA_33CC_9911_77EE);

    // Bootstrap Slot A with an initial healthy image before enabling faults.
    let (v1_bytes, v1_hash, v1_verity) = make_image(1, &mut driver);
    pal.write_atomic(&slot_image_path(IMG_PREFIX, Slot::A).unwrap(), &v1_bytes)
        .unwrap();
    let mut ab = AbStore::open(&pal, META_PATH, IMG_PREFIX).unwrap();
    ab.init_healthy(
        &mut pal,
        Slot::A,
        1,
        v1_bytes.len() as u64,
        v1_hash,
        v1_verity,
    )
    .unwrap();
    assert!(ab.durability_confirmed());

    let mut data = DataStore::open(&pal, DATA_ROOT, MAX_FLUSH_INTERVAL_NS).unwrap();

    // Oracle state for durability verification across all power cuts.
    let mut durable_home_atomic: BTreeMap<String, Vec<Vec<u8>>> = BTreeMap::new();
    let mut durable_home_flushed: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut pending_buffered: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut pending_needs_rewrite = false;
    let mut durable_blobs: BTreeMap<[u8; 32], Vec<u8>> = BTreeMap::new();
    // Immediate next-power-cut verification queue (zero blind spots between periodic scans!).
    let mut newly_acked_home: Vec<(String, Vec<u8>)> = Vec::new();
    let mut newly_acked_blobs: Vec<([u8; 32], Vec<u8>)> = Vec::new();

    let mut next_version: u64 = 2;
    let mut min_durable_gen: u64 = ab.generation();
    let mut rollbacks: usize = 0;
    let mut promotions: usize = 0;
    let mut flushed_files_verified: usize = 0;
    let mut blob_dedups: usize = 0;

    pal.set_fault_config(FaultConfig {
        power_cut_before_sync_bps: 1_500,
        io_error_on_write_bps: 600,
        fsync_error_bps: 600,
        process_crash_bps: 0,
        ipc_drop_bps: 0,
    });

    let initial_boot = pal.boot_generation();
    let mut power_cuts: usize = 0;

    while power_cuts < 10_000 {
        let boot_before = pal.boot_generation();

        // 1. Drive A/B state machine through stage -> activate -> trial/crash/rollback OR promote.
        let healthy = ab.active_healthy().unwrap();
        let inactive = healthy.other();
        let inactive_status = ab.slot_meta(inactive).status;

        match (ab.pending_trial(), inactive_status) {
            (None, SlotStatus::Empty | SlotStatus::Bad | SlotStatus::Healthy) => {
                let ver = next_version;
                let (img, hash, verity) = make_image(ver, &mut driver);
                match ab.stage_update(&mut pal, &img, hash, verity, ver) {
                    Ok(_) => {
                        next_version += 1;
                        min_durable_gen = min_durable_gen.max(ab.generation());
                    }
                    Err(e) => assert_expected_fault(e, "stage_update"),
                }
            }
            (None, SlotStatus::Staged) => {
                let tries = (driver.range_u64(3) + 1) as u8;
                match ab.activate_trial(&mut pal, tries) {
                    Ok(_) => min_durable_gen = min_durable_gen.max(ab.generation()),
                    Err(e) => assert_expected_fault(e, "activate_trial"),
                }
            }
            (Some(_), _) => match ab.select_boot_slot(&mut pal) {
                Ok(decision) => {
                    min_durable_gen = min_durable_gen.max(ab.generation());
                    match decision {
                        BootDecision::Trial { slot, .. } => {
                            if (driver.next_u64() & 1) == 0 {
                                pal.power_cut();
                            } else {
                                match ab.mark_boot_healthy(&mut pal, slot) {
                                    Ok(()) => {
                                        promotions += 1;
                                        min_durable_gen = min_durable_gen.max(ab.generation());
                                    }
                                    Err(e) => assert_expected_fault(e, "mark_boot_healthy"),
                                }
                            }
                        }
                        BootDecision::RolledBack { failed, fallback } => {
                            assert_eq!(ab.slot_meta(failed).status, SlotStatus::Bad);
                            assert_eq!(ab.active_healthy(), Some(fallback));
                            rollbacks += 1;
                        }
                        BootDecision::Healthy(_) => unreachable!("pending_trial was Some"),
                    }
                }
                Err(e) => assert_expected_fault(e, "select_boot_slot"),
            },
            (None, SlotStatus::Trial) => unreachable!("codec invariant forbids orphaned Trial"),
        }

        // 2. Exercise /data/home atomic writes, <1s buffered flush durability, and /data/store blobs.
        if pal.boot_generation() == boot_before {
            match driver.range_u64(4) {
                0 => {
                    let slot_idx = driver.range_u64(8);
                    let rel = format!("atomic/file_{slot_idx}.bin");
                    let payload = format!("atomic-{}-{}", pal.boot_generation(), driver.next_u64())
                        .into_bytes();
                    match data.write_home_atomic(&mut pal, &rel, &payload) {
                        Ok(digest) => {
                            assert_eq!(digest, sha256(&payload));
                            durable_home_atomic.insert(rel.clone(), vec![payload.clone()]);
                            newly_acked_home.push((rel, payload));
                            pal.power_cut();
                        }
                        Err(e) => {
                            assert_expected_fault(e, "write_home_atomic");
                            if let Some(candidates) = durable_home_atomic.get_mut(&rel) {
                                candidates.push(payload);
                            }
                        }
                    }
                }
                1 => {
                    let slot_idx = driver.range_u64(8);
                    if (driver.next_u64() & 1) == 0 {
                        let rel = format!("buf/flushed_{slot_idx}.txt");
                        let payload =
                            format!("buf-{}-{}", pal.boot_generation(), driver.next_u64())
                                .into_bytes();
                        durable_home_flushed.remove(&rel);
                        let mut all_written = true;
                        match data.write_home_buffered(&mut pal, &rel, &payload) {
                            Ok(()) => {
                                pending_buffered.insert(rel, payload);
                            }
                            Err(e) => {
                                assert_expected_fault(e, "write_home_buffered");
                                all_written = false;
                            }
                        }
                        // If a prior non-power-cut fsync Io tore or dropped a buffered page in
                        // SimPal, rewrite every still-pending file before retrying tick_flush so
                        // preserved pending entries are never lost or verified with torn bytes.
                        if all_written && pending_needs_rewrite {
                            for (p_rel, p_val) in &pending_buffered {
                                if let Err(e) = data.write_home_buffered(&mut pal, p_rel, p_val) {
                                    assert_expected_fault(e, "rewrite_pending_buffered");
                                    all_written = false;
                                    break;
                                }
                            }
                            if all_written {
                                pending_needs_rewrite = false;
                            }
                        }
                        if all_written && !pending_buffered.is_empty() {
                            pal.sleep_ns(MAX_FLUSH_INTERVAL_NS);
                            match data.tick_flush(&mut pal) {
                                Ok(n) if n > 0 => {
                                    flushed_files_verified += n;
                                    for (k, v) in std::mem::take(&mut pending_buffered) {
                                        durable_home_flushed.insert(k.clone(), v.clone());
                                        newly_acked_home.push((k, v));
                                    }
                                    pal.power_cut();
                                }
                                Ok(_) => {}
                                Err(Error::PowerCut) => {
                                    // PowerCut clears volatile dirty state; recovery loop below
                                    // will reopen fresh DataStore and clear pending_buffered.
                                    assert_eq!(data.dirty_count(), 0);
                                }
                                Err(Error::Io) => {
                                    // Preserve pending_buffered across non-power-cut Io so the
                                    // subsequent retry rewrites & flushes every pending entry.
                                    pending_needs_rewrite = true;
                                }
                                Err(other) => {
                                    panic!("unexpected error during tick_flush: {other:?}");
                                }
                            }
                        }
                    } else {
                        let rel = format!("buf/unflushed_{slot_idx}.txt");
                        let payload =
                            format!("tmp-{}-{}", pal.boot_generation(), driver.next_u64())
                                .into_bytes();
                        match data.write_home_buffered(&mut pal, &rel, &payload) {
                            Ok(()) => {
                                pal.sleep_ns(250_000_000);
                                pal.power_cut();
                            }
                            Err(e) => assert_expected_fault(e, "write_home_buffered_unflushed"),
                        }
                    }
                }
                2 => {
                    let payload = if !durable_blobs.is_empty() && (driver.next_u64() & 1) == 0 {
                        blob_dedups += 1;
                        durable_blobs.values().next().unwrap().clone()
                    } else {
                        format!("blob-{}", driver.range_u64(32)).into_bytes()
                    };
                    match data.put_blob(&mut pal, &payload) {
                        Ok(digest) => {
                            assert_eq!(digest, sha256(&payload));
                            durable_blobs.insert(digest, payload.clone());
                            newly_acked_blobs.push((digest, payload));
                        }
                        Err(e) => assert_expected_fault(e, "put_blob"),
                    }
                }
                _ => {
                    pal.power_cut();
                }
            }
        }

        // 3. On every simulated power cut, cleanly recover (even across nested recovery power cuts)
        //    and immediately verify every newly acknowledged write plus periodic full-state scans!
        if pal.boot_generation() > boot_before {
            drop(ab);
            pending_buffered.clear();
            pending_needs_rewrite = false;

            loop {
                let mut reopened = AbStore::open(&pal, META_PATH, IMG_PREFIX)
                    .expect("AbStore::open must never corrupt on power cut");
                assert!(
                    reopened.generation() >= min_durable_gen,
                    "generation regressed across power cut: got {} < {}",
                    reopened.generation(),
                    min_durable_gen
                );
                assert!(!reopened.durability_confirmed());
                assert_slot_images_consistent(&pal, &reopened);

                let boot_during_reconcile = pal.boot_generation();
                match reopened.reconcile_durable(&mut pal) {
                    Ok(_) => {
                        assert!(reopened.durability_confirmed());
                        ab = reopened;
                        break;
                    }
                    Err(e) => {
                        assert_expected_fault(e, "reconcile_durable");
                        if pal.boot_generation() > boot_during_reconcile {
                            // Nested power cut during recovery: restart recovery sequence cleanly!
                            drop(reopened);
                            continue;
                        }
                        // Non-power-cut Io fault: reload cleanly so loop can continue.
                        reopened
                            .reload(&pal)
                            .expect("reload after Io fault must succeed");
                        ab = reopened;
                        break;
                    }
                }
            }

            power_cuts = (pal.boot_generation() - initial_boot) as usize;
            data = DataStore::open(&pal, DATA_ROOT, MAX_FLUSH_INTERVAL_NS).unwrap();

            // Immediately verify EVERY newly acknowledged atomic/flushed home write & blob!
            for (rel, expected) in newly_acked_home.drain(..) {
                assert_eq!(
                    data.read_home(&pal, &rel).unwrap(),
                    expected,
                    "newly acknowledged /data/home/{rel} lost on immediate power cut #{power_cuts}"
                );
            }
            for (digest, expected) in newly_acked_blobs.drain(..) {
                assert_eq!(
                    data.get_blob_verified(&pal, digest).unwrap(),
                    expected,
                    "newly acknowledged /data/store blob lost on power cut #{power_cuts}"
                );
            }

            // Full scan every 100 cuts + final cut.
            if power_cuts.is_multiple_of(100) || power_cuts >= 10_000 {
                let mut reconciled_atomic = BTreeMap::new();
                for (rel, candidates) in &durable_home_atomic {
                    let actual = data.read_home(&pal, rel).unwrap();
                    assert!(
                        candidates.iter().any(|c| c == &actual),
                        "atomic /data/home/{rel} torn or corrupted across power cut #{power_cuts}"
                    );
                    reconciled_atomic.insert(rel.clone(), vec![actual]);
                }
                durable_home_atomic = reconciled_atomic;
                for (rel, expected) in &durable_home_flushed {
                    assert_eq!(
                        &data.read_home(&pal, rel).unwrap(),
                        expected,
                        ">=1s flushed /data/home/{rel} lost or corrupted across power cut #{power_cuts}"
                    );
                }
                for (&digest, expected) in &durable_blobs {
                    assert_eq!(
                        &data.get_blob_verified(&pal, digest).unwrap(),
                        expected,
                        "/data/store blob corrupted across power cut #{power_cuts}"
                    );
                }
            }
        } else if ab.needs_reload() {
            ab.reload(&pal).expect("reload after Io fault must succeed");
        }
    }

    pal.set_fault_config(FaultConfig::default());
    assert!(
        power_cuts >= 10_000,
        "expected >=10,000 power cuts, got {power_cuts}"
    );
    assert!(rollbacks > 0, "expected automatic rollbacks during 10k DST");
    assert!(promotions > 0, "expected A/B promotions during 10k DST");
    assert!(
        flushed_files_verified > 0,
        "expected >=1s buffered flushes during 10k DST"
    );
    assert!(blob_dedups > 0, "expected /data/store deduplication hits");

    for (rel, candidates) in &durable_home_atomic {
        let actual = data.read_home(&pal, rel).unwrap();
        assert!(candidates.iter().any(|c| c == &actual));
    }
    for (rel, expected) in &durable_home_flushed {
        assert_eq!(&data.read_home(&pal, rel).unwrap(), expected);
    }
    for (&digest, expected) in &durable_blobs {
        assert_eq!(&data.get_blob_verified(&pal, digest).unwrap(), expected);
    }

    // Verify bitrot detection on a real stored blob from the simulation.
    if let Some((&digest, original)) = durable_blobs.iter().next() {
        let mut flipped = original.clone();
        flipped[0] ^= 0xff;
        pal.write_atomic(&data.blob_path(&digest), &flipped)
            .unwrap();
        assert_eq!(
            data.get_blob_verified(&pal, digest).unwrap_err(),
            Error::CorruptFrame
        );
    }

    let elapsed = started.elapsed();
    assert!(
        elapsed.as_secs_f64() < 1.5,
        "sim_ab_and_data_power_cut_10k took {:.3}s (budget <1.5s)",
        elapsed.as_secs_f64()
    );
    println!("KEST_SIM_METRIC crate=kest-store power_cuts={power_cuts} crashes=0");
}

/// Genuinely volatile in-memory storage mock with distinct `visible` vs `durable` layers
/// and programmable per-operation failure injection.
struct VolatileStoragePal {
    instance_id: u64,
    visible: BTreeMap<String, Vec<u8>>,
    durable: BTreeMap<String, Vec<u8>>,
    fail_dir_sync_once: bool,
    fail_sync_file_once: bool,
    fail_sync_fs_once: bool,
    write_atomic_calls: usize,
    sync_file_calls: usize,
}

static VOLATILE_ID: AtomicU64 = AtomicU64::new(1);

impl VolatileStoragePal {
    fn new() -> Self {
        Self {
            instance_id: VOLATILE_ID.fetch_add(1, AtomicOrdering::Relaxed),
            visible: BTreeMap::new(),
            durable: BTreeMap::new(),
            fail_dir_sync_once: false,
            fail_sync_file_once: false,
            fail_sync_fs_once: false,
            write_atomic_calls: 0,
            sync_file_calls: 0,
        }
    }

    fn power_cut(&mut self) {
        self.visible = self.durable.clone();
    }
}

impl Storage for VolatileStoragePal {
    fn read_file(&self, path: &str) -> Result<Vec<u8>> {
        self.visible.get(path).cloned().ok_or(Error::NotFound)
    }
    fn write_file(&mut self, path: &str, data: &[u8]) -> Result<()> {
        self.visible.insert(path.to_owned(), data.to_vec());
        Ok(())
    }
    fn sync_file(&mut self, path: &str) -> Result<()> {
        self.sync_file_calls += 1;
        if self.fail_sync_file_once {
            self.fail_sync_file_once = false;
            return Err(Error::Io);
        }
        let bytes = self.visible.get(path).cloned().ok_or(Error::NotFound)?;
        self.durable.insert(path.to_owned(), bytes);
        Ok(())
    }
    fn sync_fs(&mut self, _path: &str) -> Result<()> {
        if self.fail_sync_fs_once {
            self.fail_sync_fs_once = false;
            return Err(Error::PowerCut);
        }
        self.durable = self.visible.clone();
        Ok(())
    }
    fn write_atomic(&mut self, path: &str, data: &[u8]) -> Result<()> {
        self.write_atomic_calls += 1;
        self.visible.insert(path.to_owned(), data.to_vec());
        if self.fail_dir_sync_once {
            self.fail_dir_sync_once = false;
            return Err(Error::Io);
        }
        self.durable.insert(path.to_owned(), data.to_vec());
        Ok(())
    }
    fn remove_file(&mut self, path: &str) -> Result<()> {
        self.visible.remove(path).ok_or(Error::NotFound)?;
        self.durable.remove(path);
        Ok(())
    }
    fn exists(&self, path: &str) -> Result<bool> {
        Ok(self.visible.contains_key(path))
    }
    fn list_dir(&self, _prefix: &str) -> Result<Vec<String>> {
        Ok(self.visible.keys().cloned().collect())
    }
    fn canonical_location(&self, path: &str) -> Result<String> {
        Ok(format!("volatile:{}:{path}", self.instance_id))
    }
    fn mount(
        &mut self,
        _source: &str,
        _target: &str,
        _fstype: &str,
        _flags: MountFlags,
        _data: &str,
    ) -> Result<()> {
        Err(Error::Unavailable)
    }
    fn umount(&mut self, _target: &str) -> Result<()> {
        Err(Error::Unavailable)
    }
}

/// C1 regression test: `stage_update` MUST confirm active metadata durability via `sync_file`
/// BEFORE writing any new image bytes, preventing stale metadata from pointing at new image bytes.
#[test]
fn sim_stage_update_confirms_meta_durability_before_image_overwrite() {
    const META: &str = "/data/state/ab_c1";
    const IMG: &str = "/data/store/sys_c1";

    let mut pal = VolatileStoragePal::new();
    let v1 = b"image-v1-healthy";
    let v2 = b"image-v2-staged";
    let v3 = b"image-v3-restaged-longer";

    let mut store = AbStore::open(&pal, META, IMG).unwrap();
    pal.write_atomic(store.image_slot_path(Slot::A), v1)
        .unwrap();
    store
        .init_healthy(
            &mut pal,
            Slot::A,
            1,
            v1.len() as u64,
            sha256(v1),
            sha256(b"vr1"),
        )
        .unwrap();
    // Stage v2 durably -> gen 2 (B = Staged v2).
    assert_eq!(
        store
            .stage_update(&mut pal, v2, sha256(v2), sha256(b"vr2"), 2)
            .unwrap(),
        Slot::B
    );
    assert_eq!(store.generation(), 2);

    // Restage v3: Step 1 invalidates B -> Empty (gen 3), fails dir-sync (`Io`) so gen 3 is
    // visible ONLY while durable still holds gen 2 (B = Staged v2)!
    pal.fail_dir_sync_once = true;
    assert_eq!(
        store
            .stage_update(&mut pal, v3, sha256(v3), sha256(b"vr3"), 3)
            .unwrap_err(),
        Error::Io
    );
    assert_eq!(store.generation(), 3);
    assert_eq!(store.slot_meta(Slot::B).status, SlotStatus::Empty);
    assert!(!store.durability_confirmed());

    // First check: if `sync_file` fails on retry, `img.b` MUST remain untouched v2!
    pal.fail_sync_file_once = true;
    assert_eq!(
        store
            .stage_update(&mut pal, v3, sha256(v3), sha256(b"vr3"), 3)
            .unwrap_err(),
        Error::Io
    );
    assert_eq!(pal.read_file(store.image_slot_path(Slot::B)).unwrap(), v2);

    // Now retry restage v3 where `sync_file` succeeds (making gen 3 durable BEFORE writing v3),
    // `write_atomic(img.b, v3)` writes v3, and power cut happens BEFORE `sync_fs` completes!
    pal.fail_sync_fs_once = true;
    assert_eq!(
        store
            .stage_update(&mut pal, v3, sha256(v3), sha256(b"vr3"), 3)
            .unwrap_err(),
        Error::PowerCut
    );
    drop(store);
    pal.power_cut();

    // After power cut, metadata MUST be gen 3 (B = Empty), NEVER gen 2 (B = Staged v2) pointing at v3!
    let recovered = AbStore::open(&pal, META, IMG).unwrap();
    assert_eq!(recovered.generation(), 3);
    assert_eq!(recovered.slot_meta(Slot::B).status, SlotStatus::Empty);
    assert_eq!(recovered.active_healthy(), Some(Slot::A));
}

/// Regression test: dual-slot invalidation before restaging ensures that even if power cuts after
/// image replacement AND the newest metadata record is corrupted, the backup record ALSO holds
/// `B = Empty` and can NEVER resurrect stale v2 metadata pointing at v3 bytes.
#[test]
fn sim_restage_dual_slot_invalidation_survives_newest_record_corruption() {
    const META: &str = "/data/state/ab_dual_inv";
    const IMG: &str = "/data/store/img_dual_inv";

    let v1 = b"dual-inv-v1";
    let v2 = b"dual-inv-v2-old";
    let v3 = b"dual-inv-v3-replacement-bytes";

    // Case 1: Power cut right after image replacement (before gen 4), then corrupt EITHER slot.
    for corrupt_a in [true, false] {
        let mut pal = VolatileStoragePal::new();
        let mut store = AbStore::open(&pal, META, IMG).unwrap();
        pal.write_atomic(store.image_slot_path(Slot::A), v1)
            .unwrap();
        store
            .init_healthy(
                &mut pal,
                Slot::A,
                1,
                v1.len() as u64,
                sha256(v1),
                sha256(b"vr1"),
            )
            .unwrap();
        store
            .stage_update(&mut pal, v2, sha256(v2), sha256(b"vr2"), 2)
            .unwrap();

        // Restage v3: invalidates B -> Empty in BOTH `.a` and `.b`, writes v3 bytes, then fails sync_fs.
        pal.fail_sync_fs_once = true;
        assert_eq!(
            store
                .stage_update(&mut pal, v3, sha256(v3), sha256(b"vr3"), 3)
                .unwrap_err(),
            Error::PowerCut
        );
        let (meta_a, meta_b) = (
            store.meta_slot_paths().0.to_owned(),
            store.meta_slot_paths().1.to_owned(),
        );
        drop(store);
        pal.power_cut();

        // Corrupt the newest metadata record (test both `.a` and `.b`).
        let victim = if corrupt_a { &meta_a } else { &meta_b };
        pal.write_atomic(victim, b"corrupted-after-power-cut")
            .unwrap();

        let recovered = AbStore::open(&pal, META, IMG).unwrap();
        assert_eq!(recovered.slot_meta(Slot::B).status, SlotStatus::Empty);
        assert_ne!(recovered.slot_meta(Slot::B).version, 2);
        drop(recovered);
    }

    // Case 2: Restage v3 succeeds (gen 4 Staged v3 in newest slot, gen 3 Empty in backup slot),
    // then corrupt the newest gen 4 record -> backup MUST recover gen 3 Empty, NEVER v2!
    let mut pal = SimPal::new(717);
    let mut store = AbStore::open(&pal, META, IMG).unwrap();
    pal.write_atomic(store.image_slot_path(Slot::A), v1)
        .unwrap();
    store
        .init_healthy(
            &mut pal,
            Slot::A,
            1,
            v1.len() as u64,
            sha256(v1),
            sha256(b"vr1"),
        )
        .unwrap();
    store
        .stage_update(&mut pal, v2, sha256(v2), sha256(b"vr2"), 2)
        .unwrap();
    store
        .stage_update(&mut pal, v3, sha256(v3), sha256(b"vr3"), 3)
        .unwrap();
    assert_eq!(store.generation(), 4);
    let (meta_a, meta_b) = (
        store.meta_slot_paths().0.to_owned(),
        store.meta_slot_paths().1.to_owned(),
    );
    drop(store);

    // Find whichever slot holds gen 4 (newest) and corrupt it.
    let gen_a = kest_store::decode_ab_state(&pal.read_file(&meta_a).unwrap())
        .unwrap()
        .generation;
    let newest = if gen_a == 4 { &meta_a } else { &meta_b };
    pal.write_atomic(newest, b"corrupt-gen4-record").unwrap();

    let recovered = AbStore::open(&pal, META, IMG).unwrap();
    assert_eq!(recovered.generation(), 3);
    assert_eq!(recovered.slot_meta(Slot::B).status, SlotStatus::Empty);
    assert_ne!(recovered.slot_meta(Slot::B).version, 2);
}

/// Regression test: vanished buffered files (`NotFound`) are pruned from `DataStore::dirty` so
/// subsequent flushes never wedge, and `PowerCut` clears `DataStore::dirty` cleanly.
#[test]
fn sim_data_store_flush_prunes_vanished_not_found_and_clears_on_power_cut() {
    let mut pal = SimPal::new(727);
    let mut ds = DataStore::open_default(&pal).unwrap();

    // Buffer two files; externally remove the first so sync_file hits NotFound.
    ds.write_home_buffered(&mut pal, "a_vanished.txt", b"gone")
        .unwrap();
    ds.write_home_buffered(&mut pal, "b_valid.txt", b"stays")
        .unwrap();
    assert_eq!(ds.dirty_count(), 2);
    pal.remove_file("/data/home/a_vanished.txt").unwrap();

    // First tick_flush returns NotFound AND prunes `a_vanished.txt` from dirty!
    pal.sleep_ns(MAX_FLUSH_INTERVAL_NS);
    assert_eq!(ds.tick_flush(&mut pal).unwrap_err(), Error::NotFound);
    assert_eq!(ds.dirty_count(), 1);

    // Second tick_flush MUST NOT be wedged — cleanly flushes `b_valid.txt`!
    assert_eq!(ds.tick_flush(&mut pal).unwrap(), 1);
    assert_eq!(ds.dirty_count(), 0);
    pal.power_cut();
    assert_eq!(ds.read_home(&pal, "b_valid.txt").unwrap(), b"stays");

    // PowerCut during flush_now clears all dirty entries immediately.
    ds.write_home_buffered(&mut pal, "c_cut.txt", b"volatile")
        .unwrap();
    assert_eq!(ds.dirty_count(), 1);
    pal.inject_fault(kest_pal::SimFault::PowerCutBeforeSync)
        .unwrap();
    assert_eq!(ds.flush_now(&mut pal).unwrap_err(), Error::PowerCut);
    assert_eq!(ds.dirty_count(), 0);
}

/// C2 regression test: canonical overlap between metadata & image paths is rejected with
/// `InvalidInput`, and two stores sharing an image prefix collide with `AlreadyExists`.
#[test]
fn sim_ab_store_path_overlap_and_image_prefix_lease_collision() {
    let pal = SimPal::new(303);

    // Exact or unnormalized overlap between meta_path and image_prefix -> InvalidInput.
    assert_eq!(
        AbStore::open(&pal, "/meta", "/./meta").err(),
        Some(Error::InvalidInput)
    );
    assert_eq!(
        AbStore::open(&pal, "/data/ab", "/data//ab").err(),
        Some(Error::InvalidInput)
    );

    // Store 1 acquires all four canonical leases (meta1.a, meta1.b, img.a, img.b).
    let s1 = AbStore::open(&pal, "/data/state/meta1", "/data/store/img").unwrap();

    // Store 2 has a distinct meta_path, but overlaps Store 1's image_prefix -> AlreadyExists!
    assert_eq!(
        AbStore::open(&pal, "/data/state/meta2", "/data/store//./img").err(),
        Some(Error::AlreadyExists)
    );

    // Failed open MUST NOT leak meta2's lease -> opening meta2 with a distinct image_prefix works!
    let s2 = AbStore::open(&pal, "/data/state/meta2", "/data/store/img2").unwrap();
    drop(s2);
    drop(s1);

    // After dropping s1, reopening on /data/store/img succeeds cleanly.
    let s3 = AbStore::open(&pal, "/data/state/meta2", "/data/store/img").unwrap();
    drop(s3);
}

/// I1 regression test: corrupting EITHER single metadata record after decrementing a 1-attempt
/// trial MUST roll back (never resurrecting another trial attempt), and single-slot corruption
/// during any pending trial conservatively rolls back.
#[test]
fn sim_trial_decrement_survives_single_record_corruption_no_resurrection() {
    const META: &str = "/data/state/ab_i1";
    const IMG: &str = "/data/store/sys_i1";

    for corrupt_slot_a in [true, false] {
        let mut pal = SimPal::new(400 + u64::from(corrupt_slot_a));
        let v1 = b"i1-v1";
        let v2 = b"i1-v2";
        let mut store = AbStore::open(&pal, META, IMG).unwrap();
        pal.write_atomic(store.image_slot_path(Slot::A), v1)
            .unwrap();
        store
            .init_healthy(
                &mut pal,
                Slot::A,
                1,
                v1.len() as u64,
                sha256(v1),
                sha256(b"vr1"),
            )
            .unwrap();
        store
            .stage_update(&mut pal, v2, sha256(v2), sha256(b"vr2"), 2)
            .unwrap();
        store.activate_trial(&mut pal, 1).unwrap();

        // First boot consumes the single attempt (1 -> 0) and mirrors gen to BOTH metadata slots!
        assert_eq!(
            store.select_boot_slot(&mut pal).unwrap(),
            BootDecision::Trial {
                slot: Slot::B,
                tries_remaining: 0,
            }
        );
        let (meta_a, meta_b) = (
            store.meta_slot_paths().0.to_owned(),
            store.meta_slot_paths().1.to_owned(),
        );
        drop(store);

        // Corrupt the selected metadata record (either `.a` or `.b`).
        let victim = if corrupt_slot_a { &meta_a } else { &meta_b };
        pal.write_atomic(victim, b"corrupted-newest-record")
            .unwrap();

        // Reopen & select_boot_slot MUST roll back — NEVER grant another trial attempt!
        let mut reopened = AbStore::open(&pal, META, IMG).unwrap();
        assert_eq!(reopened.slot_meta(Slot::B).tries_remaining, 0);
        assert_eq!(
            reopened.select_boot_slot(&mut pal).unwrap(),
            BootDecision::RolledBack {
                failed: Slot::B,
                fallback: Slot::A,
            }
        );
        assert_eq!(reopened.slot_meta(Slot::B).status, SlotStatus::Bad);
        drop(reopened);
    }

    // Even when tries_remaining > 0 (e.g. 3), single-slot corruption during an active trial rolls
    // back conservatively on next select_boot_slot and repairs both slots.
    let mut pal = SimPal::new(409);
    let v1 = b"i1-cons-v1";
    let v2 = b"i1-cons-v2";
    let mut store = AbStore::open(&pal, META, IMG).unwrap();
    store
        .init_healthy(
            &mut pal,
            Slot::A,
            1,
            v1.len() as u64,
            sha256(v1),
            sha256(b"vr1"),
        )
        .unwrap();
    store
        .stage_update(&mut pal, v2, sha256(v2), sha256(b"vr2"), 2)
        .unwrap();
    store.activate_trial(&mut pal, 3).unwrap();
    let meta_b = store.meta_slot_paths().1.to_owned();
    drop(store);

    pal.write_atomic(&meta_b, b"corrupt-mid-trial").unwrap();
    let mut reopened = AbStore::open(&pal, META, IMG).unwrap();
    assert_eq!(
        reopened.select_boot_slot(&mut pal).unwrap(),
        BootDecision::RolledBack {
            failed: Slot::B,
            fallback: Slot::A,
        }
    );
}

/// I2 regression test: `put_blob` deduplication hit MUST call `sync_file` before returning `Ok`
/// so a retry after a post-rename directory sync failure survives a power cut.
#[test]
fn sim_put_blob_dedup_confirms_durability_volatile_storage() {
    let mut pal = VolatileStoragePal::new();
    let ds = DataStore::open_default(&pal).unwrap();
    let payload = b"dedup-volatile-blob-bytes";

    // First put_blob fails dir-sync: blob is visible on disk, NOT yet durable.
    pal.fail_dir_sync_once = true;
    assert_eq!(ds.put_blob(&mut pal, payload).unwrap_err(), Error::Io);

    // Retry put_blob hits dedup path -> MUST call sync_file to make it durable!
    let syncs_before = pal.sync_file_calls;
    let digest = ds.put_blob(&mut pal, payload).unwrap();
    assert_eq!(pal.sync_file_calls, syncs_before + 1);

    // Power cut reverts visible = durable: blob MUST survive!
    pal.power_cut();
    assert_eq!(ds.get_blob_verified(&pal, digest).unwrap(), payload);

    // Counter-proof: without the dedup sync_file retry, power cut loses the volatile blob!
    let mut pal2 = VolatileStoragePal::new();
    let ds2 = DataStore::open_default(&pal2).unwrap();
    pal2.fail_dir_sync_once = true;
    assert_eq!(ds2.put_blob(&mut pal2, payload).unwrap_err(), Error::Io);
    pal2.power_cut();
    assert_eq!(
        ds2.get_blob_verified(&pal2, digest).unwrap_err(),
        Error::NotFound
    );
}

/// I3 regression test: `DataStore` binds canonical PAL identity and rejects mismatched PALs on
/// EVERY method without mutating dirty tracking.
#[test]
fn sim_data_store_rejects_mismatched_pal_preserving_dirty() {
    let mut pal_a = SimPal::new(501);
    let mut pal_b = SimPal::new(502);

    let mut ds = DataStore::open(&pal_a, "/data", MAX_FLUSH_INTERVAL_NS).unwrap();
    ds.write_home_buffered(&mut pal_a, "doc.txt", b"hello")
        .unwrap();
    assert_eq!(ds.dirty_count(), 1);

    // Advance clock on pal_b so tick_flush would otherwise consider entries due.
    pal_b.sleep_ns(MAX_FLUSH_INTERVAL_NS * 2);

    assert_eq!(ds.tick_flush(&mut pal_b).unwrap_err(), Error::InvalidInput);
    assert_eq!(ds.flush_now(&mut pal_b).unwrap_err(), Error::InvalidInput);
    assert_eq!(
        ds.write_home_atomic(&mut pal_b, "a.txt", b"x").unwrap_err(),
        Error::InvalidInput
    );
    assert_eq!(
        ds.write_home_buffered(&mut pal_b, "b.txt", b"x")
            .unwrap_err(),
        Error::InvalidInput
    );
    assert_eq!(
        ds.read_home(&pal_b, "doc.txt").unwrap_err(),
        Error::InvalidInput
    );
    assert_eq!(
        ds.remove_home(&mut pal_b, "doc.txt").unwrap_err(),
        Error::InvalidInput
    );
    assert_eq!(ds.list_home(&pal_b, "").unwrap_err(), Error::InvalidInput);
    assert_eq!(
        ds.put_blob(&mut pal_b, b"blob").unwrap_err(),
        Error::InvalidInput
    );
    assert_eq!(
        ds.get_blob_verified(&pal_b, sha256(b"blob")).unwrap_err(),
        Error::InvalidInput
    );

    // Dirty entry from pal_a MUST remain untouched!
    assert_eq!(ds.dirty_count(), 1);
    assert_eq!(ds.flush_now(&mut pal_a).unwrap(), 1);
    assert_eq!(ds.dirty_count(), 0);
}

/// I4 regression test: `AbStore::reload()` MUST clear `durability_confirmed`, forcing a subsequent
/// `mark_boot_healthy` on an already-healthy slot to execute a durability barrier.
#[test]
fn sim_ab_reload_invalidates_durability_confirmed_volatile_storage() {
    const META: &str = "/data/state/ab_i4";
    const IMG: &str = "/data/store/sys_i4";

    let mut pal = VolatileStoragePal::new();
    let v1 = b"i4-v1";
    let v2 = b"i4-v2";

    let mut store = AbStore::open(&pal, META, IMG).unwrap();
    store
        .init_healthy(
            &mut pal,
            Slot::A,
            1,
            v1.len() as u64,
            sha256(v1),
            sha256(b"vr1"),
        )
        .unwrap();
    assert!(store.durability_confirmed());

    // Simulate an external uncommitted visible gen 2 record written to slot B (NOT durable!).
    let ext_state = AbState {
        generation: 2,
        active_healthy: Some(Slot::A),
        pending_trial: None,
        slot_a: SlotMeta {
            status: SlotStatus::Healthy,
            version: 1,
            image_size: v1.len() as u64,
            image_sha256: sha256(v1),
            verity_root_hash: sha256(b"vr1"),
            tries_remaining: 0,
            trial_booted: false,
        },
        slot_b: SlotMeta {
            status: SlotStatus::Staged,
            version: 2,
            image_size: v2.len() as u64,
            image_sha256: sha256(v2),
            verity_root_hash: sha256(b"vr2"),
            tries_remaining: 0,
            trial_booted: false,
        },
    };
    let slot_b = store.meta_slot_paths().1.to_owned();
    pal.visible
        .insert(slot_b, encode_ab_state(&ext_state).unwrap().to_vec());

    // reload() MUST observe gen 2 AND clear durability_confirmed!
    assert_eq!(store.reload(&pal).unwrap(), 2);
    assert!(!store.durability_confirmed());

    // mark_boot_healthy(A) MUST NOT short-circuit -> runs durable write_atomic barrier!
    let writes_before = pal.write_atomic_calls;
    store.mark_boot_healthy(&mut pal, Slot::A).unwrap();
    assert_eq!(pal.write_atomic_calls, writes_before + 1);
    assert!(store.durability_confirmed());

    // Power cut reverts visible = durable: gen 2 MUST survive!
    drop(store);
    pal.power_cut();
    let after_cut = AbStore::open(&pal, META, IMG).unwrap();
    assert_eq!(after_cut.generation(), 2);
    assert_eq!(after_cut.slot_meta(Slot::B).status, SlotStatus::Staged);
}

#[test]
fn sim_reopen_populated_requires_durability_barrier_volatile_storage() {
    const META: &str = "/data/state/ab_volatile";
    const IMG: &str = "/data/store/os_img";

    let mut pal = VolatileStoragePal::new();
    let v1 = b"system-v1";
    let v2 = b"system-v2";

    let mut store = AbStore::open(&pal, META, IMG).unwrap();
    assert!(store.durability_confirmed());
    store
        .init_healthy(
            &mut pal,
            Slot::A,
            1,
            v1.len() as u64,
            sha256(v1),
            sha256(b"vr1"),
        )
        .unwrap();
    assert_eq!(store.generation(), 1);
    assert!(store.durability_confirmed());

    store
        .stage_update(&mut pal, v2, sha256(v2), sha256(b"vr2"), 2)
        .unwrap();
    store.activate_trial(&mut pal, 1).unwrap();
    assert_eq!(
        store.select_boot_slot(&mut pal).unwrap(),
        BootDecision::Trial {
            slot: Slot::B,
            tries_remaining: 0,
        }
    );
    assert_eq!(store.generation(), 4);

    pal.fail_dir_sync_once = true;
    assert_eq!(
        store.mark_boot_healthy(&mut pal, Slot::B).unwrap_err(),
        Error::Io
    );
    assert_eq!(store.generation(), 5);
    assert_eq!(store.active_healthy(), Some(Slot::B));
    assert!(!store.durability_confirmed());

    drop(store);
    let mut reopened = AbStore::open(&pal, META, IMG).unwrap();
    assert_eq!(reopened.generation(), 5);
    assert_eq!(reopened.active_healthy(), Some(Slot::B));
    assert!(!reopened.durability_confirmed());

    let writes_before = pal.write_atomic_calls;
    reopened.mark_boot_healthy(&mut pal, Slot::B).unwrap();
    assert_eq!(pal.write_atomic_calls, writes_before + 1);
    assert!(reopened.durability_confirmed());

    drop(reopened);
    pal.power_cut();
    let after_cut = AbStore::open(&pal, META, IMG).unwrap();
    assert_eq!(after_cut.generation(), 5);
    assert_eq!(after_cut.active_healthy(), Some(Slot::B));
    drop(after_cut);

    // Counter-proof: without the durability barrier, power cut reverts back to gen 4!
    let mut pal2 = VolatileStoragePal::new();
    let mut s2 = AbStore::open(&pal2, META, IMG).unwrap();
    s2.init_healthy(
        &mut pal2,
        Slot::A,
        1,
        v1.len() as u64,
        sha256(v1),
        sha256(b"vr1"),
    )
    .unwrap();
    s2.stage_update(&mut pal2, v2, sha256(v2), sha256(b"vr2"), 2)
        .unwrap();
    s2.activate_trial(&mut pal2, 1).unwrap();
    let _ = s2.select_boot_slot(&mut pal2).unwrap();
    pal2.fail_dir_sync_once = true;
    assert_eq!(
        s2.mark_boot_healthy(&mut pal2, Slot::B).unwrap_err(),
        Error::Io
    );
    drop(s2);
    pal2.power_cut();
    let reverted = AbStore::open(&pal2, META, IMG).unwrap();
    assert_eq!(reverted.generation(), 4);
    assert_eq!(reverted.active_healthy(), Some(Slot::A));
}

#[test]
fn sim_writer_lease_and_cross_pal_rejection() {
    const META: &str = "/data/state/ab_lease";
    const IMG: &str = "/data/store/ab_img";
    let pal_a = SimPal::new(100);
    let mut pal_b = SimPal::new(200);

    let mut store = AbStore::open(&pal_a, META, IMG).unwrap();

    // Second open on the same PAL fails with AlreadyExists.
    assert_eq!(
        AbStore::open(&pal_a, META, IMG).err(),
        Some(Error::AlreadyExists)
    );
    assert_eq!(
        AbStore::open(&pal_a, "/data/state//./ab_lease", "/data/store/other_img").err(),
        Some(Error::AlreadyExists)
    );

    // Different PAL backend has a distinct canonical_location -> opening succeeds independently.
    let other_store = AbStore::open(&pal_b, META, IMG).unwrap();
    drop(other_store);

    // Passing mismatched PAL to ANY operation on `store` MUST fail with InvalidInput.
    assert_eq!(store.reload(&pal_b).unwrap_err(), Error::InvalidInput);
    assert_eq!(
        store.reconcile_durable(&mut pal_b).unwrap_err(),
        Error::InvalidInput
    );
    assert_eq!(
        store
            .init_healthy(&mut pal_b, Slot::A, 1, 10, sha256(b"a"), sha256(b"va"))
            .unwrap_err(),
        Error::InvalidInput
    );
    assert_eq!(
        store
            .stage_update(&mut pal_b, b"a", sha256(b"a"), sha256(b"va"), 2)
            .unwrap_err(),
        Error::InvalidInput
    );
    assert_eq!(
        store.activate_trial(&mut pal_b, 1).unwrap_err(),
        Error::InvalidInput
    );
    assert_eq!(
        store.select_boot_slot(&mut pal_b).unwrap_err(),
        Error::InvalidInput
    );
    assert_eq!(
        store.mark_boot_healthy(&mut pal_b, Slot::A).unwrap_err(),
        Error::InvalidInput
    );
    assert_eq!(
        store
            .mount_system_ro(&mut pal_b, "/dev/vda2", "/system")
            .unwrap_err(),
        Error::InvalidInput
    );

    drop(store);
    let reopened = AbStore::open(&pal_a, META, IMG).unwrap();
    drop(reopened);
}

#[test]
fn linux_pal_ab_and_data_integration() {
    let mut pal = LinuxPal::new(std::env::temp_dir());
    let unique = format!(
        "/kest-store-it-{}-{}",
        std::process::id(),
        pal.now_wall_ns()
    );
    let meta_path = format!("{unique}/state/ab_meta");
    let img_prefix = format!("{unique}/images/system");
    let data_root = format!("{unique}/data");

    let mut created_files: Vec<String> = Vec::new();

    // 1. Exercise full AbStore lifecycle on real LinuxPal (zero std::fs!).
    let v1 = b"linux-pal-os-image-v1";
    let v2 = b"linux-pal-os-image-v2";
    let v3 = b"linux-pal-os-image-v3";

    let mut ab = AbStore::open(&pal, &meta_path, &img_prefix).unwrap();
    created_files.push(ab.meta_slot_paths().0.to_owned());
    created_files.push(ab.meta_slot_paths().1.to_owned());

    let img_a_path = ab.image_slot_path(Slot::A).to_owned();
    let img_b_path = ab.image_slot_path(Slot::B).to_owned();
    pal.write_atomic(&img_a_path, v1).unwrap();
    created_files.push(img_a_path);

    ab.init_healthy(
        &mut pal,
        Slot::A,
        1,
        v1.len() as u64,
        sha256(v1),
        sha256(b"vr1"),
    )
    .unwrap();

    // Stage v2 -> activate 1 try -> boot trial -> crash -> rollback on reopen!
    assert_eq!(
        ab.stage_update(&mut pal, v2, sha256(v2), sha256(b"vr2"), 2)
            .unwrap(),
        Slot::B
    );
    created_files.push(img_b_path);
    assert_eq!(ab.activate_trial(&mut pal, 1).unwrap(), Slot::B);
    assert_eq!(
        ab.select_boot_slot(&mut pal).unwrap(),
        BootDecision::Trial {
            slot: Slot::B,
            tries_remaining: 0,
        }
    );
    drop(ab);

    // Reopen after simulated crash: select_boot_slot rolls back to A.
    let mut ab = AbStore::open(&pal, &meta_path, &img_prefix).unwrap();
    assert!(!ab.durability_confirmed());
    assert_eq!(
        ab.select_boot_slot(&mut pal).unwrap(),
        BootDecision::RolledBack {
            failed: Slot::B,
            fallback: Slot::A,
        }
    );
    assert_eq!(ab.slot_meta(Slot::B).status, SlotStatus::Bad);

    // Stage v3 -> activate -> boot trial -> reopen -> mark_boot_healthy -> promoted to Slot B!
    assert_eq!(
        ab.stage_update(&mut pal, v3, sha256(v3), sha256(b"vr3"), 3)
            .unwrap(),
        Slot::B
    );
    assert_eq!(ab.activate_trial(&mut pal, 2).unwrap(), Slot::B);
    assert_eq!(
        ab.select_boot_slot(&mut pal).unwrap(),
        BootDecision::Trial {
            slot: Slot::B,
            tries_remaining: 1,
        }
    );
    // Reopen across process boundary before calling mark_boot_healthy (persisted trial_booted = true).
    drop(ab);
    let mut ab = AbStore::open(&pal, &meta_path, &img_prefix).unwrap();
    ab.mark_boot_healthy(&mut pal, Slot::B).unwrap();
    assert_eq!(ab.active_healthy(), Some(Slot::B));
    assert_eq!(ab.slot_meta(Slot::B).version, 3);
    drop(ab);

    // 2. Exercise DataStore on real LinuxPal (atomic, buffered + flush_now, list, remove, blobs).
    let mut ds = DataStore::open(&pal, &data_root, 50_000_000).unwrap();
    assert!(ds.list_home(&pal, "").unwrap().is_empty());

    let atomic_digest = ds
        .write_home_atomic(&mut pal, "notes/todo.txt", b"ship kest-store")
        .unwrap();
    assert_eq!(atomic_digest, sha256(b"ship kest-store"));
    assert_eq!(
        ds.read_home(&pal, "notes/todo.txt").unwrap(),
        b"ship kest-store"
    );
    assert_eq!(ds.list_home(&pal, "notes").unwrap(), vec!["todo.txt"]);

    ds.write_home_buffered(&mut pal, "draft.txt", b"hello buffered")
        .unwrap();
    assert_eq!(ds.dirty_count(), 1);
    assert_eq!(ds.flush_now(&mut pal).unwrap(), 1);
    assert_eq!(ds.dirty_count(), 0);
    assert_eq!(ds.read_home(&pal, "draft.txt").unwrap(), b"hello buffered");

    // Put, verify, deduplicate, and detect bitrot in /data/store.
    let blob = b"real-linux-pal-content-addressed-blob";
    let blob_digest = ds.put_blob(&mut pal, blob).unwrap();
    assert_eq!(ds.put_blob(&mut pal, blob).unwrap(), blob_digest);
    assert_eq!(ds.get_blob_verified(&pal, blob_digest).unwrap(), blob);
    let blob_path = ds.blob_path(&blob_digest);
    created_files.push(blob_path);

    // Remove /data/home files via DataStore::remove_home and verify cleanup.
    ds.remove_home(&mut pal, "notes/todo.txt").unwrap();
    ds.remove_home(&mut pal, "draft.txt").unwrap();
    assert!(
        !pal.exists(&format!("{data_root}/home/notes/todo.txt"))
            .unwrap()
    );
    assert!(!pal.exists(&format!("{data_root}/home/draft.txt")).unwrap());

    // Clean up all remaining created files strictly via pal.remove_file and verify removal.
    for path in &created_files {
        if pal.exists(path).unwrap() {
            pal.remove_file(path).unwrap();
        }
        assert!(
            !pal.exists(path).unwrap(),
            "cleanup failed: {path} still exists"
        );
    }
}

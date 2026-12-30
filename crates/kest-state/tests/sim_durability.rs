//! Tier 1 deterministic simulation tests for `kest-state` using `SimPal`.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

use kest_pal::{
    ChannelId, Clock, FaultConfig, Ipc, MAX_CHANNEL_QUEUE, MountFlags, OwnedCapabilityGrant,
    Sandbox, SandboxPolicy, SimFault, SimPal, SimRng, Storage,
};
use kest_proto::{
    CapabilityKind, Error, FRAME_HEADER_LEN, MAX_PAYLOAD_LEN, MAX_STR_VALUE_LEN, Result, Revision,
    StateKey, StateValue, crc32,
};
use kest_state::{
    NotifyReport, OwnedStateKey, OwnedStateValue, SNAPSHOT_HEADER_LEN, SNAPSHOT_MAGIC,
    SNAPSHOT_VERSION, StateChange, StateStore, SubscriptionId, decode_change_batch_frame,
    encode_snapshot, from_wire_entry,
};

fn resolve_seed() -> u64 {
    std::env::var("SEED")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(42)
}

fn key_pool() -> Vec<String> {
    let namespaces = ["display", "net", "audio", "sys"];
    let mut keys = Vec::with_capacity(24);
    for i in 0..24 {
        let ns = namespaces[i % namespaces.len()];
        keys.push(format!("{ns}.k{i:02}"));
    }
    keys
}

fn gen_value(rng: &mut SimRng) -> OwnedStateValue {
    match rng.range_u64(5) {
        0 => OwnedStateValue::Bool((rng.next_u64() & 1) == 1),
        1 => OwnedStateValue::Int((rng.next_u64() as i64) % 100_000),
        2 => OwnedStateValue::Uint(rng.next_u64() % 1_000_000),
        3 => {
            let tag = rng.range_u64(10_000);
            OwnedStateValue::Text(format!("val-{tag}"))
        }
        _ => {
            let len = (rng.range_u64(16) + 1) as usize;
            let mut bytes = Vec::with_capacity(len);
            for _ in 0..len {
                bytes.push((rng.next_u64() & 0xFF) as u8);
            }
            OwnedStateValue::Bytes(bytes)
        }
    }
}

/// Fault-injecting wrapper over `SimPal` for testing exact storage/IPC failure matrices.
struct InterceptPal {
    inner: SimPal,
    read_override: BTreeMap<String, Result<Vec<u8>>>,
    post_rename_io_fail_once: bool,
    fail_sync_once: bool,
    write_atomic_calls: usize,
    sync_file_calls: usize,
    send_count: usize,
    fail_send_on_call: Option<(usize, Error)>,
}

impl InterceptPal {
    fn new(seed: u64) -> Self {
        Self {
            inner: SimPal::new(seed),
            read_override: BTreeMap::new(),
            post_rename_io_fail_once: false,
            fail_sync_once: false,
            write_atomic_calls: 0,
            sync_file_calls: 0,
            send_count: 0,
            fail_send_on_call: None,
        }
    }
}

impl Clock for InterceptPal {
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

impl Storage for InterceptPal {
    fn read_file(&self, path: &str) -> Result<Vec<u8>> {
        if let Some(res) = self.read_override.get(path) {
            return res.clone();
        }
        self.inner.read_file(path)
    }
    fn write_file(&mut self, path: &str, data: &[u8]) -> Result<()> {
        self.inner.write_file(path, data)
    }
    fn sync_file(&mut self, path: &str) -> Result<()> {
        self.sync_file_calls += 1;
        if self.fail_sync_once {
            self.fail_sync_once = false;
            return Err(Error::Io);
        }
        self.inner.sync_file(path)
    }
    fn sync_fs(&mut self, path: &str) -> Result<()> {
        self.inner.sync_fs(path)
    }
    fn write_atomic(&mut self, path: &str, data: &[u8]) -> Result<()> {
        self.write_atomic_calls += 1;
        if self.post_rename_io_fail_once {
            self.post_rename_io_fail_once = false;
            // Write succeeds visibly on disk, then parent-dir fsync fails with Io.
            self.inner.write_atomic(path, data)?;
            return Err(Error::Io);
        }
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

impl Ipc for InterceptPal {
    fn create_channel(&mut self) -> Result<(ChannelId, ChannelId)> {
        self.inner.create_channel()
    }
    fn send(&mut self, channel: ChannelId, payload: &[u8]) -> Result<()> {
        self.send_count += 1;
        if let Some((target, err)) = self.fail_send_on_call
            && self.send_count == target
        {
            return Err(err);
        }
        self.inner.send(channel, payload)
    }
    fn recv(&mut self, channel: ChannelId, buf: &mut [u8]) -> Result<usize> {
        self.inner.recv(channel, buf)
    }
    fn close_channel(&mut self, channel: ChannelId) -> Result<()> {
        self.inner.close_channel(channel)
    }
}

fn count_effective_diffs(
    before: &BTreeMap<OwnedStateKey, OwnedStateValue>,
    after: &BTreeMap<OwnedStateKey, OwnedStateValue>,
) -> usize {
    let mut diffs = 0usize;
    for (k, v) in before {
        if after.get(k) != Some(v) {
            diffs += 1;
        }
    }
    for k in after.keys() {
        if !before.contains_key(k) {
            diffs += 1;
        }
    }
    diffs
}

#[test]
fn sim_power_cut_10k() {
    const PATH: &str = "/data/state/sim_power_cut_10k";
    let seed = resolve_seed();
    let mut pal = SimPal::new(seed);
    let mut driver = SimRng::new(seed ^ 0xA5A5_5A5A_1234_5678);
    let keys = key_pool();

    let mut store = StateStore::open(&pal, PATH).unwrap();
    assert_eq!(store.revision(), Revision(0));
    assert!(store.is_empty());

    pal.set_fault_config(FaultConfig {
        power_cut_before_sync_bps: 1_200,
        io_error_on_write_bps: 1_000,
        fsync_error_bps: 1_000,
        process_crash_bps: 0,
        ipc_drop_bps: 0,
    });

    let mut expected_rev = Revision(0);
    let mut expected_state: BTreeMap<OwnedStateKey, OwnedStateValue> = BTreeMap::new();

    let mut power_cuts = 0usize;
    let mut ok_commits = 0usize;
    let mut no_op_commits = 0usize;
    let mut multi_key_commits = 0usize;
    let mut io_faults = 0usize;
    let mut pre_commit_faults = 0usize;
    let mut post_commit_faults = 0usize;
    let mut iter = 0usize;

    // Run until we have executed >= 10,000 genuine simulated power cuts.
    while power_cuts < 10_000 {
        iter += 1;
        let mut tx = store.begin();
        let mut post_state = expected_state.clone();

        // Deliberate no-op ~5% of iterations.
        if driver.range_u64(20) == 0 {
            if let Some((existing_k, existing_v)) = expected_state.iter().next() {
                tx.set(existing_k.as_str(), existing_v.clone()).unwrap();
            }
        } else {
            let op_count = (driver.range_u64(4) + 1) as usize;
            for _ in 0..op_count {
                let idx = driver.range_u64(keys.len() as u64) as usize;
                let key_str = &keys[idx];
                let key = OwnedStateKey::new(key_str).unwrap();
                if driver.range_u64(4) == 0 {
                    tx.delete(key_str).unwrap();
                    post_state.remove(&key);
                } else {
                    let val = gen_value(&mut driver);
                    tx.set(key_str, val.clone()).unwrap();
                    post_state.insert(key, val);
                }
            }
        }

        let effective_changed = count_effective_diffs(&expected_state, &post_state);
        let is_effective = effective_changed > 0;
        let post_rev = if is_effective {
            expected_rev.next().unwrap()
        } else {
            expected_rev
        };
        let boot_before = pal.boot_generation();

        match store.commit(&mut pal, tx) {
            Ok(rev) => {
                assert_eq!(rev, post_rev, "iter={iter} seed={seed}");
                assert!(
                    store.durability_confirmed(),
                    "successful commit must confirm durability at iter={iter} seed={seed}"
                );
                assert_eq!(
                    store.snapshot().entries,
                    post_state,
                    "iter={iter} seed={seed}"
                );
                if !is_effective {
                    no_op_commits += 1;
                } else {
                    ok_commits += 1;
                    if effective_changed >= 2 {
                        multi_key_commits += 1;
                    }
                    expected_rev = post_rev;
                    expected_state = post_state;

                    // Abrupt power cut + cold reopen MUST preserve every committed transaction.
                    drop(store);
                    pal.power_cut();
                    power_cuts += 1;
                    let reopened = StateStore::open(&pal, PATH).unwrap();
                    assert_eq!(
                        reopened.revision(),
                        expected_rev,
                        "committed rev lost after power cut at iter={iter} seed={seed}"
                    );
                    assert_eq!(
                        reopened.snapshot().entries,
                        expected_state,
                        "committed data diverged after power cut at iter={iter} seed={seed}"
                    );
                    store = reopened;
                }
            }
            Err(err @ (Error::PowerCut | Error::Io)) => {
                if err == Error::PowerCut {
                    assert_eq!(pal.boot_generation(), boot_before + 1);
                    power_cuts += 1;
                } else {
                    io_faults += 1;
                }
                assert!(
                    !store.needs_reload(),
                    "SimPal reconciliation should succeed at iter={iter} seed={seed}"
                );
                assert!(
                    !store.durability_confirmed(),
                    "failed write_atomic must clear durability_confirmed at iter={iter} seed={seed}"
                );

                // Inspect disk via read-only handle alongside active writer.
                let disk_store = StateStore::open_readonly(&pal, PATH).unwrap();
                assert_eq!(
                    store.revision(),
                    disk_store.revision(),
                    "in-memory store diverged from disk rev at iter={iter} seed={seed}"
                );
                assert_eq!(
                    store.snapshot().entries,
                    disk_store.snapshot().entries,
                    "in-memory store diverged from disk data at iter={iter} seed={seed}"
                );

                // Atomic all-or-nothing invariant: disk MUST be exact pre-tx OR exact post-tx.
                if disk_store.revision() == expected_rev {
                    assert_eq!(
                        disk_store.snapshot().entries,
                        expected_state,
                        "pre-commit fault left partial state at iter={iter} seed={seed}"
                    );
                    pre_commit_faults += 1;
                } else if disk_store.revision() == post_rev {
                    assert_eq!(
                        disk_store.snapshot().entries,
                        post_state,
                        "post-commit fault left partial state at iter={iter} seed={seed}"
                    );
                    post_commit_faults += 1;
                    expected_rev = post_rev;
                    expected_state = post_state;
                } else {
                    panic!(
                        "unexpected revision {:?} (expected {:?} or {:?}) at iter={iter} seed={seed}",
                        disk_store.revision(),
                        expected_rev,
                        post_rev
                    );
                }
            }
            Err(other) => panic!("unexpected commit error {other:?} at iter={iter} seed={seed}"),
        }
    }

    assert!(power_cuts >= 10_000, "got {power_cuts} power cuts");
    assert_eq!(
        power_cuts as u64,
        pal.boot_generation() - 1,
        "every counted power cut must correspond to an actual SimPal power cut"
    );
    assert!(ok_commits > 7_000, "got {ok_commits} ok commits");
    assert!(
        multi_key_commits > 4_000,
        "got {multi_key_commits} genuine multi-key commits"
    );
    assert!(io_faults > 1_000, "got {io_faults} io faults");
    assert!(
        pre_commit_faults > 1_000,
        "got {pre_commit_faults} pre-commit faults"
    );
    assert!(
        post_commit_faults > 500,
        "got {post_commit_faults} post-commit faults"
    );
    assert!(no_op_commits > 200, "got {no_op_commits} no-op commits");
    println!("KEST_SIM_METRIC crate=kest-state power_cuts={power_cuts} crashes=0");
}

#[test]
fn sim_exclusive_writer_lease_and_readonly() {
    const PATH: &str = "/data/state/lease_test";
    let mut pal = SimPal::new(51);

    let mut writer = StateStore::open(&pal, PATH).unwrap();
    assert!(!writer.is_read_only());

    // Second writable open on exact or unnormalized equivalent path on the SAME PAL MUST fail.
    assert_eq!(
        StateStore::open(&pal, PATH).err(),
        Some(Error::AlreadyExists)
    );
    assert_eq!(
        StateStore::open(&pal, "/data//state/./lease_test").err(),
        Some(Error::AlreadyExists)
    );

    // Two independent SimPal instances opening the EXACT same logical path MUST both succeed!
    let mut pal_other = SimPal::new(52);
    let mut other_writer = StateStore::open(&pal_other, PATH).unwrap();
    let mut other_tx = other_writer.begin();
    other_tx
        .set("sys.mode", OwnedStateValue::Text(String::from("other")))
        .unwrap();
    assert_eq!(
        other_writer.commit(&mut pal_other, other_tx).unwrap(),
        Revision(1)
    );

    // Passing the wrong PAL backend to commit/reload/reconcile_durable MUST fail with InvalidInput
    // without touching either backend or setting needs_reload!
    let mut bad_tx = writer.begin();
    bad_tx.set("sys.mode", OwnedStateValue::Bool(true)).unwrap();
    assert_eq!(
        writer.commit(&mut pal_other, bad_tx).unwrap_err(),
        Error::InvalidInput
    );
    assert_eq!(writer.reload(&pal_other).unwrap_err(), Error::InvalidInput);
    assert_eq!(
        writer.reconcile_durable(&mut pal_other).unwrap_err(),
        Error::InvalidInput
    );
    assert!(!writer.needs_reload());
    assert_eq!(writer.revision(), Revision(0));
    assert_eq!(
        other_writer.get("sys.mode"),
        Some(&OwnedStateValue::Text(String::from("other")))
    );
    drop(other_writer);

    let mut tx = writer.begin();
    tx.set("sys.mode", OwnedStateValue::Text(String::from("active")))
        .unwrap();
    assert_eq!(writer.commit(&mut pal, tx).unwrap(), Revision(1));

    // Read-only handle can open concurrently without colliding with writer lease.
    let mut ro = StateStore::open_readonly(&pal, PATH).unwrap();
    assert!(ro.is_read_only());
    assert_eq!(ro.revision(), Revision(1));
    assert_eq!(
        ro.get("sys.mode"),
        Some(&OwnedStateValue::Text(String::from("active")))
    );
    let mut ro_tx = ro.begin();
    ro_tx.set("sys.mode", OwnedStateValue::Bool(false)).unwrap();
    assert_eq!(
        ro.commit(&mut pal, ro_tx).unwrap_err(),
        Error::PermissionDenied
    );
    assert_eq!(
        ro.reconcile_durable(&mut pal).unwrap_err(),
        Error::PermissionDenied
    );
    drop(ro);

    // Dropping the first writer releases the lease so a second writer open succeeds.
    drop(writer);
    let writer2 = StateStore::open(&pal, PATH).unwrap();
    assert_eq!(writer2.revision(), Revision(1));
    drop(writer2);

    // Failed open (e.g. both slots corrupt) MUST NOT leak the writer lease.
    pal.write_atomic("/data/state/lease_corrupt.a", b"bad")
        .unwrap();
    assert_eq!(
        StateStore::open(&pal, "/data/state/lease_corrupt").err(),
        Some(Error::CorruptFrame)
    );
    pal.remove_file("/data/state/lease_corrupt.a").unwrap();
    let recovered = StateStore::open(&pal, "/data/state/lease_corrupt").unwrap();
    assert_eq!(recovered.revision(), Revision(0));
}

#[test]
fn sim_uncertain_durability_barrier_and_failed_reload() {
    const PATH: &str = "/data/state/durability_barrier";
    let mut pal = InterceptPal::new(62);
    let mut store = StateStore::open(&pal, PATH).unwrap();

    let (tx_ch, rx_ch) = pal.create_channel().unwrap();
    store.subscribe("", tx_ch).unwrap();

    // Commit rev 1 cleanly.
    let mut tx1 = store.begin();
    tx1.set("sys.ver", OwnedStateValue::Uint(1)).unwrap();
    let (r1, rep1) = store.commit_and_notify(&mut pal, tx1).unwrap();
    assert_eq!(r1, Revision(1));
    assert_eq!(rep1.delivered, 1);
    assert!(store.durability_confirmed());
    let mut buf = vec![0u8; FRAME_HEADER_LEN + MAX_PAYLOAD_LEN];
    let _ = pal.recv(rx_ch, &mut buf).unwrap();

    // Simulate post-rename write_atomic Io failure (rev 2 visible on disk, durability unconfirmed).
    pal.post_rename_io_fail_once = true;
    let mut tx2 = store.begin();
    tx2.set("sys.ver", OwnedStateValue::Uint(2)).unwrap();
    assert_eq!(
        store.commit_and_notify(&mut pal, tx2).unwrap_err(),
        Error::Io
    );

    // Zero spurious notifications emitted on uncertain error!
    assert_eq!(pal.recv(rx_ch, &mut buf).unwrap_err(), Error::WouldBlock);
    // Visible state reconciled to rev 2, but durability is explicitly NOT confirmed!
    assert_eq!(store.revision(), Revision(2));
    assert_eq!(store.get("sys.ver"), Some(&OwnedStateValue::Uint(2)));
    assert!(!store.needs_reload());
    assert!(!store.durability_confirmed());

    // Plain `reload(&pal)` keeps `durability_confirmed == false`.
    assert_eq!(store.reload(&pal).unwrap(), Revision(2));
    assert!(!store.durability_confirmed());

    // Retrying the same state (no-op diff) MUST NOT short-circuit: it forces a durable write_atomic!
    let writes_before = pal.write_atomic_calls;
    let mut tx_noop_retry = store.begin();
    tx_noop_retry
        .set("sys.ver", OwnedStateValue::Uint(2))
        .unwrap();
    assert_eq!(store.commit(&mut pal, tx_noop_retry).unwrap(), Revision(2));
    assert_eq!(pal.write_atomic_calls, writes_before + 1);
    assert!(store.durability_confirmed());

    // Trigger another uncertain write_atomic failure and verify `reconcile_durable` confirms via sync_file.
    pal.post_rename_io_fail_once = true;
    let mut tx3 = store.begin();
    tx3.set("sys.ver", OwnedStateValue::Uint(3)).unwrap();
    assert_eq!(store.commit(&mut pal, tx3).unwrap_err(), Error::Io);
    assert!(!store.durability_confirmed());

    // Failing sync inside reconcile_durable leaves durability unconfirmed.
    pal.fail_sync_once = true;
    assert_eq!(store.reconcile_durable(&mut pal).unwrap_err(), Error::Io);
    assert!(!store.durability_confirmed());

    // Successful reconcile_durable calls sync_file and restores durability_confirmed.
    let syncs_before = pal.sync_file_calls;
    assert_eq!(store.reconcile_durable(&mut pal).unwrap(), Revision(3));
    assert_eq!(pal.sync_file_calls, syncs_before + 1);
    assert!(store.durability_confirmed());

    // Verify non-empty commit while `!durability_confirmed` syncs active slot BEFORE touching backup slot.
    pal.post_rename_io_fail_once = true;
    let mut tx3b = store.begin();
    tx3b.set("sys.ver", OwnedStateValue::Uint(4)).unwrap();
    assert_eq!(store.commit(&mut pal, tx3b).unwrap_err(), Error::Io);
    assert!(!store.durability_confirmed());
    assert_eq!(store.revision(), Revision(4));

    // If that pre-write sync_file fails, write_atomic is NEVER invoked (backup slot rev 3 untouched!).
    let writes_before_sync_fail = pal.write_atomic_calls;
    pal.fail_sync_once = true;
    let mut tx4_sync_fail = store.begin();
    tx4_sync_fail
        .set("sys.ver", OwnedStateValue::Uint(5))
        .unwrap();
    assert_eq!(
        store.commit(&mut pal, tx4_sync_fail).unwrap_err(),
        Error::Io
    );
    assert_eq!(pal.write_atomic_calls, writes_before_sync_fail);
    assert!(!store.durability_confirmed());

    // When sync_file succeeds, active slot is confirmed before inactive slot is overwritten with rev 5.
    let syncs_before_commit = pal.sync_file_calls;
    let mut tx4_ok = store.begin();
    tx4_ok.set("sys.ver", OwnedStateValue::Uint(5)).unwrap();
    assert_eq!(store.commit(&mut pal, tx4_ok).unwrap(), Revision(5));
    assert_eq!(pal.sync_file_calls, syncs_before_commit + 1);
    assert!(store.durability_confirmed());

    // Explicit `reload()` failure MUST set `needs_reload = true`, block commits, AND preserve
    // the last readable in-memory snapshot!
    let (slot_a, _slot_b) = (
        store.slot_paths().0.to_owned(),
        store.slot_paths().1.to_owned(),
    );
    pal.read_override.insert(slot_a.clone(), Err(Error::Io));
    assert_eq!(store.reload(&pal).unwrap_err(), Error::Io);
    assert!(store.needs_reload());
    assert_eq!(store.revision(), Revision(5));
    assert_eq!(store.get("sys.ver"), Some(&OwnedStateValue::Uint(5)));

    let mut tx_blocked = store.begin();
    tx_blocked.set("sys.ver", OwnedStateValue::Uint(6)).unwrap();
    assert_eq!(store.commit(&mut pal, tx_blocked).unwrap_err(), Error::Io);

    // Clear override -> reload succeeds and unblocks commits.
    pal.read_override.remove(&slot_a);
    assert_eq!(store.reload(&pal).unwrap(), Revision(5));
    assert!(!store.needs_reload());
}

#[test]
fn sim_single_dual_equal_rev_and_error_matrix() {
    const PATH: &str = "/data/state/corrupt_matrix";
    let mut pal = InterceptPal::new(77);
    let mut store = StateStore::open(&pal, PATH).unwrap();

    // Commit rev 1 -> slot A, rev 2 -> slot B
    let mut tx1 = store.begin();
    tx1.set("display.scale", OwnedStateValue::Uint(100))
        .unwrap();
    assert_eq!(store.commit(&mut pal, tx1).unwrap(), Revision(1));

    let mut tx2 = store.begin();
    tx2.set("display.scale", OwnedStateValue::Uint(150))
        .unwrap();
    tx2.set("shell.theme", OwnedStateValue::Text(String::from("dark")))
        .unwrap();
    assert_eq!(store.commit(&mut pal, tx2).unwrap(), Revision(2));

    let (slot_a, slot_b) = (
        store.slot_paths().0.to_owned(),
        store.slot_paths().1.to_owned(),
    );
    drop(store);

    // Corrupt slot B (rev 2): open recovers rev 1 from slot A cleanly.
    pal.write_atomic(&slot_b, b"truncated-garbage").unwrap();
    let mut recovered = StateStore::open(&pal, PATH).unwrap();
    assert_eq!(recovered.revision(), Revision(1));
    assert_eq!(
        recovered.get("display.scale"),
        Some(&OwnedStateValue::Uint(100))
    );

    // Next commit writes rev 2 to inactive slot B, healing it.
    let mut tx3 = recovered.begin();
    tx3.set("display.scale", OwnedStateValue::Uint(200))
        .unwrap();
    assert_eq!(recovered.commit(&mut pal, tx3).unwrap(), Revision(2));
    drop(recovered);

    // PAL-reported `Error::CorruptFrame` on slot A MUST fall back to valid slot B!
    pal.read_override
        .insert(slot_a.clone(), Err(Error::CorruptFrame));
    let ro_fallback = StateStore::open_readonly(&pal, PATH).unwrap();
    assert_eq!(ro_fallback.revision(), Revision(2));
    assert_eq!(
        ro_fallback.get("display.scale"),
        Some(&OwnedStateValue::Uint(200))
    );

    // PAL-reported `Error::CorruptFrame` on BOTH slots fails with CorruptFrame.
    pal.read_override
        .insert(slot_b.clone(), Err(Error::CorruptFrame));
    assert_eq!(
        StateStore::open_readonly(&pal, PATH).err(),
        Some(Error::CorruptFrame)
    );
    pal.read_override.remove(&slot_b);

    // PAL-reported `Error::Io` or `Error::PermissionDenied` MUST propagate (never fall back silently!).
    pal.read_override.insert(slot_a.clone(), Err(Error::Io));
    assert_eq!(StateStore::open_readonly(&pal, PATH).err(), Some(Error::Io));
    pal.read_override
        .insert(slot_a.clone(), Err(Error::PermissionDenied));
    assert_eq!(
        StateStore::open_readonly(&pal, PATH).err(),
        Some(Error::PermissionDenied)
    );
    pal.read_override.remove(&slot_a);

    // Equal revisions with IDENTICAL entries recover cleanly.
    let mut m1 = BTreeMap::new();
    m1.insert(
        OwnedStateKey::new("k.same").unwrap(),
        OwnedStateValue::Uint(7),
    );
    let snap_same_1 = encode_snapshot(Revision(5), 100, &m1).unwrap();
    let snap_same_2 = encode_snapshot(Revision(5), 200, &m1).unwrap();
    pal.write_atomic(&slot_a, &snap_same_1).unwrap();
    pal.write_atomic(&slot_b, &snap_same_2).unwrap();
    let eq_ok = StateStore::open_readonly(&pal, PATH).unwrap();
    assert_eq!(eq_ok.revision(), Revision(5));
    assert_eq!(eq_ok.get("k.same"), Some(&OwnedStateValue::Uint(7)));

    // Equal revisions with CONFLICTING entries MUST fail with CorruptFrame.
    let mut m2 = BTreeMap::new();
    m2.insert(
        OwnedStateKey::new("k.same").unwrap(),
        OwnedStateValue::Uint(999),
    );
    let snap_diff = encode_snapshot(Revision(5), 200, &m2).unwrap();
    pal.write_atomic(&slot_b, &snap_diff).unwrap();
    assert_eq!(
        StateStore::open_readonly(&pal, PATH).err(),
        Some(Error::CorruptFrame)
    );

    // Populated Revision(0) slot on disk fails loudly with CorruptFrame.
    let mut rev0 = Vec::with_capacity(SNAPSHOT_HEADER_LEN + 32);
    rev0.extend_from_slice(&SNAPSHOT_MAGIC);
    rev0.extend_from_slice(&SNAPSHOT_VERSION.to_le_bytes());
    rev0.extend_from_slice(&0u16.to_le_bytes());
    rev0.extend_from_slice(&0u64.to_le_bytes()); // Revision(0)
    rev0.extend_from_slice(&0u64.to_le_bytes());
    rev0.extend_from_slice(&1u32.to_le_bytes()); // 1 entry (forbidden for rev 0)
    let mut tmp = [0u8; 32];
    let n = StateKey::new("k.zero").unwrap().encode(&mut tmp).unwrap();
    rev0.extend_from_slice(&tmp[..n]);
    let n = StateValue::Bool(true).encode(&mut tmp).unwrap();
    rev0.extend_from_slice(&tmp[..n]);
    let crc = crc32(&rev0);
    rev0.extend_from_slice(&crc.to_le_bytes());
    pal.write_atomic(&slot_a, &rev0).unwrap();
    pal.remove_file(&slot_b).unwrap();
    assert_eq!(
        StateStore::open_readonly(&pal, PATH).err(),
        Some(Error::CorruptFrame)
    );

    // Single corrupt slot + missing sibling fails with CorruptFrame; both corrupt fails too.
    pal.write_atomic(&slot_a, b"bad-a").unwrap();
    assert_eq!(
        StateStore::open_readonly(&pal, PATH).err(),
        Some(Error::CorruptFrame)
    );
    pal.write_atomic(&slot_b, b"bad-b").unwrap();
    assert_eq!(
        StateStore::open_readonly(&pal, PATH).err(),
        Some(Error::CorruptFrame)
    );
}

#[test]
fn sim_transaction_binding_and_revision_max() {
    let mut pal = InterceptPal::new(88);

    // Cross-store transaction binding: tx from store A rejected by store B with InvalidInput.
    let mut store_a = StateStore::open(&pal, "/data/state/bind_a").unwrap();
    let mut store_b = StateStore::open(&pal, "/data/state/bind_b").unwrap();
    let mut tx_from_a = store_a.begin();
    tx_from_a.set("x.key", OwnedStateValue::Bool(true)).unwrap();
    assert_eq!(
        store_b.commit(&mut pal, tx_from_a).unwrap_err(),
        Error::InvalidInput
    );
    assert!(store_b.is_empty());

    // Revision-reuse across corruption rollback MUST be rejected via generation mismatch.
    let mut tx1 = store_a.begin();
    tx1.set("cfg.val", OwnedStateValue::Uint(1)).unwrap();
    assert_eq!(store_a.commit(&mut pal, tx1).unwrap(), Revision(1));

    // Capture a tx anchored at (rev 1, gen G).
    let mut tx_stale_rev1 = store_a.begin();
    tx_stale_rev1
        .set("cfg.val", OwnedStateValue::Uint(999))
        .unwrap();

    // Advance to rev 2 (written to slot B), then corrupt slot B and reload back to rev 1.
    let mut tx2 = store_a.begin();
    tx2.set("cfg.val", OwnedStateValue::Uint(2)).unwrap();
    assert_eq!(store_a.commit(&mut pal, tx2).unwrap(), Revision(2));
    let slot_b = store_a.slot_paths().1.to_owned();
    pal.write_atomic(&slot_b, b"corrupted-b").unwrap();
    assert_eq!(store_a.reload(&pal).unwrap(), Revision(1));

    // Even though revision is Revision(1) again, generation incremented -> MUST fail AlreadyExists!
    assert_eq!(
        store_a.commit(&mut pal, tx_stale_rev1).unwrap_err(),
        Error::AlreadyExists
    );
    drop(store_a);
    drop(store_b);

    // Revision(u64::MAX): effective commit fails InvalidInput; no-op succeeds (even with barrier).
    let mut max_entries = BTreeMap::new();
    max_entries.insert(
        OwnedStateKey::new("max.key").unwrap(),
        OwnedStateValue::Uint(42),
    );
    let max_snap = encode_snapshot(Revision(u64::MAX), 123, &max_entries).unwrap();
    pal.write_atomic("/data/state/rev_max.a", &max_snap)
        .unwrap();

    let mut max_store = StateStore::open(&pal, "/data/state/rev_max").unwrap();
    assert_eq!(max_store.revision(), Revision(u64::MAX));
    // Reopening a populated store starts with durability_confirmed == false.
    assert!(!max_store.durability_confirmed());

    let mut tx_eff = max_store.begin();
    tx_eff.set("max.key", OwnedStateValue::Uint(43)).unwrap();
    assert_eq!(
        max_store.commit(&mut pal, tx_eff).unwrap_err(),
        Error::InvalidInput
    );
    assert_eq!(max_store.get("max.key"), Some(&OwnedStateValue::Uint(42)));

    // First no-op forces a durable write_atomic barrier at Revision(u64::MAX) without overflow.
    let writes_before = pal.write_atomic_calls;
    let mut tx_noop = max_store.begin();
    tx_noop.set("max.key", OwnedStateValue::Uint(42)).unwrap();
    assert_eq!(
        max_store.commit(&mut pal, tx_noop).unwrap(),
        Revision(u64::MAX)
    );
    assert_eq!(pal.write_atomic_calls, writes_before + 1);
    assert!(max_store.durability_confirmed());

    // Second no-op short-circuits with zero disk writes.
    let mut tx_noop2 = max_store.begin();
    tx_noop2.set("max.key", OwnedStateValue::Uint(42)).unwrap();
    assert_eq!(
        max_store.commit(&mut pal, tx_noop2).unwrap(),
        Revision(u64::MAX)
    );
    assert_eq!(pal.write_atomic_calls, writes_before + 1);
}

#[test]
fn sim_determinism_identical_seed_produces_identical_digest() {
    const PATH: &str = "/data/state/determinism_check";

    fn run_once(seed: u64) -> (Vec<Result<Revision>>, Revision, Vec<u8>, u64) {
        let mut pal = SimPal::new(seed);
        let mut rng = SimRng::new(seed ^ 0x1111_2222_3333_4444);
        let keys = key_pool();
        let mut store = StateStore::open(&pal, PATH).unwrap();
        pal.set_fault_config(FaultConfig {
            power_cut_before_sync_bps: 1_000,
            io_error_on_write_bps: 800,
            fsync_error_bps: 800,
            process_crash_bps: 0,
            ipc_drop_bps: 0,
        });

        let mut outcomes = Vec::with_capacity(250);
        for _ in 0..250 {
            let mut tx = store.begin();
            let k = &keys[rng.range_u64(keys.len() as u64) as usize];
            if rng.range_u64(3) == 0 {
                tx.delete(k).unwrap();
            } else {
                tx.set(k, gen_value(&mut rng)).unwrap();
            }
            let res = store.commit(&mut pal, tx);
            assert!(
                matches!(res, Ok(_) | Err(Error::PowerCut | Error::Io)),
                "unexpected commit outcome: {res:?}"
            );
            outcomes.push(res);
        }

        let snap = store.snapshot();
        let encoded = encode_snapshot(snap.revision, snap.updated_wall_ns, &snap.entries).unwrap();
        (outcomes, snap.revision, encoded, pal.trace_digest())
    }

    let seed = resolve_seed();
    let (out_a, rev_a, bytes_a, digest_a) = run_once(seed);
    let (out_b, rev_b, bytes_b, digest_b) = run_once(seed);
    assert_eq!(out_a, out_b);
    assert_eq!(rev_a, rev_b);
    assert_eq!(bytes_a, bytes_b);
    assert_eq!(digest_a, digest_b);
}

#[test]
fn sim_optimistic_concurrency_ryow_noop_prefix_and_needs_reload() {
    const PATH: &str = "/data/state/occ_ryow";
    let mut pal = SimPal::new(101);
    let mut store = StateStore::open(&pal, PATH).unwrap();

    // Seed initial keys including lexical vs dot-delimited namespace examples
    let mut tx0 = store.begin();
    tx0.set("display.scale", OwnedStateValue::Uint(100))
        .unwrap();
    tx0.set(
        "display.theme",
        OwnedStateValue::Text(String::from("light")),
    )
    .unwrap();
    tx0.set("net.eth0", OwnedStateValue::Bool(true)).unwrap();
    tx0.set("net_debug.flag", OwnedStateValue::Bool(false))
        .unwrap();
    assert_eq!(store.commit(&mut pal, tx0).unwrap(), Revision(1));

    // Lexical prefix matching: "net" matches both "net.eth0" & "net_debug.flag"; "net." only "net.eth0"
    assert_eq!(store.list_prefix("net").len(), 2);
    assert_eq!(store.list_prefix("net.").len(), 1);
    assert_eq!(store.list_prefix("net.")[0].0.as_str(), "net.eth0");

    // Wire entry helper on StateStore
    let entry = store.get_entry("display.scale").unwrap().unwrap();
    let (ek, er, ev) = from_wire_entry(entry).unwrap();
    assert_eq!(ek.as_str(), "display.scale");
    assert_eq!(er, Revision(1));
    assert_eq!(ev, OwnedStateValue::Uint(100));
    assert!(store.get_entry("missing.key").unwrap().is_none());

    // Read-your-own-writes inside Transaction
    let mut tx_ryow = store.begin();
    assert_eq!(tx_ryow.base_revision(), Revision(1));
    assert_eq!(
        tx_ryow.get("display.scale"),
        Some(&OwnedStateValue::Uint(100))
    );
    tx_ryow
        .set("display.scale", OwnedStateValue::Uint(125))
        .unwrap();
    assert_eq!(
        tx_ryow.get("display.scale"),
        Some(&OwnedStateValue::Uint(125))
    );
    tx_ryow.delete("display.scale").unwrap();
    assert_eq!(tx_ryow.get("display.scale"), None);
    tx_ryow
        .set("display.scale", OwnedStateValue::Uint(175))
        .unwrap();
    assert_eq!(
        tx_ryow.get("display.scale"),
        Some(&OwnedStateValue::Uint(175))
    );
    assert_eq!(
        store.get("display.scale"),
        Some(&OwnedStateValue::Uint(100))
    );

    // Overlapping concurrent transaction conflict
    let mut tx_stale = store.begin();
    tx_stale
        .set("net.dns", OwnedStateValue::Text(String::from("1.1.1.1")))
        .unwrap();

    assert_eq!(store.commit(&mut pal, tx_ryow).unwrap(), Revision(2));
    let trace_before_conflict = pal.trace_len();
    assert_eq!(
        store.commit(&mut pal, tx_stale).unwrap_err(),
        Error::AlreadyExists
    );
    assert_eq!(pal.trace_len(), trace_before_conflict);
    assert_eq!(store.get("net.dns"), None);

    // Explicit expect_revision mismatch
    let mut tx_wrong_rev = store.begin();
    tx_wrong_rev.expect_revision(Revision(99));
    tx_wrong_rev
        .set("net.dns", OwnedStateValue::Text(String::from("8.8.8.8")))
        .unwrap();
    assert_eq!(
        store.commit(&mut pal, tx_wrong_rev).unwrap_err(),
        Error::AlreadyExists
    );

    // No-op transaction must not write to storage when durability is confirmed
    let trace_before_noop = pal.trace_len();
    let mut tx_noop = store.begin();
    tx_noop
        .set("display.scale", OwnedStateValue::Uint(175))
        .unwrap();
    tx_noop.delete("nonexistent.key").unwrap();
    assert_eq!(store.commit(&mut pal, tx_noop).unwrap(), Revision(2));
    assert_eq!(pal.trace_len(), trace_before_noop);

    // Invalid key / oversized value rejected immediately
    let mut tx_bad = store.begin();
    assert_eq!(
        tx_bad
            .set("INVALID KEY", OwnedStateValue::Bool(true))
            .unwrap_err(),
        Error::InvalidInput
    );
    assert_eq!(
        tx_bad
            .set(
                "ok.key",
                OwnedStateValue::Text("z".repeat(MAX_STR_VALUE_LEN + 1))
            )
            .unwrap_err(),
        Error::InvalidInput
    );

    // Sandbox read-only vs full-deny reconciliation check
    const RO_PATH: &str = "/data/state/occ_sandbox_ro";
    let mut pal_ro = SimPal::new(202);
    let mut store_ro = StateStore::open(&pal_ro, RO_PATH).unwrap();
    let mut tx_init = store_ro.begin();
    tx_init.set("sys.boot", OwnedStateValue::Uint(1)).unwrap();
    store_ro.commit(&mut pal_ro, tx_init).unwrap();

    let ro_policy = SandboxPolicy::new().with_grant(
        OwnedCapabilityGrant::new(CapabilityKind::ReadPath, "/data/state", true).unwrap(),
    );
    pal_ro.apply_sandbox(&ro_policy).unwrap();
    let mut tx_ro_denied = store_ro.begin();
    tx_ro_denied
        .set("sys.boot", OwnedStateValue::Uint(2))
        .unwrap();
    assert_eq!(
        store_ro.commit(&mut pal_ro, tx_ro_denied).unwrap_err(),
        Error::PermissionDenied
    );
    assert!(!store_ro.needs_reload());
    assert!(!store_ro.durability_confirmed());

    pal_ro.apply_sandbox(&SandboxPolicy::new()).unwrap();
    let mut tx_denied = store_ro.begin();
    tx_denied.set("sys.boot", OwnedStateValue::Uint(2)).unwrap();
    assert_eq!(
        store_ro.commit(&mut pal_ro, tx_denied).unwrap_err(),
        Error::PermissionDenied
    );
    assert!(store_ro.needs_reload());

    let mut tx_blocked = store_ro.begin();
    tx_blocked
        .set("sys.boot", OwnedStateValue::Uint(3))
        .unwrap();
    assert_eq!(
        store_ro.commit(&mut pal_ro, tx_blocked).unwrap_err(),
        Error::Io
    );

    pal_ro.power_cut();
    assert_eq!(store_ro.reload(&pal_ro).unwrap(), Revision(1));
    assert!(!store_ro.needs_reload());
    assert_eq!(store_ro.get("sys.boot"), Some(&OwnedStateValue::Uint(1)));
}

#[test]
fn sim_live_subscriptions_filtering_ordering_seq_and_resilience() {
    const PATH: &str = "/data/state/live_subs";
    let mut pal = SimPal::new(303);
    let mut store = StateStore::open(&pal, PATH).unwrap();

    let (all_tx, all_rx) = pal.create_channel().unwrap();
    let (disp_tx, disp_rx) = pal.create_channel().unwrap();
    let (net_tx, net_rx) = pal.create_channel().unwrap();
    let (slow_tx, slow_rx) = pal.create_channel().unwrap();
    let (dead_tx, dead_rx) = pal.create_channel().unwrap();

    let sub_all = store.subscribe("", all_tx).unwrap();
    let sub_disp = store.subscribe("display.", disp_tx).unwrap();
    let sub_net = store.subscribe("net.", net_tx).unwrap();
    let _sub_slow = store.subscribe("display.", slow_tx).unwrap();
    let _sub_dead = store.subscribe("display.", dead_tx).unwrap();
    assert_eq!(store.subscriptions().len(), 5);

    assert_eq!(
        store.subscribe("BAD.PREFIX", all_tx).unwrap_err(),
        Error::InvalidInput
    );

    // Fill slow subscriber's inbox to MAX_CHANNEL_QUEUE so next send hits WouldBlock.
    for _ in 0..MAX_CHANNEL_QUEUE {
        pal.send(slow_tx, b"filler").unwrap();
    }
    pal.close_channel(dead_rx).unwrap();

    // Commit rev 1 across display.* and audio.* (none in net.*)
    let mut tx = store.begin();
    tx.set("display.theme", OwnedStateValue::Text(String::from("dark")))
        .unwrap();
    tx.set("display.scale", OwnedStateValue::Uint(150)).unwrap();
    tx.set("audio.muted", OwnedStateValue::Bool(false)).unwrap();

    let (rev, report) = store.commit_and_notify(&mut pal, tx).unwrap();
    assert_eq!(rev, Revision(1));
    assert_eq!(
        report,
        NotifyReport {
            delivered: 2,    // all_tx + disp_tx
            would_block: 1,  // slow_tx (seq=1 dropped -> next seq will be 2!)
            disconnected: 1, // dead_tx (pruned!)
            failed: 0,
        }
    );
    assert_eq!(store.subscriptions().len(), 4);

    // Verify independent per-subscriber seq=1 on both `all_rx` and `disp_rx`!
    let mut buf = vec![0u8; FRAME_HEADER_LEN + MAX_PAYLOAD_LEN];
    let n = pal.recv(all_rx, &mut buf).unwrap();
    let (hdr_all, batch_all) = decode_change_batch_frame(&buf[..n]).unwrap();
    assert_eq!(hdr_all.seq, 1);
    assert_eq!(batch_all.chunk_index, 0);
    assert_eq!(batch_all.chunk_total, 1);
    assert_eq!(batch_all.revision, Revision(1));
    assert_eq!(
        batch_all.changes,
        vec![
            StateChange {
                key: OwnedStateKey::new("audio.muted").unwrap(),
                value: Some(OwnedStateValue::Bool(false)),
            },
            StateChange {
                key: OwnedStateKey::new("display.scale").unwrap(),
                value: Some(OwnedStateValue::Uint(150)),
            },
            StateChange {
                key: OwnedStateKey::new("display.theme").unwrap(),
                value: Some(OwnedStateValue::Text(String::from("dark"))),
            },
        ]
    );

    let n = pal.recv(disp_rx, &mut buf).unwrap();
    let (hdr_disp, batch_disp) = decode_change_batch_frame(&buf[..n]).unwrap();
    assert_eq!(hdr_disp.seq, 1);
    assert_eq!(batch_disp.revision, Revision(1));
    assert_eq!(batch_disp.changes.len(), 2);
    assert_eq!(batch_disp.changes[0].key.as_str(), "display.scale");
    assert_eq!(batch_disp.changes[1].key.as_str(), "display.theme");

    // `net_rx` received nothing (and its seq stayed at 1).
    assert_eq!(pal.recv(net_rx, &mut buf).unwrap_err(), Error::WouldBlock);

    // Drain slow subscriber's filler queue.
    for _ in 0..MAX_CHANNEL_QUEUE {
        let _ = pal.recv(slow_rx, &mut buf).unwrap();
    }

    // Failed commit emits ZERO notifications.
    pal.inject_fault(SimFault::IoErrorOnWrite).unwrap();
    let mut tx_fail = store.begin();
    tx_fail.delete("display.theme").unwrap();
    assert_eq!(
        store.commit_and_notify(&mut pal, tx_fail).unwrap_err(),
        Error::Io
    );
    assert_eq!(pal.recv(all_rx, &mut buf).unwrap_err(), Error::WouldBlock);
    assert_eq!(pal.recv(disp_rx, &mut buf).unwrap_err(), Error::WouldBlock);

    // Reconcile durability cleanly, then verify no-op emits ZERO notifications.
    store.reconcile_durable(&mut pal).unwrap();
    let mut tx_noop = store.begin();
    tx_noop
        .set("display.scale", OwnedStateValue::Uint(150))
        .unwrap();
    let (rev_noop, rep_noop) = store.commit_and_notify(&mut pal, tx_noop).unwrap();
    assert_eq!(rev_noop, Revision(1));
    assert_eq!(rep_noop, NotifyReport::default());
    assert_eq!(pal.recv(all_rx, &mut buf).unwrap_err(), Error::WouldBlock);

    store.unsubscribe(sub_all).unwrap();
    store.unsubscribe(sub_net).unwrap();
    assert_eq!(
        store.unsubscribe(SubscriptionId(9999)).unwrap_err(),
        Error::NotFound
    );

    // Transient IpcDrop on disp_tx: commit succeeds, slow_rx receives rev 2 with seq=2 (detecting missed seq=1!).
    pal.inject_fault(SimFault::IpcDrop).unwrap();
    let mut tx2 = store.begin();
    tx2.delete("display.theme").unwrap();
    let (rev2, rep2) = store.commit_and_notify(&mut pal, tx2).unwrap();
    assert_eq!(rev2, Revision(2));
    assert_eq!(rep2.delivered, 1);
    assert_eq!(rep2.failed, 1);
    assert_eq!(rep2.disconnected, 0);

    let n = pal.recv(slow_rx, &mut buf).unwrap();
    let (hdr_slow, batch_slow) = decode_change_batch_frame(&buf[..n]).unwrap();
    assert_eq!(hdr_slow.seq, 2); // gap from missing seq=1 signals resync via snapshot()!
    assert_eq!(batch_slow.revision, Revision(2));
    assert_eq!(
        batch_slow.changes,
        vec![StateChange {
            key: OwnedStateKey::new("display.theme").unwrap(),
            value: None,
        }]
    );

    assert_eq!(pal.recv(all_rx, &mut buf).unwrap_err(), Error::WouldBlock);
    store.unsubscribe(sub_disp).unwrap();
}

#[test]
fn sim_multi_chunk_and_mid_delivery_failures() {
    const PATH: &str = "/data/state/multi_chunk_fail";
    let mut pal = InterceptPal::new(404);
    let mut store = StateStore::open(&pal, PATH).unwrap();

    // 140 entries * ~1040B ~= 145 KiB -> deterministically splits into 3 chunks (0/3, 1/3, 2/3).
    let stage_bulk = |store: &StateStore, seed_byte: u8| {
        let mut tx = store.begin();
        for i in 0..140u32 {
            let key = format!("bulk.k{i:03}");
            let payload = vec![seed_byte.wrapping_add((i & 0xFF) as u8); 1024];
            tx.set(&key, OwnedStateValue::Bytes(payload)).unwrap();
        }
        tx
    };

    // 1) Normal 3-chunk delivery verifies chunk_index/chunk_total and monotonic per-sub seq.
    let (ok_tx, ok_rx) = pal.create_channel().unwrap();
    let sub_ok = store.subscribe("bulk.", ok_tx).unwrap();

    let (rev1, rep1) = store
        .commit_and_notify(&mut pal, stage_bulk(&store, 1))
        .unwrap();
    assert_eq!(rev1, Revision(1));
    assert_eq!(rep1.delivered, 1);

    let mut buf = vec![0u8; FRAME_HEADER_LEN + MAX_PAYLOAD_LEN];
    let mut received_keys = Vec::new();
    for expected_idx in 0..3u16 {
        let n = pal.recv(ok_rx, &mut buf).unwrap();
        let (hdr, batch) = decode_change_batch_frame(&buf[..n]).unwrap();
        assert_eq!(hdr.seq, u32::from(expected_idx) + 1);
        assert_eq!(batch.revision, Revision(1));
        assert_eq!(batch.chunk_index, expected_idx);
        assert_eq!(batch.chunk_total, 3);
        for chg in batch.changes {
            received_keys.push(chg.key.as_str().to_owned());
        }
    }
    assert_eq!(pal.recv(ok_rx, &mut buf).unwrap_err(), Error::WouldBlock);
    assert_eq!(received_keys.len(), 140);
    store.unsubscribe(sub_ok).unwrap();

    // 2) Mid-delivery WouldBlock on chunk 2 of 3 (queue has room for only 1 frame).
    let (wb_tx, wb_rx) = pal.create_channel().unwrap();
    let sub_wb = store.subscribe("bulk.", wb_tx).unwrap();
    for _ in 0..(MAX_CHANNEL_QUEUE - 1) {
        pal.send(wb_tx, b"fill").unwrap();
    }
    let (rev2, rep2) = store
        .commit_and_notify(&mut pal, stage_bulk(&store, 2))
        .unwrap();
    assert_eq!(rev2, Revision(2));
    assert_eq!(rep2.would_block, 1);
    assert_eq!(rep2.delivered, 0);
    assert_eq!(store.subscriptions().len(), 1); // kept registered

    // Drain filler + partial chunk 0/3 (seq=1), then commit a small rev 3 -> receives seq=3 (gap at seq=2!).
    for _ in 0..(MAX_CHANNEL_QUEUE - 1) {
        let _ = pal.recv(wb_rx, &mut buf).unwrap();
    }
    let n = pal.recv(wb_rx, &mut buf).unwrap();
    let (hdr_part, b_part) = decode_change_batch_frame(&buf[..n]).unwrap();
    assert_eq!(hdr_part.seq, 1);
    assert_eq!(b_part.chunk_index, 0);
    assert_eq!(b_part.chunk_total, 3);
    assert_eq!(pal.recv(wb_rx, &mut buf).unwrap_err(), Error::WouldBlock);

    let mut tx_small = store.begin();
    tx_small
        .set("bulk.k000", OwnedStateValue::Bool(true))
        .unwrap();
    let (rev3, rep3) = store.commit_and_notify(&mut pal, tx_small).unwrap();
    assert_eq!(rev3, Revision(3));
    assert_eq!(rep3.delivered, 1);
    let n = pal.recv(wb_rx, &mut buf).unwrap();
    let (hdr_next, b_next) = decode_change_batch_frame(&buf[..n]).unwrap();
    assert_eq!(hdr_next.seq, 3); // seq=2 was lost on chunk 1/3 -> receiver detects gap + incomplete rev 2!
    assert_eq!(b_next.revision, Revision(3));
    store.unsubscribe(sub_wb).unwrap();

    // 3) Mid-delivery transient Io error on chunk 2 of 3.
    let (io_tx, io_rx) = pal.create_channel().unwrap();
    let sub_io = store.subscribe("bulk.", io_tx).unwrap();
    pal.send_count = 0;
    pal.fail_send_on_call = Some((2, Error::Io));
    let (rev4, rep4) = store
        .commit_and_notify(&mut pal, stage_bulk(&store, 4))
        .unwrap();
    assert_eq!(rev4, Revision(4));
    assert_eq!(rep4.failed, 1);
    assert_eq!(rep4.delivered, 0);
    assert_eq!(store.subscriptions().len(), 1); // transient Io keeps subscription alive
    pal.fail_send_on_call = None;

    let n = pal.recv(io_rx, &mut buf).unwrap();
    let (h_io, b_io) = decode_change_batch_frame(&buf[..n]).unwrap();
    assert_eq!(h_io.seq, 1);
    assert_eq!(b_io.chunk_index, 0);
    assert_eq!(b_io.chunk_total, 3);
    assert_eq!(pal.recv(io_rx, &mut buf).unwrap_err(), Error::WouldBlock);

    // Subsequent commit delivers seq=3 (gap at seq=2 from dropped chunk 1/3).
    let mut tx_after_io = store.begin();
    tx_after_io
        .set("bulk.k000", OwnedStateValue::Uint(77))
        .unwrap();
    let (rev4b, rep4b) = store.commit_and_notify(&mut pal, tx_after_io).unwrap();
    assert_eq!(rev4b, Revision(5));
    assert_eq!(rep4b.delivered, 1);
    let n = pal.recv(io_rx, &mut buf).unwrap();
    let (h_io2, b_io2) = decode_change_batch_frame(&buf[..n]).unwrap();
    assert_eq!(h_io2.seq, 3);
    assert_eq!(b_io2.revision, Revision(5));
    store.unsubscribe(sub_io).unwrap();

    // 4) Mid-delivery BrokenPipe on chunk 2 of 3 prunes the subscription cleanly.
    let (bp_tx, bp_rx) = pal.create_channel().unwrap();
    let _sub_bp = store.subscribe("bulk.", bp_tx).unwrap();
    pal.send_count = 0;
    pal.fail_send_on_call = Some((2, Error::BrokenPipe));
    let (rev5, rep5) = store
        .commit_and_notify(&mut pal, stage_bulk(&store, 5))
        .unwrap();
    assert_eq!(rev5, Revision(6));
    assert_eq!(rep5.disconnected, 1);
    assert_eq!(rep5.delivered, 0);
    assert!(store.subscriptions().is_empty()); // auto-pruned!
    pal.fail_send_on_call = None;

    let n = pal.recv(bp_rx, &mut buf).unwrap();
    let (_h_bp, b_bp) = decode_change_batch_frame(&buf[..n]).unwrap();
    assert_eq!(b_bp.chunk_index, 0);
    assert_eq!(b_bp.chunk_total, 3);
}

/// Genuinely volatile in-memory storage mock with distinct `visible` vs `durable` maps.
struct VolatileStoragePal {
    instance_id: u64,
    wall_ns: u64,
    visible: BTreeMap<String, Vec<u8>>,
    durable: BTreeMap<String, Vec<u8>>,
    fail_dir_sync_once: bool,
    write_atomic_calls: usize,
}

static VOLATILE_ID: AtomicU64 = AtomicU64::new(1);

impl VolatileStoragePal {
    fn new() -> Self {
        Self {
            instance_id: VOLATILE_ID.fetch_add(1, AtomicOrdering::Relaxed),
            wall_ns: 1_700_000_000_000_000_000,
            visible: BTreeMap::new(),
            durable: BTreeMap::new(),
            fail_dir_sync_once: false,
            write_atomic_calls: 0,
        }
    }

    fn power_cut(&mut self) {
        self.visible = self.durable.clone();
    }
}

impl Clock for VolatileStoragePal {
    fn now_monotonic_ns(&self) -> u64 {
        0
    }
    fn now_wall_ns(&self) -> u64 {
        self.wall_ns
    }
    fn sleep_ns(&mut self, duration_ns: u64) {
        self.wall_ns = self.wall_ns.saturating_add(duration_ns);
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
        let bytes = self.visible.get(path).cloned().ok_or(Error::NotFound)?;
        self.durable.insert(path.to_owned(), bytes);
        Ok(())
    }
    fn sync_fs(&mut self, _path: &str) -> Result<()> {
        self.durable = self.visible.clone();
        Ok(())
    }
    fn write_atomic(&mut self, path: &str, data: &[u8]) -> Result<()> {
        self.write_atomic_calls += 1;
        self.visible.insert(path.to_owned(), data.to_vec());
        if self.fail_dir_sync_once {
            self.fail_dir_sync_once = false;
            // Visible after rename, but NOT yet durable!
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

#[test]
fn sim_reopen_populated_requires_durability_barrier_volatile_storage() {
    const PATH: &str = "/data/state/volatile_barrier";
    let mut pal = VolatileStoragePal::new();

    // 1. Fresh empty store starts with durability_confirmed == true; durable commit rev 1.
    let mut store = StateStore::open(&pal, PATH).unwrap();
    assert!(store.durability_confirmed());
    let mut tx1 = store.begin();
    tx1.set("app.k", OwnedStateValue::Uint(1)).unwrap();
    assert_eq!(store.commit(&mut pal, tx1).unwrap(), Revision(1));
    assert!(store.durability_confirmed());

    // 2. Volatile visible rev 2 returning Io (visible=rev2, durable=rev1).
    pal.fail_dir_sync_once = true;
    let mut tx2 = store.begin();
    tx2.set("app.k", OwnedStateValue::Uint(2)).unwrap();
    assert_eq!(store.commit(&mut pal, tx2).unwrap_err(), Error::Io);
    assert_eq!(store.revision(), Revision(2));
    assert!(!store.durability_confirmed());

    // 3. Drop & reopen: populated store MUST start with durability_confirmed == false!
    drop(store);
    let mut reopened = StateStore::open(&pal, PATH).unwrap();
    assert_eq!(reopened.revision(), Revision(2));
    assert_eq!(reopened.get("app.k"), Some(&OwnedStateValue::Uint(2)));
    assert!(!reopened.durability_confirmed());

    // 4. Retry identical tx (`app.k = 2`): MUST NOT short-circuit -> runs write_atomic barrier!
    let writes_before = pal.write_atomic_calls;
    let mut tx_retry = reopened.begin();
    tx_retry.set("app.k", OwnedStateValue::Uint(2)).unwrap();
    assert_eq!(reopened.commit(&mut pal, tx_retry).unwrap(), Revision(2));
    assert_eq!(pal.write_atomic_calls, writes_before + 1);
    assert!(reopened.durability_confirmed());

    // 5. Power cut reverts visible = durable: rev 2 MUST survive!
    drop(reopened);
    pal.power_cut();
    let after_cut = StateStore::open(&pal, PATH).unwrap();
    assert_eq!(after_cut.revision(), Revision(2));
    assert_eq!(after_cut.get("app.k"), Some(&OwnedStateValue::Uint(2)));
    drop(after_cut);

    // Counter-proof: without the durability barrier, a volatile post-rename Io reverts on power cut!
    let mut pal2 = VolatileStoragePal::new();
    let mut s2 = StateStore::open(&pal2, PATH).unwrap();
    let mut t1 = s2.begin();
    t1.set("app.k", OwnedStateValue::Uint(1)).unwrap();
    s2.commit(&mut pal2, t1).unwrap();
    pal2.fail_dir_sync_once = true;
    let mut t2 = s2.begin();
    t2.set("app.k", OwnedStateValue::Uint(2)).unwrap();
    assert_eq!(s2.commit(&mut pal2, t2).unwrap_err(), Error::Io);
    drop(s2);
    pal2.power_cut();
    let reverted = StateStore::open(&pal2, PATH).unwrap();
    assert_eq!(reverted.revision(), Revision(1));
    assert_eq!(reverted.get("app.k"), Some(&OwnedStateValue::Uint(1)));
}

#[test]
fn sim_recovery_rollback_reload_invalidates_subscriber_seq_and_unique_channel() {
    const PATH: &str = "/data/state/seq_invalidation";
    let mut pal = InterceptPal::new(505);
    let mut store = StateStore::open(&pal, PATH).unwrap();

    let (tx_ch, rx_ch) = pal.create_channel().unwrap();
    let sub_id = store.subscribe("app.", tx_ch).unwrap();

    // Duplicate subscription on the same ChannelId MUST fail with AlreadyExists (same or different prefix).
    assert_eq!(
        store.subscribe("app.", tx_ch).unwrap_err(),
        Error::AlreadyExists
    );
    assert_eq!(
        store.subscribe("other.", tx_ch).unwrap_err(),
        Error::AlreadyExists
    );

    let mut buf = vec![0u8; FRAME_HEADER_LEN + MAX_PAYLOAD_LEN];

    // Step 1: commit_and_notify `app.x = 1` -> rev 1, delivers seq = 1.
    let mut tx1 = store.begin();
    tx1.set("app.x", OwnedStateValue::Uint(1)).unwrap();
    let (r1, rep1) = store.commit_and_notify(&mut pal, tx1).unwrap();
    assert_eq!(r1, Revision(1));
    assert_eq!(rep1.delivered, 1);
    let n = pal.recv(rx_ch, &mut buf).unwrap();
    let (h1, b1) = decode_change_batch_frame(&buf[..n]).unwrap();
    assert_eq!(h1.seq, 1);
    assert_eq!(b1.revision, Revision(1));

    // Step 2: post-rename Io on `app.x = 2` -> returns Err(Io), zero frames emitted, visible rev 2.
    pal.post_rename_io_fail_once = true;
    let mut tx2 = store.begin();
    tx2.set("app.x", OwnedStateValue::Uint(2)).unwrap();
    assert_eq!(
        store.commit_and_notify(&mut pal, tx2).unwrap_err(),
        Error::Io
    );
    assert_eq!(store.revision(), Revision(2));
    assert_eq!(pal.recv(rx_ch, &mut buf).unwrap_err(), Error::WouldBlock);

    // Step 3: retry identical tx (`app.x = 2`) to confirm durability of rev 2.
    let mut tx2_retry = store.begin();
    tx2_retry.set("app.x", OwnedStateValue::Uint(2)).unwrap();
    let (r2, rep2) = store.commit_and_notify(&mut pal, tx2_retry).unwrap();
    assert_eq!(r2, Revision(2));
    assert_eq!(rep2, NotifyReport::default());
    assert!(store.durability_confirmed());

    // Step 4: commit_and_notify `app.y = 3` -> rev 3 MUST arrive with seq >= 3 (NEVER seq = 2!).
    let mut tx3 = store.begin();
    tx3.set("app.y", OwnedStateValue::Uint(3)).unwrap();
    let (r3, rep3) = store.commit_and_notify(&mut pal, tx3).unwrap();
    assert_eq!(r3, Revision(3));
    assert_eq!(rep3.delivered, 1);
    let n = pal.recv(rx_ch, &mut buf).unwrap();
    let (h3, b3) = decode_change_batch_frame(&buf[..n]).unwrap();
    assert!(
        h3.seq >= 3,
        "expected seq gap (>=3) after recovered undelivered rev 2, got seq={}",
        h3.seq
    );
    assert_eq!(b3.revision, Revision(3));

    // Test delayed recovery (post-rename Io where reload ALSO fails -> needs_reload = true -> later reload recovers rev 4).
    let slot_b = store.slot_paths().1.to_owned();
    pal.post_rename_io_fail_once = true;
    pal.read_override.insert(slot_b.clone(), Err(Error::Io));
    let mut tx4 = store.begin();
    tx4.set("app.z", OwnedStateValue::Uint(4)).unwrap();
    assert_eq!(
        store.commit_and_notify(&mut pal, tx4).unwrap_err(),
        Error::Io
    );
    assert!(store.needs_reload());
    pal.read_override.remove(&slot_b);
    assert_eq!(store.reconcile_durable(&mut pal).unwrap(), Revision(4));

    let mut tx5 = store.begin();
    tx5.set("app.w", OwnedStateValue::Uint(5)).unwrap();
    let (r5, _) = store.commit_and_notify(&mut pal, tx5).unwrap();
    assert_eq!(r5, Revision(5));
    let n = pal.recv(rx_ch, &mut buf).unwrap();
    let (h5, b5) = decode_change_batch_frame(&buf[..n]).unwrap();
    assert!(
        h5.seq >= h3.seq + 2,
        "expected seq gap after delayed reload recovery: prev={} cur={}",
        h3.seq,
        h5.seq
    );
    assert_eq!(b5.revision, Revision(5));

    // Test rollback via slot corruption + explicit reload(): next commit MUST have seq gap!
    let active_slot = store.slot_paths().0.to_owned(); // rev 5 is in slot A (1:A, 2:B, 3:A, 4:B, 5:A)
    pal.write_atomic(&active_slot, b"corrupt-for-rollback")
        .unwrap();
    assert_eq!(store.reload(&pal).unwrap(), Revision(4));

    let mut tx_after_rb = store.begin();
    tx_after_rb
        .set("app.rb", OwnedStateValue::Bool(true))
        .unwrap();
    let (r_rb, _) = store.commit_and_notify(&mut pal, tx_after_rb).unwrap();
    assert_eq!(r_rb, Revision(5));
    let n = pal.recv(rx_ch, &mut buf).unwrap();
    let (h_rb, _) = decode_change_batch_frame(&buf[..n]).unwrap();
    assert!(
        h_rb.seq >= h5.seq + 2,
        "expected seq gap after rollback reload: prev={} cur={}",
        h5.seq,
        h_rb.seq
    );

    // Unsubscribing frees the ChannelId so re-subscribing succeeds; pruning on BrokenPipe also frees it.
    store.unsubscribe(sub_id).unwrap();
    let sub_id2 = store.subscribe("app.", tx_ch).unwrap();
    assert_ne!(sub_id2, sub_id);
    pal.close_channel(rx_ch).unwrap();
    let mut tx_prune = store.begin();
    tx_prune.set("app.p", OwnedStateValue::Bool(true)).unwrap();
    let (_, rep_prune) = store.commit_and_notify(&mut pal, tx_prune).unwrap();
    assert_eq!(rep_prune.disconnected, 1);
    assert!(store.subscriptions().is_empty());
    // ChannelId is now free again after auto-prune.
    let _sub_id3 = store.subscribe("app.", tx_ch).unwrap();
}

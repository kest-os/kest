//! Real `LinuxPal` integration test covering durable A/B disk persistence and Unix-socket IPC.
//!
//! Uses strictly `kest-pal` (`LinuxPal`) for all file creation, persistence, and cleanup — zero
//! direct `std::fs` calls anywhere in the test suite.

use std::sync::atomic::{AtomicU64, Ordering};

use kest_pal::{Ipc, LinuxPal, Storage};
use kest_proto::{Error, FRAME_HEADER_LEN, MAX_PAYLOAD_LEN, Revision};
use kest_state::{
    NotifyReport, OwnedStateKey, OwnedStateValue, StateChange, StateStore,
    decode_change_batch_frame,
};

static PATH_SEQ: AtomicU64 = AtomicU64::new(1);

#[test]
fn linux_pal_persistence_reload_and_ipc_subscriptions() {
    let seq = PATH_SEQ.fetch_add(1, Ordering::Relaxed);
    let store_path = format!("/kest-state-linux-{}-{seq}", std::process::id());
    let mut pal = LinuxPal::new(std::env::temp_dir());

    let mut store = StateStore::open(&pal, &store_path).unwrap();
    assert_eq!(store.revision(), Revision(0));

    let (all_tx, all_rx) = pal.create_channel().unwrap();
    let (disp_tx, disp_rx) = pal.create_channel().unwrap();
    let _sub_all = store.subscribe("", all_tx).unwrap();
    let _sub_disp = store.subscribe("display.", disp_tx).unwrap();

    // Revision 1 -> slot A
    let mut tx1 = store.begin();
    tx1.set("display.scale", OwnedStateValue::Uint(125))
        .unwrap();
    tx1.set("sys.hostname", OwnedStateValue::Text(String::from("kest")))
        .unwrap();
    let (rev1, rep1) = store.commit_and_notify(&mut pal, tx1).unwrap();
    assert_eq!(rev1, Revision(1));
    assert_eq!(
        rep1,
        NotifyReport {
            delivered: 2,
            would_block: 0,
            disconnected: 0,
            failed: 0,
        }
    );

    // Receive real Unix-socket framed notifications with independent per-subscriber seq=1
    let mut buf = vec![0u8; FRAME_HEADER_LEN + MAX_PAYLOAD_LEN];
    let n_all = pal.recv(all_rx, &mut buf).unwrap();
    let (hdr_all, batch_all) = decode_change_batch_frame(&buf[..n_all]).unwrap();
    assert_eq!(hdr_all.seq, 1);
    assert_eq!(batch_all.revision, Revision(1));
    assert_eq!(batch_all.chunk_index, 0);
    assert_eq!(batch_all.chunk_total, 1);
    assert_eq!(batch_all.changes.len(), 2);

    let n_disp = pal.recv(disp_rx, &mut buf).unwrap();
    let (hdr_disp, batch_disp) = decode_change_batch_frame(&buf[..n_disp]).unwrap();
    assert_eq!(hdr_disp.seq, 1);
    assert_eq!(batch_disp.revision, Revision(1));
    assert_eq!(
        batch_disp.changes,
        vec![StateChange {
            key: OwnedStateKey::new("display.scale").unwrap(),
            value: Some(OwnedStateValue::Uint(125)),
        }]
    );

    // Close `disp_rx`, then commit revision 2 -> slot B.
    pal.close_channel(disp_rx).unwrap();
    let mut tx2 = store.begin();
    tx2.set("display.scale", OwnedStateValue::Uint(200))
        .unwrap();
    tx2.delete("sys.hostname").unwrap();
    let (rev2, rep2) = store.commit_and_notify(&mut pal, tx2).unwrap();
    assert_eq!(rev2, Revision(2));
    assert_eq!(rep2.delivered, 1);
    assert_eq!(rep2.disconnected, 1);
    assert_eq!(store.subscriptions().len(), 1);

    // Both A and B slots now exist on real filesystem.
    let (slot_a, slot_b) = (
        store.slot_paths().0.to_owned(),
        store.slot_paths().1.to_owned(),
    );
    assert!(pal.exists(&slot_a).unwrap());
    assert!(pal.exists(&slot_b).unwrap());

    // Read-only handle opens concurrently alongside active writer.
    let pal2 = LinuxPal::new(std::env::temp_dir());
    let ro = StateStore::open_readonly(&pal2, &store_path).unwrap();
    assert_eq!(ro.revision(), Revision(2));
    assert_eq!(ro.get("display.scale"), Some(&OwnedStateValue::Uint(200)));
    assert_eq!(ro.get("sys.hostname"), None);
    assert_eq!(ro.len(), 1);
    drop(ro);

    // Drop writer to release lease, then reopen fresh writable StateStore on real disk.
    drop(store);
    let reopened = StateStore::open(&pal2, &store_path).unwrap();
    assert_eq!(reopened.revision(), Revision(2));
    assert_eq!(
        reopened.get("display.scale"),
        Some(&OwnedStateValue::Uint(200))
    );
    drop(reopened);

    // Verify all_rx received revision 2 delta over Unix socket with seq=2.
    let n2 = pal.recv(all_rx, &mut buf).unwrap();
    let (hdr2, batch2) = decode_change_batch_frame(&buf[..n2]).unwrap();
    assert_eq!(hdr2.seq, 2);
    assert_eq!(batch2.revision, Revision(2));
    assert_eq!(
        batch2.changes,
        vec![
            StateChange {
                key: OwnedStateKey::new("display.scale").unwrap(),
                value: Some(OwnedStateValue::Uint(200)),
            },
            StateChange {
                key: OwnedStateKey::new("sys.hostname").unwrap(),
                value: None,
            },
        ]
    );
    assert_eq!(pal.recv(all_rx, &mut buf).unwrap_err(), Error::WouldBlock);

    // Clean up both A/B slot files strictly through LinuxPal::remove_file.
    pal.remove_file(&slot_a).unwrap();
    pal.remove_file(&slot_b).unwrap();
    assert!(!pal.exists(&slot_a).unwrap());
    assert!(!pal.exists(&slot_b).unwrap());
}

#[test]
fn linux_pal_overlapping_roots_collide_and_wrong_backend_rejected() {
    let seq = PATH_SEQ.fetch_add(1, Ordering::Relaxed);
    let sub_dir = format!("kest-state-overlap-{}-{seq}", std::process::id());
    let parent_path = format!("/{sub_dir}/state");
    let child_root = std::env::temp_dir().join(&sub_dir);

    let mut pal_parent = LinuxPal::new(std::env::temp_dir());
    let mut store_parent = StateStore::open(&pal_parent, &parent_path).unwrap();

    // Commit rev 1 via pal_parent (creates subdir via LinuxPal with zero std::fs).
    let mut tx1 = store_parent.begin();
    tx1.set("sys.overlap", OwnedStateValue::Uint(42)).unwrap();
    assert_eq!(
        store_parent.commit(&mut pal_parent, tx1).unwrap(),
        Revision(1)
    );
    let slot_a = store_parent.slot_paths().0.to_owned();

    // Overlapping LinuxPal root (`temp_dir/sub_dir` + `/state`) resolves to the SAME canonical
    // backing location and MUST be rejected with AlreadyExists while store_parent is open!
    let mut pal_child = LinuxPal::new(child_root);
    assert_eq!(
        StateStore::open(&pal_child, "/state").err(),
        Some(Error::AlreadyExists)
    );

    // Passing a mismatched LinuxPal backend to reload/commit/reconcile_durable MUST fail InvalidInput.
    let mut bad_tx = store_parent.begin();
    bad_tx
        .set("sys.overlap", OwnedStateValue::Uint(99))
        .unwrap();
    assert_eq!(
        store_parent.commit(&mut pal_child, bad_tx).unwrap_err(),
        Error::InvalidInput
    );
    assert_eq!(
        store_parent.reload(&pal_child).unwrap_err(),
        Error::InvalidInput
    );
    assert_eq!(
        store_parent.reconcile_durable(&mut pal_child).unwrap_err(),
        Error::InvalidInput
    );
    assert!(!store_parent.needs_reload());

    // Dropping store_parent releases the canonical-location lease so pal_child can open `/state`!
    drop(store_parent);
    let reopened = StateStore::open(&pal_child, "/state").unwrap();
    assert_eq!(reopened.revision(), Revision(1));
    assert_eq!(
        reopened.get("sys.overlap"),
        Some(&OwnedStateValue::Uint(42))
    );
    assert!(!reopened.durability_confirmed());
    drop(reopened);

    // Clean up slot file via LinuxPal::remove_file.
    pal_parent.remove_file(&slot_a).unwrap();
    assert!(!pal_parent.exists(&slot_a).unwrap());
}

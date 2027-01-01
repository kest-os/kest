#![forbid(unsafe_code)]

use kest_apps::{
    AppBundleFile, AppInstallSpec, AppKind, AppManager, AppPermissions, DEFAULT_APP_UID_BASE,
    build_app_profile, decode_manifest, encode_manifest,
};
use kest_cap::CapBroker;
use kest_pal::{SimPal, Storage};
use kest_proto::{CapabilityKind, Error};
use kest_state::{OwnedStateValue, StateStore};
use kest_store::DataStore;

fn firefox_spec() -> AppInstallSpec {
    AppInstallSpec {
        id: String::from("firefox"),
        version: String::from("135.0"),
        display_name: String::from("Firefox"),
        entrypoint: String::from("bin/firefox"),
        kind: AppKind::Desktop,
        permissions: AppPermissions::desktop_browser(),
        uid: DEFAULT_APP_UID_BASE + 1,
        gid: DEFAULT_APP_UID_BASE + 1,
    }
}

#[test]
fn install_dedup_persist_across_reboot_and_verify() {
    let mut pal = SimPal::new(42);
    let ds = DataStore::open_default(&pal).unwrap();
    let mut mgr = AppManager::open(&pal, ds).unwrap();

    let shared_runtime = b"ELF-shared-mesa-runtime-layer-v1".to_vec();
    let ff_files = [
        AppBundleFile {
            rel_path: String::from("bin/firefox"),
            bytes: b"\x7fELF-firefox-binary".to_vec(),
            executable: true,
        },
        AppBundleFile {
            rel_path: String::from("lib/libmesa.so"),
            bytes: shared_runtime.clone(),
            executable: false,
        },
    ];
    let ff = mgr.install(&mut pal, firefox_spec(), &ff_files).unwrap();
    assert_eq!(ff.profile_dir, "/data/home/.apps/firefox");

    // Second app sharing identical runtime layer deduplicates to the exact same SHA-256 blob.
    let editor_spec = AppInstallSpec {
        id: String::from("neovim"),
        version: String::from("0.11.0"),
        display_name: String::from("Neovim"),
        entrypoint: String::from("bin/nvim"),
        kind: AppKind::Desktop,
        permissions: AppPermissions {
            wayland: true,
            ..AppPermissions::default()
        },
        uid: DEFAULT_APP_UID_BASE + 2,
        gid: DEFAULT_APP_UID_BASE + 2,
    };
    let ed_files = [
        AppBundleFile {
            rel_path: String::from("bin/nvim"),
            bytes: b"\x7fELF-nvim-binary".to_vec(),
            executable: true,
        },
        AppBundleFile {
            rel_path: String::from("lib/libmesa.so"),
            bytes: shared_runtime,
            executable: false,
        },
    ];
    let ed = mgr.install(&mut pal, editor_spec, &ed_files).unwrap();
    assert_eq!(ff.manifest.layers[1].sha256, ed.manifest.layers[1].sha256);

    // Manifest binary codec round-trip + corruption check.
    let encoded = encode_manifest(&ff.manifest).unwrap();
    assert_eq!(decode_manifest(&encoded).unwrap(), ff.manifest);
    let mut corrupt = encoded.clone();
    corrupt[10] ^= 0xff;
    assert_eq!(decode_manifest(&corrupt), Err(Error::CorruptFrame));

    // Simulate power cut / A/B reboot: reopen AppManager from durable /data.
    pal.power_cut();
    let ds2 = DataStore::open_default(&pal).unwrap();
    let mgr2 = AppManager::open(&pal, ds2).unwrap();
    assert_eq!(mgr2.list().len(), 2);
    mgr2.verify_app(&pal, "firefox").unwrap();
    mgr2.verify_app(&pal, "neovim").unwrap();

    // Publish live telemetry to kest-state.
    let mut store = StateStore::open(&pal, "/data/state/system.kst").unwrap();
    mgr2.publish_state(&mut pal, &mut store).unwrap();
    assert_eq!(store.get("apps.count"), Some(&OwnedStateValue::Int(2)));
    assert_eq!(
        store.get("apps.installed.firefox.version"),
        Some(&OwnedStateValue::text("135.0").unwrap())
    );
}

#[test]
fn desktop_app_sandbox_blocks_ssh_and_root_and_launches_cleanly() {
    let mut pal = SimPal::new(77);
    let ds = DataStore::open_default(&pal).unwrap();
    let mut mgr = AppManager::open(&pal, ds).unwrap();
    let mut broker = CapBroker::new();

    let ff_files = [AppBundleFile {
        rel_path: String::from("bin/firefox"),
        bytes: b"\x7fELF-firefox-binary".to_vec(),
        executable: true,
    }];
    let installed = mgr.install(&mut pal, firefox_spec(), &ff_files).unwrap();

    // Verify least-privilege sandbox policy: allows own profile + network + display/audio,
    // strictly denies ~/.ssh and root.
    let profile = build_app_profile(&installed.manifest, "/data").unwrap();
    assert!(profile.default_grants.allows(
        CapabilityKind::WritePath,
        "/data/home/.apps/firefox/cookies.sqlite"
    ));
    assert!(
        profile
            .default_grants
            .allows(CapabilityKind::NetClient, "*")
    );
    assert!(
        profile
            .default_grants
            .allows(CapabilityKind::Audio, "default")
    );
    assert!(
        !profile
            .default_grants
            .allows(CapabilityKind::ReadPath, "/data/home/.ssh/id_ed25519")
    );
    assert!(
        !profile
            .default_grants
            .allows(CapabilityKind::ReadPath, "/etc/shadow")
    );
    assert!(
        !profile
            .default_grants
            .allows(CapabilityKind::WritePath, "/")
    );

    // Launch sandboxed through CapBroker + SimPal.
    let launched = mgr
        .launch(&mut pal, &mut broker, "firefox", &["--headless"])
        .unwrap();
    assert_eq!(launched.app_id, "firefox");
    assert!(broker.is_lease_active(launched.lease_id).unwrap());
}

#[test]
fn bitrot_in_data_store_blocks_verify_and_launch() {
    let mut pal = SimPal::new(99);
    let ds = DataStore::open_default(&pal).unwrap();
    let mut mgr = AppManager::open(&pal, ds).unwrap();
    let mut broker = CapBroker::new();

    let ff_files = [AppBundleFile {
        rel_path: String::from("bin/firefox"),
        bytes: b"\x7fELF-firefox-binary".to_vec(),
        executable: true,
    }];
    let installed = mgr.install(&mut pal, firefox_spec(), &ff_files).unwrap();

    // Inject bitrot directly into the stored blob.
    pal.write_atomic(&installed.entry_blob_path, b"\x7fELF-TAMPERED-BINARY")
        .unwrap();

    assert_eq!(mgr.verify_app(&pal, "firefox"), Err(Error::CorruptFrame));
    assert_eq!(
        mgr.launch(&mut pal, &mut broker, "firefox", &[]),
        Err(Error::CorruptFrame)
    );
}

#[test]
fn kest_dev_workspace_launches_with_project_tree_access() {
    let mut pal = SimPal::new(101);
    let ds = DataStore::open_default(&pal).unwrap();
    let mut mgr = AppManager::open(&pal, ds).unwrap();
    let mut broker = CapBroker::new();

    let launched = mgr
        .launch_dev_workspace(
            &mut pal,
            &mut broker,
            "kest-repo",
            "/data/home/projects/kest",
            b"\x7fELF-dev-shell",
            &["-l"],
        )
        .unwrap();
    assert_eq!(launched.app_id, "kest-repo");

    let app = mgr.get("kest-repo").unwrap();
    let profile = build_app_profile(&app.manifest, "/data").unwrap();
    assert!(profile.default_grants.allows(
        CapabilityKind::WritePath,
        "/data/home/projects/kest/Cargo.toml"
    ));
    assert!(
        !profile
            .default_grants
            .allows(CapabilityKind::WritePath, "/system/bin/kest-init")
    );

    // Uninstall removes app from index cleanly.
    mgr.uninstall(&mut pal, "kest-repo").unwrap();
    assert!(mgr.get("kest-repo").is_none());
}

#[test]
fn gc_dry_run_and_sweep_preserves_live_and_rollback_roots() {
    use std::collections::BTreeSet;

    let mut pal = SimPal::new(184);
    let ds = DataStore::open_default(&pal).unwrap();
    let mut mgr = AppManager::open(&pal, ds).unwrap();

    let shared_lib = b"\x7fELF-shared-lib-v1".to_vec();
    let live_bin = b"\x7fELF-live-app-bin".to_vec();
    let rollback_bin = b"\x7fELF-rollback-gen-bin".to_vec();
    let garbage_a = b"unreferenced-orphan-blob-alpha-12345".to_vec();
    let garbage_b = b"unreferenced-orphan-blob-beta-6789012345".to_vec();

    // Active app (references live_bin + shared_lib)
    let _ = mgr
        .install(
            &mut pal,
            firefox_spec(),
            &[
                AppBundleFile {
                    rel_path: String::from("bin/firefox"),
                    bytes: live_bin.clone(),
                    executable: true,
                },
                AppBundleFile {
                    rel_path: String::from("lib/libshared.so.1"),
                    bytes: shared_lib.clone(),
                    executable: false,
                },
            ],
        )
        .unwrap();

    // Retained rollback generation blob + two unreferenced orphan blobs
    let rollback_digest = mgr.data_store().put_blob(&mut pal, &rollback_bin).unwrap();
    let garbage_a_digest = mgr.data_store().put_blob(&mut pal, &garbage_a).unwrap();
    let garbage_b_digest = mgr.data_store().put_blob(&mut pal, &garbage_b).unwrap();
    // Non-hex file in store/sha256 must be ignored by GC
    pal.write_atomic("/data/store/sha256/README.keep", b"ignore-me")
        .unwrap();

    let mut rollback_roots = BTreeSet::new();
    rollback_roots.insert(rollback_digest);

    let expected_bytes = (garbage_a.len() + garbage_b.len()) as u64;

    // --dry-run reports exact reclaimable counts without mutating storage
    let dry = mgr
        .collect_garbage(&mut pal, &rollback_roots, true)
        .unwrap();
    assert!(dry.dry_run);
    assert_eq!(dry.total_blobs, 5);
    assert_eq!(dry.kept_blobs, 3);
    assert_eq!(dry.reclaimed_blobs, 2);
    assert_eq!(dry.reclaimed_bytes, expected_bytes);
    assert_eq!(
        mgr.data_store()
            .get_blob_verified(&pal, garbage_a_digest)
            .unwrap(),
        garbage_a
    );

    // Live sweep reclaims ONLY unreferenced blobs
    let live = mgr
        .collect_garbage(&mut pal, &rollback_roots, false)
        .unwrap();
    assert!(!live.dry_run);
    assert_eq!(live.kept_blobs, 3);
    assert_eq!(live.reclaimed_blobs, 2);
    assert_eq!(live.reclaimed_bytes, expected_bytes);

    // Active app + rollback blob + non-hex file intact; garbage gone
    mgr.verify_app(&pal, "firefox").unwrap();
    assert_eq!(
        mgr.data_store()
            .get_blob_verified(&pal, rollback_digest)
            .unwrap(),
        rollback_bin
    );
    assert_eq!(
        mgr.data_store().get_blob_verified(&pal, garbage_a_digest),
        Err(Error::NotFound)
    );
    assert_eq!(
        mgr.data_store().get_blob_verified(&pal, garbage_b_digest),
        Err(Error::NotFound)
    );
    assert_eq!(
        pal.read_file("/data/store/sha256/README.keep").unwrap(),
        b"ignore-me"
    );

    // Repeat GC is an idempotent no-op
    let repeat = mgr
        .collect_garbage(&mut pal, &rollback_roots, false)
        .unwrap();
    assert_eq!(repeat.reclaimed_blobs, 0);
    assert_eq!(repeat.reclaimed_bytes, 0);
    assert_eq!(repeat.kept_blobs, 3);
}

#[test]
fn gc_power_cut_mid_sweep_never_corrupts_live_or_rollback_generations() {
    use kest_pal::FaultConfig;
    use std::collections::BTreeSet;

    let seed: u64 = std::env::var("KEST_SIM_SEED")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(84);
    let mut pal = SimPal::new(seed ^ 0x8484);
    let ds = DataStore::open_default(&pal).unwrap();
    let mut mgr = AppManager::open(&pal, ds).unwrap();

    // Install two live apps sharing one layer + retain a rollback generation blob.
    let shared_layer = b"\x7fELF-shared-runtime-layer".to_vec();
    let app1_bin = b"\x7fELF-firefox-active".to_vec();
    let app2_bin = b"\x7fELF-editor-active".to_vec();
    let rollback_bin = b"\x7fELF-firefox-prev-rollback".to_vec();

    let _ = mgr
        .install(
            &mut pal,
            firefox_spec(),
            &[
                AppBundleFile {
                    rel_path: String::from("bin/firefox"),
                    bytes: app1_bin.clone(),
                    executable: true,
                },
                AppBundleFile {
                    rel_path: String::from("lib/libshared.so"),
                    bytes: shared_layer.clone(),
                    executable: false,
                },
            ],
        )
        .unwrap();

    let mut editor_spec = firefox_spec();
    editor_spec.id = String::from("editor");
    editor_spec.display_name = String::from("Editor");
    editor_spec.entrypoint = String::from("bin/editor");
    editor_spec.uid = DEFAULT_APP_UID_BASE + 2;
    editor_spec.gid = DEFAULT_APP_UID_BASE + 2;
    let _ = mgr
        .install(
            &mut pal,
            editor_spec,
            &[
                AppBundleFile {
                    rel_path: String::from("bin/editor"),
                    bytes: app2_bin.clone(),
                    executable: true,
                },
                AppBundleFile {
                    rel_path: String::from("lib/libshared.so"),
                    bytes: shared_layer.clone(),
                    executable: false,
                },
            ],
        )
        .unwrap();

    let rollback_digest = mgr.data_store().put_blob(&mut pal, &rollback_bin).unwrap();
    let mut rollback_roots = BTreeSet::new();
    rollback_roots.insert(rollback_digest);

    let mut power_cuts = 0usize;
    let mut sweeps_completed = 0usize;
    let rounds = 80usize;

    for round in 0..rounds {
        // Seed fresh unreferenced garbage blobs cleanly before turning on mid-sweep faults.
        pal.set_fault_config(FaultConfig::default());
        for j in 0..6u32 {
            let garbage = format!("orphan-round-{round}-idx-{j}-payload").into_bytes();
            let _ = mgr.data_store().put_blob(&mut pal, &garbage).unwrap();
        }

        // Inject aggressive power cuts & fsync errors during the sweep!
        pal.set_fault_config(FaultConfig {
            power_cut_before_sync_bps: 3_500,
            fsync_error_bps: 1_000,
            ..FaultConfig::default()
        });

        let boot_before = pal.boot_generation();
        match mgr.collect_garbage(&mut pal, &rollback_roots, false) {
            Ok(_) => sweeps_completed += 1,
            Err(Error::PowerCut | Error::Io) => {
                if pal.boot_generation() > boot_before {
                    power_cuts += 1;
                }
            }
            Err(other) => panic!("unexpected GC error under fault injection: {other:?}"),
        }

        // Disable faults, reopen fresh DataStore + AppManager from persisted storage, and
        // prove EVERY live app and rollback generation blob survived bit-for-bit intact!
        pal.set_fault_config(FaultConfig::default());
        let reopened_ds = DataStore::open_default(&pal).unwrap();
        mgr = AppManager::open(&pal, reopened_ds).unwrap();
        mgr.verify_app(&pal, "firefox").unwrap();
        mgr.verify_app(&pal, "editor").unwrap();
        assert_eq!(
            mgr.data_store()
                .get_blob_verified(&pal, rollback_digest)
                .unwrap(),
            rollback_bin
        );
    }

    assert!(
        power_cuts >= 10,
        "expected >=10 mid-sweep power cuts, observed {power_cuts}"
    );
    assert!(
        sweeps_completed > 0 || power_cuts > 0,
        "expected active GC fault exercise"
    );

    // Final fault-free GC converges cleanly to exact 4 kept blobs (app1, app2, shared, rollback).
    pal.set_fault_config(FaultConfig::default());
    let final_rep = mgr
        .collect_garbage(&mut pal, &rollback_roots, false)
        .unwrap();
    assert_eq!(final_rep.kept_blobs, 4);
    assert_eq!(mgr.data_store().list_blobs(&pal).unwrap().len(), 4);
    mgr.verify_app(&pal, "firefox").unwrap();
    mgr.verify_app(&pal, "editor").unwrap();
    assert_eq!(
        mgr.data_store()
            .get_blob_verified(&pal, rollback_digest)
            .unwrap(),
        rollback_bin
    );
}

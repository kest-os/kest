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

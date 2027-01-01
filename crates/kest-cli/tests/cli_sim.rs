#![forbid(unsafe_code)]

use kest_apps::{
    AppBundleFile, AppInstallSpec, AppKind, AppManager, AppPermissions, DEFAULT_APP_UID_BASE,
};
use kest_cap::CapBroker;
use kest_cli::{CliContext, run_argv};
use kest_pal::SimPal;
use kest_state::StateStore;
use kest_store::{AbStore, DataStore, Slot, sha256};

#[test]
fn cli_settings_audio_net_and_diag_roundtrip() {
    let mut pal = SimPal::new(42);
    let mut store = StateStore::open(&pal, "/data/state/system.kst").unwrap();
    let ds = DataStore::open_default(&pal).unwrap();
    let mut apps = AppManager::open(&pal, ds).unwrap();
    let mut broker = CapBroker::new();
    let mut ab = AbStore::open(&pal, "/data/state/ab.meta", "/data/state/system").unwrap();
    let digest = sha256(b"kest-erofs-v1");
    ab.init_healthy(&mut pal, Slot::A, 1, 13, digest, digest)
        .unwrap();

    let mut ctx = CliContext {
        pal: &mut pal,
        store: &mut store,
        apps: &mut apps,
        broker: &mut broker,
        ab: Some(&ab),
    };

    // Settings set/get/list/delete
    let r = run_argv(&mut ctx, &["set", "ui.theme", "light"]);
    assert_eq!(r.exit_code, 0);
    let r = run_argv(&mut ctx, &["get", "ui.theme"]);
    assert_eq!(r.exit_code, 0);
    assert_eq!(r.stdout.trim(), "light");

    let r = run_argv(&mut ctx, &["set", "net.status", "online"]);
    assert_eq!(r.exit_code, 0);
    let r = run_argv(&mut ctx, &["net"]);
    assert_eq!(r.exit_code, 0);
    assert!(r.stdout.contains("status=online"));

    // Audio controls
    let r = run_argv(&mut ctx, &["audio", "volume", "60"]);
    assert_eq!(r.exit_code, 0);
    let r = run_argv(&mut ctx, &["audio", "mute", "on"]);
    assert_eq!(r.exit_code, 0);
    let r = run_argv(&mut ctx, &["audio"]);
    assert_eq!(r.exit_code, 0);
    assert!(r.stdout.contains("volume=60%"));
    assert!(r.stdout.contains("muted=true"));

    // Update status & diagnostics
    let r = run_argv(&mut ctx, &["update", "status"]);
    assert_eq!(r.exit_code, 0);
    assert!(r.stdout.contains("active_healthy=A"));

    let r = run_argv(&mut ctx, &["diag"]);
    assert_eq!(r.exit_code, 0);
    assert!(r.stdout.contains("net_status=online"));
    assert!(r.stdout.contains("sched_ext=disabled"));
    assert!(r.stdout.contains("mem_used=23 / 512 MB"));

    // Scheduler policy commands (`kest sched`, `kest sched eevdf`, `kest sched scx`)
    let r = run_argv(&mut ctx, &["sched"]);
    assert_eq!(r.exit_code, 0);
    assert!(r.stdout.contains("policy=scx"));
    assert!(r.stdout.contains("sched_ext=disabled"));

    let r = run_argv(&mut ctx, &["sched", "eevdf"]);
    assert_eq!(r.exit_code, 0);
    assert!(r.stdout.contains("sched.mode = eevdf"));
    let r = run_argv(&mut ctx, &["sched", "status"]);
    assert_eq!(r.exit_code, 0);
    assert!(r.stdout.contains("policy=eevdf"));

    let r = run_argv(&mut ctx, &["sched", "scx"]);
    assert_eq!(r.exit_code, 0);
    assert!(r.stdout.contains("sched.mode = scx"));
    assert_eq!(run_argv(&mut ctx, &["sched", "invalid"]).exit_code, 2);

    // Usage error returns exit code 2
    let bad = run_argv(&mut ctx, &["audio", "volume", "999"]);
    assert_eq!(bad.exit_code, 2);
    assert!(bad.stderr.contains("Usage: kest"));
}

#[test]
fn cli_app_and_dev_workspace_commands() {
    let mut pal = SimPal::new(77);
    let mut store = StateStore::open(&pal, "/data/state/system.kst").unwrap();
    let ds = DataStore::open_default(&pal).unwrap();
    let mut apps = AppManager::open(&pal, ds).unwrap();
    let mut broker = CapBroker::new();

    let spec = AppInstallSpec {
        id: String::from("firefox"),
        version: String::from("135.0"),
        display_name: String::from("Firefox"),
        entrypoint: String::from("bin/firefox"),
        kind: AppKind::Desktop,
        permissions: AppPermissions::desktop_browser(),
        uid: DEFAULT_APP_UID_BASE + 1,
        gid: DEFAULT_APP_UID_BASE + 1,
    };
    apps.install(
        &mut pal,
        spec,
        &[AppBundleFile {
            rel_path: String::from("bin/firefox"),
            bytes: b"\x7fELF-firefox".to_vec(),
            executable: true,
        }],
    )
    .unwrap();

    let mut ctx = CliContext {
        pal: &mut pal,
        store: &mut store,
        apps: &mut apps,
        broker: &mut broker,
        ab: None,
    };

    let list = run_argv(&mut ctx, &["app", "list"]);
    assert_eq!(list.exit_code, 0);
    assert!(list.stdout.contains("firefox\t135.0\tFirefox"));

    let verify = run_argv(&mut ctx, &["app", "verify", "firefox"]);
    assert_eq!(verify.exit_code, 0);
    assert!(verify.stdout.contains("verified firefox: OK"));

    let launch = run_argv(&mut ctx, &["app", "run", "firefox", "--headless"]);
    assert_eq!(launch.exit_code, 0);
    assert!(launch.stdout.contains("launched firefox pid="));

    let dev = run_argv(&mut ctx, &["dev", "kest-ws", "/data/home/projects/kest"]);
    assert_eq!(dev.exit_code, 0);
    assert!(dev.stdout.contains("dev workspace kest-ws pid="));

    let rm = run_argv(&mut ctx, &["app", "remove", "firefox"]);
    assert_eq!(rm.exit_code, 0);
    let missing = run_argv(&mut ctx, &["app", "verify", "firefox"]);
    assert_eq!(missing.exit_code, 1);
}

#[test]
fn data_driven_catalog_generations_rollback_and_corruption_detection() {
    use kest_cli::profile::{
        Catalog, ProfileStore, compare_versions, current_generation, generation_parent,
        generation_profile, list_history, lock_root, parse_profile_text,
    };
    use kest_store::sha256_digest;
    use std::cmp::Ordering;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    assert_eq!(compare_versions("9.2", "9.3"), Ordering::Less);
    assert_eq!(compare_versions("9.10", "9.3"), Ordering::Greater);
    assert_eq!(compare_versions("1.8.1", "1.8.1"), Ordering::Equal);

    let tmp = std::env::temp_dir().join(format!("kest-cli-prof-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    let cat_dir = tmp.join("catalog");
    let user_root = tmp.join("user");
    let launcher = tmp.join("kest-launcher");
    fs::create_dir_all(&cat_dir).unwrap();
    fs::write(&launcher, b"#!/bin/sh\n").unwrap();

    let b92 = b"#!/bin/sh\necho nano-9.2\n";
    let b93 = b"#!/bin/sh\necho nano-9.3\n";
    let blib = b"fake-shared-lib-bytes";
    let bjq = b"#!/bin/sh\necho jq-1.8\n";
    let h92 = sha256_digest(b92).to_hex();
    let h93 = sha256_digest(b93).to_hex();
    let hlib = sha256_digest(blib).to_hex();
    let hjq = sha256_digest(bjq).to_hex();
    fs::write(cat_dir.join(&h92), b92).unwrap();
    fs::write(cat_dir.join(&h93), b93).unwrap();
    fs::write(cat_dir.join(&hlib), blib).unwrap();
    fs::write(cat_dir.join(&hjq), bjq).unwrap();

    let manifest = format!(
        "# release\tbin\trel_path\tsha256\texec\n\
         nano@9.2\tnano\tnano\t{h92}\t1\n\
         nano@9.2\tnano\tlibfake.so.1\t{hlib}\t0\n\
         nano@9.3\tnano\tnano\t{h93}\t1\n\
         nano@9.3\tnano\tlibfake.so.1\t{hlib}\t0\n\
         jq@1.8\tjq\tjq\t{hjq}\t1\n"
    );
    fs::write(cat_dir.join("manifest.tsv"), manifest).unwrap();

    let catalog = Catalog::load(&cat_dir).unwrap();
    assert_eq!(catalog.latest_for("nano").unwrap().release, "nano@9.3");
    assert_eq!(
        parse_profile_text(&catalog, "nano@9.2\njq@1.8\n").unwrap(),
        vec![String::from("jq@1.8"), String::from("nano@9.2")]
    );
    assert!(parse_profile_text(&catalog, "nano@9.2\nnano@9.3\n").is_err());

    let _guard = lock_root(&user_root).unwrap();
    let mut store = ProfileStore::open(user_root.clone(), launcher).unwrap();
    assert_eq!(current_generation(&user_root).unwrap(), 0);

    // Gen 1: install nano@9.2
    let g1 = store
        .activate(&catalog, 0, &[String::from("nano@9.2")], false)
        .unwrap();
    assert_eq!(g1, 1);
    assert_eq!(current_generation(&user_root).unwrap(), 1);
    assert_eq!(
        generation_profile(&user_root, &catalog, g1).unwrap(),
        vec![String::from("nano@9.2")]
    );

    // Gen 2: upgrade nano@9.3 + add jq@1.8 (multi-package profile!)
    let g2 = store
        .activate(
            &catalog,
            g1,
            &[String::from("jq@1.8"), String::from("nano@9.3")],
            false,
        )
        .unwrap();
    assert_eq!(g2, 2);
    assert_eq!(generation_parent(&user_root, g2).unwrap(), 1);
    store
        .verify_generation(
            &catalog,
            g2,
            &[String::from("jq@1.8"), String::from("nano@9.3")],
        )
        .unwrap();

    // Tamper with execute bit -> verify MUST catch it!
    let nano_bin = user_root.join("g/2/files/nano/nano");
    fs::set_permissions(&nano_bin, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(
        store
            .verify_generation(
                &catalog,
                g2,
                &[String::from("jq@1.8"), String::from("nano@9.3")]
            )
            .is_err()
    );

    // Roll back to Gen 1 (still intact and verified!)
    let prev = generation_parent(&user_root, g2).unwrap();
    let prev_prof = generation_profile(&user_root, &catalog, prev).unwrap();
    store.verify_generation(&catalog, prev, &prev_prof).unwrap();
    store.switch_generation(prev).unwrap();
    assert_eq!(current_generation(&user_root).unwrap(), 1);

    let hist = list_history(&user_root, &catalog, 1).unwrap();
    assert_eq!(hist.len(), 2);
    assert_eq!(hist[0], (1, String::from("nano@9.2")));
    assert_eq!(hist[1], (0, String::from("empty")));

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn user_settings_use_transactional_kest_state() {
    use kest_cli::session::{delete_setting, get_setting, list_settings, set_setting};
    use std::fs;

    let tmp = std::env::temp_dir().join(format!("kest-cli-state-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);

    // Default editor when unset is nano.
    assert_eq!(get_setting(&tmp, "editor").unwrap(), "nano");
    // Invalid editor rejected.
    assert!(set_setting(&tmp, "editor", "emacs").is_err());
    // Transactional commit + readback.
    assert_eq!(set_setting(&tmp, "editor", "ed").unwrap(), "ed");
    assert_eq!(get_setting(&tmp, "editor").unwrap(), "ed");
    assert_eq!(set_setting(&tmp, "theme.mode", "dark").unwrap(), "dark");
    let listed = list_settings(&tmp, None).unwrap();
    assert!(listed.iter().any(|(k, v)| k == "editor" && v == "ed"));
    assert!(listed.iter().any(|(k, v)| k == "theme.mode" && v == "dark"));
    delete_setting(&tmp, "editor").unwrap();
    assert_eq!(get_setting(&tmp, "editor").unwrap(), "nano");

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn catalog_rejects_path_traversal_in_pkg_and_bin_names() {
    use kest_cli::profile::Catalog;
    use std::path::PathBuf;

    let h = "a".repeat(64);
    for bad in [
        format!("nano@9.3\t/tmp/pwn\tnano\t{h}\t1\n"),
        format!("nano@9.3\t../pwn\tnano\t{h}\t1\n"),
        format!("../evil@1.0\tevil\tevil\t{h}\t1\n"),
        format!("evil@1.0\tevil\t../evil\t{h}\t1\n"),
    ] {
        assert!(
            Catalog::parse(PathBuf::from("/cat"), &bad).is_err(),
            "should reject: {bad}"
        );
    }
}

#[test]
fn repo_cmd_url_validation_search_args_and_bounded_gzip() {
    use kest_cli::repo_cmd::{decompress_gzip_bounded, is_repo_url_allowed, parse_search_args};
    use kest_proto::Error;
    use std::io::Write;
    use std::process::{Command, Stdio};

    assert!(is_repo_url_allowed(
        "https://geo.mirror.pkgbuild.com/core/os/x86_64/core.db",
        false
    ));
    assert!(!is_repo_url_allowed(
        "http://geo.mirror.pkgbuild.com/core.db",
        false
    ));
    assert!(!is_repo_url_allowed("http://127.0.0.1:8080/core.db", false));
    assert!(is_repo_url_allowed("http://127.0.0.1:8080/core.db", true));
    assert!(is_repo_url_allowed("http://localhost:9000/extra.db", true));
    // Reject authority spoofing & control chars
    assert!(!is_repo_url_allowed(
        "http://localhost:@evil.com/core.db",
        true
    ));
    assert!(!is_repo_url_allowed(
        "http://127.0.0.1:80@evil.com/core.db",
        true
    ));
    assert!(!is_repo_url_allowed("https://user@evil.com/core.db", false));
    assert!(!is_repo_url_allowed("https://example.com/core.db\n", false));

    assert_eq!(
        parse_search_args(&["jq"]).unwrap(),
        (String::from("jq"), false, false)
    );
    assert_eq!(
        parse_search_args(&["--offline", "json", "processor"]).unwrap(),
        (String::from("json processor"), true, false)
    );
    assert_eq!(
        parse_search_args(&["--sync", "ripgrep"]).unwrap(),
        (String::from("ripgrep"), false, true)
    );
    assert!(parse_search_args(&["--offline"]).is_err());
    assert!(parse_search_args(&["--offline", "--sync", "jq"]).is_err());
    assert!(parse_search_args(&["--bogus", "jq"]).is_err());

    // Stream >128 KiB through gzip (exceeding 64 KiB Linux pipe buffer) without deadlock,
    // and verify hard cap kills oversized/bomb streams cleanly.
    if std::path::Path::new("/usr/bin/gzip").is_file() {
        let payload: Vec<u8> = (0..196_608u32)
            .map(|i| ((i.wrapping_mul(31)) & 0xFF) as u8)
            .collect();
        let mut gz = Command::new("/usr/bin/gzip")
            .arg("-c")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        gz.stdin.take().unwrap().write_all(&payload).unwrap();
        let compressed = gz.wait_with_output().unwrap().stdout;
        assert_eq!(
            decompress_gzip_bounded(&compressed, 262_144).unwrap(),
            payload
        );
        assert_eq!(
            decompress_gzip_bounded(&compressed, 65_536),
            Err(Error::CorruptFrame)
        );
    }
    if std::path::Path::new("/usr/bin/zstd").is_file() {
        let payload: Vec<u8> = (0..196_608u32)
            .map(|i| ((i.wrapping_mul(17)) & 0xFF) as u8)
            .collect();
        let mut zs = Command::new("/usr/bin/zstd")
            .args(["-q", "-c"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        zs.stdin.take().unwrap().write_all(&payload).unwrap();
        let compressed = zs.wait_with_output().unwrap().stdout;
        assert_eq!(
            kest_cli::repo_cmd::decompress_archive_bounded(&compressed, 262_144).unwrap(),
            payload
        );
        assert_eq!(
            kest_cli::repo_cmd::decompress_archive_bounded(&compressed, 65_536),
            Err(Error::CorruptFrame)
        );
    }
}

#[test]
fn combined_catalog_activates_verifies_and_rolls_back_imported_online_package() {
    use kest_cli::profile::{
        Catalog, ProfileStore, current_generation, generation_parent, generation_profile,
        list_history,
    };
    use kest_store::sha256_digest;
    use std::fs;

    let tmp = std::env::temp_dir().join(format!("kest-online-gen-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    let sys_cat = tmp.join("sys-catalog");
    let user_root = tmp.join("user-root");
    fs::create_dir_all(&sys_cat).unwrap();
    fs::create_dir_all(user_root.join("store/sha256")).unwrap();
    fs::create_dir_all(user_root.join("imported")).unwrap();

    let tool_bytes = b"#!/bin/sh\necho online-ok\n";
    let hex = sha256_digest(tool_bytes).to_hex();
    fs::write(user_root.join("store/sha256").join(&hex), tool_bytes).unwrap();
    fs::write(
        user_root.join("imported/manifest.tsv"),
        format!("# release\tbin\trel_path\tsha256\texec\nrg@14.1.1-1\trg\trg\t{hex}\t1\n"),
    )
    .unwrap();

    let cat = Catalog::load_combined(&sys_cat, &user_root).unwrap();
    assert!(cat.get("rg@14.1.1-1").is_some());

    let launcher = tmp.join("kest-launcher");
    fs::write(&launcher, b"launcher").unwrap();
    let mut store = ProfileStore::open(user_root.clone(), launcher).unwrap();

    let g1 = store
        .activate(&cat, 0, &[String::from("rg@14.1.1-1")], true)
        .unwrap();
    assert_eq!(g1, 1);
    assert_eq!(current_generation(&user_root).unwrap(), 1);
    assert_eq!(
        generation_profile(&user_root, &cat, 1).unwrap(),
        vec![String::from("rg@14.1.1-1")]
    );
    store
        .verify_generation(&cat, 1, &[String::from("rg@14.1.1-1")])
        .unwrap();

    let parent = generation_parent(&user_root, 1).unwrap();
    assert_eq!(parent, 0);
    store.switch_generation(parent).unwrap();
    assert_eq!(current_generation(&user_root).unwrap(), 0);
    assert_eq!(list_history(&user_root, &cat, 1).unwrap().len(), 2);

    // Multi-binary package exposes and verifies every executable binary
    let ssh_bytes = b"#!/bin/sh\necho ssh\n";
    let scp_bytes = b"#!/bin/sh\necho scp\n";
    let h_ssh = sha256_digest(ssh_bytes).to_hex();
    let h_scp = sha256_digest(scp_bytes).to_hex();
    fs::write(user_root.join("store/sha256").join(&h_ssh), ssh_bytes).unwrap();
    fs::write(user_root.join("store/sha256").join(&h_scp), scp_bytes).unwrap();
    fs::write(
        user_root.join("imported/manifest.tsv"),
        format!(
            "# release\tbin\trel_path\tsha256\texec\n\
             rg@14.1.1-1\trg\trg\t{hex}\t1\n\
             openssh@9.9p1-1\tscp\tscp\t{h_scp}\t1\n\
             openssh@9.9p1-1\tscp\tssh\t{h_ssh}\t1\n"
        ),
    )
    .unwrap();
    let cat2 = Catalog::load_combined(&sys_cat, &user_root).unwrap();
    let g2 = store
        .activate(&cat2, 0, &[String::from("openssh@9.9p1-1")], true)
        .unwrap();
    assert!(user_root.join(format!("g/{g2}/bin/ssh")).is_symlink());
    assert!(user_root.join(format!("g/{g2}/bin/scp")).is_symlink());
    store
        .verify_generation(&cat2, g2, &[String::from("openssh@9.9p1-1")])
        .unwrap();

    // Immutable system catalog precedence: imported/manifest.tsv cannot shadow system release
    let sys_bytes = b"#!/bin/sh\necho immutable-sys\n";
    let h_sys = sha256_digest(sys_bytes).to_hex();
    fs::write(sys_cat.join(&h_sys), sys_bytes).unwrap();
    fs::write(
        sys_cat.join("manifest.tsv"),
        format!("# release\tbin\trel_path\tsha256\texec\nnano@9.3\tnano\tnano\t{h_sys}\t1\n"),
    )
    .unwrap();
    fs::write(
        user_root.join("imported/manifest.tsv"),
        format!("# release\tbin\trel_path\tsha256\texec\nnano@9.3\tnano\tnano\t{hex}\t1\n"),
    )
    .unwrap();
    let cat3 = Catalog::load_combined(&sys_cat, &user_root).unwrap();
    assert_eq!(cat3.get("nano@9.3").unwrap().files[0].sha256, h_sys);

    // Corrupt imported/manifest.tsv: strict load fails closed, recoverable falls back to system
    fs::write(user_root.join("imported/manifest.tsv"), "corrupt-line\n").unwrap();
    assert!(Catalog::load_combined(&sys_cat, &user_root).is_err());
    let (rec_cat, warn) = Catalog::load_combined_recoverable(&sys_cat, &user_root).unwrap();
    assert!(warn.is_some());
    assert!(rec_cat.get("nano@9.3").is_some());

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn epoch_version_comparison_and_collision_free_app_ids() {
    use kest_cli::profile::{ProfileStore, compare_versions};
    use std::cmp::Ordering;
    use std::collections::BTreeSet;

    assert_eq!(compare_versions("1:1.0-1", "2.0-1"), Ordering::Greater);
    assert_eq!(compare_versions("10:1.0-1", "2:1.0-1"), Ordering::Greater);
    assert_eq!(compare_versions("1:2.0-1", "1:1.9-1"), Ordering::Greater);
    assert_eq!(compare_versions("2.0-1", "1:1.0-1"), Ordering::Less);

    let samples = [
        "foo-bar@1.0",
        "foo@bar-1.0",
        "pkg@1:2.0",
        "pkg@1-2.0",
        "Foo@1.0",
        "foo@1.0",
        "verylongpackagename-abcdefghijklmnopqrstuvwxyz0123456789@1.0.0-1",
        "verylongpackagename-abcdefghijklmnopqrstuvwxyz0123456789@1.0.0-2",
    ];
    let mut ids = BTreeSet::new();
    for s in samples {
        let id = ProfileStore::app_id(s);
        kest_apps::validate_app_id(&id).unwrap();
        assert!(ids.insert(id), "app_id collision for {s}");
    }
}

#[test]
fn cli_gc_command_dry_run_and_sweep_over_simpal() {
    let mut pal = SimPal::new(8401);
    let mut store = StateStore::open(&pal, "/data/state/system.kst").unwrap();
    let ds = DataStore::open_default(&pal).unwrap();
    let mut apps = AppManager::open(&pal, ds).unwrap();
    let mut broker = CapBroker::new();
    let mut ctx = CliContext {
        pal: &mut pal,
        store: &mut store,
        apps: &mut apps,
        broker: &mut broker,
        ab: None,
    };

    // Create a dev workspace (stores a blob), then remove it so its blob becomes unreferenced.
    let dev = run_argv(&mut ctx, &["dev", "ws-gc", "/data/home/proj"]);
    assert_eq!(dev.exit_code, 0);
    let rm = run_argv(&mut ctx, &["app", "remove", "ws-gc"]);
    assert_eq!(rm.exit_code, 0);

    let dry = run_argv(&mut ctx, &["gc", "--dry-run"]);
    assert_eq!(dry.exit_code, 0);
    assert!(dry.stdout.contains("gc dry-run: reclaimable_blobs=1"));
    assert!(dry.stdout.contains("kept_blobs=0"));

    let sweep = run_argv(&mut ctx, &["gc"]);
    assert_eq!(sweep.exit_code, 0);
    assert!(sweep.stdout.contains("gc: reclaimed_blobs=1"));

    let second = run_argv(&mut ctx, &["gc"]);
    assert_eq!(second.exit_code, 0);
    assert!(second.stdout.contains("gc: reclaimed_blobs=0"));
}

#[test]
fn profile_gc_preserves_active_and_rollback_reclaims_abandoned_and_keep_n() {
    use kest_cli::profile::{
        Catalog, ProfileStore, current_generation, generation_parent, generation_profile,
        list_history, lock_root,
    };
    use kest_store::sha256_digest;
    use std::fs;

    let tmp = std::env::temp_dir().join(format!("kest-gc-prof-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    let sys_cat = tmp.join("sys-catalog");
    let user_root = tmp.join("user-root");
    let launcher = tmp.join("kest-launcher");
    fs::create_dir_all(&sys_cat).unwrap();
    fs::create_dir_all(user_root.join("store/sha256")).unwrap();
    fs::create_dir_all(user_root.join("imported")).unwrap();
    fs::write(&launcher, b"#!/bin/sh\n").unwrap();

    let b92 = b"#!/bin/sh\necho nano-9.2\n";
    let b93 = b"#!/bin/sh\necho nano-9.3\n";
    let blib = b"shared-lib-bytes-across-versions";
    let bjq = b"#!/bin/sh\necho jq-1.8\n";
    let brg = b"#!/bin/sh\necho rg-14.1\n";
    let borphan = b"orphaned-blob-from-failed-import-1234567890";

    let h92 = sha256_digest(b92).to_hex();
    let h93 = sha256_digest(b93).to_hex();
    let hlib = sha256_digest(blib).to_hex();
    let hjq = sha256_digest(bjq).to_hex();
    let hrg = sha256_digest(brg).to_hex();
    let horphan = sha256_digest(borphan).to_hex();

    fs::write(sys_cat.join(&h92), b92).unwrap();
    fs::write(sys_cat.join(&h93), b93).unwrap();
    fs::write(sys_cat.join(&hlib), blib).unwrap();
    fs::write(sys_cat.join(&hjq), bjq).unwrap();
    fs::write(
        sys_cat.join("manifest.tsv"),
        format!(
            "# release\tbin\trel_path\tsha256\texec\n\
             nano@9.2\tnano\tnano\t{h92}\t1\n\
             nano@9.2\tnano\tlibfake.so.1\t{hlib}\t0\n\
             nano@9.3\tnano\tnano\t{h93}\t1\n\
             nano@9.3\tnano\tlibfake.so.1\t{hlib}\t0\n\
             jq@1.8\tjq\tjq\t{hjq}\t1\n"
        ),
    )
    .unwrap();

    fs::write(user_root.join("store/sha256").join(&hrg), brg).unwrap();
    fs::write(user_root.join("store/sha256").join(&horphan), borphan).unwrap();
    fs::write(
        user_root.join("imported/manifest.tsv"),
        format!("# release\tbin\trel_path\tsha256\texec\nrg@14.1.1-1\trg\trg\t{hrg}\t1\n"),
    )
    .unwrap();

    let cat = Catalog::load_combined(&sys_cat, &user_root).unwrap();
    let _guard = lock_root(&user_root).unwrap();
    let mut store = ProfileStore::open(user_root.clone(), launcher).unwrap();

    // Gen 1: nano@9.2
    let g1 = store
        .activate(&cat, 0, &[String::from("nano@9.2")], false)
        .unwrap();
    // Gen 2: nano@9.3 + jq@1.8
    let g2 = store
        .activate(
            &cat,
            g1,
            &[String::from("jq@1.8"), String::from("nano@9.3")],
            false,
        )
        .unwrap();
    // Gen 3: nano@9.3 + rg@14.1.1-1 (will be abandoned after rollback to g2!)
    let g3 = store
        .activate(
            &cat,
            g2,
            &[String::from("nano@9.3"), String::from("rg@14.1.1-1")],
            false,
        )
        .unwrap();
    // Rollback to g2, then create g4 (nano@9.3 only) -> g3 is now abandoned!
    store.switch_generation(g2).unwrap();
    let g4 = store
        .activate(&cat, g2, &[String::from("nano@9.3")], false)
        .unwrap();
    assert_eq!(current_generation(&user_root).unwrap(), g4);
    assert!(user_root.join(format!("g/{g3}")).is_dir());

    // --keep 0 rejected
    assert!(store.gc(&cat, Some(0), false).is_err());

    // Dry-run reports exact reclaimable abandoned gen (g3) + 2 unreferenced blobs (rg + orphan)
    let dry = store.gc(&cat, None, true).unwrap();
    assert!(dry.dry_run);
    assert_eq!(dry.kept_generations, 3); // g4, g2, g1
    assert_eq!(dry.reclaimed_generations, 1); // g3
    assert_eq!(dry.kept_blobs, 4); // b92, b93, blib, bjq
    assert_eq!(dry.reclaimed_blobs, 2); // brg, borphan
    assert_eq!(dry.reclaimed_bytes, (brg.len() + borphan.len()) as u64);
    // Dry-run must NOT mutate disk
    assert!(user_root.join(format!("g/{g3}")).is_dir());
    assert!(user_root.join("store/sha256").join(&horphan).is_file());

    // Live default GC preserves g4 + g2 + g1, removes g3 + brg + borphan, prunes rg from imported
    let rep = store.gc(&cat, None, false).unwrap();
    assert_eq!(rep.reclaimed_generations, 1);
    assert_eq!(rep.reclaimed_blobs, 2);
    assert_eq!(rep.reclaimed_bytes, (brg.len() + borphan.len()) as u64);
    assert!(!user_root.join(format!("g/{g3}")).exists());
    assert!(!user_root.join("store/sha256").join(&hrg).exists());
    assert!(!user_root.join("store/sha256").join(&horphan).exists());
    assert!(
        !fs::read_to_string(user_root.join("imported/manifest.tsv"))
            .unwrap()
            .contains("rg@14.1.1-1")
    );
    // Active g4 AND rollback g2 & g1 verify cleanly!
    store
        .verify_generation(&cat, g4, &[String::from("nano@9.3")])
        .unwrap();
    store
        .verify_generation(
            &cat,
            g2,
            &[String::from("jq@1.8"), String::from("nano@9.3")],
        )
        .unwrap();
    store
        .verify_generation(&cat, g1, &[String::from("nano@9.2")])
        .unwrap();
    assert_eq!(list_history(&user_root, &cat, g4).unwrap().len(), 4);

    // `--keep 2` trims g1, reparents g2 -> 0 atomically, reclaims nano@9.2 exclusive blob (h92)
    // while keeping shared libfake.so.1 (hlib)!
    let rep2 = store.gc(&cat, Some(2), false).unwrap();
    assert_eq!(rep2.kept_generations, 2); // g4, g2
    assert_eq!(rep2.reclaimed_generations, 1); // g1
    assert_eq!(rep2.reclaimed_blobs, 1); // b92
    assert_eq!(rep2.reclaimed_bytes, b92.len() as u64);
    assert!(!user_root.join(format!("g/{g1}")).exists());
    assert!(!user_root.join("store/sha256").join(&h92).exists());
    assert!(user_root.join("store/sha256").join(&hlib).is_file());
    assert_eq!(generation_parent(&user_root, g2).unwrap(), 0);
    assert_eq!(list_history(&user_root, &cat, g4).unwrap().len(), 3); // g4 -> g2 -> 0

    // Rollback g4 -> g2 still works cleanly!
    store.switch_generation(g2).unwrap();
    assert_eq!(
        generation_profile(&user_root, &cat, g2).unwrap(),
        vec![String::from("jq@1.8"), String::from("nano@9.3")]
    );
    store
        .verify_generation(
            &cat,
            g2,
            &[String::from("jq@1.8"), String::from("nano@9.3")],
        )
        .unwrap();

    // Corrupt retained generation fails closed without deleting anything
    fs::write(user_root.join(format!("g/{g2}/packages")), "bogus@99.9\n").unwrap();
    assert!(store.gc(&cat, None, false).is_err());
    assert!(user_root.join("store/sha256").join(&hjq).is_file());

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn profile_gc_adversarial_fail_closed_and_standalone_app_preservation() {
    use kest_cli::profile::{Catalog, ProfileStore, current_generation, lock_root};
    use kest_pal::{LinuxPal, Storage};
    use kest_store::{DataStore, MAX_FLUSH_INTERVAL_NS, sha256_digest};
    use std::fs;
    use std::os::unix::fs::symlink;

    let tmp = std::env::temp_dir().join(format!("kest-gc-adv-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    let sys_cat = tmp.join("sys-catalog");
    let user_root = tmp.join("user-root");
    let launcher = tmp.join("kest-launcher");
    fs::create_dir_all(&sys_cat).unwrap();
    fs::create_dir_all(&user_root).unwrap();
    fs::write(&launcher, b"#!/bin/sh\n").unwrap();

    let b93 = b"#!/bin/sh\necho nano-9.3\n";
    let h93 = sha256_digest(b93).to_hex();
    fs::write(sys_cat.join(&h93), b93).unwrap();
    fs::write(
        sys_cat.join("manifest.tsv"),
        format!("# release\tbin\trel_path\tsha256\texec\nnano@9.3\tnano\tnano\t{h93}\t1\n"),
    )
    .unwrap();

    // Verify LinuxPal::file_size + SimPal::file_size parity on regular files, dirs, symlinks, NotFound
    let lpal = LinuxPal::default();
    let fpath = tmp.join("size-probe.bin");
    fs::write(&fpath, b"0123456789").unwrap();
    assert_eq!(lpal.file_size(fpath.to_str().unwrap()).unwrap(), 10);
    assert!(lpal.file_size(tmp.to_str().unwrap()).is_err());
    let llink = tmp.join("size-probe.lnk");
    symlink(&fpath, &llink).unwrap();
    assert!(lpal.file_size(llink.to_str().unwrap()).is_err());
    assert!(
        lpal.file_size(tmp.join("missing.bin").to_str().unwrap())
            .is_err()
    );

    let mut spal = SimPal::new(8402);
    spal.write_atomic("/data/probe", b"abcdef").unwrap();
    let d1 = spal.trace_digest();
    assert_eq!(spal.file_size("/data/probe").unwrap(), 6);
    assert!(spal.file_size("/data/missing").is_err());
    assert!(spal.file_size("/data").is_err());
    assert_ne!(spal.trace_digest(), d1);

    let cat = Catalog::load_combined(&sys_cat, &user_root).unwrap();
    let _guard = lock_root(&user_root).unwrap();

    // Install standalone Desktop app AND standalone DevWorkspace (with default permissions!)
    // sharing the same store root; GC MUST preserve BOTH!
    {
        let mut pal = LinuxPal::default();
        let ds = DataStore::open(&pal, user_root.to_str().unwrap(), MAX_FLUSH_INTERVAL_NS).unwrap();
        let mut mgr = AppManager::open(&pal, ds).unwrap();
        let _ = mgr
            .install(
                &mut pal,
                AppInstallSpec {
                    id: String::from("standalone-desktop"),
                    version: String::from("1.0"),
                    display_name: String::from("Desktop"),
                    entrypoint: String::from("bin/app"),
                    kind: AppKind::Desktop,
                    permissions: AppPermissions::default(),
                    uid: DEFAULT_APP_UID_BASE + 1,
                    gid: DEFAULT_APP_UID_BASE + 1,
                },
                &[AppBundleFile {
                    rel_path: String::from("bin/app"),
                    bytes: b"standalone-desktop-bytes".to_vec(),
                    executable: true,
                }],
            )
            .unwrap();
        let _ = mgr
            .install(
                &mut pal,
                AppInstallSpec {
                    id: String::from("standalone-dev-default"),
                    version: String::from("1.0"),
                    display_name: String::from("Offline Dev"),
                    entrypoint: String::from("bin/dev"),
                    kind: AppKind::DevWorkspace,
                    permissions: AppPermissions::default(),
                    uid: DEFAULT_APP_UID_BASE + 500,
                    gid: DEFAULT_APP_UID_BASE + 500,
                },
                &[AppBundleFile {
                    rel_path: String::from("bin/dev"),
                    bytes: b"standalone-dev-default-bytes".to_vec(),
                    executable: true,
                }],
            )
            .unwrap();
    }

    let mut store = ProfileStore::open(user_root.clone(), launcher).unwrap();
    let g1 = store
        .activate(&cat, 0, &[String::from("nano@9.3")], false)
        .unwrap();
    let orphan = b"orphan-gc-target";
    let h_orphan = sha256_digest(orphan).to_hex();
    fs::write(user_root.join("store/sha256").join(&h_orphan), orphan).unwrap();

    // 1. Corrupt `current -> g/0` and `current -> g/01` must fail closed (never wipe!)
    fs::remove_file(user_root.join("current")).unwrap();
    symlink("g/0", user_root.join("current")).unwrap();
    assert!(current_generation(&user_root).is_err());
    assert!(store.gc(&cat, None, false).is_err());
    assert!(user_root.join(format!("g/{g1}")).is_dir());
    assert!(user_root.join("store/sha256").join(&h_orphan).is_file());

    fs::remove_file(user_root.join("current")).unwrap();
    symlink("g/01", user_root.join("current")).unwrap();
    assert!(current_generation(&user_root).is_err());

    // Restore valid `current -> g/1`
    fs::remove_file(user_root.join("current")).unwrap();
    symlink(format!("g/{g1}"), user_root.join("current")).unwrap();

    // 2. Non-canonical `g/002` and regular file `g/99` fail closed with zero mutations
    fs::create_dir(user_root.join("g/002")).unwrap();
    assert!(store.gc(&cat, None, false).is_err());
    assert!(user_root.join("store/sha256").join(&h_orphan).is_file());
    fs::remove_dir(user_root.join("g/002")).unwrap();

    fs::write(user_root.join("g/99"), b"not-a-dir").unwrap();
    assert!(store.gc(&cat, None, false).is_err());
    assert!(user_root.join("store/sha256").join(&h_orphan).is_file());
    fs::remove_file(user_root.join("g/99")).unwrap();

    // 3. Unexpected 64-hex directory in `store/sha256/` fails closed BEFORE unlinking any blob!
    let bogus_hex = "f".repeat(64);
    fs::create_dir(user_root.join("store/sha256").join(&bogus_hex)).unwrap();
    assert!(store.gc(&cat, None, false).is_err());
    assert!(user_root.join("store/sha256").join(&h_orphan).is_file());
    fs::remove_dir(user_root.join("store/sha256").join(&bogus_hex)).unwrap();

    // 4. Symlinked `imported/manifest.tsv` fails closed BEFORE mutating anything!
    fs::create_dir_all(user_root.join("imported")).unwrap();
    symlink(&fpath, user_root.join("imported/manifest.tsv")).unwrap();
    assert!(store.gc(&cat, None, false).is_err());
    assert!(user_root.join("store/sha256").join(&h_orphan).is_file());
    fs::remove_file(user_root.join("imported/manifest.tsv")).unwrap();

    // 5. Clean GC sweeps ONLY orphan while preserving g1 AND both standalone apps!
    let dry = store.gc(&cat, None, true).unwrap();
    let live = store.gc(&cat, None, false).unwrap();
    assert_eq!(dry.reclaimed_blobs, live.reclaimed_blobs);
    assert_eq!(dry.reclaimed_bytes, live.reclaimed_bytes);
    assert_eq!(live.reclaimed_blobs, 1);
    assert_eq!(live.kept_blobs, 3); // nano@9.3 + standalone-desktop + standalone-dev-default
    store
        .verify_generation(&cat, g1, &[String::from("nano@9.3")])
        .unwrap();

    let pal = LinuxPal::default();
    let ds = DataStore::open(&pal, user_root.to_str().unwrap(), MAX_FLUSH_INTERVAL_NS).unwrap();
    let mgr = AppManager::open(&pal, ds).unwrap();
    mgr.verify_app(&pal, "standalone-desktop").unwrap();
    mgr.verify_app(&pal, "standalone-dev-default").unwrap();

    let _ = fs::remove_dir_all(&tmp);
}

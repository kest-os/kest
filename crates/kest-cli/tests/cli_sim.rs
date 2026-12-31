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

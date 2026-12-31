//! Deterministic Tier 1 host simulation tests for `kest-desktop`.

use kest_compositor::{KeyMods, ThemeMode};
use kest_desktop::{
    CommandOutcome, DesktopMounts, DesktopSession, EvdevReader, KEY_F2, PRIMARY_BANNER,
    clean_shutdown, handle_serial_command, handle_serial_command_interactive, setup_mounts,
};
use kest_gfx::{Color, Framebuffer, Renderer};
use kest_pal::{BatteryStatus, Clock, MountFlags, Power, PowerAction, SimPal, Storage};
use kest_proto::{Error, Result};
use kest_shell::{ThemePalette, keycodes};

const SIM_W: u32 = 640;
const SIM_H: u32 = 480;
const STATE_PATH: &str = "/data/state/kest";

#[test]
fn desktop_boot_live_theme_switch_and_persistence_zero_restarts() {
    let mut pal = SimPal::new(0xDE5C_0001);
    let mut session = DesktopSession::boot(&mut pal, STATE_PATH, SIM_W, SIM_H).expect("boot");

    // Verify WCAG 2.1 AA contrast and initial Dark mode with 0 restarts.
    session.validate_wcag_all().expect("wcag valid");
    assert_eq!(session.theme_mode(), ThemeMode::Dark);
    assert_eq!(session.restarts(), 0);
    assert_eq!(session.window_count(), 1);

    let mut fb_dark = Framebuffer::new(SIM_W, SIM_H).expect("fb dark");
    session
        .render_to_framebuffer(&mut fb_dark, &pal)
        .expect("render dark");

    // Live-toggle Dark -> Light via StateStore commit with 0 restarts.
    let next = session.toggle_theme_live(&mut pal).expect("toggle theme");
    assert_eq!(next, ThemeMode::Light);
    assert_eq!(session.restarts(), 0);

    let mut fb_light = Framebuffer::new(SIM_W, SIM_H).expect("fb light");
    session
        .render_to_framebuffer(&mut fb_light, &pal)
        .expect("render light");

    // Assert pixels changed across status bar (y=12), wallpaper margin (x=2, y=40), and terminal interior (x=120, y=160).
    let diff = fb_dark.diff_pixels(&fb_light).expect("same dimensions");
    assert!(
        diff > (SIM_W * SIM_H / 2) as usize,
        "expected major visual change across desktop on theme switch, got {diff} px"
    );
    assert_ne!(
        fb_dark.get_pixel_rgb(12, 12),
        fb_light.get_pixel_rgb(12, 12),
        "status bar pixels must update live"
    );
    assert_ne!(
        fb_dark.get_pixel_rgb(2, 40),
        fb_light.get_pixel_rgb(2, 40),
        "wallpaper pixels must update live"
    );
    assert_ne!(
        fb_dark.get_pixel_rgb(120, 160),
        fb_light.get_pixel_rgb(120, 160),
        "embedded terminal pixels must update live"
    );

    // Drop first session (simulating clean shutdown) and reopen on the same SimPal
    // to verify Light theme persisted across restart.
    drop(session);
    let mut reopened = DesktopSession::boot(&mut pal, STATE_PATH, SIM_W, SIM_H).expect("reboot");
    assert_eq!(reopened.theme_mode(), ThemeMode::Light);
    assert_eq!(reopened.restarts(), 0);

    let mut fb_reopened = Framebuffer::new(SIM_W, SIM_H).expect("fb reopened");
    reopened
        .render_to_framebuffer(&mut fb_reopened, &pal)
        .expect("render reopened");
    assert_eq!(
        fb_light.crc32(),
        fb_reopened.crc32(),
        "reopened session must render identical Light frame"
    );
}

#[test]
fn desktop_launcher_tiling_and_terminal_typing() {
    let mut pal = SimPal::new(0xDE5C_0002);
    let mut session = DesktopSession::boot(&mut pal, STATE_PATH, SIM_W, SIM_H).expect("boot");

    // Verify initial terminal banner text is present.
    let initial_text = session
        .focused_terminal()
        .expect("primary terminal")
        .visible_text();
    assert!(
        initial_text.contains("Kest OS 0.1") && initial_text.contains("kest@kest:~$"),
        "unexpected banner: {initial_text:?}"
    );
    assert!(PRIMARY_BANNER.contains("Kest OS 0.1"));

    // Render before typing.
    let mut fb_before_type = Framebuffer::new(SIM_W, SIM_H).expect("fb");
    session
        .render_to_framebuffer(&mut fb_before_type, &pal)
        .expect("render before type");

    // Type "hi" into the focused terminal via evdev keycodes.
    for code in [keycodes::KEY_H as u16, keycodes::KEY_I as u16] {
        let _ = session
            .handle_evdev_key(code, KeyMods::NONE, &mut pal)
            .expect("type key");
    }
    let after_text = session
        .focused_terminal()
        .expect("primary terminal")
        .visible_text();
    assert!(
        after_text.contains("kest@kest:~$ hi"),
        "typed chars must appear in terminal: {after_text:?}"
    );

    let mut fb_after_type = Framebuffer::new(SIM_W, SIM_H).expect("fb");
    session
        .render_to_framebuffer(&mut fb_after_type, &pal)
        .expect("render after type");
    assert!(
        fb_before_type.diff_pixels(&fb_after_type).unwrap() > 0,
        "typing into terminal must update rendered pixels"
    );

    // Spawn a second tiled terminal via Super+Enter.
    let _ = session
        .handle_evdev_key(keycodes::KEY_ENTER as u16, KeyMods::SUPER, &mut pal)
        .expect("super+enter");
    assert_eq!(session.window_count(), 2);

    let mut fb_tiled = Framebuffer::new(SIM_W, SIM_H).expect("fb tiled");
    session
        .render_to_framebuffer(&mut fb_tiled, &pal)
        .expect("render tiled");
    assert!(
        fb_after_type.diff_pixels(&fb_tiled).unwrap() > 0,
        "tiling a second window must change the rendered frame"
    );

    // Open App Launcher via Super+Space.
    assert!(!session.shell().launcher().is_open());
    let _ = session
        .handle_evdev_key(keycodes::KEY_SPACE as u16, KeyMods::SUPER, &mut pal)
        .expect("super+space");
    assert!(session.shell().launcher().is_open());

    let mut fb_launcher = Framebuffer::new(SIM_W, SIM_H).expect("fb launcher");
    session
        .render_to_framebuffer(&mut fb_launcher, &pal)
        .expect("render launcher");
    assert!(
        fb_tiled.diff_pixels(&fb_launcher).unwrap() > 0,
        "opening AppLauncher must change rendered pixels"
    );
}

#[test]
fn desktop_wcag_and_deterministic_crc() {
    // Verify built-in palettes pass WCAG 2.1 and a planted low-contrast violation is rejected.
    let mut broken = ThemePalette::dark();
    broken.text_primary = broken.surface_bg;
    assert!(
        DesktopSession::validate_wcag_for_palette(&broken).is_err(),
        "planted WCAG violation must be rejected"
    );

    let mut pal1 = SimPal::new(0xDE5C_0003);
    let mut s1 = DesktopSession::boot(&mut pal1, STATE_PATH, SIM_W, SIM_H).expect("boot 1");
    s1.validate_wcag_all().expect("wcag 1");
    assert!(s1.shell_mut().set_custom_palette(broken).is_err());

    let mut pal2 = SimPal::new(0xDE5C_0003);
    let mut s2 = DesktopSession::boot(&mut pal2, STATE_PATH, SIM_W, SIM_H).expect("boot 2");
    s2.validate_wcag_all().expect("wcag 2");

    // Advance one clock slightly to prove deterministic scene mode ignores wall drift.
    pal2.sleep_ns(123_456_789);
    s1.setup_scene("desktop_dark_shell", &mut pal1)
        .expect("scene 1");
    s2.setup_scene("desktop_dark_shell", &mut pal2)
        .expect("scene 2");

    let mut fb1 = Framebuffer::new(SIM_W, SIM_H).expect("fb1");
    let mut fb2 = Framebuffer::new(SIM_W, SIM_H).expect("fb2");
    s1.render_to_framebuffer(&mut fb1, &pal1).expect("render 1");
    s2.render_to_framebuffer(&mut fb2, &pal2).expect("render 2");

    assert_eq!(
        fb1.crc32(),
        fb2.crc32(),
        "two deterministic runs must produce bit-for-bit identical framebuffer CRC-32"
    );
    assert_eq!(fb1.diff_pixels(&fb2), Some(0));
    println!("KEST_SIM_WCAG passed=1 crc={:#010x}", fb1.crc32());
}

#[test]
fn desktop_scene_modes_and_planted_bugs_differ() {
    let mut pal = SimPal::new(0xDE5C_0004);
    let mut session = DesktopSession::boot(&mut pal, STATE_PATH, SIM_W, SIM_H).expect("boot");

    let pairs = [
        ("desktop_dark_shell", "desktop_bug_dark", None),
        (
            "desktop_live_theme_switch",
            "desktop_bug_theme",
            Some(keycodes::KEY_T as u16),
        ),
        (
            "desktop_launcher_and_tiling",
            "desktop_bug_launcher",
            Some(keycodes::KEY_SPACE as u16),
        ),
    ];

    for (good_mode, bug_mode, trigger_key) in pairs {
        session
            .setup_scene(good_mode, &mut pal)
            .expect("setup good scene");
        let mut fb_good_pre = Framebuffer::new(SIM_W, SIM_H).expect("fb good pre");
        session
            .render_to_framebuffer(&mut fb_good_pre, &pal)
            .expect("render good pre");

        if let Some(code) = trigger_key {
            let marker = session
                .handle_evdev_key(code, KeyMods::NONE, &mut pal)
                .expect("trigger good key");
            assert!(
                marker.is_some(),
                "expected transition marker for {good_mode}"
            );
            if good_mode == "desktop_live_theme_switch" {
                assert!(
                    marker
                        .as_deref()
                        .unwrap_or("")
                        .starts_with("KEST_THEME_SWITCHED mode=light restarts=0 session_id=")
                );
            }
        }
        let mut fb_good = Framebuffer::new(SIM_W, SIM_H).expect("fb good");
        session
            .render_to_framebuffer(&mut fb_good, &pal)
            .expect("render good");
        if trigger_key.is_some() {
            assert!(
                fb_good_pre.diff_pixels(&fb_good).unwrap() > 0,
                "trigger key must visibly update {good_mode}"
            );
        }

        session
            .setup_scene(bug_mode, &mut pal)
            .expect("setup bug scene");
        let mut fb_bug_pre = Framebuffer::new(SIM_W, SIM_H).expect("fb bug pre");
        session
            .render_to_framebuffer(&mut fb_bug_pre, &pal)
            .expect("render bug pre");
        if let Some(code) = trigger_key {
            let _ = session
                .handle_evdev_key(code, KeyMods::NONE, &mut pal)
                .expect("trigger bug key");
        }
        let mut fb_bug = Framebuffer::new(SIM_W, SIM_H).expect("fb bug");
        session
            .render_to_framebuffer(&mut fb_bug, &pal)
            .expect("render bug");

        let diff = fb_good.diff_pixels(&fb_bug).expect("same size");
        assert!(
            diff > 0,
            "planted bug {bug_mode} must differ from {good_mode} (diff={diff})"
        );
        // Verify magenta bug marker pixel at (320, 240).
        let bug_px = fb_bug.get_pixel_rgb(320, 240).expect("bug pixel");
        let expected_magenta = Color::from_hex(0xFF00FF);
        assert_eq!(
            bug_px,
            (expected_magenta.r, expected_magenta.g, expected_magenta.b),
            "bug marker pixel at (320, 240) must be #FF00FF for {bug_mode}"
        );
        if bug_mode == "desktop_bug_theme" {
            assert_eq!(
                session.theme_mode(),
                ThemeMode::Dark,
                "desktop_bug_theme must refuse to flip theme"
            );
            assert!(
                fb_bug_pre.diff_pixels(&fb_bug).unwrap() > 0,
                "desktop_bug_theme post-key frame must still update so screendump completes quickly"
            );
        }
    }
}

#[test]
fn desktop_serial_protocol_and_mounts_on_sim_pal() {
    let mut pal = SimPal::new(0xDE5C_0005);
    let mounts = setup_mounts(&mut pal, None).expect("ephemeral mounts");
    assert!(!mounts.mounted_data_blk);
    assert_eq!(mounts.state_path, "/tmp/kest-state/kest");
    assert!(
        setup_mounts(&mut pal, Some("/dev/vda")).is_err(),
        "explicit missing data device must fail closed"
    );

    let mut renderer = Renderer::headless(SIM_W, SIM_H).expect("headless renderer");
    let mut session = DesktopSession::boot(&mut pal, &mounts.state_path, SIM_W, SIM_H)
        .expect("boot desktop session");
    let mut input = EvdevReader::default();

    assert_eq!(
        handle_serial_command("PING", &mut session, &mut renderer, &mut input, &mut pal),
        Some(CommandOutcome {
            lines: vec![String::from("PONG")],
            poweroff: false,
        })
    );
    assert_eq!(
        handle_serial_command(
            "SCENE_RENDER desktop_dark_shell",
            &mut session,
            &mut renderer,
            &mut input,
            &mut pal
        ),
        Some(CommandOutcome {
            lines: vec![String::from("SCENE_OK desktop_dark_shell")],
            poweroff: false,
        })
    );
    let toggle = handle_serial_command(
        "TOGGLE_THEME",
        &mut session,
        &mut renderer,
        &mut input,
        &mut pal,
    )
    .expect("toggle");
    assert_eq!(toggle.lines.len(), 1);
    assert!(
        toggle.lines[0].starts_with("KEST_THEME_SWITCHED mode=light restarts=0 session_id="),
        "unexpected toggle reply: {:?}",
        toggle.lines[0]
    );
    let status = handle_serial_command(
        "DESKTOP_STATUS",
        &mut session,
        &mut renderer,
        &mut input,
        &mut pal,
    )
    .expect("status");
    assert_eq!(status.lines.len(), 1);
    assert!(status.lines[0].contains(&format!("session_id={}", session.session_id())));
    assert!(status.lines[0].contains("theme=light"));
    assert!(status.lines[0].contains("restarts=0"));
    assert!(status.lines[0].contains("backend=headless"));

    // Interactive mode rejects blocking WAIT_KEY so UI cannot freeze.
    let wk = handle_serial_command_interactive(
        "WAIT_KEY",
        &mut session,
        &mut renderer,
        &mut input,
        &mut pal,
    )
    .expect("wait_key interactive");
    assert!(wk.lines[0].starts_with("ERR WAIT_KEY"));

    let poweroff = handle_serial_command(
        "POWEROFF",
        &mut session,
        &mut renderer,
        &mut input,
        &mut pal,
    )
    .expect("poweroff");
    assert!(poweroff.poweroff);
    assert_eq!(poweroff.lines, vec![String::from("POWEROFF_BEGIN")]);
}

#[test]
fn desktop_key_repeat_suppression_and_idle_tick_redraw() {
    let mut pal = SimPal::new(0xDE5C_0006);
    let mut session = DesktopSession::boot(&mut pal, STATE_PATH, SIM_W, SIM_H).expect("boot");
    session.set_deterministic_mode(false);
    assert_eq!(session.theme_mode(), ThemeMode::Dark);

    // Repeating F2 or Super+T MUST NOT toggle theme.
    for _ in 0..5 {
        let m1 = session
            .handle_evdev_key_event(KEY_F2, KeyMods::NONE, true, &mut pal)
            .expect("repeat f2");
        assert!(m1.is_none());
        let m2 = session
            .handle_evdev_key_event(keycodes::KEY_T as u16, KeyMods::SUPER, true, &mut pal)
            .expect("repeat super+t");
        assert!(m2.is_none());
    }
    assert_eq!(session.theme_mode(), ThemeMode::Dark);

    // Repeating a character key DOES type into the focused terminal.
    let _ = session
        .handle_evdev_key_event(keycodes::KEY_A as u16, KeyMods::NONE, true, &mut pal)
        .expect("repeat a");
    assert!(session.focused_terminal_text_line().contains("a"));

    // Prime idle tick, confirm no busy redraw within same second, then expire the 5s welcome toast.
    let _ = session.tick_idle(&pal);
    assert_eq!(session.shell().notifications().visible_toasts().len(), 1);
    assert!(!session.tick_idle(&pal));
    pal.sleep_ns(6_000_000_000);
    assert!(
        session.tick_idle(&pal),
        "idle tick must request redraw when welcome toast expires"
    );
    assert!(
        session.shell().notifications().visible_toasts().is_empty(),
        "welcome toast must expire after 5s TTL"
    );

    // After toast expiry, advancing wall clock by a full minute triggers an idle redraw.
    assert!(!session.tick_idle(&pal));
    pal.sleep_ns(60_000_000_000);
    assert!(
        session.tick_idle(&pal),
        "idle tick must request redraw on wall-clock minute rollover"
    );
}

struct FaultPal {
    inner: SimPal,
    fail_sync_file: bool,
    fail_sync_fs: bool,
    fail_umount: bool,
    power_requests: Vec<PowerAction>,
}

impl FaultPal {
    fn new(seed: u64) -> Self {
        Self {
            inner: SimPal::new(seed),
            fail_sync_file: false,
            fail_sync_fs: false,
            fail_umount: false,
            power_requests: Vec::new(),
        }
    }
}

impl Clock for FaultPal {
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

impl Storage for FaultPal {
    fn read_file(&self, path: &str) -> Result<Vec<u8>> {
        self.inner.read_file(path)
    }
    fn write_atomic(&mut self, path: &str, data: &[u8]) -> Result<()> {
        self.inner.write_atomic(path, data)
    }
    fn write_file(&mut self, path: &str, data: &[u8]) -> Result<()> {
        self.inner.write_file(path, data)
    }
    fn sync_file(&mut self, path: &str) -> Result<()> {
        if self.fail_sync_file {
            return Err(Error::Io);
        }
        self.inner.sync_file(path)
    }
    fn sync_fs(&mut self, path: &str) -> Result<()> {
        if self.fail_sync_fs {
            return Err(Error::Io);
        }
        self.inner.sync_fs(path)
    }
    fn remove_file(&mut self, path: &str) -> Result<()> {
        self.inner.remove_file(path)
    }
    fn list_dir(&self, path: &str) -> Result<Vec<String>> {
        self.inner.list_dir(path)
    }
    fn exists(&self, path: &str) -> Result<bool> {
        self.inner.exists(path)
    }
    fn create_dir(&mut self, path: &str) -> Result<()> {
        self.inner.create_dir(path)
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
        if self.fail_umount {
            return Err(Error::Io);
        }
        self.inner.umount(target)
    }
    fn mount_kernel_fs(&mut self) -> Result<()> {
        self.inner.mount_kernel_fs()
    }
}

impl Power for FaultPal {
    fn request_power(&mut self, action: PowerAction) -> Result<()> {
        self.power_requests.push(action);
        self.inner.request_power(action)
    }
    fn battery_status(&self) -> Result<BatteryStatus> {
        self.inner.battery_status()
    }
}

#[test]
fn clean_shutdown_fault_injection_blocks_poweroff_on_errors() {
    let mut pal = FaultPal::new(0xDE5C_0007);
    // Mount /data FIRST so umount() is genuinely healthy during sync_fs & reconcile fault tests.
    pal.inner
        .mount(
            "/dev/vda",
            "/data",
            "ext4",
            MountFlags::from_bits_truncate(0),
            "",
        )
        .expect("sim mount /data");

    let mut session = DesktopSession::boot(&mut pal, STATE_PATH, SIM_W, SIM_H).expect("boot");
    // Persist a live theme commit so reopening produces a populated store with
    // durability_confirmed() == false (requiring reconcile_durable before shutdown).
    let _ = session.toggle_theme_live(&mut pal).expect("commit theme");
    assert!(session.store().durability_confirmed());

    let mut mounts = DesktopMounts {
        state_path: String::from(STATE_PATH),
        data_root: String::from("/data"),
        mounted_data_blk: true,
    };

    // 1. Failing sync_fs (while umount and reconcile are healthy) MUST abort before umount/poweroff.
    pal.fail_sync_fs = true;
    assert!(clean_shutdown(&mut pal, &mut session, &mut mounts).is_err());
    assert!(pal.power_requests.is_empty());
    assert!(mounts.mounted_data_blk);
    pal.fail_sync_fs = false;

    // 2. Failing umount (while sync_fs is healthy) MUST abort before poweroff.
    pal.fail_umount = true;
    assert!(clean_shutdown(&mut pal, &mut session, &mut mounts).is_err());
    assert!(pal.power_requests.is_empty());
    assert!(mounts.mounted_data_blk);
    pal.fail_umount = false;

    // 3. Failing reconcile_durable (isolated via sync_file failure while sync_fs & umount are
    //    both healthy!) MUST abort before umount/poweroff.
    drop(session);
    let mut reopened = DesktopSession::boot(&mut pal, STATE_PATH, SIM_W, SIM_H).expect("reopen");
    assert!(
        !reopened.store().durability_confirmed(),
        "reopened populated store must require a durability barrier"
    );
    pal.fail_sync_file = true;
    assert!(
        clean_shutdown(&mut pal, &mut reopened, &mut mounts).is_err(),
        "reconcile_durable failure must block clean_shutdown even when sync_fs and umount are healthy"
    );
    assert!(pal.power_requests.is_empty());
    assert!(mounts.mounted_data_blk);
    pal.fail_sync_file = false;

    // 4. When all operations succeed, reconcile_durable -> sync_fs -> umount -> PowerOff completes.
    clean_shutdown(&mut pal, &mut reopened, &mut mounts).expect("clean shutdown");
    assert!(!mounts.mounted_data_blk);
    assert!(reopened.store().durability_confirmed());
    assert_eq!(pal.power_requests, vec![PowerAction::PowerOff]);
}

#[test]
fn phase3_pointer_routing_live_cli_execution_and_pty_pump() {
    let mut pal = SimPal::new(0xDE5C_0009);
    let mut session = DesktopSession::boot(&mut pal, STATE_PATH, SIM_W, SIM_H).expect("boot");
    session.set_deterministic_mode(false);

    // 1. Pointer motion clamps cleanly to output bounds and routes button events without panic.
    let _ = session
        .handle_pointer_motion(-10_000, -10_000, &mut pal)
        .expect("clamp min");
    assert_eq!(session.cursor_pos(), (0, 0));
    let _ = session
        .handle_pointer_motion(10_000, 10_000, &mut pal)
        .expect("clamp max");
    assert_eq!(
        session.cursor_pos(),
        ((SIM_W - 1) as i32, (SIM_H - 1) as i32)
    );
    let _ = session
        .handle_pointer_button(kest_compositor::PointerButton::Left, true, &mut pal)
        .expect("btn down");
    let _ = session
        .handle_pointer_button(kest_compositor::PointerButton::Left, false, &mut pal)
        .expect("btn up");

    // 2. Interactive terminal command execution via kest-cli updates live state with 0 restarts.
    session
        .exec_terminal_line("kest set theme.mode light", &mut pal)
        .expect("exec theme");
    assert_eq!(session.theme_mode(), ThemeMode::Light);
    assert_eq!(session.restarts(), 0);

    session
        .exec_terminal_line("kest audio volume 55", &mut pal)
        .expect("exec audio");
    session
        .exec_terminal_line("kest set net.default_iface eth0", &mut pal)
        .expect("exec net");
    session
        .exec_terminal_line("kest diag", &mut pal)
        .expect("exec diag");

    // Render interactive frame to verify live telemetry + light theme compose cleanly.
    let mut fb = Framebuffer::new(SIM_W, SIM_H).expect("fb");
    session
        .render_to_framebuffer(&mut fb, &pal)
        .expect("render interactive");

    // 3. PTY output pump drains SimPty bytes straight into the focused terminal.
    let mut pty = kest_term::SimPty::new(80, 24);
    pty.push_child_output(b"PTY_HELLO_KEST\r\n");
    let wid = session.compositor().focused_window().expect("focused wid");
    let n = session.pump_pty_output(wid, &mut pty).expect("pump pty");
    assert_eq!(n, b"PTY_HELLO_KEST\r\n".len());
    let text = session.focused_terminal().expect("term").visible_text();
    assert!(text.contains("PTY_HELLO_KEST"));
}

#[test]
fn phase4_laptop_media_keys_battery_and_s0ix_suspend() {
    use kest_desktop::{
        KEY_BRIGHTNESSDOWN, KEY_BRIGHTNESSUP, KEY_MUTE, KEY_SLEEP, KEY_VOLUMEDOWN, KEY_VOLUMEUP,
    };

    let mut pal = SimPal::new(0x5420_0001);
    let mut session = DesktopSession::boot(&mut pal, STATE_PATH, SIM_W, SIM_H).expect("boot");
    session.set_deterministic_mode(false);
    session.update_battery_status(&pal);

    // Volume up/down/mute
    let m1 = session
        .handle_evdev_key(KEY_VOLUMEUP, KeyMods::NONE, &mut pal)
        .unwrap();
    assert_eq!(m1.as_deref(), Some("KEST_AUDIO_VOLUME volume=80"));
    let m2 = session
        .handle_evdev_key(KEY_VOLUMEDOWN, KeyMods::NONE, &mut pal)
        .unwrap();
    assert_eq!(m2.as_deref(), Some("KEST_AUDIO_VOLUME volume=75"));
    let m3 = session
        .handle_evdev_key(KEY_MUTE, KeyMods::NONE, &mut pal)
        .unwrap();
    assert_eq!(m3.as_deref(), Some("KEST_AUDIO_MUTE muted=true"));

    // Brightness up/down
    let b1 = session
        .handle_evdev_key(KEY_BRIGHTNESSUP, KeyMods::NONE, &mut pal)
        .unwrap();
    assert_eq!(b1.as_deref(), Some("KEST_BRIGHTNESS brightness=90"));
    let b2 = session
        .handle_evdev_key(KEY_BRIGHTNESSDOWN, KeyMods::NONE, &mut pal)
        .unwrap();
    assert_eq!(b2.as_deref(), Some("KEST_BRIGHTNESS brightness=80"));

    // S0ix sleep key emits suspend request cleanly
    let s1 = session
        .handle_evdev_key(KEY_SLEEP, KeyMods::NONE, &mut pal)
        .unwrap();
    assert_eq!(s1.as_deref(), Some("KEST_SUSPEND_REQUESTED"));
}

#[test]
fn terminal_texture_cache_updates_on_input_and_theme_switch() {
    let mut pal = SimPal::new(404);
    let mut session = DesktopSession::boot(&mut pal, "/data/state/cache.kdb", 640, 480).unwrap();
    let mut fb1 = Framebuffer::new(640, 480).unwrap();
    let mut fb2 = Framebuffer::new(640, 480).unwrap();

    // First render populates terminal texture cache; second render hits cache with identical pixels.
    session.render_to_framebuffer(&mut fb1, &pal).unwrap();
    session.render_to_framebuffer(&mut fb2, &pal).unwrap();
    assert_eq!(fb1.crc32(), fb2.crc32());

    // Executing a terminal command dirties the terminal and must re-rasterize its texture.
    session.exec_terminal_line("help", &mut pal).unwrap();
    let mut fb3 = Framebuffer::new(640, 480).unwrap();
    session.render_to_framebuffer(&mut fb3, &pal).unwrap();
    assert_ne!(fb1.crc32(), fb3.crc32());

    // Live theme switch changes the cache key theme and must re-rasterize cleanly.
    session.toggle_theme_live(&mut pal).unwrap();
    let mut fb4 = Framebuffer::new(640, 480).unwrap();
    session.render_to_framebuffer(&mut fb4, &pal).unwrap();
    assert_ne!(fb3.crc32(), fb4.crc32());

    // Changing cursor style via DECSCUSR (does not mark rows dirty) must still invalidate cache.
    session.focused_terminal_mut().unwrap().feed(b"\x1b[5 q");
    let mut fb5 = Framebuffer::new(640, 480).unwrap();
    session.render_to_framebuffer(&mut fb5, &pal).unwrap();
    assert_ne!(fb4.crc32(), fb5.crc32());
}

#[test]
fn renderer_incremental_damage_matches_full_render_bit_for_bit() {
    let mut pal = SimPal::new(505);
    let mut session = DesktopSession::boot(&mut pal, "/data/state/dmg.kdb", 640, 480).unwrap();
    let mut renderer = kest_gfx::Renderer::headless(640, 480).unwrap();
    let mut fb_ref = Framebuffer::new(640, 480).unwrap();

    // Frame 0: initial full render.
    session.render_to_renderer(&mut renderer, &pal).unwrap();
    session.render_to_framebuffer(&mut fb_ref, &pal).unwrap();
    assert_eq!(renderer.framebuffer().diff_pixels(&fb_ref), Some(0));

    // Frame 1: unchanged scene (0 damage) stays bit-exact.
    session.render_to_renderer(&mut renderer, &pal).unwrap();
    assert_eq!(renderer.framebuffer().diff_pixels(&fb_ref), Some(0));

    // Frame 2: terminal command updates texture generation -> incremental damage matches full render.
    session.exec_terminal_line("help", &mut pal).unwrap();
    session.render_to_renderer(&mut renderer, &pal).unwrap();
    session.render_to_framebuffer(&mut fb_ref, &pal).unwrap();
    assert_eq!(renderer.framebuffer().diff_pixels(&fb_ref), Some(0));

    // Frame 3: live theme toggle -> full-frame transition matches bit-for-bit.
    session.toggle_theme_live(&mut pal).unwrap();
    session.render_to_renderer(&mut renderer, &pal).unwrap();
    session.render_to_framebuffer(&mut fb_ref, &pal).unwrap();
    assert_eq!(renderer.framebuffer().diff_pixels(&fb_ref), Some(0));

    // Direct external render_and_present mutating renderer must invalidate session diff state.
    let mut foreign = kest_gfx::DrawList::new();
    foreign.clear(kest_gfx::Color::rgb(255, 0, 255)).unwrap();
    renderer.damage_mut().invalidate_all();
    renderer
        .render_and_present(&foreign, session.compositor().textures())
        .unwrap();
    session.render_to_renderer(&mut renderer, &pal).unwrap();
    assert_eq!(renderer.framebuffer().diff_pixels(&fb_ref), Some(0));
}

#[test]
fn bench_core_serial_command_exercises_ipc_statestore_and_sched_ext() {
    let mut pal = SimPal::new(606);
    let mut session = DesktopSession::boot(&mut pal, "/data/state/core.kdb", 320, 240).unwrap();
    let mut renderer = kest_gfx::Renderer::headless(320, 240).unwrap();
    let mut input = kest_desktop::EvdevReader::default();

    let out = handle_serial_command(
        "BENCH_CORE 20",
        &mut session,
        &mut renderer,
        &mut input,
        &mut pal,
    )
    .unwrap();
    assert_eq!(out.lines.len(), 1);
    let line = &out.lines[0];
    assert!(line.starts_with("BENCH_CORE_OK ipc_iters=20 "), "{line}");
    assert!(line.contains("state_iters=10 "), "{line}");
    assert!(line.contains("sched_ext=disabled"), "{line}");

    let att = handle_serial_command(
        "SCX_ATTACH",
        &mut session,
        &mut renderer,
        &mut input,
        &mut pal,
    )
    .unwrap();
    assert_eq!(att.lines, vec!["SCX_OK state=enabled:kest_scx"]);

    let det = handle_serial_command(
        "SCX_DETACH",
        &mut session,
        &mut renderer,
        &mut input,
        &mut pal,
    )
    .unwrap();
    assert_eq!(det.lines, vec!["SCX_OK state=disabled"]);

    let scx = handle_serial_command(
        "BENCH_SCX",
        &mut session,
        &mut renderer,
        &mut input,
        &mut pal,
    )
    .unwrap();
    assert_eq!(scx.lines.len(), 1);
    assert!(
        scx.lines[0].starts_with("BENCH_SCX_OK sched_ext=enabled:kest_scx "),
        "{}",
        scx.lines[0]
    );
    assert_eq!(pal.sched_ext_state().unwrap(), "disabled");

    // Boot-time default `sched.mode = scx` attaches kest_scx; live `kest sched eevdf` detaches.
    assert_eq!(session.sync_scheduler_policy(&mut pal), "enabled:kest_scx");
    assert_eq!(pal.sched_ext_state().unwrap(), "enabled:kest_scx");
    // BENCH_SCX preserves previously attached kest_scx state on exit.
    let scx2 = handle_serial_command(
        "BENCH_SCX",
        &mut session,
        &mut renderer,
        &mut input,
        &mut pal,
    )
    .unwrap();
    assert!(scx2.lines[0].starts_with("BENCH_SCX_OK sched_ext=enabled:kest_scx "));
    assert_eq!(pal.sched_ext_state().unwrap(), "enabled:kest_scx");

    let st = handle_serial_command(
        "SCX_STATUS",
        &mut session,
        &mut renderer,
        &mut input,
        &mut pal,
    )
    .unwrap();
    assert_eq!(st.lines, vec!["SCX_OK state=enabled:kest_scx"]);

    session
        .exec_terminal_line("kest sched eevdf", &mut pal)
        .unwrap();
    assert_eq!(pal.sched_ext_state().unwrap(), "disabled");
    // Read-only `kest sched status` must NOT mutate scheduler state.
    session
        .exec_terminal_line("kest sched status", &mut pal)
        .unwrap();
    assert_eq!(pal.sched_ext_state().unwrap(), "disabled");
    session
        .exec_terminal_line("kest sched scx", &mut pal)
        .unwrap();
    assert_eq!(pal.sched_ext_state().unwrap(), "enabled:kest_scx");

    // Verify SystemStatus::summary_chip formatting + wide (1280x720) live bar rendering.
    let mut chip_status = kest_shell::SystemStatus::default();
    assert_eq!(chip_status.summary_chip(), "Net V:75% B:100%");
    chip_status.sched_label = Some(String::new());
    assert_eq!(chip_status.summary_chip(), "Net V:75% B:100%");
    chip_status.sched_label = Some(String::from("SCX"));
    chip_status.ram_used_mb = Some(23);
    assert_eq!(chip_status.summary_chip(), "SCX 23M Net V:75% B:100%");

    let mut wide_session =
        DesktopSession::boot(&mut pal, "/data/state/wide.kdb", 1280, 720).unwrap();
    wide_session.set_deterministic_mode(false);
    assert!(wide_session.update_system_telemetry(&pal));
    assert!(!wide_session.update_system_telemetry(&pal));
    let mut fb_live = Framebuffer::new(1280, 720).unwrap();
    wide_session
        .render_to_framebuffer(&mut fb_live, &pal)
        .unwrap();
    let mut fb_det = Framebuffer::new(1280, 720).unwrap();
    wide_session.set_deterministic_mode(true);
    wide_session
        .render_to_framebuffer(&mut fb_det, &pal)
        .unwrap();
    assert_ne!(fb_live.crc32(), fb_det.crc32());
}

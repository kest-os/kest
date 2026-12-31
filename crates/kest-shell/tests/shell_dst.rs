//! Tier 1 deterministic simulation tests (DST) for `kest-shell`.
//!
//! Covers:
//! 1. WCAG 2.1 contrast enforcement on built-in Dark/Light themes, all rendered pairs, & `set_custom_palette`
//! 2. Single-frame live Dark -> Light theme switch & Quick Settings commits via `StateStore` (`SimPal`)
//! 3. Status bar hit-testing, fuzzy launcher navigation, notification expiry, & keybinding guide
//! 4. Lock screen credential redaction, input isolation, clock-driven backoff, & fail-closed `kest-cap` prompts
//! 5. Seeded (`SEED` env var, default `42`) deterministic rendering & bit-identical framebuffer `crc32()`
//! 6. Regression tests for HiDPI/multi-monitor hit alignment (C1), failed commit reconciliation (I1),
//!    explicit scale reconciliation (I2), state hydration/delta parity (I3), stale hit invalidation &
//!    launcher ID binding (I4), pointer gesture ownership (I5), responsive `320x240` & launcher
//!    scrolling (I7), transactional `DrawList` staging (I8), typable PIN & fixed-len verify (I9),
//!    and clock tick / Unicode fuzzy / Critical notification retention / fail-closed queue-full (M1-M4).

use kest_cap::AppId;
use kest_compositor::{
    Compositor, CompositorConfig, Insets, KeyEvent, KeyMods, LayoutMode, OutputId, OutputState,
    PointerButton, PointerEvent, SCALE_100, SCALE_125, SCALE_150, SCALE_200, ThemeMode, WindowMode,
    WorkspaceId,
};
use kest_gfx::{Color, DrawCmd, DrawList, Framebuffer, MAX_DRAW_COMMANDS, Rect};
use kest_pal::{Clock, OwnedCapabilityGrant, SimFault, SimPal, SimRng};
use kest_proto::{CapabilityKind, Error};
use kest_shell::{
    AppEntry, AppLauncher, BAR_HEIGHT, DesktopShell, HitTarget, LOCKOUT_DURATION_NS,
    LockAttemptResult, LockScreen, MAX_FAILED_ATTEMPTS, MAX_NOTIFICATIONS, MAX_PENDING_PROMPTS,
    MAX_PIN_LEN, MAX_QUERY_LEN, MIN_TEXT_CONTRAST, MIN_UI_CONTRAST, PermissionDecision,
    QuickSettingControl, ShellAction, SystemStatus, ThemePalette, Urgency, fuzzy_score, keycodes,
};
use kest_state::{OwnedStateKey, OwnedStateValue, StateChange, StateStore};

fn test_seed() -> u64 {
    std::env::var("SEED")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(42)
}

fn rect_center(r: Rect) -> (i32, i32) {
    (r.x + (r.width / 2) as i32, r.y + (r.height / 2) as i32)
}

fn key_press(keycode: u32, mods: KeyMods, ts: u64) -> KeyEvent {
    KeyEvent {
        keycode,
        pressed: true,
        mods,
        timestamp_ns: ts,
    }
}

fn setup_desktop(pal: &SimPal, pin: &str) -> (Compositor, DesktopShell, OutputId, SystemStatus) {
    let mut comp = Compositor::new(CompositorConfig::default());
    let oid = OutputId(1);
    comp.add_output(OutputState::new(oid, "SIM-1", (0, 0), (1280, 720), SCALE_100, 60).unwrap())
        .unwrap();
    let shell = DesktopShell::new(pin).unwrap();
    shell.sync_compositor_insets(&mut comp, pal);
    let status = SystemStatus {
        clock_label: None,
        battery_pct: Some(88),
        battery_charging: true,
        network_label: String::from("WiFi"),
        volume_pct: 65,
        sched_label: None,
        ram_used_mb: None,
    };
    (comp, shell, oid, status)
}

fn type_ascii_keys(shell: &mut DesktopShell, text: &str, clock: &dyn Clock) {
    for ch in text.chars() {
        let (code, shift) = char_to_evdev(ch);
        let mods = KeyMods {
            shift,
            ..KeyMods::NONE
        };
        let _ = shell.handle_key(key_press(code, mods, clock.now_monotonic_ns()), clock);
    }
}

fn char_to_evdev(ch: char) -> (u32, bool) {
    use keycodes::*;
    match ch {
        '0' => (KEY_0, false),
        '1' => (KEY_1, false),
        '!' => (KEY_1, true),
        '2' => (KEY_2, false),
        '3' => (KEY_3, false),
        '4' => (KEY_4, false),
        '5' => (KEY_5, false),
        '6' => (KEY_6, false),
        '7' => (KEY_7, false),
        '8' => (KEY_8, false),
        '9' => (KEY_9, false),
        'a' => (KEY_A, false),
        'b' => (KEY_B, false),
        'c' => (KEY_C, false),
        'd' => (KEY_D, false),
        'e' => (KEY_E, false),
        'f' => (KEY_F, false),
        'g' => (KEY_G, false),
        'h' => (KEY_H, false),
        'i' => (KEY_I, false),
        'j' => (KEY_J, false),
        'k' => (KEY_K, false),
        'K' => (KEY_K, true),
        'l' => (KEY_L, false),
        'm' => (KEY_M, false),
        'n' => (KEY_N, false),
        'o' => (KEY_O, false),
        'p' => (KEY_P, false),
        'q' => (KEY_Q, false),
        'r' => (KEY_R, false),
        's' => (KEY_S, false),
        't' => (KEY_T, false),
        'u' => (KEY_U, false),
        'v' => (KEY_V, false),
        'w' => (KEY_W, false),
        'x' => (KEY_X, false),
        'y' => (KEY_Y, false),
        'z' => (KEY_Z, false),
        ' ' => (KEY_SPACE, false),
        '-' => (KEY_MINUS, false),
        '/' => (KEY_SLASH, false),
        '?' => (KEY_SLASH, true),
        other => panic!("unsupported test char {other:?}"),
    }
}

#[test]
fn wcag_contrast_enforcement_and_planted_violations() {
    let dark = ThemePalette::dark();
    let light = ThemePalette::light();
    assert_eq!(
        dark.validate_wcag(),
        Ok(()),
        "Dark theme must pass WCAG 2.1"
    );
    assert_eq!(
        light.validate_wcag(),
        Ok(()),
        "Light theme must pass WCAG 2.1"
    );
    assert_eq!(dark.to_chrome_palette().window_bg, dark.surface_bg);
    assert_eq!(light.to_chrome_palette().window_bg, light.surface_bg);

    let mut shell = DesktopShell::new("1234").unwrap();
    assert!(shell.set_custom_palette(light).is_ok());
    assert_eq!(shell.theme_mode(), ThemeMode::Light);

    // Planted violation 1: low-contrast normal text (< 4.5:1)
    let mut bad_text = dark;
    bad_text.text_primary = Color::from_hex(0x283040);
    let errs = bad_text
        .validate_wcag()
        .expect_err("low-contrast text must fail");
    let v = errs
        .iter()
        .find(|e| e.pair == "text_primary on surface_bg")
        .expect("expected exact pair text_primary on surface_bg");
    assert!(v.ratio < MIN_TEXT_CONTRAST);
    assert_eq!(v.required, MIN_TEXT_CONTRAST);
    assert_eq!(shell.set_custom_palette(bad_text), Err(Error::InvalidInput));
    assert_eq!(shell.theme_mode(), ThemeMode::Light);

    // Planted violation 2: low-contrast accent_text on accent (< 4.5:1)
    let mut bad_accent_txt = light;
    bad_accent_txt.accent_text = Color::from_hex(0x2B72D6);
    let errs = bad_accent_txt
        .validate_wcag()
        .expect_err("low-contrast accent_text must fail");
    let v = errs
        .iter()
        .find(|e| e.pair == "accent_text on accent")
        .expect("expected exact pair accent_text on accent");
    assert!(v.ratio < MIN_TEXT_CONTRAST);

    // Planted violation 3: low-contrast border_focus (< 3.0:1)
    let mut bad_border = dark;
    bad_border.border_focus = Color::from_hex(0x1D2534);
    let errs = bad_border
        .validate_wcag()
        .expect_err("low-contrast border_focus must fail");
    let v = errs
        .iter()
        .find(|e| e.pair == "border_focus on surface_bg")
        .expect("expected exact pair border_focus on surface_bg");
    assert!(v.ratio < MIN_UI_CONTRAST);

    // Planted violation 4: status_warn = #777777 on panel_bg / surface_bg (< 4.5:1 text)
    let mut bad_warn = dark;
    bad_warn.status_warn = Color::from_hex(0x777777);
    let errs = bad_warn
        .validate_wcag()
        .expect_err("status_warn #777777 must fail 4.5:1");
    assert!(
        errs.iter()
            .any(|e| e.pair == "status_warn on panel_bg" && e.required == MIN_TEXT_CONTRAST),
        "expected status_warn on panel_bg violation, got {errs:?}"
    );
    assert_eq!(shell.set_custom_palette(bad_warn), Err(Error::InvalidInput));

    // Planted violation 5: low accent on surface_elevated (< 4.5:1)
    let mut bad_accent_elev = dark;
    bad_accent_elev.accent = Color::from_hex(0x304568);
    bad_accent_elev.accent_text = Color::WHITE;
    let errs = bad_accent_elev
        .validate_wcag()
        .expect_err("low accent/surface_elevated must fail");
    assert!(
        errs.iter()
            .any(|e| e.pair == "accent on surface_elevated" && e.required == MIN_TEXT_CONTRAST),
        "expected accent on surface_elevated violation, got {errs:?}"
    );
    assert_eq!(
        shell.set_custom_palette(bad_accent_elev),
        Err(Error::InvalidInput)
    );

    // Planted violation 6: low text_secondary on surface_elevated (< 4.5:1)
    let mut bad_sec_elev = light;
    bad_sec_elev.text_secondary = Color::from_hex(0x9AA5B4);
    let errs = bad_sec_elev
        .validate_wcag()
        .expect_err("low text_secondary/surface_elevated must fail");
    assert!(
        errs.iter().any(|e| {
            e.pair == "text_secondary on surface_elevated" && e.required == MIN_TEXT_CONTRAST
        }),
        "expected text_secondary on surface_elevated violation, got {errs:?}"
    );
    assert_eq!(
        shell.set_custom_palette(bad_sec_elev),
        Err(Error::InvalidInput)
    );

    // Planted violation 7: low status_danger (< 4.5:1 text)
    let mut bad_danger = light;
    bad_danger.status_danger = Color::from_hex(0xF0C0C0);
    let errs = bad_danger
        .validate_wcag()
        .expect_err("low-contrast status_danger must fail");
    assert!(
        errs.iter()
            .any(|e| e.pair == "status_danger on surface_bg" && e.ratio < MIN_TEXT_CONTRAST)
    );
    assert!(
        errs.iter()
            .any(|e| e.pair == "status_danger on panel_bg" && e.ratio < MIN_TEXT_CONTRAST)
    );
}

#[test]
fn single_frame_live_dark_to_light_theme_switch_via_state_store() {
    let mut pal = SimPal::new(test_seed());
    let mut store = StateStore::open(&pal, "/data/state/shell").unwrap();
    let (mut comp, mut shell, oid, status) = setup_desktop(&pal, "9517");

    assert_eq!(
        comp.output(oid).unwrap().insets,
        Insets::new(BAR_HEIGHT, 0, 0, 0)
    );

    let win_id = comp
        .open_window(
            "Kest Terminal",
            "kest.terminal",
            WindowMode::Tiled,
            None,
            &pal,
        )
        .unwrap();
    shell
        .notifications_mut()
        .push(
            "System",
            "Update Ready",
            "Kest OS image verified",
            Urgency::Normal,
            &pal,
        )
        .unwrap();

    let mut fb_dark = Framebuffer::new(1280, 720).unwrap();
    let dark_list = shell
        .rasterize_desktop_frame(&comp, oid, &status, &pal, &mut fb_dark)
        .unwrap();
    dark_list.validate().unwrap();
    assert_eq!(shell.theme_mode(), ThemeMode::Dark);

    // Open Quick Settings via clicking the bar pill, re-render, then click Light theme button.
    let qs_rect = shell
        .hit_map_for(oid)
        .unwrap()
        .rect_for(&HitTarget::QuickSettingsToggle)
        .expect("QS button must be present");
    let (qx, qy) = rect_center(qs_rect);
    assert_eq!(
        shell.handle_pointer_click(qx, qy, PointerButton::Left, &comp, &pal),
        ShellAction::Consumed
    );
    assert!(shell.quick_settings().is_open());

    let mut fb_qs = Framebuffer::new(1280, 720).unwrap();
    shell
        .rasterize_desktop_frame(&comp, oid, &status, &pal, &mut fb_qs)
        .unwrap();

    let light_btn = shell
        .hit_map_for(oid)
        .unwrap()
        .rect_for(&HitTarget::QuickSetting(QuickSettingControl::SetTheme(
            ThemeMode::Light,
        )))
        .expect("Light button must be painted in Quick Settings");
    let (lx, ly) = rect_center(light_btn);
    let action = shell.handle_pointer_click(lx, ly, PointerButton::Left, &comp, &pal);
    assert_eq!(
        action,
        ShellAction::ApplyQuickSetting(QuickSettingControl::SetTheme(ThemeMode::Light))
    );

    let changes = shell
        .apply_quick_setting(
            QuickSettingControl::SetTheme(ThemeMode::Light),
            &mut store,
            &mut comp,
            &mut pal,
        )
        .unwrap();
    assert_eq!(changes.len(), 1);
    assert_eq!(
        store.get("theme.mode"),
        Some(&OwnedStateValue::Text(String::from("light")))
    );
    assert_eq!(shell.theme_mode(), ThemeMode::Light);
    assert_eq!(comp.config().theme, ThemeMode::Light);

    shell.quick_settings_mut().close();

    let mut fb_light = Framebuffer::new(1280, 720).unwrap();
    let light_list = shell
        .rasterize_desktop_frame(&comp, oid, &status, &pal, &mut fb_light)
        .unwrap();
    light_list.validate().unwrap();
    assert_ne!(fb_dark.crc32(), fb_light.crc32());

    let wp_dark = fb_dark.get_pixel_rgb(2, BAR_HEIGHT + 2).unwrap();
    let wp_light = fb_light.get_pixel_rgb(2, BAR_HEIGHT + 2).unwrap();
    assert_ne!(
        wp_dark, wp_light,
        "wallpaper pixels must reflect live Light theme"
    );

    let bar_dark = fb_dark.get_pixel_rgb(450, 4).unwrap();
    let bar_light = fb_light.get_pixel_rgb(450, 4).unwrap();
    assert_ne!(
        bar_dark, bar_light,
        "status bar pixels must reflect live Light theme"
    );

    let win_rect = comp.window(win_id).unwrap().animated_rect;
    let wx = (win_rect.x + 20) as u32;
    let wy = (win_rect.y + 8) as u32;
    let win_dark = fb_dark.get_pixel_rgb(wx, wy).unwrap();
    let win_light = fb_light.get_pixel_rgb(wx, wy).unwrap();
    assert_ne!(
        win_dark, win_light,
        "window chrome pixels must reflect live Light theme"
    );

    shell
        .apply_quick_setting(
            QuickSettingControl::SetLayout(LayoutMode::MasterStack),
            &mut store,
            &mut comp,
            &mut pal,
        )
        .unwrap();
    shell
        .apply_quick_setting(
            QuickSettingControl::SetScale(SCALE_125),
            &mut store,
            &mut comp,
            &mut pal,
        )
        .unwrap();
    shell
        .apply_quick_setting(
            QuickSettingControl::OuterGapInc,
            &mut store,
            &mut comp,
            &mut pal,
        )
        .unwrap();
    shell
        .apply_quick_setting(
            QuickSettingControl::ToggleReducedMotion,
            &mut store,
            &mut comp,
            &mut pal,
        )
        .unwrap();
    shell
        .apply_quick_setting(
            QuickSettingControl::ToggleDnd,
            &mut store,
            &mut comp,
            &mut pal,
        )
        .unwrap();

    assert_eq!(comp.config().layout, LayoutMode::MasterStack);
    assert_eq!(comp.config().scale_120, SCALE_125);
    assert_eq!(comp.config().outer_gap, 12);
    assert!(comp.config().reduced_motion);
    assert!(shell.notifications().is_dnd());
    assert_eq!(store.get("shell.dnd"), Some(&OwnedStateValue::Bool(true)));

    let mut restored = DesktopShell::new("9517").unwrap();
    assert!(restored.apply_state_store(&store));
    assert_eq!(restored.theme_mode(), ThemeMode::Light);
    assert!(restored.notifications().is_dnd());
    assert_eq!(restored.quick_settings().state().scale_120, SCALE_125);
    assert_eq!(restored.quick_settings().state().outer_gap, 12);
}

#[test]
fn hit_testing_launcher_notifications_and_keybinding_guide() {
    let mut pal = SimPal::new(test_seed());
    let (mut comp, mut shell, oid, status) = setup_desktop(&pal, "4242");
    let mut fb = Framebuffer::new(1280, 720).unwrap();

    // Open a window on workspace 2 to also verify occupied inactive workspace indicator renders.
    comp.open_window_on(
        oid,
        Some(WorkspaceId::new(2).unwrap()),
        "BG App",
        "kest.bg",
        WindowMode::Tiled,
        None,
        &pal,
    )
    .unwrap();

    // 1. Click every workspace pill 1..=9 (re-rendering after each state transition)
    for ws in 1u8..=9u8 {
        shell
            .rasterize_desktop_frame(&comp, oid, &status, &pal, &mut fb)
            .unwrap();
        let r = shell
            .hit_map_for(oid)
            .unwrap()
            .rect_for(&HitTarget::WorkspacePill(ws))
            .unwrap_or_else(|| panic!("workspace pill {ws} missing"));
        let (x, y) = rect_center(r);
        assert_eq!(
            shell.handle_pointer_click(x, y, PointerButton::Left, &comp, &pal),
            ShellAction::SwitchWorkspace(ws)
        );
        comp.switch_workspace(WorkspaceId::new(ws).unwrap(), &pal)
            .unwrap();
    }

    // 2. Click Layout badge & Theme toggle
    shell
        .rasterize_desktop_frame(&comp, oid, &status, &pal, &mut fb)
        .unwrap();
    let layout_r = shell
        .hit_map_for(oid)
        .unwrap()
        .rect_for(&HitTarget::LayoutBadge)
        .unwrap();
    assert_eq!(
        shell.handle_pointer_click(
            rect_center(layout_r).0,
            rect_center(layout_r).1,
            PointerButton::Left,
            &comp,
            &pal
        ),
        ShellAction::CycleLayout
    );

    let theme_r = shell
        .hit_map_for(oid)
        .unwrap()
        .rect_for(&HitTarget::ThemeToggle)
        .unwrap();
    assert_eq!(
        shell.handle_pointer_click(
            rect_center(theme_r).0,
            rect_center(theme_r).1,
            PointerButton::Left,
            &comp,
            &pal
        ),
        ShellAction::ToggleTheme
    );
    assert_eq!(shell.theme_mode(), ThemeMode::Light);

    // 3. Click Quick Settings toggle, re-render, then Keybinding Guide button & close
    shell
        .rasterize_desktop_frame(&comp, oid, &status, &pal, &mut fb)
        .unwrap();
    let qs_r = shell
        .hit_map_for(oid)
        .unwrap()
        .rect_for(&HitTarget::QuickSettingsToggle)
        .unwrap();
    assert_eq!(
        shell.handle_pointer_click(
            rect_center(qs_r).0,
            rect_center(qs_r).1,
            PointerButton::Left,
            &comp,
            &pal
        ),
        ShellAction::Consumed
    );
    assert!(shell.quick_settings().is_open());

    shell
        .rasterize_desktop_frame(&comp, oid, &status, &pal, &mut fb)
        .unwrap();
    // Clicking QuickSettingsBackdrop closes Quick Settings before clicking Guide
    let guide_r = shell
        .hit_map_for(oid)
        .unwrap()
        .rect_for(&HitTarget::KeybindingGuideButton)
        .unwrap();
    // Note: while Quick Settings is open its backdrop sits above the bar; close it first cleanly.
    shell.quick_settings_mut().close();
    shell
        .rasterize_desktop_frame(&comp, oid, &status, &pal, &mut fb)
        .unwrap();
    assert_eq!(
        shell.handle_pointer_click(
            rect_center(guide_r).0,
            rect_center(guide_r).1,
            PointerButton::Left,
            &comp,
            &pal
        ),
        ShellAction::Consumed
    );
    assert!(shell.keybinding_guide().is_open());

    shell
        .rasterize_desktop_frame(&comp, oid, &status, &pal, &mut fb)
        .unwrap();
    let close_guide = shell
        .hit_map_for(oid)
        .unwrap()
        .rect_for(&HitTarget::KeybindingGuideClose)
        .expect("guide close button");
    assert_eq!(
        shell.handle_pointer_click(
            rect_center(close_guide).0,
            rect_center(close_guide).1,
            PointerButton::Left,
            &comp,
            &pal
        ),
        ShellAction::Consumed
    );
    assert!(!shell.keybinding_guide().is_open());

    // 4. Launcher fuzzy query, arrow navigation, Enter launch, Escape close, & click-by-ID launch
    shell
        .rasterize_desktop_frame(&comp, oid, &status, &pal, &mut fb)
        .unwrap();
    let launcher_btn = shell
        .hit_map_for(oid)
        .unwrap()
        .rect_for(&HitTarget::LauncherButton)
        .unwrap();
    assert_eq!(
        shell.handle_pointer_click(
            rect_center(launcher_btn).0,
            rect_center(launcher_btn).1,
            PointerButton::Left,
            &comp,
            &pal
        ),
        ShellAction::Consumed
    );
    assert!(shell.launcher().is_open());

    let catalog = shell.launcher().catalog();
    let term = catalog.iter().find(|e| e.id == "kest.terminal").unwrap();
    let monitor = catalog.iter().find(|e| e.id == "kest.monitor").unwrap();
    assert!(fuzzy_score("ter", term).unwrap() > fuzzy_score("trm", term).unwrap());
    assert!(fuzzy_score("mon", monitor).is_some());

    type_ascii_keys(&mut shell, "mon", &pal);
    assert_eq!(shell.launcher().query(), "mon");
    assert_eq!(
        shell.launcher().selected_entry().unwrap().id,
        "kest.monitor"
    );

    shell.handle_key(
        key_press(
            keycodes::KEY_BACKSPACE,
            KeyMods::NONE,
            pal.now_monotonic_ns(),
        ),
        &pal,
    );
    assert_eq!(shell.launcher().query(), "mo");
    shell.handle_key(
        key_press(keycodes::KEY_ESC, KeyMods::NONE, pal.now_monotonic_ns()),
        &pal,
    );
    assert!(!shell.launcher().is_open());

    shell.handle_key(
        key_press(keycodes::KEY_SPACE, KeyMods::SUPER, pal.now_monotonic_ns()),
        &pal,
    );
    assert!(shell.launcher().is_open());
    shell.handle_key(
        key_press(keycodes::KEY_DOWN, KeyMods::NONE, pal.now_monotonic_ns()),
        &pal,
    );
    assert_eq!(shell.launcher().selected_index(), 1);
    shell.handle_key(
        key_press(keycodes::KEY_UP, KeyMods::NONE, pal.now_monotonic_ns()),
        &pal,
    );
    assert_eq!(shell.launcher().selected_index(), 0);
    match shell.handle_key(
        key_press(keycodes::KEY_ENTER, KeyMods::NONE, pal.now_monotonic_ns()),
        &pal,
    ) {
        ShellAction::LaunchApp(entry) => assert_eq!(entry.id, "kest.terminal"),
        other => panic!("expected LaunchApp, got {other:?}"),
    }
    assert!(!shell.launcher().is_open());

    // Enforce MAX_QUERY_LEN bound & click-to-launch by stable app ID
    shell.launcher_mut().open();
    shell
        .launcher_mut()
        .set_query(&"a".repeat(MAX_QUERY_LEN + 20));
    assert_eq!(shell.launcher().query().len(), MAX_QUERY_LEN);
    shell.launcher_mut().set_query("files");
    shell
        .rasterize_desktop_frame(&comp, oid, &status, &pal, &mut fb)
        .unwrap();
    let item_files = shell
        .hit_map_for(oid)
        .unwrap()
        .rect_for(&HitTarget::LauncherItem(String::from("kest.files")))
        .expect("clickable launcher item bound to kest.files");
    match shell.handle_pointer_click(
        rect_center(item_files).0,
        rect_center(item_files).1,
        PointerButton::Left,
        &comp,
        &pal,
    ) {
        ShellAction::LaunchApp(entry) => assert_eq!(entry.id, "kest.files"),
        other => panic!("expected click launch kest.files, got {other:?}"),
    }
    assert!(!shell.launcher().is_open());

    // Keybinding guide Super+? shortcut + Escape close
    assert_eq!(
        shell.handle_key(
            key_press(
                keycodes::KEY_SLASH,
                KeyMods::SUPER_SHIFT,
                pal.now_monotonic_ns()
            ),
            &pal
        ),
        ShellAction::Consumed
    );
    assert!(shell.keybinding_guide().is_open());
    assert_eq!(
        shell.handle_key(
            key_press(keycodes::KEY_ESC, KeyMods::NONE, pal.now_monotonic_ns()),
            &pal
        ),
        ShellAction::Consumed
    );
    assert!(!shell.keybinding_guide().is_open());

    // 5. Notifications: creation, SimClock expiry, Critical persistence, DND, & click dismiss/clear
    let n_normal = shell
        .notifications_mut()
        .push(
            "Files",
            "Copy Complete",
            "Copied 12 files",
            Urgency::Normal,
            &pal,
        )
        .unwrap();
    let n_crit = shell
        .notifications_mut()
        .push(
            "Power",
            "Battery Critical",
            "Plug in charger now",
            Urgency::Critical,
            &pal,
        )
        .unwrap();
    shell
        .rasterize_desktop_frame(&comp, oid, &status, &pal, &mut fb)
        .unwrap();

    let dismiss_r = shell
        .hit_map_for(oid)
        .unwrap()
        .rect_for(&HitTarget::NotificationDismiss(n_normal))
        .expect("dismiss hit target for normal toast");
    assert_eq!(
        shell.handle_pointer_click(
            rect_center(dismiss_r).0,
            rect_center(dismiss_r).1,
            PointerButton::Left,
            &comp,
            &pal
        ),
        ShellAction::NotificationDismissed(n_normal)
    );
    assert!(shell.notifications().get(n_normal).is_none());

    let n_expiring = shell
        .notifications_mut()
        .push("Notes", "Saved", "Draft synced", Urgency::Low, &pal)
        .unwrap();
    pal.sleep_ns(6_000_000_000);
    assert!(shell.tick(&pal));
    assert!(shell.notifications().get(n_expiring).is_none());
    assert!(shell.notifications().get(n_crit).is_some());

    for i in 0..(MAX_NOTIFICATIONS + 8) {
        let _ = shell.notifications_mut().push(
            "Stress",
            format!("Event {i}"),
            "Payload",
            Urgency::Normal,
            &pal,
        );
    }
    assert_eq!(shell.notifications().len(), MAX_NOTIFICATIONS);
    assert!(shell.notifications().get(n_crit).is_some());

    shell.notifications_mut().set_dnd(true);
    let visible_dnd = shell.notifications().visible_toasts();
    assert_eq!(visible_dnd.len(), 1);
    assert_eq!(visible_dnd[0].id, n_crit);
    shell.notifications_mut().set_dnd(false);

    shell
        .rasterize_desktop_frame(&comp, oid, &status, &pal, &mut fb)
        .unwrap();
    let bell_r = shell
        .hit_map_for(oid)
        .unwrap()
        .rect_for(&HitTarget::NotificationBell)
        .expect("notification bell on bar");
    assert_eq!(
        shell.handle_pointer_click(
            rect_center(bell_r).0,
            rect_center(bell_r).1,
            PointerButton::Left,
            &comp,
            &pal
        ),
        ShellAction::Consumed
    );
    assert!(shell.notifications().is_center_open());
    shell
        .rasterize_desktop_frame(&comp, oid, &status, &pal, &mut fb)
        .unwrap();
    let clear_r = shell
        .hit_map_for(oid)
        .unwrap()
        .rect_for(&HitTarget::NotificationClearAll)
        .expect("Clear All hit target");
    assert_eq!(
        shell.handle_pointer_click(
            rect_center(clear_r).0,
            rect_center(clear_r).1,
            PointerButton::Left,
            &comp,
            &pal
        ),
        ShellAction::NotificationsCleared(MAX_NOTIFICATIONS)
    );
    assert!(shell.notifications().is_empty());

    shell
        .rasterize_desktop_frame(&comp, oid, &status, &pal, &mut fb)
        .unwrap();
    let lock_r = shell
        .hit_map_for(oid)
        .unwrap()
        .rect_for(&HitTarget::LockButton)
        .unwrap();
    assert_eq!(
        shell.handle_pointer_click(
            rect_center(lock_r).0,
            rect_center(lock_r).1,
            PointerButton::Left,
            &comp,
            &pal
        ),
        ShellAction::LockChanged(true)
    );
    assert!(shell.lock_screen().is_locked());
}

#[test]
fn lock_screen_security_redaction_and_fail_closed_permission_prompts() {
    let mut pal = SimPal::new(test_seed());
    let secret_pin = "839271";
    let (comp, mut shell, oid, status) = setup_desktop(&pal, secret_pin);
    let mut fb = Framebuffer::new(1280, 720).unwrap();

    shell
        .rasterize_desktop_frame(&comp, oid, &status, &pal, &mut fb)
        .unwrap();
    let launcher_bar_xy = rect_center(
        shell
            .hit_map_for(oid)
            .unwrap()
            .rect_for(&HitTarget::LauncherButton)
            .unwrap(),
    );
    let theme_bar_xy = rect_center(
        shell
            .hit_map_for(oid)
            .unwrap()
            .rect_for(&HitTarget::ThemeToggle)
            .unwrap(),
    );

    assert_eq!(
        shell.handle_key(
            key_press(keycodes::KEY_L, KeyMods::SUPER, pal.now_monotonic_ns()),
            &pal
        ),
        ShellAction::LockChanged(true)
    );
    assert!(shell.lock_screen().is_locked());

    shell
        .rasterize_desktop_frame(&comp, oid, &status, &pal, &mut fb)
        .unwrap();
    let locked_hits = shell.hit_map_for(oid).unwrap();
    assert!(locked_hits.rect_for(&HitTarget::LauncherButton).is_none());
    assert!(locked_hits.rect_for(&HitTarget::ThemeToggle).is_none());
    assert!(locked_hits.rect_for(&HitTarget::LockScreenShield).is_some());

    assert_eq!(
        shell.handle_pointer_click(
            launcher_bar_xy.0,
            launcher_bar_xy.1,
            PointerButton::Left,
            &comp,
            &pal
        ),
        ShellAction::Consumed
    );
    assert_eq!(
        shell.handle_pointer_click(
            theme_bar_xy.0,
            theme_bar_xy.1,
            PointerButton::Left,
            &comp,
            &pal
        ),
        ShellAction::Consumed
    );
    assert_eq!(
        shell.handle_key(
            key_press(keycodes::KEY_SPACE, KeyMods::SUPER, pal.now_monotonic_ns()),
            &pal
        ),
        ShellAction::Consumed
    );
    assert_eq!(
        shell.handle_key(
            key_press(keycodes::KEY_T, KeyMods::SUPER, pal.now_monotonic_ns()),
            &pal
        ),
        ShellAction::Consumed
    );
    assert!(!shell.launcher().is_open());
    assert_eq!(shell.theme_mode(), ThemeMode::Dark);

    let typed_wrong = "999111";
    type_ascii_keys(&mut shell, typed_wrong, &pal);
    assert_eq!(shell.lock_screen().masked_input(), "●●●●●●");
    let dbg_str = format!("{shell:?}");
    assert!(!dbg_str.contains(secret_pin));
    assert!(!dbg_str.contains(typed_wrong));
    assert!(dbg_str.contains("<REDACTED>"));

    for attempt in 1..=MAX_FAILED_ATTEMPTS {
        if attempt > 1 {
            type_ascii_keys(&mut shell, "000000", &pal);
        }
        let res = shell.lock_screen_mut().submit(pal.now_monotonic_ns());
        if attempt < MAX_FAILED_ATTEMPTS {
            assert_eq!(
                res,
                LockAttemptResult::InvalidPin {
                    attempts_remaining: MAX_FAILED_ATTEMPTS - attempt
                }
            );
        } else {
            assert_eq!(
                res,
                LockAttemptResult::LockedOut {
                    remaining_ns: LOCKOUT_DURATION_NS
                }
            );
        }
    }
    assert!(shell.lock_screen().is_locked_out(pal.now_monotonic_ns()));

    pal.sleep_ns(10_000_000_000);
    assert!(shell.lock_screen().is_locked_out(pal.now_monotonic_ns()));
    assert!(
        !shell
            .lock_screen_mut()
            .push_char('8', pal.now_monotonic_ns())
    );
    assert!(matches!(
        shell.lock_screen_mut().submit(pal.now_monotonic_ns()),
        LockAttemptResult::LockedOut { remaining_ns } if remaining_ns == 20_000_000_000
    ));
    assert!(shell.lock_screen().is_locked());

    pal.sleep_ns(20_000_000_000);
    assert!(!shell.lock_screen().is_locked_out(pal.now_monotonic_ns()));
    type_ascii_keys(&mut shell, secret_pin, &pal);
    assert!(!format!("{shell:?}").contains(secret_pin));
    assert_eq!(
        shell.handle_key(
            key_press(keycodes::KEY_ENTER, KeyMods::NONE, pal.now_monotonic_ns()),
            &pal
        ),
        ShellAction::LockChanged(false)
    );
    assert!(!shell.lock_screen().is_locked());

    // Permission prompt queue: bounded + fail-closed (M4 + core)
    let app = AppId::new("kest.notes").unwrap();
    let cap_read = OwnedCapabilityGrant::new(CapabilityKind::ReadPath, "/data/docs", true).unwrap();
    let cap_net = OwnedCapabilityGrant::new(CapabilityKind::NetClient, "*", false).unwrap();
    let cap_audio = OwnedCapabilityGrant::new(CapabilityKind::Audio, "default", false).unwrap();

    for i in 0..MAX_PENDING_PROMPTS {
        shell
            .permissions_mut()
            .enqueue(app.clone(), cap_read.clone(), format!("Read file #{i}"))
            .unwrap();
    }
    assert_eq!(
        shell
            .permissions_mut()
            .enqueue(app.clone(), cap_read.clone(), "Overflow"),
        Err(Error::WouldBlock)
    );
    assert_eq!(
        shell.permissions_mut().enqueue_or_deny(
            app.clone(),
            cap_read.clone(),
            "Overflow fail-closed"
        ),
        Err(PermissionDecision::Deny)
    );

    while shell.permissions_mut().dismiss_fail_closed().is_some() {}
    let id1 = shell
        .permissions_mut()
        .enqueue(app.clone(), cap_read.clone(), "Open user document")
        .unwrap();
    let id2 = shell
        .permissions_mut()
        .enqueue(app.clone(), cap_net, "Check for updates")
        .unwrap();
    let id3 = shell
        .permissions_mut()
        .enqueue(app.clone(), cap_audio, "Play notification chime")
        .unwrap();
    let id4 = shell
        .permissions_mut()
        .enqueue(app, cap_read, "Inspect workspace")
        .unwrap();

    shell
        .rasterize_desktop_frame(&comp, oid, &status, &pal, &mut fb)
        .unwrap();
    assert_eq!(
        shell.handle_pointer_click(4, 4, PointerButton::Left, &comp, &pal),
        ShellAction::Consumed
    );
    assert_eq!(shell.permissions().pending_count(), 4);

    match shell.handle_key(
        key_press(keycodes::KEY_ESC, KeyMods::NONE, pal.now_monotonic_ns()),
        &pal,
    ) {
        ShellAction::PermissionResolved(res) => {
            assert_eq!(res.request.id, id1);
            assert_eq!(res.decision, PermissionDecision::Deny);
        }
        other => panic!("Escape must resolve to Deny, got {other:?}"),
    }

    shell.handle_key(
        key_press(keycodes::KEY_RIGHT, KeyMods::NONE, pal.now_monotonic_ns()),
        &pal,
    );
    match shell.handle_key(
        key_press(keycodes::KEY_ENTER, KeyMods::NONE, pal.now_monotonic_ns()),
        &pal,
    ) {
        ShellAction::PermissionResolved(res) => {
            assert_eq!(res.request.id, id2);
            assert_eq!(res.decision, PermissionDecision::AllowOnce);
        }
        other => panic!("expected AllowOnce, got {other:?}"),
    }

    shell
        .rasterize_desktop_frame(&comp, oid, &status, &pal, &mut fb)
        .unwrap();
    let allow_always_r = shell
        .hit_map_for(oid)
        .unwrap()
        .rect_for(&HitTarget::PermissionButton(
            PermissionDecision::AllowAlways,
        ))
        .expect("Allow Always button");
    match shell.handle_pointer_click(
        rect_center(allow_always_r).0,
        rect_center(allow_always_r).1,
        PointerButton::Left,
        &comp,
        &pal,
    ) {
        ShellAction::PermissionResolved(res) => {
            assert_eq!(res.request.id, id3);
            assert_eq!(res.decision, PermissionDecision::AllowAlways);
        }
        other => panic!("expected AllowAlways, got {other:?}"),
    }

    shell
        .rasterize_desktop_frame(&comp, oid, &status, &pal, &mut fb)
        .unwrap();
    let deny_r = shell
        .hit_map_for(oid)
        .unwrap()
        .rect_for(&HitTarget::PermissionButton(PermissionDecision::Deny))
        .expect("Deny button");
    match shell.handle_pointer_click(
        rect_center(deny_r).0,
        rect_center(deny_r).1,
        PointerButton::Left,
        &comp,
        &pal,
    ) {
        ShellAction::PermissionResolved(res) => {
            assert_eq!(res.request.id, id4);
            assert_eq!(res.decision, PermissionDecision::Deny);
        }
        other => panic!("expected Deny, got {other:?}"),
    }
    assert!(shell.permissions().is_empty());
}

// =========================================================================
// Regression Tests for Cross-Model Review Findings (C1, I1-I9, M1-M4)
// =========================================================================

#[test]
fn c1_hidpi_and_multimonitor_hit_testing_and_inset_alignment() {
    let pal = SimPal::new(test_seed());
    let status = SystemStatus::default();

    // Test 100%, 125%, 150%, and 200% on primary output + second monitor at origin (1280, 0).
    for scale in [SCALE_100, SCALE_125, SCALE_150, SCALE_200] {
        let mut comp = Compositor::new(CompositorConfig::default());
        let oid1 = OutputId(1);
        let oid2 = OutputId(2);
        comp.add_output(OutputState::new(oid1, "DP-1", (0, 0), (1280, 720), scale, 60).unwrap())
            .unwrap();
        let (lw1, _) = comp.output(oid1).unwrap().logical_size();
        comp.add_output(
            OutputState::new(
                oid2,
                "DP-2",
                (lw1.max(1280) as i32, 0),
                (1280, 720),
                SCALE_100,
                60,
            )
            .unwrap(),
        )
        .unwrap();

        let mut shell = DesktopShell::new("1234").unwrap();
        shell.sync_compositor_insets(&mut comp, &pal);

        // Render both outputs so both per-output HitMaps are populated.
        let list1 = shell
            .render_desktop_frame(&comp, oid1, &status, &pal)
            .unwrap();
        let list2 = shell
            .render_desktop_frame(&comp, oid2, &status, &pal)
            .unwrap();
        list1.validate().unwrap();
        list2.validate().unwrap();

        // At 200% (240), bar physical height MUST be 64px matching compositor reserved work area!
        if scale == SCALE_200 {
            let out1 = comp.output(oid1).unwrap();
            let wa_phys = out1.logical_to_physical(out1.work_area());
            assert_eq!(wa_phys.y, 64, "compositor work area at 200% starts at y=64");
            let bar_bg_rect = list1
                .commands()
                .iter()
                .find_map(|c| match c {
                    DrawCmd::Rect { rect, color } if *color == shell.theme().bar_bg => Some(*rect),
                    _ => None,
                })
                .expect("status bar background rect must be emitted");
            assert_eq!(
                bar_bg_rect.height, 64,
                "status bar physical height at 200% must be 64px matching work area"
            );
        }

        // Convert painted physical center of WorkspacePill(5) through OutputState::physical_to_logical
        // on BOTH outputs and assert pointer event hits WorkspacePill(5) every time!
        for (oid, list) in [(oid1, &list1), (oid2, &list2)] {
            let out = comp.output(oid).unwrap();
            let global_r = shell
                .hit_map_for(oid)
                .unwrap()
                .rect_for(&HitTarget::WorkspacePill(5))
                .unwrap_or_else(|| panic!("WorkspacePill(5) missing on {oid:?} at scale {scale}"));
            let phys_r = out.logical_to_physical(global_r);
            assert!(
                list.commands()
                    .iter()
                    .any(|c| matches!(c, DrawCmd::RoundedRect { rect, .. } if *rect == phys_r)),
                "painted DrawList must contain exact physical RoundedRect {phys_r:?} for WorkspacePill(5) on {oid:?} at scale {scale}"
            );
            let (px, py) = rect_center(phys_r);
            let (gx, gy) = out.physical_to_logical(px, py);

            let action = shell.handle_pointer(
                PointerEvent::Button {
                    button: PointerButton::Left,
                    pressed: true,
                    x: gx,
                    y: gy,
                    mods: KeyMods::NONE,
                    timestamp_ns: pal.now_monotonic_ns(),
                },
                &mut comp,
                &pal,
            );
            assert_eq!(
                action,
                ShellAction::SwitchWorkspace(5),
                "physical->logical click failed on {oid:?} at scale {scale}: phys=({px},{py}) global=({gx},{gy}) rect={global_r:?}"
            );
            // Release button cleanly before next output check
            let _ = shell.handle_pointer(
                PointerEvent::Button {
                    button: PointerButton::Left,
                    pressed: false,
                    x: gx,
                    y: gy,
                    mods: KeyMods::NONE,
                    timestamp_ns: pal.now_monotonic_ns(),
                },
                &mut comp,
                &pal,
            );
            // Re-render since clicking invalidated hit maps
            let _ = shell
                .render_desktop_frame(&comp, oid1, &status, &pal)
                .unwrap();
            let _ = shell
                .render_desktop_frame(&comp, oid2, &status, &pal)
                .unwrap();
        }
    }
}

#[test]
fn i1_failed_state_store_commit_reconciles_store_shell_and_compositor() {
    let mut saw_pre_rename = false;
    let mut saw_post_rename = false;

    for seed in 0u64..8u64 {
        let mut pal = SimPal::new(seed);
        let mut store = StateStore::open(&pal, "/data/state/fault_shell").unwrap();
        let (mut comp, mut shell, _oid, _status) = setup_desktop(&pal, "1234");

        // Commit initial clean Dark theme so slot A is populated.
        shell
            .apply_quick_setting(
                QuickSettingControl::SetTheme(ThemeMode::Dark),
                &mut store,
                &mut comp,
                &mut pal,
            )
            .unwrap();

        // Inject FsyncError on the next atomic write (triggers pre_rename or post_rename).
        pal.inject_fault(SimFault::FsyncError).unwrap();
        let res = shell.apply_quick_setting(
            QuickSettingControl::SetTheme(ThemeMode::Light),
            &mut store,
            &mut comp,
            &mut pal,
        );
        assert_eq!(
            res,
            Err(Error::Io),
            "seed {seed}: commit must surface Err(Io)"
        );

        let expected_theme = match store.get("theme.mode") {
            Some(OwnedStateValue::Text(s)) if s == "light" => {
                saw_post_rename = true;
                ThemeMode::Light
            }
            _ => {
                saw_pre_rename = true;
                ThemeMode::Dark
            }
        };

        assert_eq!(
            shell.theme_mode(),
            expected_theme,
            "seed {seed}: shell theme drifted from StateStore after FsyncError"
        );
        assert_eq!(
            shell.quick_settings().state().theme,
            expected_theme,
            "seed {seed}: quick_settings theme drifted from StateStore after FsyncError"
        );
        assert_eq!(
            comp.config().theme,
            expected_theme,
            "seed {seed}: compositor theme drifted from StateStore after FsyncError"
        );
    }

    assert!(
        saw_pre_rename,
        "expected at least one pre-rename FsyncError"
    );
    assert!(
        saw_post_rename,
        "expected at least one post-rename FsyncError"
    );
}

#[test]
fn i2_explicit_set_scale_reconciles_mismatched_output_scale() {
    let mut pal = SimPal::new(test_seed());
    let mut store = StateStore::open(&pal, "/data/state/scale_shell").unwrap();
    let mut comp = Compositor::new(CompositorConfig::default()); // config.scale_120 == 120
    let oid = OutputId(1);
    comp.add_output(OutputState::new(oid, "DP-1", (0, 0), (1920, 1080), SCALE_150, 60).unwrap())
        .unwrap();
    assert_eq!(comp.config().scale_120, SCALE_100);
    assert_eq!(comp.output(oid).unwrap().scale_120, SCALE_150);

    let mut shell = DesktopShell::new("1234").unwrap();
    shell
        .apply_quick_setting(
            QuickSettingControl::SetScale(SCALE_100),
            &mut store,
            &mut comp,
            &mut pal,
        )
        .unwrap();

    assert_eq!(
        comp.output(oid).unwrap().scale_120,
        SCALE_100,
        "output scale must reconcile to 120 even when config.scale_120 was already 120"
    );
}

#[test]
fn i3_state_hydration_and_delta_normalization_parity() {
    let mut pal = SimPal::new(test_seed());
    let mut store = StateStore::open(&pal, "/data/state/parity_shell").unwrap();

    // Start both pairs (hydration pair vs delta pair) in Light + DND=true state.
    let mut tx = store.begin();
    tx.set("theme.mode", OwnedStateValue::Text(String::from("light")))
        .unwrap();
    tx.set("shell.dnd", OwnedStateValue::Bool(true)).unwrap();
    store.commit(&mut pal, tx).unwrap();

    let (mut comp_h, mut shell_h, _, _) = setup_desktop(&pal, "1234");
    let (mut comp_d, mut shell_d, _, _) = setup_desktop(&pal, "1234");
    shell_h.apply_state_store(&store);
    comp_h.apply_state_store(&store, &pal);
    shell_d.apply_state_store(&store);
    comp_d.apply_state_store(&store, &pal);

    // Apply tricky edge values: unknown theme after Light, outer_gap=48, scale=4294967296, invalid shell.dnd.
    let deltas = vec![
        StateChange {
            key: OwnedStateKey::new("theme.mode").unwrap(),
            value: Some(OwnedStateValue::Text(String::from("ultraviolet"))),
        },
        StateChange {
            key: OwnedStateKey::new("compositor.outer_gap").unwrap(),
            value: Some(OwnedStateValue::Uint(48)),
        },
        StateChange {
            key: OwnedStateKey::new("compositor.scale_120").unwrap(),
            value: Some(OwnedStateValue::Uint(4_294_967_296)),
        },
        StateChange {
            key: OwnedStateKey::new("shell.dnd").unwrap(),
            value: Some(OwnedStateValue::Text(String::from("yes"))),
        },
    ];

    let mut tx2 = store.begin();
    for ch in &deltas {
        tx2.set(ch.key.as_str(), ch.value.clone().unwrap()).unwrap();
    }
    store.commit(&mut pal, tx2).unwrap();

    // Path A: Full hydration from StateStore
    shell_h.apply_state_store(&store);
    comp_h.apply_state_store(&store, &pal);

    // Path B: Incremental delta application
    shell_d.apply_state_changes_to_compositor(&deltas, &mut comp_d, &pal);

    // Exact agreement across Shell, QuickSettings, and Compositor on BOTH paths!
    for (label, s, c) in [
        ("hydration", &shell_h, &comp_h),
        ("delta", &shell_d, &comp_d),
    ] {
        assert_eq!(s.theme_mode(), ThemeMode::Dark, "{label}: theme");
        assert_eq!(s.quick_settings().state().theme, ThemeMode::Dark, "{label}");
        assert_eq!(c.config().theme, ThemeMode::Dark, "{label}: comp theme");

        assert_eq!(s.quick_settings().state().outer_gap, 48, "{label}: gap");
        assert_eq!(c.config().outer_gap, 48, "{label}: comp gap");

        assert_eq!(s.quick_settings().state().scale_120, 480, "{label}: scale");
        assert_eq!(c.config().scale_120, 480, "{label}: comp scale");

        assert!(!s.notifications().is_dnd(), "{label}: notif dnd");
        assert!(!s.quick_settings().state().dnd, "{label}: qs dnd");
    }
}

#[test]
fn i4_stale_hit_map_invalidation_and_launcher_id_binding() {
    let pal = SimPal::new(test_seed());
    let (comp, mut shell, oid, status) = setup_desktop(&pal, "1234");
    let mut fb = Framebuffer::new(1280, 720).unwrap();

    // Open launcher, filter to "notes", and render so row 0 is painted at known coordinates.
    shell.launcher_mut().open();
    shell.launcher_mut().set_query("notes");
    shell
        .rasterize_desktop_frame(&comp, oid, &status, &pal, &mut fb)
        .unwrap();

    let notes_rect = shell
        .hit_map_for(oid)
        .unwrap()
        .rect_for(&HitTarget::LauncherItem(String::from("kest.notes")))
        .expect("kest.notes launcher item must be recorded by stable ID");
    let (nx, ny) = rect_center(notes_rect);

    // Close launcher with Escape WITHOUT re-rendering, then click former row 0 coords.
    assert_eq!(
        shell.handle_key(
            key_press(keycodes::KEY_ESC, KeyMods::NONE, pal.now_monotonic_ns()),
            &pal
        ),
        ShellAction::Consumed
    );
    assert!(!shell.launcher().is_open());

    let click_after_close = shell.handle_pointer_click(nx, ny, PointerButton::Left, &comp, &pal);
    assert!(
        !matches!(click_after_close, ShellAction::LaunchApp(_)),
        "clicking stale launcher coords before redraw must NEVER launch an app, got {click_after_close:?}"
    );
}

#[test]
fn i5_pointer_button_ownership_across_drag_release_over_bar() {
    let pal = SimPal::new(test_seed());
    let (mut comp, mut shell, oid, status) = setup_desktop(&pal, "1234");
    let mut fb = Framebuffer::new(1280, 720).unwrap();

    let float_rect = Rect::new(200, 120, 400, 300);
    let wid = comp
        .open_window(
            "Floating Win",
            "kest.float",
            WindowMode::Floating(float_rect),
            None,
            &pal,
        )
        .unwrap();
    let _ = wid;

    shell
        .rasterize_desktop_frame(&comp, oid, &status, &pal, &mut fb)
        .unwrap();
    let ws5_xy = rect_center(
        shell
            .hit_map_for(oid)
            .unwrap()
            .rect_for(&HitTarget::WorkspacePill(5))
            .unwrap(),
    );

    // 1. Press left button on floating window titlebar -> PassThrough to Compositor (starts Move grab).
    let press_ev = PointerEvent::Button {
        button: PointerButton::Left,
        pressed: true,
        x: 240,
        y: 130,
        mods: KeyMods::NONE,
        timestamp_ns: pal.now_monotonic_ns(),
    };
    assert_eq!(
        shell.handle_pointer(press_ev, &mut comp, &pal),
        ShellAction::PassThrough
    );
    comp.handle_pointer(press_ev, &pal);
    assert!(
        comp.active_grab().is_some(),
        "floating titlebar press must start compositor interactive move grab"
    );

    // 2. Drag pointer up over workspace 5 pill in status bar -> MUST remain PassThrough!
    let move_ev = PointerEvent::Motion {
        x: ws5_xy.0,
        y: ws5_xy.1,
        timestamp_ns: pal.now_monotonic_ns(),
    };
    assert_eq!(
        shell.handle_pointer(move_ev, &mut comp, &pal),
        ShellAction::PassThrough
    );
    comp.handle_pointer(move_ev, &pal);

    // 3. Release left button over workspace 5 pill -> MUST return PassThrough (NOT SwitchWorkspace)!
    let release_ev = PointerEvent::Button {
        button: PointerButton::Left,
        pressed: false,
        x: ws5_xy.0,
        y: ws5_xy.1,
        mods: KeyMods::NONE,
        timestamp_ns: pal.now_monotonic_ns(),
    };
    assert_eq!(
        shell.handle_pointer(release_ev, &mut comp, &pal),
        ShellAction::PassThrough
    );
    comp.handle_pointer(release_ev, &pal);
    assert!(
        comp.active_grab().is_none(),
        "forwarding release to compositor must cleanly terminate active_grab"
    );
    assert_eq!(comp.output(oid).unwrap().active_workspace, WorkspaceId::ONE);
}

#[test]
fn i7_small_screen_320x240_responsive_and_launcher_scrolling() {
    let pal = SimPal::new(test_seed());
    let mut comp = Compositor::new(CompositorConfig::default());
    let oid = OutputId(1);
    comp.add_output(OutputState::new(oid, "TINY", (0, 0), (320, 240), SCALE_100, 60).unwrap())
        .unwrap();
    let mut shell = DesktopShell::new("1234").unwrap();
    shell.sync_compositor_insets(&mut comp, &pal);
    let status = SystemStatus::default();
    let screen = Rect::new(0, 0, 320, 240);
    let mut fb = Framebuffer::new(320, 240).unwrap();

    // 1. At 320x240, QuickSettingsToggle MUST be present and clickable in the bar!
    shell
        .rasterize_desktop_frame(&comp, oid, &status, &pal, &mut fb)
        .unwrap();
    let qs_btn = shell
        .hit_map_for(oid)
        .unwrap()
        .rect_for(&HitTarget::QuickSettingsToggle)
        .expect("QuickSettingsToggle must fit on 320x240 screen");
    assert!(screen.contains_rect(qs_btn));
    let (qx, qy) = rect_center(qs_btn);
    assert_eq!(
        shell.handle_pointer_click(qx, qy, PointerButton::Left, &comp, &pal),
        ShellAction::Consumed
    );
    assert!(shell.quick_settings().is_open());

    // 2. Render Quick Settings at 320x240: EVERY hit rect MUST lie strictly inside (0,0,320,240)!
    shell
        .rasterize_desktop_frame(&comp, oid, &status, &pal, &mut fb)
        .unwrap();
    let hits = shell.hit_map_for(oid).unwrap();
    assert!(
        hits.rect_for(&HitTarget::QuickSetting(QuickSettingControl::ToggleDnd))
            .is_some(),
        "even the bottom Quick Settings row (DND) must fit cleanly at 320x240"
    );
    for entry in hits.entries() {
        assert!(
            screen.contains_rect(entry.rect),
            "hit rect {:?} for {:?} escaped 320x240 bounds",
            entry.rect,
            entry.target
        );
    }
    shell.quick_settings_mut().close();

    // 3. Launcher with 12 apps: keyboard selection 0..=11 MUST stay visible in painted window!
    let catalog: Vec<AppEntry> = (0..12)
        .map(|i| {
            AppEntry::new(
                format!("kest.app{i:02}"),
                format!("App {i:02}"),
                format!("Description {i:02}"),
                format!("/system/bin/app{i:02}"),
                "Test",
                &[],
            )
        })
        .collect();
    *shell.launcher_mut() = AppLauncher::with_catalog(catalog);
    shell.launcher_mut().open();

    for expected_idx in 0..12usize {
        if expected_idx > 0 {
            shell.handle_key(
                key_press(keycodes::KEY_DOWN, KeyMods::NONE, pal.now_monotonic_ns()),
                &pal,
            );
        }
        assert_eq!(shell.launcher().selected_index(), expected_idx);
        shell
            .rasterize_desktop_frame(&comp, oid, &status, &pal, &mut fb)
            .unwrap();
        let off = shell.launcher().scroll_offset();
        let cap = shell.launcher().visible_rows_capacity();
        assert!(
            expected_idx >= off && expected_idx < off + cap,
            "selected {expected_idx} outside visible viewport {off}..{}",
            off + cap
        );
        let expected_id = format!("kest.app{expected_idx:02}");
        let hit_r = shell
            .hit_map_for(oid)
            .unwrap()
            .rect_for(&HitTarget::LauncherItem(expected_id.clone()))
            .unwrap_or_else(|| {
                panic!("selected app {expected_id} not painted in scrolled viewport at 320x240")
            });
        assert!(screen.contains_rect(hit_r));
    }
}

#[test]
fn i8_transactional_overlay_rendering_on_drawlist_capacity_exhaustion() {
    let pal = SimPal::new(test_seed());
    let (comp, mut shell, oid, status) = setup_desktop(&pal, "1234");
    let bounds = Rect::new(0, 0, 1280, 720);

    // Populate a valid initial hit map first.
    let mut clean_list = DrawList::new();
    shell
        .render_shell_overlays(bounds, &comp, oid, &status, &pal, &mut clean_list)
        .unwrap();
    let prev_hits = shell.hit_map_for(oid).unwrap().clone();
    assert!(!prev_hits.is_empty());

    // Supply a nearly-full DrawList (8,180 commands < MAX_DRAW_COMMANDS = 8,192).
    let prefill = MAX_DRAW_COMMANDS - 12;
    let mut nearly_full = DrawList::with_capacity(prefill);
    for _ in 0..prefill {
        nearly_full
            .fill_rect(Rect::new(0, 0, 1, 1), Color::BLACK)
            .unwrap();
    }
    assert_eq!(nearly_full.len(), prefill);

    let err = shell.render_shell_overlays(bounds, &comp, oid, &status, &pal, &mut nearly_full);
    assert_eq!(err, Err(Error::InvalidInput));
    assert_eq!(
        nearly_full.len(),
        prefill,
        "failed overlay render must leave caller DrawList untouched"
    );
    assert_eq!(nearly_full.validate(), Ok(()));
    assert_eq!(
        shell.hit_map_for(oid),
        Some(&prev_hits),
        "failed overlay render must leave hit_maps uncorrupted"
    );
}

#[test]
fn i9_lock_screen_typable_pin_and_fixed_length_verification() {
    // Reject empty, over-length, and untypable characters so users cannot lock themselves out.
    assert_eq!(LockScreen::new(""), Err(Error::InvalidInput));
    assert_eq!(
        LockScreen::new("a".repeat(MAX_PIN_LEN + 1)),
        Err(Error::InvalidInput)
    );
    assert_eq!(LockScreen::new("12~4"), Err(Error::InvalidInput));
    assert_eq!(LockScreen::new("abc\n"), Err(Error::InvalidInput));
    assert_eq!(LockScreen::new("café"), Err(Error::InvalidInput));
    assert_eq!(LockScreen::new("a[b]"), Err(Error::InvalidInput));

    // Valid typable PIN including shifted chars works end-to-end via evdev key events.
    let mut pal = SimPal::new(test_seed());
    let mut shell = DesktopShell::new("Kest!42").unwrap();
    shell.lock();
    assert_eq!(
        shell.lock_screen_mut().set_pin("bad~pin"),
        Err(Error::InvalidInput)
    );
    type_ascii_keys(&mut shell, "Kest!42", &pal);
    assert_eq!(
        shell.handle_key(
            key_press(keycodes::KEY_ENTER, KeyMods::NONE, pal.now_monotonic_ns()),
            &pal
        ),
        ShellAction::LockChanged(false)
    );
    assert!(!shell.lock_screen().is_locked());
    pal.sleep_ns(1_000_000_000);
}

#[test]
fn m1_m2_m3_clock_tick_unicode_fuzzy_and_critical_notification_retention() {
    // M1: tick() marks shell dirty when clock seconds or lockout countdown advances by 1s.
    let mut pal = SimPal::new(test_seed());
    let mut shell = DesktopShell::new("1234").unwrap();
    shell.clear_dirty();
    assert!(shell.tick(&pal)); // initial clock second observed
    assert!(shell.is_dirty());
    shell.clear_dirty();
    assert!(!shell.tick(&pal)); // same timestamp -> no change
    assert!(!shell.is_dirty());
    pal.sleep_ns(1_000_000_000); // +1s
    assert!(shell.tick(&pal));
    assert!(shell.is_dirty());

    // Also verify lockout countdown triggers dirty tick when locked out
    shell.lock();
    for _ in 0..MAX_FAILED_ATTEMPTS {
        let _ = shell.lock_screen_mut().submit(pal.now_monotonic_ns());
    }
    assert!(shell.lock_screen().is_locked_out(pal.now_monotonic_ns()));
    let _ = shell.tick(&pal);
    shell.clear_dirty();
    pal.sleep_ns(1_000_000_000);
    assert!(shell.tick(&pal));
    assert!(shell.is_dirty());

    // M2: Unicode char-based fuzzy_score never falsely matches UTF-8 bytes ("é" vs "Ã©").
    let mojibake = AppEntry::new(
        "bad.utf8",
        "Ã©ditor",
        "Broken encoding",
        "/bin/x",
        "Test",
        &[],
    );
    assert_eq!(
        fuzzy_score("é", &mojibake),
        None,
        "Unicode 'é' must NOT match mojibake 'Ã©'"
    );
    let accented = AppEntry::new(
        "good.utf8",
        "Éditeur",
        "French editor",
        "/bin/x",
        "Test",
        &[],
    );
    assert!(
        fuzzy_score("é", &accented).is_some(),
        "Unicode 'é' should match 'Éditeur' case-insensitively"
    );

    // M3: When all 32 slots hold Critical notifications, Low/Normal overflow is dropped without
    // evicting any Critical alert, whereas an incoming Critical alert evicts the oldest Critical.
    let mut nc = kest_shell::NotificationCenter::new();
    let mut crit_ids = Vec::new();
    for i in 0..MAX_NOTIFICATIONS {
        crit_ids.push(
            nc.push(
                "Kernel",
                format!("Crit {i}"),
                "Urgent",
                Urgency::Critical,
                &pal,
            )
            .unwrap(),
        );
    }
    assert_eq!(nc.len(), MAX_NOTIFICATIONS);
    assert_eq!(nc.push("App", "Low", "Drop me", Urgency::Low, &pal), None);
    assert_eq!(
        nc.push("App", "Normal", "Drop me too", Urgency::Normal, &pal),
        None
    );
    for id in &crit_ids {
        assert!(nc.get(*id).is_some(), "Critical {id:?} must not be evicted");
    }
    let newest_crit = nc
        .push(
            "Kernel",
            "Crit 32",
            "Supersedes oldest",
            Urgency::Critical,
            &pal,
        )
        .expect("Critical alert should evict oldest Critical");
    assert_eq!(nc.len(), MAX_NOTIFICATIONS);
    assert!(nc.get(crit_ids[0]).is_none());
    assert!(nc.get(newest_crit).is_some());
}

fn run_seeded_session(seed: u64) -> (u32, Vec<u32>) {
    let mut pal = SimPal::new(seed);
    let mut rng = SimRng::new(seed ^ 0x5EED_511E);
    let mut store = StateStore::open(&pal, "/data/state/sim_shell").unwrap();
    let (mut comp, mut shell, oid, mut status) = setup_desktop(&pal, "1357");
    let _ = comp
        .open_window(
            "Shell Sim Term",
            "kest.terminal",
            WindowMode::Tiled,
            None,
            &pal,
        )
        .unwrap();
    let _ = comp
        .open_window("Notes", "kest.notes", WindowMode::Tiled, None, &pal)
        .unwrap();

    let mut fb = Framebuffer::new(800, 600).unwrap();
    comp.output_mut(oid)
        .unwrap()
        .resize_physical(800, 600)
        .unwrap();

    let mut keyframe_crcs = Vec::new();
    let app = AppId::new("kest.files").unwrap();
    let cap = OwnedCapabilityGrant::new(CapabilityKind::ReadPath, "/data/shared", true).unwrap();

    for step in 0..160usize {
        pal.sleep_ns(250_000_000);
        let _ = shell.tick(&pal);

        match rng.range_u64(11) {
            0 => {
                let _ = shell.apply_quick_setting(
                    QuickSettingControl::ToggleTheme,
                    &mut store,
                    &mut comp,
                    &mut pal,
                );
            }
            1 => {
                shell.launcher_mut().toggle();
                if shell.launcher().is_open() {
                    let queries = ["", "ter", "mon", "set", "fil", "not"];
                    let q = queries[rng.range_u64(queries.len() as u64) as usize];
                    shell.launcher_mut().set_query(q);
                    shell.launcher_mut().move_selection(1);
                }
            }
            2 => {
                let urg = match rng.range_u64(3) {
                    0 => Urgency::Low,
                    1 => Urgency::Normal,
                    _ => Urgency::Critical,
                };
                let _ = shell.notifications_mut().push(
                    "SimApp",
                    format!("Alert {step}"),
                    format!("Detail payload #{step}"),
                    urg,
                    &pal,
                );
            }
            3 => {
                if let Some(id) = shell.notifications().notifications().first().map(|n| n.id) {
                    shell.notifications_mut().dismiss(id);
                }
            }
            4 => {
                if rng.range_u64(2) == 0 {
                    shell.quick_settings_mut().toggle();
                } else {
                    let ctrl = match rng.range_u64(5) {
                        0 => QuickSettingControl::SetLayout(LayoutMode::Bsp),
                        1 => QuickSettingControl::SetLayout(LayoutMode::MasterStack),
                        2 => QuickSettingControl::SetLayout(LayoutMode::Monocle),
                        3 => QuickSettingControl::OuterGapInc,
                        _ => QuickSettingControl::SetScale(SCALE_150),
                    };
                    let _ = shell.apply_quick_setting(ctrl, &mut store, &mut comp, &mut pal);
                }
            }
            5 => shell.keybinding_guide_mut().toggle(),
            6 => {
                if shell.permissions().is_empty() {
                    let _ = shell.permissions_mut().enqueue(
                        app.clone(),
                        cap.clone(),
                        format!("Action at step {step}"),
                    );
                } else if rng.range_u64(2) == 0 {
                    let _ = shell.handle_key(
                        key_press(keycodes::KEY_ESC, KeyMods::NONE, pal.now_monotonic_ns()),
                        &pal,
                    );
                } else {
                    let _ = shell
                        .permissions_mut()
                        .resolve_active(PermissionDecision::AllowOnce);
                }
            }
            7 => {
                if shell.lock_screen().is_locked() {
                    type_ascii_keys(&mut shell, "1357", &pal);
                    let _ = shell.handle_key(
                        key_press(keycodes::KEY_ENTER, KeyMods::NONE, pal.now_monotonic_ns()),
                        &pal,
                    );
                } else {
                    shell.lock();
                }
            }
            8 => {
                let ws = (rng.range_u64(9) + 1) as u8;
                let _ = comp.switch_workspace(WorkspaceId::new(ws).unwrap(), &pal);
            }
            9 => {
                let x = rng.range_u64(800) as i32;
                let y = rng.range_u64(600) as i32;
                let _ = shell.handle_pointer(
                    PointerEvent::Motion {
                        x,
                        y,
                        timestamp_ns: pal.now_monotonic_ns(),
                    },
                    &mut comp,
                    &pal,
                );
            }
            _ => {
                status.battery_pct = Some((rng.range_u64(101)) as u8);
                status.volume_pct = (rng.range_u64(101)) as u8;
            }
        }

        let list = shell
            .render_desktop_frame(&comp, oid, &status, &pal)
            .unwrap();
        list.validate().unwrap();
        if step % 8 == 0 || step == 159 {
            kest_gfx::render_full(&mut fb, &list, comp.textures()).unwrap();
            keyframe_crcs.push(fb.crc32());
        }
    }

    (fb.crc32(), keyframe_crcs)
}

#[test]
fn seeded_deterministic_rendering_bit_identical() {
    let seed = test_seed();
    let (crc_a, frames_a) = run_seeded_session(seed);
    let (crc_b, frames_b) = run_seeded_session(seed);
    assert_eq!(
        frames_a, frames_b,
        "keyframe framebuffer CRCs diverged for seed {seed}"
    );
    assert_eq!(
        crc_a, crc_b,
        "final framebuffer crc32 diverged for seed {seed}"
    );
    assert!(!frames_a.is_empty());
}

#[test]
fn c2_i6_opaque_lock_screen_and_transparent_palette_rejection() {
    let pal = SimPal::new(901);
    let mut shell = DesktopShell::new("1234").unwrap();

    // I6: transparent text_primary or transparent wallpaper MUST fail validate_wcag & set_custom_palette.
    let mut bad_alpha = ThemePalette::dark();
    bad_alpha.text_primary = bad_alpha.text_primary.with_alpha(0);
    assert!(bad_alpha.validate_wcag().is_err());
    assert_eq!(
        shell.set_custom_palette(bad_alpha),
        Err(Error::InvalidInput)
    );

    let mut bad_wp = ThemePalette::dark();
    bad_wp.wallpaper_top = bad_wp.wallpaper_top.with_alpha(0);
    bad_wp.wallpaper_bottom = bad_wp.wallpaper_bottom.with_alpha(0);
    bad_wp.scrim = bad_wp.scrim.with_alpha(0);
    assert!(bad_wp.validate_wcag().is_err());

    // C2: even if LockScreen::render is invoked directly with transparent wallpaper/scrim palette,
    // it MUST paint an unconditionally opaque background over a pre-filled white framebuffer!
    let mut fb = Framebuffer::new(320, 240).unwrap();
    let mut init_list = DrawList::new();
    init_list.clear(Color::rgb(255, 255, 255)).unwrap();
    kest_gfx::render_full(&mut fb, &init_list, &kest_gfx::TextureStore::new()).unwrap();
    assert_eq!(fb.get_pixel_rgb(5, 5), Some((255, 255, 255)));

    let mut ls = LockScreen::new("1234").unwrap();
    ls.lock();
    let mut hits = kest_shell::HitMap::new();
    let mut lock_list = DrawList::new();
    ls.render(
        Rect::new(0, 0, 320, 240),
        &SystemStatus::default(),
        &pal,
        &bad_wp,
        &mut hits,
        &mut lock_list,
    )
    .unwrap();
    kest_gfx::render_damaged(
        &mut fb,
        &lock_list,
        &kest_gfx::TextureStore::new(),
        &[Rect::new(0, 0, 320, 240)],
    )
    .unwrap();
    assert_ne!(
        fb.get_pixel_rgb(5, 5),
        Some((255, 255, 255)),
        "C2: lock screen must unconditionally cover underlying desktop pixels"
    );
}

#[test]
fn i1_i2_i3_failed_scale_commit_reconciles_outputs_and_gap_steps_to_64() {
    // I1/I2: post-rename FsyncError on SetScale(120) when output starts at 180 must still reconcile output.
    let mut pal = SimPal::new(0);
    <SimPal as kest_pal::Storage>::create_dir(&mut pal, "/state").unwrap();
    let mut store = StateStore::open(&pal, "/state/kest").unwrap();
    let mut comp = Compositor::new(CompositorConfig::default());
    let oid = OutputId(1);
    comp.add_output(OutputState::new(oid, "DP-1", (0, 0), (1280, 720), SCALE_150, 60).unwrap())
        .unwrap();
    let mut shell = DesktopShell::new("1234").unwrap();

    pal.inject_fault(kest_pal::SimFault::FsyncError).unwrap();
    let _ = shell.apply_quick_setting(
        QuickSettingControl::SetScale(SCALE_100),
        &mut store,
        &mut comp,
        &mut pal,
    );
    if store.get("compositor.scale_120") == Some(&OwnedStateValue::Uint(u64::from(SCALE_100))) {
        assert_eq!(
            comp.output(oid).unwrap().scale_120,
            SCALE_100,
            "I1/I2: output scale must match recovered store after post-rename FsyncError"
        );
    }

    // I3: hydrating outer_gap = 48 then stepping OuterGapInc must reach 52 (not clamp down to 32!).
    let mut pal2 = SimPal::new(902);
    <SimPal as kest_pal::Storage>::create_dir(&mut pal2, "/state").unwrap();
    let mut store2 = StateStore::open(&pal2, "/state/kest").unwrap();
    let mut tx = store2.begin();
    tx.set("compositor.outer_gap", OwnedStateValue::Uint(48))
        .unwrap();
    store2.commit(&mut pal2, tx).unwrap();
    let mut comp2 = Compositor::new(CompositorConfig::default());
    comp2
        .add_output(OutputState::new(oid, "DP-1", (0, 0), (1280, 720), SCALE_100, 60).unwrap())
        .unwrap();
    let mut shell2 = DesktopShell::new("1234").unwrap();
    shell2.apply_state_store(&store2);
    comp2.apply_state_store(&store2, &pal2);
    shell2
        .apply_quick_setting(
            QuickSettingControl::OuterGapInc,
            &mut store2,
            &mut comp2,
            &mut pal2,
        )
        .unwrap();
    assert_eq!(
        store2.get("compositor.outer_gap"),
        Some(&OwnedStateValue::Uint(52))
    );
    assert_eq!(comp2.config().outer_gap, 52);
}

#[test]
fn i4_i5_unique_catalog_ids_lock_cancels_drag_and_no_button_collision() {
    // I4: Duplicate catalog IDs are deduplicated at construction so hits are unambiguous.
    let dup_launcher = AppLauncher::with_catalog(vec![
        AppEntry::new("dup.app", "First", "First entry", "/bin/first", "Test", &[]),
        AppEntry::new(
            "dup.app",
            "Second",
            "Second entry",
            "/bin/second",
            "Test",
            &[],
        ),
        AppEntry::new(
            "other.app",
            "Other",
            "Other entry",
            "/bin/other",
            "Test",
            &[],
        ),
    ]);
    assert_eq!(dup_launcher.catalog().len(), 2);

    // I5: Start window drag -> lock -> release while locked -> unlock -> motion does NOT drag!
    let mut pal = SimPal::new(903);
    let mut comp = Compositor::new(CompositorConfig::default());
    let oid = OutputId(1);
    comp.add_output(OutputState::new(oid, "DP-1", (0, 0), (800, 600), SCALE_100, 60).unwrap())
        .unwrap();
    let mut shell = DesktopShell::new("1234").unwrap();
    shell.sync_compositor_insets(&mut comp, &pal);
    let win = comp
        .open_window(
            "DragWin",
            "app.drag",
            WindowMode::Floating(Rect::new(200, 120, 260, 180)),
            None,
            &pal,
        )
        .unwrap();
    let _ = shell
        .render_desktop_frame(&comp, oid, &SystemStatus::default(), &pal)
        .unwrap();

    let press = PointerEvent::Button {
        button: PointerButton::Left,
        pressed: true,
        x: 240,
        y: 130,
        mods: KeyMods::NONE,
        timestamp_ns: 1,
    };
    assert_eq!(
        shell.handle_pointer(press, &mut comp, &pal),
        ShellAction::PassThrough
    );
    comp.handle_pointer(press, &pal);
    assert!(comp.active_grab().is_some());

    // Lock while dragging, then release while locked, then unlock.
    shell.lock();
    let release_locked = PointerEvent::Button {
        button: PointerButton::Left,
        pressed: false,
        x: 240,
        y: 130,
        mods: KeyMods::NONE,
        timestamp_ns: 2,
    };
    assert_eq!(
        shell.handle_pointer(release_locked, &mut comp, &pal),
        ShellAction::Consumed
    );
    assert!(
        comp.active_grab().is_none(),
        "I5: locking during drag must cancel compositor grab"
    );

    type_ascii_keys(&mut shell, "1234", &pal);
    assert_eq!(
        shell.handle_key(key_press(keycodes::KEY_ENTER, KeyMods::NONE, 3), &pal),
        ShellAction::LockChanged(false)
    );
    let before = comp.window(win).unwrap().target_rect;
    let move_after = PointerEvent::Motion {
        x: 500,
        y: 400,
        timestamp_ns: 4,
    };
    let _ = shell.handle_pointer(move_after, &mut comp, &pal);
    comp.handle_pointer(move_after, &pal);
    assert_eq!(
        comp.window(win).unwrap().target_rect,
        before,
        "I5: motion after unlock must not drag the previously grabbed window"
    );

    // Minor I5: Other(275) and Other(303) must NOT collide in button ownership tracking!
    let p275 = PointerEvent::Button {
        button: PointerButton::Other(275),
        pressed: true,
        x: 240,
        y: 220,
        mods: KeyMods::NONE,
        timestamp_ns: 5,
    };
    let r303 = PointerEvent::Button {
        button: PointerButton::Other(303),
        pressed: false,
        x: 240,
        y: 220,
        mods: KeyMods::NONE,
        timestamp_ns: 6,
    };
    assert_eq!(
        shell.handle_pointer(p275, &mut comp, &pal),
        ShellAction::PassThrough
    );
    assert_eq!(
        shell.handle_pointer(r303, &mut comp, &pal),
        ShellAction::PassThrough
    );
    // Button 275 is still held, so moving over top bar MUST remain PassThrough!
    assert_eq!(
        shell.handle_pointer(
            PointerEvent::Motion {
                x: 20,
                y: 10,
                timestamp_ns: 7
            },
            &mut comp,
            &pal
        ),
        ShellAction::PassThrough
    );
    let _ = shell.handle_pointer(
        PointerEvent::Button {
            button: PointerButton::Other(275),
            pressed: false,
            x: 20,
            y: 10,
            mods: KeyMods::NONE,
            timestamp_ns: 8,
        },
        &mut comp,
        &pal,
    );
    pal.sleep_ns(1);
}

#[test]
fn i7_permission_ui_320x240_hidpi_i8_viewport_and_m1_lockout_clear() {
    let mut pal = SimPal::new(904);
    let oid = OutputId(1);
    let mut comp = Compositor::new(CompositorConfig::default());
    comp.add_output(OutputState::new(oid, "DP-1", (0, 0), (320, 240), SCALE_200, 60).unwrap())
        .unwrap();
    let mut shell = DesktopShell::new("1234").unwrap();
    shell.sync_compositor_insets(&mut comp, &pal);

    // I7: At 320x240 @ 200% (160x120 logical), Quick Settings MUST still expose 100% scale button!
    shell.quick_settings_mut().open();
    let _ = shell
        .render_desktop_frame(&comp, oid, &SystemStatus::default(), &pal)
        .unwrap();
    let hits = shell.hit_map_for(oid).unwrap();
    assert!(
        hits.rect_for(&HitTarget::QuickSetting(QuickSettingControl::SetScale(
            SCALE_100
        )))
        .is_some(),
        "I7: 100% scale restore button must remain accessible at 320x240 @ 200%"
    );
    shell.quick_settings_mut().close();

    // I7: Launcher MUST render >= 1 clickable result at 320x240 @ 200%!
    shell.launcher_mut().open();
    let _ = shell
        .render_desktop_frame(&comp, oid, &SystemStatus::default(), &pal)
        .unwrap();
    let lhits = shell.hit_map_for(oid).unwrap();
    assert!(
        lhits
            .entries()
            .iter()
            .any(|e| matches!(e.target, HitTarget::LauncherItem(_))),
        "I7: launcher must render at least one clickable app row at 320x240 @ 200%"
    );

    // Minor I8: Failed overlay render must NOT mutate launcher (scroll_offset, visible_rows)!
    let prev_vp = (
        shell.launcher().scroll_offset(),
        shell.launcher().visible_rows_capacity(),
    );
    let mut full_list = DrawList::with_capacity(kest_gfx::MAX_DRAW_COMMANDS);
    for _ in 0..(kest_gfx::MAX_DRAW_COMMANDS - 2) {
        full_list
            .fill_rect(Rect::new(0, 0, 1, 1), Color::rgb(0, 0, 0))
            .unwrap();
    }
    assert_eq!(
        shell.render_shell_overlays(
            Rect::new(0, 0, 800, 600),
            &comp,
            oid,
            &SystemStatus::default(),
            &pal,
            &mut full_list
        ),
        Err(Error::InvalidInput)
    );
    assert_eq!(
        (
            shell.launcher().scroll_offset(),
            shell.launcher().visible_rows_capacity()
        ),
        prev_vp,
        "I8: failed overlay render must not mutate launcher viewport state"
    );
    shell.launcher_mut().close();

    // Permission UI: distinct button labels at 320x240 @ 125%, 150%, AND 200% (never disappears!).
    for scale in [SCALE_125, SCALE_150, SCALE_200] {
        comp.set_output_scale(oid, scale, &pal).unwrap();
        let mut p_shell = DesktopShell::new("1234").unwrap();
        let _ = p_shell
            .permissions_mut()
            .enqueue(
                AppId::new("org.kest.probe").unwrap(),
                OwnedCapabilityGrant::new(kest_proto::CapabilityKind::NetClient, "*", false)
                    .unwrap(),
                "Test access",
            )
            .unwrap();
        let list = p_shell
            .render_desktop_frame(&comp, oid, &SystemStatus::default(), &pal)
            .unwrap();
        let phits = p_shell.hit_map_for(oid).unwrap();
        assert!(
            phits
                .rect_for(&HitTarget::PermissionButton(PermissionDecision::Deny))
                .is_some()
                && phits
                    .rect_for(&HitTarget::PermissionButton(PermissionDecision::AllowOnce))
                    .is_some()
                && phits
                    .rect_for(&HitTarget::PermissionButton(
                        PermissionDecision::AllowAlways
                    ))
                    .is_some(),
            "Permission UI must render all 3 buttons at 320x240 scale {scale}"
        );
        // Extract drawn button text strings and verify all 3 button labels are pairwise distinct!
        let texts: Vec<&str> = list
            .commands()
            .iter()
            .filter_map(|c| match c {
                DrawCmd::Text { text, .. } => Some(text.as_str()),
                _ => None,
            })
            .collect();
        let n = texts.len();
        assert!(n >= 3);
        let b0 = texts[n - 3];
        let b1 = texts[n - 2];
        let b2 = texts[n - 1];
        assert!(
            b0 != b1 && b1 != b2 && b0 != b2,
            "Permission buttons at scale {scale} must have distinct labels, got ({b0:?}, {b1:?}, {b2:?})"
        );
    }

    // Minor M1: After lockout expires, tick() clears stale lockout feedback text!
    let mut l_shell = DesktopShell::new("1234").unwrap();
    l_shell.lock();
    for _ in 0..5 {
        type_ascii_keys(&mut l_shell, "9999", &pal);
        let _ = l_shell.handle_key(
            key_press(keycodes::KEY_ENTER, KeyMods::NONE, pal.now_monotonic_ns()),
            &pal,
        );
    }
    assert!(l_shell.lock_screen().is_locked_out(pal.now_monotonic_ns()));
    pal.sleep_ns(35_000_000_000);
    assert!(l_shell.tick(&pal));
    let l_list = l_shell
        .render_desktop_frame(&comp, oid, &SystemStatus::default(), &pal)
        .unwrap();
    assert!(
        !l_list.commands().iter().any(|c| match c {
            DrawCmd::Text { text, .. } => text.contains("Locked out"),
            _ => false,
        }),
        "M1: expired lockout must not keep displaying stale lockout feedback"
    );

    // Exact 120x80 minimum logical viewport boundary: launcher renders >= 1 item AND
    // permission prompt capability text does NOT overlap buttons!
    let tiny_bounds = Rect::new(0, 0, 120, 80);
    let mut tiny_launcher = AppLauncher::new();
    tiny_launcher.open();
    let mut tiny_lhits = kest_shell::HitMap::new();
    let mut tiny_llist = DrawList::new();
    tiny_launcher
        .render(
            tiny_bounds,
            &ThemePalette::dark(),
            &mut tiny_lhits,
            &mut tiny_llist,
        )
        .unwrap();
    tiny_llist.validate().unwrap();
    assert!(
        tiny_lhits
            .entries()
            .iter()
            .any(|e| matches!(e.target, HitTarget::LauncherItem(_))),
        "I7: 120x80 launcher must paint at least one clickable result row"
    );

    let mut tiny_perms = kest_shell::PermissionPromptQueue::new();
    let _ = tiny_perms
        .enqueue(
            AppId::new("org.kest.tiny").unwrap(),
            OwnedCapabilityGrant::new(kest_proto::CapabilityKind::NetClient, "*", false).unwrap(),
            "Tiny check",
        )
        .unwrap();
    let mut tiny_phits = kest_shell::HitMap::new();
    let mut tiny_plist = DrawList::new();
    tiny_perms
        .render(
            tiny_bounds,
            &ThemePalette::dark(),
            &mut tiny_phits,
            &mut tiny_plist,
        )
        .unwrap();
    tiny_plist.validate().unwrap();
    let deny_r = tiny_phits
        .rect_for(&HitTarget::PermissionButton(PermissionDecision::Deny))
        .expect("Deny button at 120x80");
    let once_r = tiny_phits
        .rect_for(&HitTarget::PermissionButton(PermissionDecision::AllowOnce))
        .expect("AllowOnce button at 120x80");
    let always_r = tiny_phits
        .rect_for(&HitTarget::PermissionButton(
            PermissionDecision::AllowAlways,
        ))
        .expect("AllowAlways button at 120x80");
    assert!(tiny_bounds.contains_rect(deny_r));
    assert!(tiny_bounds.contains_rect(once_r));
    assert!(tiny_bounds.contains_rect(always_r));
    let cap_text_bottom = tiny_plist
        .commands()
        .iter()
        .find_map(|c| match c {
            DrawCmd::Text { y, scale, text, .. } if text.starts_with("Cap:") => {
                Some(*y + (kest_gfx::GLYPH_HEIGHT * u32::from(*scale)) as i32)
            }
            _ => None,
        })
        .expect("Cap: text drawn at 120x80");
    assert!(
        cap_text_bottom <= deny_r.y,
        "I7: Cap text bottom ({cap_text_bottom}) must not overlap permission buttons top ({})",
        deny_r.y
    );
}
